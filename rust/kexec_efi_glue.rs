// SPDX-License-Identifier: GPL-2.0

//! Glue between the kexec loader for EFI images and the efiloader crate.
//!
//! The architecture specific C side of the loader (`arch/*/kernel/kexec_efi.c`) describes the
//! memory map, the configuration tables and the image, initrd, volume and command line to load,
//! and invokes [`run`] via `efi_kexec_call()` from a kernel thread, with preemption disabled and
//! an identity map of all EFI managed memory installed. This code then instantiates the EFI
//! runtime, loads the image and starts it. When the image calls `ExitBootServices()`, control is
//! returned to the C side directly by the assembler routine that implements it, and the EFI
//! runtime is torn down by [`teardown`].
//!
//! This code, together with the efiloader and alloc crates, is only needed while
//! `kexec_file_load()` runs an EFI image, and so it may be built as a module, which registers
//! itself with the C side (`drivers/firmware/efi/kexec_efi_loader.c`) when loaded.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::fmt;
use core::mem::{size_of, MaybeUninit};
use core::ops::Range;
use core::ptr;

use kernel::bindings;

use efiloader::memmap::MemoryMap;
use efiloader::memorytype::{EfiMemoryType, EFI_MEMORY_RO, EFI_MEMORY_XP};
use efiloader::status::Status;
use efiloader::{Char16, FileLoader, Guid};

// ---------------------------------------------------------------------------------------------
// Interface with the C side - keep in sync with include/linux/kexec_efi.h
// ---------------------------------------------------------------------------------------------

/// The region may be allocated from by the EFI runtime.
const REGION_ALLOCATABLE: u32 = 1 << 0;

#[repr(C)]
struct Region {
    base: u64,
    size: u64,
    attr: u64,
    r#type: u32,
    flags: u32,
}

#[repr(C)]
struct CfgTable {
    guid: Guid,
    table: u64,
}

/// Images may only be loaded from files if they are identical to one of the verified images.
const PARAMS_VERIFY_IMAGES: usize = 1 << 0;
/// The running kernel booted with secure boot enabled.
const PARAMS_SECURE_BOOT: usize = 1 << 1;

#[repr(C)]
struct Blob {
    data: *const u8,
    size: usize,
}

#[repr(C)]
struct Params {
    image: *const u8,
    image_size: usize,
    initrd: *const u8,
    initrd_size: usize,
    /// The cpio archive to expose as a volume, if the kexec image is one
    volume: *const u8,
    volume_size: usize,
    cmdline: *const u8,
    cmdline_size: usize,

    flags: usize,
    /// The images in the volume whose signature was found to be valid
    verified: *const Blob,
    nr_verified: usize,

    regions: *const Region,
    nr_regions: usize,
    tables: *const CfgTable,
    nr_tables: usize,

    /// Runtime services table of the real firmware, to be exposed to the OS, or 0
    fw_runtime: u64,
    /// Initial stack pointer value for the image
    stack_top: u64,
    /// The ExitBootServices() implementation to expose to the image
    exit_boot_services: efiloader::bootservices::ExitBootServices,
    /// Where to capture the image's state when it calls ExitBootServices()
    resume: *mut c_void,
    /// Context for the callbacks below
    idmap: *mut c_void,
    /// Returns the permissions (EFI_MEMORY_RO/XP) of the identity mapping of [start, end)
    idmap_query: Option<unsafe extern "C" fn(*mut c_void, u64, u64, *mut u64) -> c_int>,
    /// Changes the permissions of the identity mapping of [start, end)
    idmap_update: Option<unsafe extern "C" fn(*mut c_void, u64, u64, u64, u64) -> c_int>,
    /// Set on return: the EFI system table passed to the image
    systab: u64,
}

// The parameters are only accessed by the kernel thread running the EFI image
struct ParamsHolder(UnsafeCell<*mut Params>);
// SAFETY: see above
unsafe impl Sync for ParamsHolder {}
static PARAMS: ParamsHolder = ParamsHolder(UnsafeCell::new(ptr::null_mut()));

// The loaded image, which needs to be released explicitly at teardown time, given that the
// stack frame of run() is abandoned when the image calls ExitBootServices().
struct ImageHolder(UnsafeCell<Option<efiloader::LoadedImageData>>);
// SAFETY: only accessed by the kernel thread running the EFI image
unsafe impl Sync for ImageHolder {}
static IMAGE: ImageHolder = ImageHolder(UnsafeCell::new(None));

fn params() -> &'static mut Params {
    // SAFETY: only called while run() is active
    unsafe { &mut **PARAMS.0.get() }
}

// ---------------------------------------------------------------------------------------------
// efiloader platform hooks
// ---------------------------------------------------------------------------------------------

fn log(level: efiloader::logger::Level, args: fmt::Arguments<'_>) {
    use efiloader::logger::Level::*;
    match level {
        Error => kernel::pr_err!("{}\n", args),
        Warn => kernel::pr_warn!("{}\n", args),
        Info => kernel::pr_info!("{}\n", args),
        Debug | Trace => kernel::pr_debug!("{}\n", args),
    }
}

/// Console output of the EFI image is collected into lines and emitted via printk().
struct Console {
    line: UnsafeCell<([u8; 160], usize)>,
}
// SAFETY: only used by the kernel thread running the EFI image
unsafe impl Sync for Console {}

impl Console {
    fn flush(&self, buf: &mut ([u8; 160], usize)) {
        if buf.1 > 0 {
            kernel::pr_info!("{}\n", core::str::from_utf8(&buf.0[..buf.1]).unwrap_or("?"));
            buf.1 = 0;
        }
    }
}

impl efiloader::SimpleConsole for Console {
    fn write_string(&self, s: &str) {
        // SAFETY: single threaded, no re-entrancy
        let buf = unsafe { &mut *self.line.get() };
        for c in s.chars() {
            match c {
                '\r' => {}
                '\n' => self.flush(buf),
                c => {
                    let mut tmp = [0u8; 4];
                    let e = c.encode_utf8(&mut tmp).as_bytes();
                    if buf.1 + e.len() > buf.0.len() {
                        self.flush(buf);
                    }
                    buf.0[buf.1..buf.1 + e.len()].copy_from_slice(e);
                    buf.1 += e.len();
                }
            }
        }
    }

    fn read_byte(&self) -> Option<u8> {
        None
    }
}

static CONSOLE: Console = Console {
    line: UnsafeCell::new(([0; 160], 0)),
};

/// The permissions of the identity mapping of the memory that the EFI runtime allocates from are
/// managed by the C side: it is mapped read-write and non-executable by default, and the PE/COFF
/// loader, as well as images using the EFI memory attribute protocol, may make parts of it
/// read-only, and executable as long as it is read-only: no mapping is ever both writable and
/// executable, and requests that would result in one fail.
struct Mapper;

/// The memory attributes that may be set and cleared: EFI_MEMORY_RP is not supported, but as
/// memory is never mapped read-protected, clearing it is a no-op.
const MAPPER_ATTRS: u64 = EFI_MEMORY_RO | EFI_MEMORY_XP;
const EFI_MEMORY_RP: u64 = 0x2000;

impl efiloader::MemoryMapper for Mapper {
    fn remap_range(&self, range: &Range<usize>, set: u64, clr: u64) -> Result<(), &str> {
        if set & !MAPPER_ATTRS != 0 || clr & !(MAPPER_ATTRS | EFI_MEMORY_RP) != 0 {
            return Err("Unsupported memory attributes");
        }
        let p = params();
        let Some(update) = p.idmap_update else {
            return Err("Remapping not supported");
        };
        // SAFETY: the C side provides a valid callback and context, which only accesses the
        // identity map
        let ret = unsafe {
            update(
                p.idmap,
                range.start as u64,
                range.end as u64,
                set,
                clr & MAPPER_ATTRS,
            )
        };
        if ret != 0 {
            return Err("Failed to remap range");
        }
        Ok(())
    }

    fn query_range(&self, range: &Range<usize>) -> Option<u64> {
        let p = params();
        let query = p.idmap_query?;
        let mut attr = 0;
        // SAFETY: the C side provides a valid callback and context, which only accesses the
        // identity map
        let ret = unsafe { query(p.idmap, range.start as u64, range.end as u64, &mut attr) };
        (ret == 0).then_some(attr)
    }
}

struct Random;

impl efiloader::Random for Random {
    fn get_entropy(&self, bytes: &mut [u8], _use_raw: bool) -> bool {
        // SAFETY: `bytes` is a valid buffer
        unsafe { bindings::get_random_bytes(bytes.as_mut_ptr().cast(), bytes.len()) };
        true
    }
}

/// A file (the kernel image or initrd) that the C side has loaded into kernel memory.
struct MemFile {
    data: *const u8,
    size: usize,
}

// SAFETY: the memory is owned by the kexec image, which outlives the EFI runtime
unsafe impl Send for MemFile {}

impl FileLoader for MemFile {
    fn get_size(&self) -> usize {
        self.size
    }

    fn load_file<'a>(&self, loadbuffer: &'a mut [MaybeUninit<u8>]) -> Result<&'a [u8], &str> {
        if loadbuffer.len() < self.size {
            return Err("Buffer too small");
        }
        // SAFETY: both buffers are valid for the given sizes
        unsafe {
            self.load_range(loadbuffer.as_mut_ptr().cast(), 0, loadbuffer.len())?;
            Ok(core::slice::from_raw_parts(
                loadbuffer.as_ptr().cast(),
                loadbuffer.len(),
            ))
        }
    }

    unsafe fn load_range<'a>(&self, buf: *mut (), offset: usize, size: usize) -> Result<(), &str> {
        if offset > self.size {
            return Err("Offset out of range");
        }
        let len = size.min(self.size - offset);
        let dst = buf.cast::<u8>();
        // SAFETY: the caller guarantees that `buf` covers `size` bytes
        unsafe {
            ptr::copy_nonoverlapping(self.data.add(offset), dst, len);
            ptr::write_bytes(dst.add(len), 0, size - len);
        }
        Ok(())
    }
}

/// The vendor GUID of the device path of the volume that is backed by the kexec image, if it is a
/// cpio archive.
const LINUX_EFI_KEXEC_VOLUME_GUID: Guid = Guid {
    data1: 0xcd741bca,
    data2: 0xbcd1,
    data3: 0x4b20,
    data4: [0x86, 0x3b, 0x55, 0x9f, 0x8c, 0x02, 0xb3, 0x5f],
};

/// The path of the EFI image in the cpio archive, which it is presented as having been loaded
/// from, so that it can locate the files that accompany it in the archive, e.g., the addons,
/// credentials and system extensions that systemd-stub loads from `\kernel.extra.d`.
const IMAGE_PATH: &str = "\\kernel";

/// The total time in microseconds that EFI images may stall for via Stall() before they are
/// terminated. Stall() returns right away, and so images that wait indefinitely, such as
/// systemd-stub after a fatal error, would otherwise hang kexec_file_load(). This is the timeout
/// that firmware arms the UEFI watchdog timer with when it starts a boot option.
const STALL_LIMIT_US: u64 = 5 * 60 * 1_000_000;

/// An image verifier that only accepts images that are identical to one of the images in the
/// volume whose signatures the C side verified before starting the EFI image, given that
/// signatures cannot be verified while it runs.
struct VerifiedImages(&'static [Blob]);

impl efiloader::ImageVerifier for VerifiedImages {
    fn verify(&self, image: &[u8]) -> bool {
        self.0.iter().any(|blob| {
            // SAFETY: the blobs describe files in the volume, which is owned by the kexec image,
            // and so they remain valid and unmodified for as long as the EFI runtime exists.
            let verified = unsafe { core::slice::from_raw_parts(blob.data, blob.size) };
            verified == image
        })
    }
}

/// Encodes the ASCII string `s` as a NUL terminated UTF-16 string of `N` characters.
const fn utf16<const N: usize>(s: &str) -> [Char16; N] {
    let b = s.as_bytes();
    assert!(b.len() + 1 == N);
    let mut a = [0; N];
    let mut i = 0;
    while i < b.len() {
        a[i] = b[i] as Char16;
        i += 1;
    }
    a
}

const EFI_GLOBAL_VARIABLE_GUID: Guid = Guid {
    data1: 0x8be4df61,
    data2: 0x93ca,
    data3: 0x11d2,
    data4: [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
};

const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x2;
const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x4;

/// The attributes of the SecureBoot and SetupMode variables on a real firmware.
const SECURE_BOOT_ATTRIBUTES: u32 = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

const SECURE_BOOT: [Char16; 11] = utf16("SecureBoot");
const SETUP_MODE: [Char16; 10] = utf16("SetupMode");

/// The variables that report to the image that secure boot is enabled, if the running kernel
/// booted with secure boot enabled: their NUL terminated names, under EFI_GLOBAL_VARIABLE_GUID, and
/// their single byte values. No other variables exist. Like on a real firmware, they are read-only:
/// SetVariable() is not supported at all.
static SECURE_BOOT_VARIABLES: [(&[Char16], u8); 2] = [(&SECURE_BOOT, 1), (&SETUP_MODE, 0)];

/// Returns the index in [`SECURE_BOOT_VARIABLES`] of the variable with the NUL terminated name
/// `name` and the GUID `guid`, if any, considering at most the first `max` characters of `name`.
///
/// # Safety
///
/// `guid` must be valid for reads, and so must `name`, up to its NUL terminator or `max`
/// characters, whichever comes first.
unsafe fn find_variable(name: *const Char16, max: usize, guid: *const Guid) -> Option<usize> {
    // SAFETY: guaranteed by the caller
    if unsafe { guid.read_unaligned() } != EFI_GLOBAL_VARIABLE_GUID {
        return None;
    }
    SECURE_BOOT_VARIABLES.iter().position(|(n, _)| {
        // The comparison includes the NUL terminator, and stops at the first mismatch, so that no
        // characters are read beyond the end of `name`.
        n.iter().enumerate().all(|(i, &c)| {
            // SAFETY: `name` has at least `i + 1` characters, as the preceding ones are not NUL
            i < max && unsafe { name.add(i).read_unaligned() } == c
        })
    })
}

/// GetVariable(), if the running kernel booted with secure boot enabled.
extern "efiapi" fn get_variable(
    name: *const Char16,
    guid: *const Guid,
    attributes: *mut u32,
    data_size: *mut usize,
    data: *mut (),
) -> Status {
    if name.is_null() || guid.is_null() || data_size.is_null() {
        return Status::EFI_INVALID_PARAMETER;
    }
    // SAFETY: the UEFI spec requires `name` to be NUL terminated, and `guid` to be valid
    let Some(i) = (unsafe { find_variable(name, usize::MAX, guid) }) else {
        return Status::EFI_NOT_FOUND;
    };
    // SAFETY: the UEFI spec requires the non-NULL pointers to be valid for writes, and `data` for
    // writes of `*data_size` bytes.
    unsafe {
        if !attributes.is_null() {
            attributes.write_unaligned(SECURE_BOOT_ATTRIBUTES);
        }
        let size = data_size.read_unaligned();
        if size < 1 {
            data_size.write_unaligned(1);
            return Status::EFI_BUFFER_TOO_SMALL;
        }
        if data.is_null() {
            return Status::EFI_INVALID_PARAMETER;
        }
        data.cast::<u8>().write(SECURE_BOOT_VARIABLES[i].1);
        data_size.write_unaligned(1);
    }
    Status::EFI_SUCCESS
}

/// GetNextVariableName(), if the running kernel booted with secure boot enabled.
extern "efiapi" fn get_next_variable_name(
    name_size: *mut usize,
    name: *mut Char16,
    guid: *mut Guid,
) -> Status {
    if name_size.is_null() || name.is_null() || guid.is_null() {
        return Status::EFI_INVALID_PARAMETER;
    }
    // SAFETY: the UEFI spec requires the pointers to be valid for reads and writes, and `name` to
    // be NUL terminated within its first `*name_size` bytes, which are valid for writes.
    unsafe {
        let size = name_size.read_unaligned();
        let max = size / size_of::<Char16>();
        if max == 0 {
            return Status::EFI_INVALID_PARAMETER;
        }
        let next = if name.read_unaligned() == 0 {
            0
        } else if let Some(i) = find_variable(name, max, guid) {
            i + 1
        } else {
            return Status::EFI_INVALID_PARAMETER;
        };
        let Some((n, _)) = SECURE_BOOT_VARIABLES.get(next) else {
            return Status::EFI_NOT_FOUND;
        };
        let n_size = n.len() * size_of::<Char16>();
        name_size.write_unaligned(n_size);
        if size < n_size {
            return Status::EFI_BUFFER_TOO_SMALL;
        }
        ptr::copy_nonoverlapping(n.as_ptr(), name, n.len());
        guid.write_unaligned(EFI_GLOBAL_VARIABLE_GUID);
    }
    Status::EFI_SUCCESS
}

/// Called by efi_kexec_exit_boot_services() to validate the map key. Returns the location
/// where the image's register state should be captured, or NULL if the call should fail.
extern "C" fn ebs_check(_handle: usize, map_key: usize) -> *mut c_void {
    let efi = efiloader::context();
    if map_key != efi.memmap_key() {
        kernel::pr_warn!("ExitBootServices() called with stale map key\n");
        return ptr::null_mut();
    }

    // Hand the real firmware's runtime services to the incoming kernel
    let fw_runtime = params().fw_runtime;
    efi.set_runtime_services_table(fw_runtime as *const ());

    params().resume
}

/// Instantiate the EFI runtime and run the image until it calls ExitBootServices().
///
/// Returns a negative errno value on failure. Does not return at all on success: the
/// ExitBootServices() implementation unwinds straight into efi_kexec_call().
///
/// # Safety
///
/// Must be called via efi_kexec_call() with a valid `struct efi_kexec_params`, and with all
/// regions described in it identity mapped.
unsafe extern "C" fn run(p: *mut c_void) -> isize {
    // SAFETY: guaranteed by the caller
    unsafe { *PARAMS.0.get() = p.cast() };
    let p = params();

    efiloader::logger::set_logger(log);

    let memmap = MemoryMap::new();
    // The firmware's runtime regions are declared unchanged, and so the firmware's Memory
    // Attributes Table, which the C side passes on, still describes them.
    memmap.disable_memattr_table();
    // SAFETY: guaranteed by the caller
    let regions = unsafe { core::slice::from_raw_parts(p.regions, p.nr_regions) };
    for r in regions {
        let Some(end) = r.base.checked_add(r.size) else {
            kernel::pr_err!("Invalid region {:#x} size {:#x}\n", r.base, r.size);
            return -(bindings::EINVAL as isize);
        };
        let range = r.base as usize..end as usize;
        let Ok(t) = EfiMemoryType::try_from(r.r#type) else {
            kernel::pr_err!("Invalid memory type {}\n", r.r#type);
            return -(bindings::EINVAL as isize);
        };
        let ret = if r.flags & REGION_ALLOCATABLE != 0 {
            // SAFETY: the C side allocated this memory for the exclusive use of the EFI runtime,
            // and identity mapped it. It only releases it after the EFI runtime has been torn
            // down via deinit(), after which none of the allocations served from it are used.
            unsafe { memmap.declare_memory_region(&range) }
        } else {
            memmap.declare_typed_region(&range, t, r.attr)
        };
        if ret.is_err() {
            kernel::pr_err!(
                "Failed to declare region {:#x}-{:#x}\n",
                range.start,
                range.end
            );
            return -(bindings::EINVAL as isize);
        }
    }

    let con: &'static dyn efiloader::SimpleConsole = &CONSOLE;
    // The EFI runtime is only used by the thread that kexec_efi_run_in_thread() creates to run the
    // image, and kexec_file_load() holds the kexec lock while it loads an image, so that only a
    // single such thread exists at a time.
    let Ok(efi) = efiloader::init(Some(con), memmap, Mapper, Some(Random)) else {
        kernel::pr_err!("Failed to initialize EFI runtime\n");
        return -(bindings::ENOMEM as isize);
    };

    efi.override_exit_boot_services_handler(params().exit_boot_services);
    if efi.set_firmware_vendor("Linux kexec").is_err() {
        return -(bindings::ENOMEM as isize);
    }
    // SAFETY: the C side provides a dedicated stack in identity mapped memory
    unsafe { efi.set_image_stack(p.stack_top as *mut u8) };
    efi.set_stall_limit(STALL_LIMIT_US);
    // Placing images at random could fragment the region so that the EFI stub finds no room for
    // the decompressed kernel. The stub randomizes the placement of the kernel by itself instead.
    efi.set_randomize_image_placement(false);
    // The variable store is not exposed, but the secure boot state is, see SECURE_BOOT_VARIABLES
    if p.flags & PARAMS_SECURE_BOOT != 0 {
        efi.override_variable_handler(get_variable, get_next_variable_name, None);
    }

    // SAFETY: guaranteed by the caller
    let tables = unsafe { core::slice::from_raw_parts(p.tables, p.nr_tables) };
    for t in tables {
        efi.install_configtable(&t.guid, t.table as *const ());
    }

    if p.flags & PARAMS_VERIFY_IMAGES != 0 {
        let verified = if p.nr_verified == 0 {
            &[][..]
        } else {
            // SAFETY: guaranteed by the caller
            unsafe { core::slice::from_raw_parts(p.verified, p.nr_verified) }
        };
        efi.set_image_verifier(VerifiedImages(verified));
    }

    if p.initrd_size > 0 {
        efi.set_initrd_loader(MemFile {
            data: p.initrd,
            size: p.initrd_size,
        });
    }

    let image = MemFile {
        data: p.image,
        size: p.image_size,
    };
    let li = if p.volume_size > 0 {
        let volume = MemFile {
            data: p.volume,
            size: p.volume_size,
        };
        let Ok(handle) = efi.install_cpio_volume(volume, &LINUX_EFI_KEXEC_VOLUME_GUID) else {
            kernel::pr_err!("Malformed cpio archive\n");
            return -(bindings::EINVAL as isize);
        };
        efi.load_image_with_file_path(&image, handle, IMAGE_PATH)
    } else {
        efi.load_image(&image)
    };
    let Some(li) = li else {
        kernel::pr_err!("Failed to load EFI image\n");
        return -(bindings::ENOEXEC as isize);
    };
    // SAFETY: single threaded, see above
    let li = unsafe { &mut *IMAGE.0.get() }.insert(li);

    // SAFETY: guaranteed by the caller
    let cmdline = unsafe { core::slice::from_raw_parts(p.cmdline, p.cmdline_size) };
    let mut opts: Vec<u16> = core::str::from_utf8(cmdline)
        .unwrap_or("")
        .trim_end_matches('\0')
        .encode_utf16()
        .collect();
    opts.push(0);
    li.set_load_options(opts);

    p.systab = efi.system_table() as u64;

    let status = li.start_image();
    kernel::pr_err!(
        "EFI image returned {:?} without calling ExitBootServices()\n",
        status
    );
    -(bindings::ENOEXEC as isize)
}

/// Tear down the EFI runtime after the image has called ExitBootServices() or failed.
///
/// # Safety
///
/// Must be called with the identity map still installed, after efi_kexec_call() returned.
unsafe extern "C" fn teardown() {
    // SAFETY: run() is no longer active
    drop(unsafe { &mut *IMAGE.0.get() }.take());
    // SAFETY: the image will never call into the EFI runtime again
    unsafe { efiloader::deinit() };
    // SAFETY: run() is no longer active
    unsafe { *PARAMS.0.get() = ptr::null_mut() };
}

// ---------------------------------------------------------------------------------------------
// Registration with the C side - keep in sync with include/linux/kexec_efi.h
// ---------------------------------------------------------------------------------------------

#[repr(C)]
struct LoaderOps {
    /// The `struct module` of this module
    owner: *mut c_void,
    run: unsafe extern "C" fn(*mut c_void) -> isize,
    teardown: unsafe extern "C" fn(),
    ebs_check: extern "C" fn(usize, usize) -> *mut c_void,
}

struct OpsHolder(UnsafeCell<LoaderOps>);
// SAFETY: only written by init, before the ops are registered
unsafe impl Sync for OpsHolder {}

static OPS: OpsHolder = OpsHolder(UnsafeCell::new(LoaderOps {
    owner: ptr::null_mut(),
    run,
    teardown,
    ebs_check,
}));

extern "C" {
    fn kexec_efi_register_loader(ops: *const LoaderOps) -> core::ffi::c_int;
    fn kexec_efi_unregister_loader(ops: *const LoaderOps);
}

kernel::prelude::module! {
    type: KexecEfiLoader,
    name: "kexec_efi",
    authors: ["Ard Biesheuvel"],
    description: "EFI boot services implementation for booting EFI images via kexec",
    license: "GPL",
}

struct KexecEfiLoader;

impl kernel::Module for KexecEfiLoader {
    fn init(module: &'static kernel::ThisModule) -> kernel::error::Result<Self> {
        // SAFETY: the ops are not registered yet, so nobody else accesses them
        unsafe { (*OPS.0.get()).owner = module.as_ptr().cast() };
        // SAFETY: OPS is a valid, static instance of struct kexec_efi_loader_ops
        kernel::error::to_result(unsafe { kexec_efi_register_loader(OPS.0.get()) })?;
        Ok(KexecEfiLoader)
    }
}

impl Drop for KexecEfiLoader {
    fn drop(&mut self) {
        // SAFETY: OPS was registered by init()
        unsafe { kexec_efi_unregister_loader(OPS.0.get()) };
    }
}
