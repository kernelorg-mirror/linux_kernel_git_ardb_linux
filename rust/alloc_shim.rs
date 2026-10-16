// SPDX-License-Identifier: GPL-2.0

//! Global allocator shim for the `alloc` crate.
//!
//! The `alloc` crate expects the allocator shim that rustc emits when it links a final artifact,
//! which the kernel is not, as it is linked by ld. So provide the shim symbols here, and forward
//! them to the functions that back the Rust heap of the kexec loader for EFI images, which are
//! provided by `drivers/firmware/efi/kexec_efi_loader.c`. That loader is the only user of the
//! `alloc` crate, and this crate is linked into it along with `alloc` and `efiloader`.
//!
//! The shim symbols are internal to rustc, and may change between rustc versions, which is why
//! they are provided here rather than by the `efiloader` crate.

#![no_std]
#![feature(rustc_attrs)]
#![allow(internal_features)]

use core::ffi::c_void;

unsafe extern "C" {
    fn efiloader_alloc(size: usize, align: usize, zero: bool) -> *mut c_void;
    fn efiloader_realloc(ptr: *mut c_void, new_size: usize, align: usize) -> *mut c_void;
    fn efiloader_free(ptr: *mut c_void);
}

/// # Safety
///
/// Same as [`GlobalAlloc::alloc()`](core::alloc::GlobalAlloc::alloc).
#[rustc_std_internal_symbol]
unsafe fn __rust_alloc(size: usize, align: usize) -> *mut u8 {
    // SAFETY: efiloader_alloc() has no preconditions: it accepts any size and alignment, and
    // returns either NULL or a suitably sized and aligned allocation.
    unsafe { efiloader_alloc(size, align, false).cast() }
}

/// # Safety
///
/// Same as [`GlobalAlloc::alloc_zeroed()`](core::alloc::GlobalAlloc::alloc_zeroed).
#[rustc_std_internal_symbol]
unsafe fn __rust_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    // SAFETY: efiloader_alloc() has no preconditions: it accepts any size and alignment, and
    // returns either NULL or a suitably sized and aligned allocation.
    unsafe { efiloader_alloc(size, align, true).cast() }
}

/// # Safety
///
/// Same as [`GlobalAlloc::dealloc()`](core::alloc::GlobalAlloc::dealloc).
#[rustc_std_internal_symbol]
unsafe fn __rust_dealloc(ptr: *mut u8, _size: usize, _align: usize) {
    // SAFETY: The caller guarantees that `ptr` was returned by this allocator, i.e., by
    // efiloader_alloc() or efiloader_realloc(), and that it has not been freed yet.
    unsafe { efiloader_free(ptr.cast()) }
}

/// # Safety
///
/// Same as [`GlobalAlloc::realloc()`](core::alloc::GlobalAlloc::realloc).
#[rustc_std_internal_symbol]
unsafe fn __rust_realloc(ptr: *mut u8, _old_size: usize, align: usize, new_size: usize) -> *mut u8 {
    // SAFETY: The caller guarantees that `ptr` was returned by this allocator, i.e., by
    // efiloader_alloc() or efiloader_realloc(), and that it has not been freed yet.
    unsafe { efiloader_realloc(ptr.cast(), new_size, align).cast() }
}

#[rustc_std_internal_symbol]
fn __rust_alloc_error_handler(size: usize, _align: usize) -> ! {
    panic!("kexec_efi: failed to allocate {size} bytes");
}

#[rustc_std_internal_symbol]
fn __rust_alloc_error_handler_should_panic_v2() -> u8 {
    1
}

#[rustc_std_internal_symbol]
fn __rust_no_alloc_shim_is_unstable_v2() {}
