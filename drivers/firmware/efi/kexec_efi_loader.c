// SPDX-License-Identifier: GPL-2.0-only
/*
 * Architecture independent part of the kexec loader for EFI images: the
 * interface with the EFI boot services implementation, which consists of the
 * efiloader Rust crate and its glue (rust/kexec_efi_glue.rs), and which may be
 * built as a module, given that it is only needed while kexec_file_load()
 * runs the image, and helpers shared by the architecture specific parts.
 */

#define pr_fmt(fmt)	"kexec_efi: " fmt

#include <linux/completion.h>
#include <linux/efi.h>
#include <linux/io.h>
#include <linux/kexec.h>
#include <linux/kexec_efi.h>
#include <linux/kmod.h>
#include <linux/kthread.h>
#include <linux/module.h>
#include <linux/log2.h>
#include <linux/pe.h>
#include <linux/security.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/stat.h>

static const struct kexec_efi_loader_ops *loader_ops;
static DEFINE_MUTEX(loader_lock);

int kexec_efi_register_loader(const struct kexec_efi_loader_ops *ops)
{
	guard(mutex)(&loader_lock);
	if (loader_ops)
		return -EBUSY;
	loader_ops = ops;
	return 0;
}
EXPORT_SYMBOL_FOR_MODULES(kexec_efi_register_loader, "kexec_efi");

void kexec_efi_unregister_loader(const struct kexec_efi_loader_ops *ops)
{
	guard(mutex)(&loader_lock);
	if (loader_ops == ops)
		loader_ops = NULL;
}
EXPORT_SYMBOL_FOR_MODULES(kexec_efi_unregister_loader, "kexec_efi");

/* Whether the loader is available, loading the module if needed */
static bool kexec_efi_loader_available(void)
{
	if (!IS_ENABLED(CONFIG_KEXEC_EFI_LOADER))
		return false;
	if (!READ_ONCE(loader_ops))
		request_module("kexec_efi");
	return READ_ONCE(loader_ops);
}

/*
 * Take a reference to the loader for the duration of a kexec_file_load()
 * call. kexec_file_load() calls are serialized, so loader_ops remains stable
 * while the reference is held.
 */
static bool kexec_efi_get_loader(void)
{
	guard(mutex)(&loader_lock);
	return loader_ops && try_module_get(loader_ops->owner);
}

static void kexec_efi_put_loader(void)
{
	module_put(loader_ops->owner);
}

long efi_kexec_run(void *params)
{
	return loader_ops->run(params);
}

void efi_kexec_teardown(void)
{
	loader_ops->teardown();
}

/* Called from the ExitBootServices() implementation exposed to the image */
void *efi_kexec_ebs_check(unsigned long handle, unsigned long map_key)
{
	return loader_ops->ebs_check(handle, map_key);
}

/*
 * The kexec image may be a cpio archive in the "newc" format, which carries the
 * EFI image at \kernel, and optionally an initrd at \initrd, and which is
 * exposed to the EFI image as a volume. Parse the archive like the volume
 * parser in the efiloader crate does: it may consist of several concatenated
 * archives, which may be separated by zero padding, later entries replace
 * earlier ones with the same path, and paths are case insensitive.
 */
#define CPIO_HEADER_SIZE	110

struct cpio_file {
	const char	*name;
	const void	*data;
	unsigned long	size;
};

static bool is_cpio_archive(const void *buf, unsigned long len)
{
	return len >= 6 &&
	       (!memcmp(buf, "070701", 6) || !memcmp(buf, "070702", 6));
}

/* Parses field @n of the cpio header at @hdr, which is 8 hex digits */
static int cpio_field(const char *hdr, int n, unsigned long *val)
{
	char buf[9];

	memcpy(buf, hdr + 6 + 8 * n, 8);
	buf[8] = '\0';
	return kstrtoul(buf, 16, val);
}

/*
 * Finds the next regular file in the cpio archive at @archive of @size bytes,
 * at or after offset *@offset, which is advanced past it. Returns 1 if a file
 * was found, 0 at the end of the archive, or -EINVAL if it is malformed.
 */
static int cpio_next_file(const void *archive, unsigned long size,
			  unsigned long *offset, struct cpio_file *file)
{
	while (*offset < size) {
		const char *hdr = archive + *offset;
		unsigned long mode, filesize, namesize, data;

		/* Zero padding between archives consists of whole words */
		if (!*hdr) {
			if (memchr_inv(hdr, 0, min(4UL, size - *offset)))
				return -EINVAL;
			*offset += 4;
			continue;
		}

		if (size - *offset < CPIO_HEADER_SIZE ||
		    !is_cpio_archive(hdr, CPIO_HEADER_SIZE) ||
		    cpio_field(hdr, 1, &mode) || cpio_field(hdr, 6, &filesize) ||
		    cpio_field(hdr, 11, &namesize) || !namesize ||
		    namesize > PATH_MAX)
			return -EINVAL;

		/* The name and the contents are both 4 byte aligned */
		data = ALIGN(*offset + CPIO_HEADER_SIZE + namesize, 4);
		if (data > size || filesize > size - data ||
		    !memchr(hdr + CPIO_HEADER_SIZE, '\0', namesize))
			return -EINVAL;
		*offset = ALIGN(data + filesize, 4);

		if ((mode & S_IFMT) == S_IFREG) {
			*file = (struct cpio_file){
				.name	= hdr + CPIO_HEADER_SIZE,
				.data	= archive + data,
				.size	= filesize,
			};
			return 1;
		}
	}
	return 0;
}

/*
 * Returns whether the path @path of a cpio entry refers to the file @name in
 * the root directory, ignoring case, as well as empty and "." components.
 */
static bool cpio_path_is(const char *path, const char *name)
{
	size_t len = strlen(name);
	bool match = false;

	while (*path) {
		size_t n = strchrnul(path, '/') - path;

		if (n && (n != 1 || *path != '.')) {
			if (match || n != len || strncasecmp(path, name, n))
				return false;
			match = true;
		}
		path += n;
		if (*path)
			path++;
	}
	return match;
}

/*
 * Returns the contents of the file @name in the root directory of the cpio
 * archive at @archive of @size bytes, and sets *@file_size to its size, or
 * returns NULL if there is no such file or if the archive is malformed.
 */
static const void *cpio_find_file(const void *archive, unsigned long size,
				  const char *name, unsigned long *file_size)
{
	struct cpio_file file, found = {};
	unsigned long offset = 0;
	int ret;

	while ((ret = cpio_next_file(archive, size, &offset, &file)) > 0)
		if (cpio_path_is(file.name, name))
			found = file;

	if (ret < 0)
		return NULL;

	*file_size = found.size;
	return found.data;
}

/*
 * Returns the EFI image in the kexec image at @buf of @len bytes, which is
 * either the EFI image itself, or a cpio archive that carries it at \kernel,
 * and sets *@image_len to its size, or returns NULL if there is none.
 */
static const void *kexec_efi_find_image(const void *buf, unsigned long len,
					unsigned long *image_len)
{
	if (!is_cpio_archive(buf, len)) {
		*image_len = len;
		return buf;
	}
	return cpio_find_file(buf, len, "kernel", image_len);
}

/* Whether @buf of @len bytes is a PE/COFF executable for @machine */
static bool is_pe_image(const void *buf, unsigned long len, u16 machine)
{
	const struct mz_hdr *mz = buf;
	const struct pe_hdr *pe;

	if (len < sizeof(*mz) || le16_to_cpu(mz->magic) != IMAGE_DOS_SIGNATURE)
		return false;

	if (le32_to_cpu(mz->peaddr) > len - sizeof(*pe))
		return false;

	pe = buf + le32_to_cpu(mz->peaddr);
	return le32_to_cpu(pe->magic) == IMAGE_NT_SIGNATURE &&
	       le16_to_cpu(pe->machine) == machine;
}

/*
 * Whether the PE/COFF image @buf, which is_pe_image() accepted, is compatible
 * with memory that is only executable if it was made so explicitly, which is
 * how the identity map of the image's memory works.
 */
static bool is_nx_compat(const void *buf, unsigned long len)
{
	const struct mz_hdr *mz = buf;
	const struct pe_hdr *pe = buf + le32_to_cpu(mz->peaddr);
	const struct pe32plus_opt_hdr *opt = (const void *)(pe + 1);
	size_t size = offsetofend(struct pe32plus_opt_hdr, dll_flags);

	if (len - sizeof(*pe) - le32_to_cpu(mz->peaddr) < size ||
	    le16_to_cpu(pe->opt_hdr_size) < size ||
	    le16_to_cpu(opt->magic) != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		return false;

	return le16_to_cpu(opt->dll_flags) & IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
}

/**
 * kexec_efi_probe_pe - check whether an image can be loaded as an EFI image
 * @buf:	the image
 * @len:	the size of the image
 * @machine:	the PE/COFF machine type of the architecture
 *
 * Return: 0 if @buf is an NX compatible PE/COFF executable for @machine, or a
 * cpio archive that carries one at \kernel, and the EFI boot services
 * implementation is available, or -ENOEXEC otherwise, so that the image is
 * left to another loader.
 */
int kexec_efi_probe_pe(const char *buf, unsigned long len, u16 machine)
{
	unsigned long image_len;
	const void *image = kexec_efi_find_image(buf, len, &image_len);

	if (!image || !is_pe_image(image, image_len, machine))
		return -ENOEXEC;

	/* The efiloader crate refuses to load such images */
	if (!is_nx_compat(image, image_len)) {
		pr_info("Declining EFI image that is not NX compatible\n");
		return -ENOEXEC;
	}

	if (!kexec_efi_loader_available())
		return -ENOEXEC;

	return 0;
}

static int kexec_efi_verify_pe_sig(const void *buf, unsigned long len)
{
#if defined(CONFIG_KEXEC_SIG) && defined(CONFIG_SIGNED_PE_FILE_VERIFICATION)
	return kexec_kernel_verify_pe_sig(buf, len);
#else
	return -EKEYREJECTED;
#endif
}

/**
 * kexec_efi_verify_sig - verify the signature of a kexec image
 * @buf:	the kexec image, i.e., an EFI image, or a cpio archive that
 *		carries one at \kernel
 * @len:	the size of the kexec image
 *
 * The signature of a cpio archive is that of the EFI image that it carries.
 *
 * Return: 0 if the signature is valid, or a negative error code otherwise.
 */
int kexec_efi_verify_sig(const char *buf, unsigned long len)
{
	unsigned long image_len;
	const void *image = kexec_efi_find_image(buf, len, &image_len);

	if (!image)
		return -ENOEXEC;
	return kexec_efi_verify_pe_sig(image, image_len);
}

/*
 * Unlike an ordinary kexec image, which only runs after the current kernel has
 * shut down, the EFI image runs in kernel mode at load time. So if the kernel
 * enforces signatures on modules, require a valid signature on the image too.
 * (Lockdown already enforces this for all kexec_file images.)
 */
static int kexec_efi_check_sig(const void *image, unsigned long image_len)
{
	int ret;

	if (!is_module_sig_enforced())
		return 0;

	ret = kexec_efi_verify_pe_sig(image, image_len);
	if (ret)
		pr_err("Module signatures are enforced, refusing unsigned EFI image\n");
	return ret;
}

/*
 * EFI images may load other images from files via LoadImage(), e.g., the
 * addons that systemd-stub loads from the volume to extend the kernel command
 * line or to replace the device tree. These are not covered by the signature
 * of the EFI image, and so if the image is required to be signed, i.e., if
 * kexec_file_load() or kexec_efi_check_sig() enforce signatures, require the
 * same of the images that it loads.
 */
static bool kexec_efi_must_verify_images(void)
{
	return kexec_sig_enforced() || is_module_sig_enforced() ||
	       security_locked_down(LOCKDOWN_KEXEC);
}

/*
 * The signatures of the images that the EFI image loads cannot be verified
 * while it runs, as preemption is disabled at that point. So verify the
 * signatures of all EFI images in the volume up front, and collect those whose
 * signature is valid, so that the EFI runtime can refuse to load any image that
 * is not identical to one of them. The EFI image itself is in the volume too,
 * but it is covered by the signature checks of the kexec image.
 */
static int verify_volume_images(struct efi_kexec_params *p, u16 machine)
{
	struct efi_kexec_blob *blobs = NULL, *b;
	unsigned long offset = 0, n = 0, rejected = 0;
	struct cpio_file file;

	while (cpio_next_file(p->volume, p->volume_size, &offset, &file) > 0) {
		if (file.data != p->image) {
			if (!is_pe_image(file.data, file.size, machine))
				continue;

			if (kexec_efi_verify_pe_sig(file.data, file.size)) {
				rejected++;
				continue;
			}
		}

		b = krealloc_array(blobs, n + 1, sizeof(*blobs), GFP_KERNEL);
		if (!b) {
			kfree(blobs);
			return -ENOMEM;
		}
		blobs = b;
		blobs[n++] = (struct efi_kexec_blob){
			.data	= file.data,
			.size	= file.size,
		};
	}

	if (rejected)
		pr_info("%lu EFI image(s) in the volume lack a valid signature, and cannot be loaded\n",
			rejected);

	p->verified = blobs;
	p->nr_verified = n;
	return 0;
}

/*
 * The EFI runtime does not expose the firmware's variable store, but EFI stub
 * kernels read the SecureBoot and SetupMode variables to determine whether
 * secure boot is enabled, and pass that on to the kernel proper, e.g., via
 * boot_params on x86. So tell the EFI runtime whether the running kernel booted
 * with secure boot enabled, so that the incoming kernel inherits that state,
 * like it does when the bzImage loader passes on boot_params.secure_boot. This
 * mirrors arch_get_secureboot(), which is only built if CONFIG_INTEGRITY=y.
 */
static bool kexec_efi_secure_boot(void)
{
	enum efi_secureboot_mode mode = efi_secureboot_mode_unset;

#ifdef arch_efi_boot_mode
	mode = arch_efi_boot_mode;
#endif
	if (mode == efi_secureboot_mode_unset &&
	    efi_rt_services_supported(EFI_RT_SUPPORTED_GET_VARIABLE))
		mode = efi_get_secureboot_mode(efi.get_variable);
	return mode == efi_secureboot_mode_enabled;
}

/**
 * kexec_efi_prepare_params - describe the EFI image and the files it may load
 * @p:		the parameters to initialize, of which only the descriptions of
 *		the image, the initrd and the volume, the flags and the list of
 *		verified images are set, to be released with
 *		kexec_efi_release_params() on success
 * @kernel:	the kexec image, i.e., an EFI image, or a cpio archive that
 *		carries one at \kernel, and optionally an initrd at \initrd
 * @kernel_len:	the size of the kexec image
 * @initrd:	the initrd passed to kexec_file_load(), if any
 * @initrd_len:	the size of the initrd
 * @machine:	the PE/COFF machine type of the architecture
 *
 * If the kexec image is a cpio archive, it is exposed to the EFI image as a
 * read-only volume, which it is presented as having been loaded from, so that
 * it can load the files that accompany it from there, e.g., the addons,
 * credentials and system extensions of a unified kernel image that uses
 * systemd-stub. If signatures are enforced, the EFI image itself must have a
 * valid signature, and so must all the images that it loads from files. The
 * flags also record whether the running kernel booted with secure boot enabled,
 * which the EFI image is told via the SecureBoot and SetupMode variables.
 *
 * Return: 0 on success, or a negative error code otherwise.
 */
int kexec_efi_prepare_params(struct efi_kexec_params *p, const char *kernel,
			     unsigned long kernel_len, const char *initrd,
			     unsigned long initrd_len, u16 machine)
{
	unsigned long image_len;
	const void *image;
	int ret;

	*p = (struct efi_kexec_params){};

	image = kexec_efi_find_image(kernel, kernel_len, &image_len);
	if (!image)
		return -ENOEXEC;

	p->image = image;
	p->image_size = image_len;
	if (image == kernel) {
		p->initrd = initrd;
		p->initrd_size = initrd_len;
	} else {
		/*
		 * A cpio archive carries both the EFI image and the initrd, if
		 * any, and is exposed to the EFI image as a volume.
		 */
		if (initrd_len) {
			pr_err("The initrd must be carried by the cpio archive\n");
			return -EINVAL;
		}
		p->initrd = cpio_find_file(kernel, kernel_len, "initrd",
					   &p->initrd_size);
		p->volume = kernel;
		p->volume_size = kernel_len;
	}

	if (kexec_efi_secure_boot())
		p->flags |= EFI_KEXEC_SECURE_BOOT;

	ret = kexec_efi_check_sig(image, image_len);
	if (ret)
		return ret;

	if (!kexec_efi_must_verify_images())
		return 0;

	p->flags |= EFI_KEXEC_VERIFY_IMAGES;
	return p->volume ? verify_volume_images(p, machine) : 0;
}

/**
 * kexec_efi_release_params - release what kexec_efi_prepare_params() allocated
 * @p:	the parameters
 */
void kexec_efi_release_params(struct efi_kexec_params *p)
{
	kfree(p->verified);
	p->verified = NULL;
	p->nr_verified = 0;
}

/**
 * kexec_efi_region_size - the amount of memory to set aside for the image
 * @p:	the parameters set up by kexec_efi_prepare_params()
 *
 * Return: the size of a region that is large enough for the image, a
 * decompressed copy of the kernel, the initrd, the other files in the volume,
 * if any, and the EFI runtime's own data structures, which is a power of 2.
 */
unsigned long kexec_efi_region_size(const struct efi_kexec_params *p)
{
	unsigned long volume_mem = 0;

	/*
	 * The EFI image may keep several copies of the other files that it
	 * loads from the volume: systemd-stub, e.g., packs them into cpio
	 * archives, which it combines into a single initrd, which is copied
	 * once more by the kernel's EFI stub.
	 */
	if (p->volume)
		volume_mem = 3 * (p->volume_size - p->image_size - p->initrd_size);

	return roundup_pow_of_two(max(SZ_128M, SZ_64M + 4 * p->image_size +
						p->initrd_size + volume_mem));
}

/**
 * kexec_efi_add_region - add a region to the memory map passed to the image
 * @list:	the list of regions, initially zeroed, to be freed with kfree()
 * @base:	the base address of the region
 * @size:	the size of the region, which is ignored if 0
 * @type:	the EFI memory type of the region
 * @attr:	the EFI memory attributes of the region
 * @flags:	EFI_KEXEC_REGION_xxx flags
 *
 * Return: 0 on success, or -ENOMEM if the list could not be extended.
 */
int kexec_efi_add_region(struct efi_kexec_region_list *list, u64 base,
			 u64 size, u32 type, u64 attr, u32 flags)
{
	if (!size)
		return 0;

	if (list->nr == list->max) {
		unsigned long max = list->max ? 2 * list->max : 64;
		struct efi_kexec_region *r;

		r = krealloc_array(list->regions, max, sizeof(*r), GFP_KERNEL);
		if (!r)
			return -ENOMEM;
		list->regions = r;
		list->max = max;
	}

	list->regions[list->nr++] = (struct efi_kexec_region){
		.base = base, .size = size, .type = type, .attr = attr,
		.flags = flags,
	};
	return 0;
}

/**
 * kexec_efi_prefix_alloc - carve an allocation out of the image's memory
 * @next:	the physical address to allocate from, advanced to the next
 *		page boundary following the allocation
 * @size:	the size of the allocation
 *
 * Return: the linear map address of the allocation.
 */
void *kexec_efi_prefix_alloc(phys_addr_t *next, size_t size)
{
	void *p = phys_to_virt(*next);

	*next = ALIGN(*next + size, PAGE_SIZE);
	return p;
}

/*
 * The firmware's configuration tables that are passed on to the image. This
 * includes the LINUX_EFI_MEMRESERVE table, which the EFI stub of the incoming
 * kernel will use rather than install a new one, so that the persistent
 * reservations made by this kernel and its predecessors are carried over.
 */
static const struct {
	efi_guid_t	guid;
	unsigned long	*addr;
} fw_tables[] = {
	{ ACPI_20_TABLE_GUID,			&efi.acpi20 },
	{ ACPI_TABLE_GUID,			&efi.acpi },
	{ SMBIOS3_TABLE_GUID,			&efi.smbios3 },
	{ SMBIOS_TABLE_GUID,			&efi.smbios },
	{ EFI_SYSTEM_RESOURCE_TABLE_GUID,	&efi.esrt },
	{ LINUX_EFI_TPM_EVENT_LOG_GUID,		&efi.tpm_log },
	{ EFI_TCG2_FINAL_EVENTS_TABLE_GUID,	&efi.tpm_final_log },
	{ LINUX_EFI_MOK_VARIABLE_TABLE_GUID,	&efi.mokvar_table },
	{ LINUX_EFI_MEMRESERVE_TABLE_GUID,	&efi.mem_reserve },
};

/**
 * kexec_efi_build_cfgtables - build the configuration tables for the image
 * @extra:	architecture specific tables to add
 * @nr_extra:	the number of entries in @extra
 * @tables:	set to the array of tables on success, to be freed with kfree()
 * @nr_tables:	set to the number of entries in @tables on success
 *
 * The firmware's ACPI, SMBIOS, ESRT, TPM event log, MOK variable and
 * persistent memory reservation tables are passed on, followed by @extra.
 *
 * Return: 0 on success, or -ENOMEM on failure.
 */
int kexec_efi_build_cfgtables(const struct efi_kexec_cfgtable *extra,
			      unsigned long nr_extra,
			      struct efi_kexec_cfgtable **tables,
			      unsigned long *nr_tables)
{
	struct efi_kexec_cfgtable *t;
	unsigned long n = 0;

	t = kcalloc(ARRAY_SIZE(fw_tables) + nr_extra, sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;

	for (int i = 0; i < ARRAY_SIZE(fw_tables); i++) {
		if (*fw_tables[i].addr == EFI_INVALID_TABLE_ADDR)
			continue;
		t[n].guid = fw_tables[i].guid;
		t[n++].table = *fw_tables[i].addr;
	}

	for (int i = 0; i < nr_extra; i++)
		t[n++] = extra[i];

	*tables = t;
	*nr_tables = n;
	return 0;
}

struct kexec_efi_thread {
	long			(*fn)(void *arg);
	void			*arg;
	struct completion	done;
	long			ret;
};

static int kexec_efi_thread_fn(void *data)
{
	struct kexec_efi_thread *t = data;

	t->ret = t->fn(t->arg);
	complete(&t->done);
	return 0;
}

/**
 * kexec_efi_run_in_thread - run an EFI image from a kernel thread
 * @fn:		the architecture specific function that runs the image
 * @arg:	the argument to pass to @fn
 *
 * Calls @fn(@arg) from a kernel thread, which has no user address space that
 * needs to be preserved while the image runs, and holds a reference to the
 * EFI boot services implementation while doing so. @fn is expected to call
 * efi_kexec_run() to run the image, and efi_kexec_teardown() afterwards.
 *
 * Return: the return value of @fn, or a negative error code.
 */
long kexec_efi_run_in_thread(long (*fn)(void *arg), void *arg)
{
	struct kexec_efi_thread t = { .fn = fn, .arg = arg };
	struct task_struct *task;

	/* The EFI boot services implementation may be a module */
	if (!kexec_efi_get_loader())
		return -ENOEXEC;

	init_completion(&t.done);
	task = kthread_run(kexec_efi_thread_fn, &t, "kexec_efi");
	if (IS_ERR(task))
		t.ret = PTR_ERR(task);
	else
		wait_for_completion(&t.done);

	kexec_efi_put_loader();
	return t.ret;
}

/*
 * Rust heap for the efiloader crate. GFP_ATOMIC is used because the EFI
 * runtime runs with preemption disabled. kmalloc() returns naturally aligned
 * memory for power-of-2 sizes, which takes care of larger alignments.
 */
static size_t efiloader_alloc_size(size_t size, size_t align)
{
	if (align > ARCH_KMALLOC_MINALIGN)
		size = roundup_pow_of_two(max(size, align));
	return size;
}

void *efiloader_alloc(size_t size, size_t align, bool zero)
{
	return kmalloc(efiloader_alloc_size(size, align),
		       GFP_ATOMIC | (zero ? __GFP_ZERO : 0));
}
EXPORT_SYMBOL_FOR_MODULES(efiloader_alloc, "kexec_efi");

void *efiloader_realloc(void *ptr, size_t new_size, size_t align)
{
	return krealloc(ptr, efiloader_alloc_size(new_size, align), GFP_ATOMIC);
}
EXPORT_SYMBOL_FOR_MODULES(efiloader_realloc, "kexec_efi");

void efiloader_free(void *ptr)
{
	kfree(ptr);
}
EXPORT_SYMBOL_FOR_MODULES(efiloader_free, "kexec_efi");
