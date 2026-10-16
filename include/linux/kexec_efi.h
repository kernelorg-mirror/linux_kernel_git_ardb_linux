/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Interface between the architecture specific parts of the kexec loader for
 * EFI images and the EFI boot services implementation (the efiloader Rust
 * crate and its glue), which may be built as a module.
 */
#ifndef _LINUX_KEXEC_EFI_H
#define _LINUX_KEXEC_EFI_H

#include <linux/bits.h>
#include <linux/efi.h>
#include <linux/types.h>

struct module;

/*
 * The description of the image to run and of the environment to run it in,
 * which the architecture code passes to the EFI boot services implementation.
 * Keep in sync with rust/kexec_efi_glue.rs.
 */

/* The region may be allocated from by the EFI runtime */
#define EFI_KEXEC_REGION_ALLOCATABLE	BIT(0)

struct efi_kexec_region {
	u64	base;
	u64	size;
	u64	attr;
	u32	type;
	u32	flags;
};

struct efi_kexec_cfgtable {
	efi_guid_t	guid;
	u64		table;
};

/* A list of regions that grows as needed, see kexec_efi_add_region() */
struct efi_kexec_region_list {
	struct efi_kexec_region	*regions;
	unsigned long		nr;
	unsigned long		max;
};

/* Images may only be loaded from files if they are identical to a verified one */
#define EFI_KEXEC_VERIFY_IMAGES		BIT(0)
/* The running kernel booted with secure boot enabled */
#define EFI_KEXEC_SECURE_BOOT		BIT(1)

struct efi_kexec_blob {
	const void	*data;
	unsigned long	size;
};

struct efi_kexec_params {
	const void	*image;
	unsigned long	image_size;
	const void	*initrd;
	unsigned long	initrd_size;
	/* The cpio archive to expose as a volume, if the kexec image is one */
	const void	*volume;
	unsigned long	volume_size;
	const char	*cmdline;
	unsigned long	cmdline_size;

	unsigned long			flags;
	/* The images in the volume whose signature was found to be valid */
	const struct efi_kexec_blob	*verified;
	unsigned long			nr_verified;

	const struct efi_kexec_region	*regions;
	unsigned long			nr_regions;
	const struct efi_kexec_cfgtable	*tables;
	unsigned long			nr_tables;

	/* Runtime services table of the real firmware, to be exposed, or 0 */
	u64		fw_runtime;
	/* Initial stack pointer value for the image */
	u64		stack_top;
	/* The ExitBootServices() implementation to expose to the image */
	void		*exit_boot_services;
	/* Where to capture the image's state when it calls ExitBootServices() */
	void		*resume;
	/*
	 * Query or change the permissions (EFI_MEMORY_RO and EFI_MEMORY_XP) of
	 * the identity mapping of the EFI pages in [start, end), which must be
	 * part of the memory that the EFI runtime may allocate from. Memory is
	 * mapped read-write and non-executable by default, and never writable
	 * and executable at the same time: requests that would result in such
	 * a mapping are refused. Return 0 or a negative error code.
	 */
	void		*idmap;
	int		(*idmap_query)(void *idmap, u64 start, u64 end, u64 *attr);
	int		(*idmap_update)(void *idmap, u64 start, u64 end, u64 set,
					u64 clr);
	/* Set on return: the EFI system table passed to the image */
	u64		systab;
};

struct kexec_efi_loader_ops {
	struct module	*owner;
	long		(*run)(void *params);
	void		(*teardown)(void);
	void		*(*ebs_check)(unsigned long handle, unsigned long map_key);
};

int kexec_efi_register_loader(const struct kexec_efi_loader_ops *ops);
void kexec_efi_unregister_loader(const struct kexec_efi_loader_ops *ops);

/* Helpers for the architecture code */
int kexec_efi_probe_pe(const char *buf, unsigned long len, u16 machine);
int kexec_efi_verify_sig(const char *buf, unsigned long len);
int kexec_efi_prepare_params(struct efi_kexec_params *p, const char *kernel,
			     unsigned long kernel_len, const char *initrd,
			     unsigned long initrd_len, u16 machine);
void kexec_efi_release_params(struct efi_kexec_params *p);
unsigned long kexec_efi_region_size(const struct efi_kexec_params *p);
int kexec_efi_add_region(struct efi_kexec_region_list *list, u64 base,
			 u64 size, u32 type, u64 attr, u32 flags);
void *kexec_efi_prefix_alloc(phys_addr_t *next, size_t size);
int kexec_efi_build_cfgtables(const struct efi_kexec_cfgtable *extra,
			      unsigned long nr_extra,
			      struct efi_kexec_cfgtable **tables,
			      unsigned long *nr_tables);
long kexec_efi_run_in_thread(long (*fn)(void *arg), void *arg);

/* Calls into the EFI boot services implementation */
long efi_kexec_run(void *params);
void efi_kexec_teardown(void);
void *efi_kexec_ebs_check(unsigned long handle, unsigned long map_key);

/* Provided to the loader */
void *efiloader_alloc(size_t size, size_t align, bool zero);
void *efiloader_realloc(void *ptr, size_t new_size, size_t align);
void efiloader_free(void *ptr);

#endif /* _LINUX_KEXEC_EFI_H */
