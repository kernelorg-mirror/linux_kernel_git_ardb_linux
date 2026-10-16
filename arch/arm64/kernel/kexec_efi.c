// SPDX-License-Identifier: GPL-2.0-only
/*
 * kexec_file loader for EFI images (EFI stub kernels, EFI zboot images, ...)
 *
 * Instead of jumping to the raw kernel entry point, run the image's PE/COFF
 * entry point at load time under a minimal EFI boot services implementation
 * (the efiloader crate, see rust/kexec_efi_glue.rs), up to the point where it
 * calls ExitBootServices(). At that point, the image's register state is
 * captured, and at kexec reboot time, the image is resumed as if
 * ExitBootServices() returned successfully, so that it can proceed to enter
 * the new kernel.
 *
 * The kexec image is either an EFI image, or a cpio archive that carries the
 * EFI image at \kernel, and optionally an initrd at \initrd. In the latter
 * case, the archive is exposed to the EFI image as a read-only volume, which
 * it is presented as having been loaded from, so that it can load the files
 * that accompany it from there, e.g., the addons, credentials and system
 * extensions of a unified kernel image that uses systemd-stub.
 *
 * All memory that the EFI image may allocate from is carved out of a single
 * physically contiguous region that is allocated at load time, and identity
 * mapped while the image runs. This region remains untouched until the kexec
 * reboot, so no relocation is needed: the kexec image has no segments, only
 * an entry point, which is a trampoline inside the region.
 */

#define pr_fmt(fmt)	"kexec_efi: " fmt

#include <linux/acpi.h>
#include <linux/efi.h>
#include <linux/gfp.h>
#include <linux/kexec.h>
#include <linux/kexec_efi.h>
#include <linux/libfdt.h>
#include <linux/mm.h>
#include <linux/of.h>
#include <linux/pe.h>
#include <linux/scs.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include <asm/cacheflush.h>
#include <asm/cpufeature.h>
#include <asm/daifflags.h>
#include <asm/kexec_efi.h>
#include <asm/mmu_context.h>
#include <asm/neon.h>
#include <asm/sysreg.h>
#include <asm/virt.h>

/*
 * Per-image state, hung off kimage::image_loader_data. The region is laid out
 * as follows:
 *
 *   [ stack | page tables | resume block, trampoline, tables |
 *     memory managed by EFI ... ]
 */
struct kexec_efi_data {
	struct page		*pages;
	unsigned long		nr_pages;
	phys_addr_t		base;
	size_t			size;

	/* the stack the image runs on at load time and after resume */
	phys_addr_t		stack_top;

	/* bump allocator for page tables, following the stack */
	phys_addr_t		pt_next;
	phys_addr_t		pt_end;
	phys_addr_t		ttbr0;

	/* start of the memory that the EFI runtime may allocate from */
	phys_addr_t		alloc_start;

	struct efi_kexec_resume	*resume;	/* linear map alias */
	phys_addr_t		resume_pa;
	phys_addr_t		trampoline_pa;
};

#define RESUME_AREA_SIZE	SZ_4K

/*
 * Identity map of the region, and of the firmware owned memory that the image
 * may access: 4 KiB granule, 48-bit input addresses, 4 levels, using 4 KiB
 * pages throughout, so that the permissions of individual EFI pages can be
 * changed while the image runs, without the need for break-before-make. The
 * tables live in the region so that they are still available at resume time.
 * Memory attribute indexes follow the kernel's MAIR layout, which is installed
 * again at resume time.
 *
 * Memory is mapped read-write and non-executable, apart from the trampoline,
 * and is never writable and executable at the same time. The EFI runtime may
 * make the memory it allocates from read-only, and executable as long as it is
 * read-only, e.g., for the code sections of the images it loads, or on behalf
 * of images that use the EFI memory attribute protocol, see idmap_update().
 *
 * UEFI requires the 4 KiB granule, and so it is used regardless of the page
 * size of the kernel: TCR_EL1.TG0 only applies to TTBR0, and is switched to
 * 4 KiB while the identity map is installed, see idmap_install().
 */
#define IDMAP_VA_BITS		48
#define IDMAP_ENTRIES		(SZ_4K / sizeof(u64))
#define IDMAP_OA_MASK		GENMASK_ULL(47, 12)

#define DESC_VALID		BIT(0)
#define DESC_TABLE		(BIT(1) | DESC_VALID)
#define DESC_PAGE		(BIT(1) | DESC_VALID)
#define DESC_ATTRIDX(i)		((u64)(i) << 2)
#define DESC_AP1		BIT(6)
#define DESC_AP2		BIT(7)
#define DESC_SH_INNER		(3UL << 8)
#define DESC_AF			BIT(10)
#define DESC_NG			BIT(11)
#define DESC_PXN		BIT(53)
#define DESC_UXN		BIT(54)	/* XN at EL2 without VHE */

/* The number of tables that mapping [start, end) may require, at most */
static unsigned long idmap_nr_tables(u64 start, u64 end)
{
	unsigned long n = 0;

	if (start >= end)
		return 0;

	/* level 3 tables per 2 MiB, level 2 per 1 GiB, level 1 per 512 GiB */
	for (int shift = 21; shift <= 39; shift += 9)
		n += ((end - 1) >> shift) - (start >> shift) + 1;
	return n;
}

/*
 * While the image runs, the kernel's MMU configuration is in effect, apart from
 * TCR_EL1.T0SZ and TG0, and it may use permission indirection (FEAT_S1PIE) and
 * LPA2 (where descriptor bits [9:8] hold output address bits rather than the
 * shareability). So derive the page descriptor attributes from the kernel's
 * own protection values, which only carry the shareability attribute if LPA2
 * is not in use, but without the BTI guarded page attribute: the image was not
 * necessarily built with BTI landing pads, and will not run from guarded pages
 * after resume. @attr holds EFI_MEMORY_RO and EFI_MEMORY_XP, which must not
 * both be clear.
 */
static u64 idmap_page_attrs(u64 attr)
{
	pgprot_t prot = PAGE_KERNEL;

	if (!(attr & EFI_MEMORY_XP))
		prot = PAGE_KERNEL_ROX;
	else if (attr & EFI_MEMORY_RO)
		prot = PAGE_KERNEL_RO;

	return (pgprot_val(prot) & ~PTE_GP) | PTE_NG;
}

/* The inverse of idmap_page_attrs() */
static u64 idmap_page_perm(u64 desc)
{
	return (desc & PTE_PXN ? EFI_MEMORY_XP : 0) |
	       (desc & PTE_WRITE ? 0 : EFI_MEMORY_RO);
}

static u64 *pt_alloc(struct kexec_efi_data *d, phys_addr_t *pa)
{
	u64 *p;

	if (d->pt_next >= d->pt_end)
		return NULL;

	*pa = d->pt_next;
	d->pt_next += SZ_4K;
	p = phys_to_virt(*pa);
	memset(p, 0, SZ_4K);
	return p;
}

/*
 * Returns the level 3 entry that maps @addr, allocating the tables that lead
 * to it if @alloc is set, or NULL.
 */
static u64 *idmap_pte(struct kexec_efi_data *d, u64 addr, bool alloc)
{
	u64 *t = phys_to_virt(d->ttbr0);

	for (int shift = 39; shift > 12; shift -= 9) {
		u64 *entry = &t[(addr >> shift) % IDMAP_ENTRIES];
		phys_addr_t pa;

		if (*entry & DESC_VALID) {
			t = phys_to_virt(*entry & IDMAP_OA_MASK);
			continue;
		}
		if (!alloc)
			return NULL;
		t = pt_alloc(d, &pa);
		if (!t)
			return NULL;
		*entry = pa | DESC_TABLE;
	}
	return &t[(addr >> 12) % IDMAP_ENTRIES];
}

/* Map the 4 KiB pages in [start, end) with the permissions in @attr */
static int idmap_map_pages(struct kexec_efi_data *d, u64 start, u64 end,
			   u64 attr)
{
	for (u64 addr = start; addr < end; addr += SZ_4K) {
		u64 *pte = idmap_pte(d, addr, true);

		if (!pte)
			return -ENOMEM;
		WRITE_ONCE(*pte, addr | idmap_page_attrs(attr));
	}
	return 0;
}

/*
 * Only the memory that the EFI runtime allocates from may be queried and
 * remapped on its behalf: the stack, the page tables, the trampoline and the
 * firmware's memory are not available to it.
 */
static bool idmap_range_ok(struct kexec_efi_data *d, u64 start, u64 end)
{
	return start < end && IS_ALIGNED(start | end, EFI_PAGE_SIZE) &&
	       start >= d->alloc_start && end <= d->base + d->size;
}

/* See struct efi_kexec_params */
static int idmap_query(void *idmap, u64 start, u64 end, u64 *attr)
{
	struct kexec_efi_data *d = idmap;

	if (!idmap_range_ok(d, start, end))
		return -EINVAL;

	for (u64 addr = start; addr < end; addr += EFI_PAGE_SIZE) {
		u64 *pte = idmap_pte(d, addr, false);
		u64 perm;

		if (!pte)
			return -EINVAL;
		perm = idmap_page_perm(READ_ONCE(*pte));
		if (addr == start)
			*attr = perm;
		else if (perm != *attr)
			return -EINVAL;
	}
	return 0;
}

/*
 * See struct efi_kexec_params. This is called while the image runs, from the
 * kernel thread that runs it, with preemption disabled: the identity map is
 * only in use by the local CPU, and only permissions are changed, so local TLB
 * maintenance suffices, and break-before-make is not needed.
 */
static int idmap_update(void *idmap, u64 start, u64 end, u64 set, u64 clr)
{
	struct kexec_efi_data *d = idmap;
	bool exec = false;

	if (!idmap_range_ok(d, start, end))
		return -EINVAL;

	for (u64 addr = start; addr < end; addr += EFI_PAGE_SIZE) {
		u64 *pte = idmap_pte(d, addr, false);

		if (!pte)
			return -EINVAL;
		/* refuse to make any page writable and executable */
		if (!((idmap_page_perm(READ_ONCE(*pte)) | set) & ~clr &
		      (EFI_MEMORY_RO | EFI_MEMORY_XP)))
			return -EACCES;
	}

	for (u64 addr = start; addr < end; addr += EFI_PAGE_SIZE) {
		u64 *pte = idmap_pte(d, addr, false);
		u64 perm = (idmap_page_perm(READ_ONCE(*pte)) | set) & ~clr;

		exec |= !(perm & EFI_MEMORY_XP);
		WRITE_ONCE(*pte, addr | idmap_page_attrs(perm));
	}
	local_flush_tlb_all();

	/* make sure no stale instructions are fetched from newly executable pages */
	if (exec) {
		dcache_clean_pou((unsigned long)phys_to_virt(start),
				 (unsigned long)phys_to_virt(end));
		icache_inval_all_pou();
	}
	return 0;
}

/*
 * The CPU may not support the 4 KiB granule if the kernel uses a different one.
 * If the kernel uses LPA2 (TCR_EL1.DS), which applies to the 4 KiB granule as
 * well, the 4 KiB granule must support it too.
 */
static bool idmap_granule_supported(void)
{
	u64 mmfr0 = read_sanitised_ftr_reg(SYS_ID_AA64MMFR0_EL1);
	u32 tgran4 = cpuid_feature_extract_unsigned_field(mmfr0,
				ID_AA64MMFR0_EL1_TGRAN4_SHIFT);

	if (IS_ENABLED(CONFIG_ARM64_4K_PAGES))
		return true;
	if (lpa2_is_enabled())
		return tgran4 >= ID_AA64MMFR0_EL1_TGRAN4_52_BIT &&
		       tgran4 <= ID_AA64MMFR0_EL1_TGRAN4_SUPPORTED_MAX;
	return system_supports_4kb_granule();
}

#define IDMAP_TCR_FIELDS	(TCR_T0SZ_MASK | TCR_TG0_MASK)

/*
 * Install the identity map in TTBR0, along with the T0SZ and TG0 values it
 * requires, which only affect translations via TTBR0. TCR fields may be cached
 * in TLB entries, so only change them while the reserved (empty) page tables
 * are installed, after the TLB has been invalidated. Returns the original
 * values, to be passed to idmap_uninstall().
 */
static u64 idmap_install(phys_addr_t ttbr0)
{
	u64 tcr = read_sysreg(tcr_el1);

	cpu_set_reserved_ttbr0();
	local_flush_tlb_all();
	write_sysreg((tcr & ~IDMAP_TCR_FIELDS) | TCR_T0SZ(IDMAP_VA_BITS) |
		     TCR_TG0_4K, tcr_el1);
	isb();

	/* avoid cpu_switch_mm() and its SW-PAN and CNP interactions */
	write_sysreg(ttbr0, ttbr0_el1);
	isb();

	return tcr & IDMAP_TCR_FIELDS;
}

/* Like cpu_uninstall_idmap(), but also restoring TG0 */
static void idmap_uninstall(u64 tcr_fields)
{
	struct mm_struct *mm = current->active_mm;

	cpu_set_reserved_ttbr0();
	local_flush_tlb_all();
	write_sysreg((read_sysreg(tcr_el1) & ~IDMAP_TCR_FIELDS) | tcr_fields,
		     tcr_el1);
	isb();

	if (mm != &init_mm && !system_uses_ttbr0_pan())
		cpu_switch_mm(mm->pgd, mm);
}

static u64 idmap_ips(void)
{
	u64 mmfr0 = read_sanitised_ftr_reg(SYS_ID_AA64MMFR0_EL1);
	u64 parange = cpuid_feature_extract_unsigned_field(mmfr0,
				ID_AA64MMFR0_EL1_PARANGE_SHIFT);

	/* the identity map only covers 48 bits of input address space */
	return min_t(u64, parange, ID_AA64MMFR0_EL1_PARANGE_48);
}

/*
 * TCR values for the resume trampoline. The image may have signed return
 * addresses at load time, and the position of the PAC field in those depends on
 * T0SZ and TBI0. So these must match the load time configuration: the identity
 * map is installed with the same T0SZ, and TBI0 is set, like in the kernel's
 * own TCR value.
 */

/* TCR value in the EL1 layout, which is also used by EL2 with HCR_EL2.E2H set */
static u64 idmap_tcr_el1(void)
{
	return TCR_T0SZ(IDMAP_VA_BITS) | TCR_IRGN0_WBWA | TCR_ORGN0_WBWA |
	       TCR_SH0_INNER | TCR_TG0_4K | TCR_EPD1_MASK | TCR_TBI0 |
	       (idmap_ips() << TCR_IPS_SHIFT);
}

/* TCR_EL2 value in the non-VHE layout */
static u64 idmap_tcr_el2(void)
{
	return TCR_T0SZ(IDMAP_VA_BITS) | TCR_IRGN0_WBWA | TCR_ORGN0_WBWA |
	       TCR_SH0_INNER | TCR_TG0_4K | TCR_EL2_RES1 | TCR_EL2_TBI |
	       (idmap_ips() << TCR_EL2_PS_SHIFT);
}

#define RESUME_SCTLR_EL1	(INIT_SCTLR_EL1_MMU_OFF | SCTLR_ELx_M | \
				 SCTLR_ELx_C | SCTLR_ELx_I | SCTLR_ELx_SA)
#define RESUME_SCTLR_EL2	(INIT_SCTLR_EL2_MMU_OFF | SCTLR_ELx_M | \
				 SCTLR_ELx_C | SCTLR_ELx_I | SCTLR_ELx_SA)

static bool is_usable_ram(const efi_memory_desc_t *md)
{
	if (md->attribute & EFI_MEMORY_RUNTIME)
		return false;

	switch (md->type) {
	case EFI_LOADER_CODE:
	case EFI_LOADER_DATA:
	case EFI_BOOT_SERVICES_CODE:
	case EFI_BOOT_SERVICES_DATA:
	case EFI_CONVENTIONAL_MEMORY:
	case EFI_PERSISTENT_MEMORY:
		return true;
	}
	return false;
}

/* Firmware owned memory that may hold tables the image may want to read */
static bool is_firmware_memory(const efi_memory_desc_t *md)
{
	switch (md->type) {
	case EFI_RUNTIME_SERVICES_CODE:
	case EFI_RUNTIME_SERVICES_DATA:
	case EFI_ACPI_RECLAIM_MEMORY:
	case EFI_ACPI_MEMORY_NVS:
		return md->attribute & EFI_MEMORY_WB;
	}
	return false;
}

/*
 * Describe all of memory to the EFI runtime, based on the firmware's memory
 * map: memory that is in use by this kernel becomes EfiBootServicesData, so
 * that the incoming kernel will treat it as free memory after the image calls
 * ExitBootServices(), except for the region we allocated, which the EFI
 * runtime may allocate from. All other entries are passed on unmodified, so
 * that the incoming kernel can use the firmware's runtime services, ACPI
 * tables etc. just like the current one.
 *
 * The region may span several entries of the firmware's memory map, so clip
 * each usable entry against the region's static prefix (page tables, resume
 * trampoline etc, which are described as EfiBootServicesData as well) and
 * against the part that the EFI runtime may allocate from.
 */
static int build_regions(struct kexec_efi_data *d,
			 struct efi_kexec_region_list *list)
{
	u64 astart = d->alloc_start, aend = d->base + d->size;
	efi_memory_desc_t *md;
	int ret;

	for_each_efi_memory_desc(md) {
		u64 start = md->phys_addr;
		u64 end = start + (md->num_pages << EFI_PAGE_SHIFT);
		u64 lo, hi;

		if (!is_usable_ram(md)) {
			ret = kexec_efi_add_region(list, start, end - start,
						   md->type, md->attribute, 0);
			if (ret)
				return ret;
			continue;
		}

		/* the part of this entry that the EFI runtime may allocate from */
		lo = max(start, astart);
		hi = min(end, aend);
		if (lo >= hi)
			lo = hi = end;

		ret = kexec_efi_add_region(list, start, lo - start,
					   EFI_BOOT_SERVICES_DATA, md->attribute,
					   0) ?:
		      kexec_efi_add_region(list, lo, hi - lo,
					   EFI_CONVENTIONAL_MEMORY, md->attribute,
					   EFI_KEXEC_REGION_ALLOCATABLE) ?:
		      kexec_efi_add_region(list, hi, end - hi,
					   EFI_BOOT_SERVICES_DATA, md->attribute,
					   0);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Map the pages covering [start, start + size) read-write and non-executable,
 * or if @nr_tables is non-NULL, only add the number of tables this may require.
 */
static int idmap_map_unaligned(struct kexec_efi_data *d, u64 start, u64 size,
			       unsigned long *nr_tables)
{
	u64 end = ALIGN(start + size, SZ_4K);

	start = ALIGN_DOWN(start, SZ_4K);
	if (end > BIT_ULL(IDMAP_VA_BITS))
		return 0;
	if (nr_tables) {
		*nr_tables += idmap_nr_tables(start, end);
		return 0;
	}
	return idmap_map_pages(d, start, end, EFI_MEMORY_XP);
}

/* SMBIOS 3.0 entry point structure */
struct smbios3_entry {
	u8	anchor[5];
	u8	ep_checksum;
	u8	ep_length;
	u8	major, minor, docrev, ep_rev, reserved;
	u32	max_size;
	u64	table_addr;
} __packed;

/*
 * Map the firmware owned memory that the image may access, or only count the
 * tables this may require, see idmap_map_unaligned().
 */
static int map_firmware_memory(struct kexec_efi_data *d,
			       unsigned long *nr_tables)
{
	efi_memory_desc_t *md;
	int ret;

	for_each_efi_memory_desc(md) {
		if (!is_firmware_memory(md))
			continue;
		ret = idmap_map_unaligned(d, md->phys_addr,
					  md->num_pages << EFI_PAGE_SHIFT,
					  nr_tables);
		if (ret)
			return ret;
	}

	/*
	 * The EFI stub reads the SMBIOS tables, which may live in memory that is
	 * not covered by the above, e.g., EfiReservedMemoryType regions, which
	 * we don't want to map wholesale.
	 */
	if (efi.smbios3 != EFI_INVALID_TABLE_ADDR) {
		const struct smbios3_entry *ep;

		ret = idmap_map_unaligned(d, efi.smbios3, sizeof(*ep),
					  nr_tables);
		if (ret)
			return ret;

		ep = memremap(efi.smbios3, sizeof(*ep), MEMREMAP_WB);
		if (ep) {
			ret = idmap_map_unaligned(d, ep->table_addr,
						  ep->max_size, nr_tables);
			memunmap((void *)ep);
			if (ret)
				return ret;
		}
	}
	return 0;
}

/*
 * The configuration tables for the image: the firmware's, see
 * kexec_efi_build_cfgtables(), followed by the arm64 specific ones.
 */
static int build_cfgtables(struct efi_kexec_cfgtable **tables,
			   unsigned long *nr_tables, const void *fdt,
			   const void *rt_prop)
{
	struct efi_kexec_cfgtable extra[3];
	unsigned long n = 0;

	/*
	 * The firmware's Memory Attributes Table describes the firmware's
	 * runtime regions, which are passed on unchanged. Only pass it on if
	 * this kernel accepted it, as it is only reserved in that case.
	 */
	if (efi_enabled(EFI_MEM_ATTR))
		extra[n++] = (struct efi_kexec_cfgtable){
			.guid	= EFI_MEMORY_ATTRIBUTES_TABLE_GUID,
			.table	= efi_mem_attr_table,
		};

	extra[n++] = (struct efi_kexec_cfgtable){
		.guid	= EFI_RT_PROPERTIES_TABLE_GUID,
		.table	= (u64)rt_prop,
	};

	if (fdt)
		extra[n++] = (struct efi_kexec_cfgtable){
			.guid	= DEVICE_TREE_GUID,
			.table	= (u64)fdt,
		};

	return kexec_efi_build_cfgtables(extra, n, tables, nr_tables);
}

/*
 * The firmware's runtime services can only be handed over if the current
 * kernel did not call SetVirtualAddressMap(), i.e., if all runtime regions are
 * mapped 1:1. This is what the arm64 EFI stub does on systems with at least
 * 48 bits of VA space, and the incoming kernel's EFI stub is told to do the
 * same, see kexec_efi_load().
 */
static bool fw_runtime_usable(void)
{
	efi_memory_desc_t *md;

	if (!efi_enabled(EFI_RUNTIME_SERVICES))
		return false;

	for_each_efi_memory_desc(md)
		if ((md->attribute & EFI_MEMORY_RUNTIME) &&
		    md->virt_addr != md->phys_addr)
			return false;
	return true;
}

/*
 * Page descriptor attributes for the configuration used at resume time, which
 * uses neither permission indirection nor LPA2: normal memory, inner
 * shareable, accessed, and read-only and/or non-executable as per @perm. If
 * resuming at EL2 without VHE, where there is only a single privilege level,
 * AP[1] is RES1, and bit 54 is the only execute-never bit.
 */
static u64 resume_page_attrs(u64 perm, bool nvhe)
{
	u64 attrs = DESC_PAGE | DESC_ATTRIDX(MT_NORMAL) | DESC_SH_INNER |
		    DESC_AF | DESC_NG;

	if (perm & EFI_MEMORY_RO)
		attrs |= DESC_AP2;
	if (nvhe)
		attrs |= DESC_AP1 | (perm & EFI_MEMORY_XP ? DESC_UXN : 0);
	else
		attrs |= DESC_UXN | (perm & EFI_MEMORY_XP ? DESC_PXN : 0);
	return attrs;
}

static void idmap_convert_table(u64 *t, int level, bool nvhe)
{
	for (int i = 0; i < IDMAP_ENTRIES; i++) {
		if (!(t[i] & DESC_VALID))
			continue;
		if (level < 3)
			idmap_convert_table(phys_to_virt(t[i] & IDMAP_OA_MASK),
					    level + 1, nvhe);
		else
			t[i] = (t[i] & IDMAP_OA_MASK) |
			       resume_page_attrs(idmap_page_perm(t[i]), nvhe);
	}
}

/*
 * Once the image is done running under the kernel's MMU configuration, rewrite
 * the page descriptors for the configuration used at resume time, preserving
 * their permissions. Note that no firmware code runs at resume time, not even
 * when the firmware's runtime services are handed over: the incoming kernel's
 * EFI stub is told not to call SetVirtualAddressMap(), see kexec_efi_load().
 */
static void idmap_prepare_for_resume(struct kexec_efi_data *d)
{
	idmap_convert_table(phys_to_virt(d->ttbr0), 0, is_hyp_nvhe());
}

static void kexec_efi_free(struct kexec_efi_data *d)
{
	if (d->pages)
		free_contig_range(page_to_pfn(d->pages), d->nr_pages);
	kfree(d);
}

struct kexec_efi_run {
	struct kexec_efi_data		*d;
	struct efi_kexec_params		*p;
	struct user_fpsimd_state	fpsimd;
};

/*
 * Run the image with the identity map installed in TTBR0 and with interrupts
 * enabled, until it calls ExitBootServices() or fails.
 *
 * The image runs on a stack in the region, as it will resume on it at kexec
 * time, and so this stack is only mapped via TTBR0. This has a couple of
 * implications, given that exceptions taken while the image runs are handled
 * on this stack too:
 * - the stack must be THREAD_SIZE in size and THREAD_ALIGN aligned, or the
 *   exception entry code will think it has overflowed;
 * - exception entry must leave TTBR0 alone, and so if software PAN emulation
 *   is in use, all exceptions are kept masked instead;
 * - preemption must be disabled while the image runs: the scheduler installs
 *   the next task's page tables before it switches stacks, at which point the
 *   current stack would no longer be mapped.
 *
 * If the shadow call stack is in use, the exception handlers, as well as the
 * boot services that the image calls, use x18 as the shadow call stack pointer.
 * UEFI does not permit images to use x18, but not all images comply, and so
 * images are declined in that case, see kexec_efi_probe().
 *
 * Use a kernel thread, so that the image runs without a user mm (and so faults
 * on its identity mapped addresses are treated as kernel faults), and so that
 * the image signs return addresses using a pointer authentication key that is
 * not used by any other task.
 */
static long kexec_efi_thread(void *arg)
{
	struct kexec_efi_run *run = arg;
	struct efi_kexec_jmpbuf jb;
	unsigned long flags = 0;
	unsigned long daif;
	u64 tcr_fields;
	long ret;

	kernel_neon_begin(&run->fpsimd);
	preempt_disable();
	if (system_uses_ttbr0_pan())
		flags = local_daif_save();
	tcr_fields = idmap_install(run->d->ttbr0);

	daif = read_sysreg(daif);
	ret = efi_kexec_call(efi_kexec_run, run->p, &jb);
	if (read_sysreg(daif) != daif) {
		pr_warn("EFI image changed the exception masks, restoring\n");
		write_sysreg(daif, daif);
	}
	efi_kexec_teardown();

	idmap_uninstall(tcr_fields);
	if (system_uses_ttbr0_pan())
		local_daif_restore(flags);
	preempt_enable();
	kernel_neon_end(&run->fpsimd);

	return ret;
}

static long kexec_efi_run_image(struct kexec_efi_data *d,
				struct efi_kexec_params *p)
{
	struct kexec_efi_run *run;
	long ret;

	run = kzalloc_obj(*run);
	if (!run)
		return -ENOMEM;

	run->d = d;
	run->p = p;
	ret = kexec_efi_run_in_thread(kexec_efi_thread, run);

	kfree(run);
	return ret;
}

static void *kexec_efi_load(struct kimage *image, char *kernel,
			    unsigned long kernel_len, char *initrd,
			    unsigned long initrd_len, char *cmdline,
			    unsigned long cmdline_len)
{
	size_t resume_size = efi_kexec_resume_end - efi_kexec_resume_start;
	struct efi_kexec_region_list regions = {};
	struct efi_kexec_cfgtable *tables = NULL;
	efi_rt_properties_table_t *rt_prop;
	struct efi_kexec_params params;
	struct kexec_efi_data *d;
	unsigned long nr_tables;
	unsigned long nr_pt;
	phys_addr_t next;
	void *fdt = NULL;
	long ret;

	if (image->type == KEXEC_TYPE_CRASH)
		return ERR_PTR(-EOPNOTSUPP);

	if (!efi_enabled(EFI_MEMMAP)) {
		pr_err("No EFI memory map available\n");
		return ERR_PTR(-ENODEV);
	}

	ret = kexec_efi_prepare_params(&params, kernel, kernel_len, initrd,
				       initrd_len, IMAGE_FILE_MACHINE_ARM64);
	if (ret)
		return ERR_PTR(ret);

	d = kzalloc_obj(*d);
	if (!d) {
		ret = -ENOMEM;
		goto out_release;
	}

	/*
	 * Allocate a naturally aligned, physically contiguous region for the
	 * image, the files that accompany it and the EFI runtime.
	 */
	d->size = kexec_efi_region_size(&params);
	d->nr_pages = d->size >> PAGE_SHIFT;
	d->pages = alloc_contig_pages(d->nr_pages, GFP_KERNEL | __GFP_NOWARN,
				      numa_mem_id(), NULL);
	if (!d->pages) {
		pr_err("Failed to allocate %zu MiB of contiguous memory\n",
		       d->size / SZ_1M);
		ret = -ENOMEM;
		goto out_free;
	}
	d->base = page_to_phys(d->pages);
	if (d->base + d->size > BIT_ULL(IDMAP_VA_BITS)) {
		ret = -ENOMEM;
		goto out_free;
	}

	/*
	 * The stack for the image comes first. Exceptions may be taken on it,
	 * and so it must be THREAD_SIZE in size and THREAD_ALIGN aligned, which
	 * the region's natural alignment takes care of. This also means that a
	 * stack overflow runs off the start of the region, where it is likely
	 * to hit unmapped memory, and will be caught by the exception entry
	 * code's overflow check otherwise. Note that images started by the
	 * image (e.g., the kernel started by an EFI zboot decompressor) run on
	 * this stack too, below the frames of the image that started them.
	 */
	d->stack_top = d->base + THREAD_SIZE;

	/* Then the page tables, for which a pool of the required size is reserved */
	nr_pt = 1 + idmap_nr_tables(d->base, d->base + d->size);
	map_firmware_memory(d, &nr_pt);
	d->pt_next = d->stack_top;
	d->pt_end = d->pt_next + ALIGN(nr_pt * SZ_4K, PAGE_SIZE);
	if (d->pt_end - d->base > d->size / 4 || !pt_alloc(d, &d->ttbr0)) {
		ret = -ENOMEM;
		goto out_free;
	}
	ret = idmap_map_pages(d, d->base, d->base + d->size, EFI_MEMORY_XP) ?:
	      map_firmware_memory(d, NULL);
	if (ret)
		goto out_free;

	/* Then the resume block, the trampoline and other static allocations */
	next = d->pt_end;
	d->resume = kexec_efi_prefix_alloc(&next, sizeof(*d->resume));
	d->resume_pa = virt_to_phys(d->resume);
	d->trampoline_pa = next;
	memcpy(kexec_efi_prefix_alloc(&next, resume_size), efi_kexec_resume_start,
	       resume_size);

	/* The trampoline is the only memory that is executable initially */
	ret = idmap_map_pages(d, d->trampoline_pa,
			      ALIGN(d->trampoline_pa + resume_size, SZ_4K),
			      EFI_MEMORY_RO);
	if (ret)
		goto out_free;
	dsb(ishst);

	/*
	 * The runtime services are handed over in the state this kernel uses
	 * them in, i.e., mapped 1:1, and should remain that way, or a kernel
	 * kexec'd by the incoming kernel would not be able to use them. Also,
	 * SetVirtualAddressMap() would run the firmware's code at resume time,
	 * under the identity map. So report it as unsupported, so that the
	 * incoming kernel's EFI stub doesn't call it.
	 */
	rt_prop = kexec_efi_prefix_alloc(&next, sizeof(*rt_prop));
	*rt_prop = (efi_rt_properties_table_t){
		.version = EFI_RT_PROPERTIES_TABLE_VERSION,
		.length	 = sizeof(*rt_prop),
		.runtime_services_supported = fw_runtime_usable() ?
			efi.runtime_supported_mask &
			~EFI_RT_SUPPORTED_SET_VIRTUAL_ADDRESS_MAP : 0,
	};

	if (acpi_disabled) {
		void *dt = of_kexec_alloc_and_setup_fdt(image, 0, 0, cmdline, 0);

		if (!dt) {
			ret = -EINVAL;
			goto out_free;
		}
		fdt_pack(dt);
		fdt = kexec_efi_prefix_alloc(&next, fdt_totalsize(dt));
		memcpy(fdt, dt, fdt_totalsize(dt));
		kvfree(dt);
	}

	/* Everything up to here is described as EfiBootServicesData */
	d->alloc_start = ALIGN(next, SZ_64K);

	ret = build_regions(d, &regions) ?:
	      build_cfgtables(&tables, &nr_tables,
			      fdt ? (void *)virt_to_phys(fdt) : NULL,
			      (void *)virt_to_phys(rt_prop));
	if (ret)
		goto out_free;

	params.cmdline = cmdline;
	params.cmdline_size = cmdline_len;
	params.regions = regions.regions;
	params.nr_regions = regions.nr;
	params.tables = tables;
	params.nr_tables = nr_tables;
	params.fw_runtime = fw_runtime_usable() ? (u64)efi.runtime : 0;
	params.stack_top = d->stack_top;
	params.exit_boot_services = efi_kexec_exit_boot_services;
	params.resume = d->resume;
	params.idmap = d;
	params.idmap_query = idmap_query;
	params.idmap_update = idmap_update;

	ret = kexec_efi_run_image(d, &params);
	if (ret != EFI_KEXEC_SUSPENDED) {
		pr_err("Failed to run EFI image: %ld\n", ret);
		if (ret >= 0)
			ret = -ENOEXEC;
		goto out_free;
	}
	kfree(regions.regions);
	kfree(tables);
	kexec_efi_release_params(&params);

	/* Prepare the MMU configuration for the resume trampoline */
	d->resume->mair = read_sysreg(mair_el1);
	d->resume->ttbr0 = d->ttbr0;
	d->resume->tcr_el1 = idmap_tcr_el1();
	d->resume->sctlr_el1 = RESUME_SCTLR_EL1;
	d->resume->tcr_el2 = idmap_tcr_el2();
	d->resume->sctlr_el2 = RESUME_SCTLR_EL2;
	idmap_prepare_for_resume(d);

	/* The trampoline runs with the MMU off: clean everything to the PoC */
	dcache_clean_inval_poc((unsigned long)phys_to_virt(d->base),
			       (unsigned long)phys_to_virt(d->base) + d->size);

	image->start = d->trampoline_pa + efi_kexec_resume_entry_offset;
	image->arch.dtb_mem = d->resume_pa;
	image->arch.efi = d;

	pr_info("EFI image suspended at ExitBootServices(), system table @ %#llx\n",
		params.systab);
	return NULL;

out_free:
	kfree(regions.regions);
	kfree(tables);
	kexec_efi_free(d);
out_release:
	kexec_efi_release_params(&params);
	return ERR_PTR(ret);
}

/* Called when the kimage is freed */
void kexec_efi_free_image(struct kimage *image)
{
	if (image->arch.efi) {
		kexec_efi_free(image->arch.efi);
		image->arch.efi = NULL;
	}
}

static int kexec_efi_probe(const char *buf, unsigned long len)
{
	if (!idmap_granule_supported())
		return -ENOEXEC;

	/* The image may clobber x18, see kexec_efi_thread() */
	if (scs_is_enabled())
		return -ENOEXEC;

	return kexec_efi_probe_pe(buf, len, IMAGE_FILE_MACHINE_ARM64);
}

const struct kexec_file_ops kexec_efi_ops = {
	.probe		= kexec_efi_probe,
	.load		= kexec_efi_load,
#ifdef CONFIG_KEXEC_IMAGE_VERIFY_SIG
	.verify_sig	= kexec_efi_verify_sig,
#endif
};
