// SPDX-License-Identifier: GPL-2.0-only
/*
 * kexec_file loader for EFI images on x86_64 (prototype)
 *
 * Instead of jumping to the kernel's 64-bit entry point, run the image's
 * PE/COFF entry point at load time under a minimal EFI boot services
 * implementation (the efiloader crate, see rust/kexec_efi_glue.rs), up to the
 * point where it calls ExitBootServices(). At that point, the image's register
 * state is captured, and at kexec time, the image is resumed as if
 * ExitBootServices() returned successfully, so that it can enter the kernel.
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
 * mapped while the image runs. The region remains untouched until the kexec,
 * so the kexec image has no segments, only an entry point, which is a
 * trampoline inside the region.
 *
 * The firmware's runtime services cannot be handed over: the firmware was
 * switched to virtual mode by this kernel, and the incoming kernel will call
 * SetVirtualAddressMap() again. So the image is given a runtime services table
 * of which all services return EFI_UNSUPPORTED.
 */

#define pr_fmt(fmt)	"kexec_efi: " fmt

#include <linux/efi.h>
#include <linux/gfp.h>
#include <linux/kexec.h>
#include <linux/kexec_efi.h>
#include <linux/mm.h>
#include <linux/pe.h>
#include <linux/sched/mm.h>
#include <linux/sizes.h>
#include <linux/slab.h>

#include <asm/e820/api.h>
#include <asm/efi.h>
#include <asm/fpu/api.h>
#include <asm/ibt.h>
#include <asm/init.h>
#include <asm/kexec_efi.h>
#include <asm/mmu_context.h>
#include <asm/nospec-branch.h>
#include <asm/tlbflush.h>

/*
 * Per-image state. The region is laid out as follows:
 *
 *   [ stack | page tables | resume block + trampoline | RT code | RT data |
 *     memory managed by EFI ... ]
 */
struct kexec_efi_data {
	struct page		*pages;
	unsigned long		nr_pages;
	phys_addr_t		base;
	size_t			size;

	phys_addr_t		stack_top;

	/* bump allocator for page tables, following the stack */
	phys_addr_t		pt_next;
	phys_addr_t		pt_end;
	phys_addr_t		pgd;		/* identity map root */

	struct efi_kexec_resume	*resume;
	phys_addr_t		trampoline_pa;
	phys_addr_t		rt_code_pa;
	phys_addr_t		rt_data_pa;

	/* start of the memory that the EFI runtime may allocate from */
	phys_addr_t		alloc_start;
};

/* For the 2 MiB mappings, plus the 4 KiB page tables of the region */
#define PT_POOL_SIZE(size)	(SZ_256K + (size) / PMD_SIZE * PAGE_SIZE)

/* Page table pages for the identity map come from the region */
static void *pt_alloc_page(void *context)
{
	struct kexec_efi_data *d = context;
	void *p;

	if (d->pt_next >= d->pt_end)
		return NULL;
	p = phys_to_virt(d->pt_next);
	d->pt_next += PAGE_SIZE;
	clear_page(p);
	return p;
}

/*
 * Identity map [start, end) in the region's page tables: supervisor mappings,
 * not global (as they only exist in the image's address space), read-write and
 * non-executable. The EFI runtime may make the memory that it allocates from
 * read-only, and executable as long as it is read-only, e.g., for the code
 * sections of the images it loads, or on behalf of images that use the EFI
 * memory attribute protocol, see idmap_update(). Writable mappings are never
 * executable.
 */
static int idmap_map(struct kexec_efi_data *d, u64 start, u64 end)
{
	struct x86_mapping_info info = {
		.alloc_pgt_page	= pt_alloc_page,
		.context	= d,
		.page_flag	= __PAGE_KERNEL_LARGE & ~_PAGE_GLOBAL &
				  __supported_pte_mask,
		.kernpg_flag	= _KERNPG_TABLE_NOENC,
	};

	start = ALIGN_DOWN(start, PMD_SIZE);
	end = ALIGN(end, PMD_SIZE);
	return kernel_ident_mapping_init(&info, phys_to_virt(d->pgd), start, end);
}

/* Returns the 2 MiB entry that maps @addr, or NULL */
static pmd_t *idmap_pmd(struct kexec_efi_data *d, u64 addr)
{
	pgd_t *pgd = pgd_offset_pgd((pgd_t *)phys_to_virt(d->pgd), addr);
	p4d_t *p4d;
	pud_t *pud;

	if (pgd_none(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_leaf(*pud))
		return NULL;
	return pmd_offset(pud, addr);
}

/* Returns the 4 KiB entry that maps @addr, or NULL */
static pte_t *idmap_pte(struct kexec_efi_data *d, u64 addr)
{
	pmd_t *pmd = idmap_pmd(d, addr);

	if (!pmd || pmd_none(*pmd) || pmd_leaf(*pmd))
		return NULL;
	return pte_offset_kernel(pmd, addr);
}

/*
 * Map the region with 4 KiB pages, so that the permissions of individual EFI
 * pages can be changed while the image runs. This happens before the identity
 * map is used, and so the 2 MiB mappings can simply be replaced.
 */
static int idmap_split(struct kexec_efi_data *d, u64 start, u64 end)
{
	for (u64 addr = start; addr < end; addr += PMD_SIZE) {
		pmd_t *pmd = idmap_pmd(d, addr);
		pteval_t flags;
		pte_t *pte;

		if (!pmd || !pmd_leaf(*pmd))
			return -EINVAL;
		pte = pt_alloc_page(d);
		if (!pte)
			return -ENOMEM;
		flags = pmd_flags(*pmd) & ~_PAGE_PSE;
		for (int i = 0; i < PTRS_PER_PTE; i++)
			set_pte(&pte[i], __pte((addr + i * PAGE_SIZE) | flags));
		set_pmd(pmd, __pmd(__pa(pte) | _KERNPG_TABLE_NOENC));
	}
	return 0;
}

/* The EFI_MEMORY_RO and EFI_MEMORY_XP attributes of a 4 KiB mapping */
static u64 idmap_pte_perm(pte_t pte)
{
	return (pte_flags(pte) & _PAGE_RW ? 0 : EFI_MEMORY_RO) |
	       (pte_flags(pte) & _PAGE_NX ? EFI_MEMORY_XP : 0);
}

static pte_t idmap_pte_set_perm(pte_t pte, u64 perm)
{
	pte = (perm & EFI_MEMORY_RO) ? pte_clear_flags(pte, _PAGE_RW)
				     : pte_set_flags(pte, _PAGE_RW);
	return (perm & EFI_MEMORY_XP) ? pte_set_flags(pte, _PAGE_NX)
				      : pte_clear_flags(pte, _PAGE_NX);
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
		pte_t *pte = idmap_pte(d, addr);
		u64 perm;

		if (!pte)
			return -EINVAL;
		perm = idmap_pte_perm(*pte);
		if (addr == start)
			*attr = perm;
		else if (perm != *attr)
			return -EINVAL;
	}
	return 0;
}

/*
 * See struct efi_kexec_params. This is called while the image runs, from the
 * kernel thread that runs it, with preemption disabled, and so only the local
 * TLB needs to be flushed: the image's address space is only in use there.
 */
static int idmap_update(void *idmap, u64 start, u64 end, u64 set, u64 clr)
{
	struct kexec_efi_data *d = idmap;

	if (!idmap_range_ok(d, start, end))
		return -EINVAL;

	for (u64 addr = start; addr < end; addr += EFI_PAGE_SIZE) {
		pte_t *pte = idmap_pte(d, addr);

		if (!pte)
			return -EINVAL;
		/* refuse to make any page writable and executable */
		if (!((idmap_pte_perm(*pte) | set) & ~clr &
		      (EFI_MEMORY_RO | EFI_MEMORY_XP)))
			return -EACCES;
	}

	for (u64 addr = start; addr < end; addr += EFI_PAGE_SIZE) {
		pte_t *pte = idmap_pte(d, addr);
		u64 perm = (idmap_pte_perm(*pte) | set) & ~clr;

		set_pte(pte, idmap_pte_set_perm(*pte, perm));
	}
	flush_tlb_local();
	return 0;
}

static u32 e820_to_efi_type(enum e820_type type)
{
	switch (type) {
	case E820_TYPE_RAM:
		/*
		 * Memory in use by this kernel. Not EfiBootServicesData: x86
		 * keeps that reserved until SetVirtualAddressMap() succeeds.
		 */
		return EFI_LOADER_DATA;
	case E820_TYPE_ACPI:
		return EFI_ACPI_RECLAIM_MEMORY;
	case E820_TYPE_NVS:
		return EFI_ACPI_MEMORY_NVS;
	case E820_TYPE_UNUSABLE:
		return EFI_UNUSABLE_MEMORY;
	default:
		return EFI_RESERVED_TYPE;
	}
}

/*
 * Add [start, end) with the given type, minus the parts covered by the
 * region's static prefix and by the part that the EFI runtime may allocate
 * from, which are described separately.
 */
static int add_clipped(struct kexec_efi_data *d,
		       struct efi_kexec_region_list *list, u64 start, u64 end,
		       u32 type, u64 attr)
{
	u64 rs = d->base, re = d->base + d->size;
	int ret;

	if (start >= re || end <= rs)
		return kexec_efi_add_region(list, start, end - start, type, attr,
					    0);

	ret = kexec_efi_add_region(list, start, max(start, rs) - start, type,
				   attr, 0);
	if (ret)
		return ret;
	return kexec_efi_add_region(list, min(end, re), end - min(end, re),
				    type, attr, 0);
}

/* Find the lowest runtime region that overlaps [start, end), if any */
static bool overlaps_runtime(u64 start, u64 end, u64 *rt_start, u64 *rt_end)
{
	efi_memory_desc_t *md;
	bool found = false;

	for_each_efi_memory_desc(md) {
		u64 s = md->phys_addr;
		u64 e = s + (md->num_pages << EFI_PAGE_SHIFT);

		if (!(md->attribute & EFI_MEMORY_RUNTIME))
			continue;
		if (s < end && start < e && (!found || s < *rt_start)) {
			*rt_start = s;
			*rt_end = e;
			found = true;
		}
	}
	return found;
}

/*
 * Describe all of memory to the EFI runtime. On x86, the EFI memory map only
 * retains the runtime regions after boot, so use the e820 table for the rest:
 * memory that is in use by this kernel becomes EfiLoaderData, so that the
 * incoming kernel treats it as RAM after the image exits boot services.
 */
static int build_regions(struct kexec_efi_data *d,
			 struct efi_kexec_region_list *list)
{
	u64 prefix_end = d->alloc_start;
	efi_memory_desc_t *md;
	int ret;

	/* The firmware's runtime regions, unchanged */
	for_each_efi_memory_desc(md) {
		if (!(md->attribute & EFI_MEMORY_RUNTIME))
			continue;
		ret = kexec_efi_add_region(list, md->phys_addr,
					   md->num_pages << EFI_PAGE_SHIFT,
					   md->type, md->attribute, 0);
		if (ret)
			return ret;
	}

	/* Everything else, from the e820 table, minus the runtime regions */
	for (int i = 0; i < e820_table_kexec->nr_entries; i++) {
		struct e820_entry *e = &e820_table_kexec->entries[i];
		u32 type = e820_to_efi_type(e->type);
		u64 start, end, rs, re;

		if (type == EFI_LOADER_DATA) {
			start = PAGE_ALIGN(e->addr);
			end = PAGE_ALIGN_DOWN(e->addr + e->size);
		} else {
			start = PAGE_ALIGN_DOWN(e->addr);
			end = PAGE_ALIGN(e->addr + e->size);
		}

		while (start < end) {
			u64 chunk_end = end;

			if (overlaps_runtime(start, end, &rs, &re)) {
				if (rs > start) {
					chunk_end = rs;
				} else {
					start = re;
					continue;
				}
			}
			ret = add_clipped(d, list, start, chunk_end, type,
					  EFI_MEMORY_WB);
			if (ret)
				return ret;
			start = chunk_end;
		}
	}

	/* The region: static prefix, runtime services stub, allocatable part */
	return kexec_efi_add_region(list, d->base, d->rt_code_pa - d->base,
				    EFI_LOADER_DATA, EFI_MEMORY_WB, 0) ?:
	       kexec_efi_add_region(list, d->rt_code_pa, PAGE_SIZE,
				    EFI_RUNTIME_SERVICES_CODE,
				    EFI_MEMORY_WB | EFI_MEMORY_RUNTIME, 0) ?:
	       kexec_efi_add_region(list, d->rt_data_pa, PAGE_SIZE,
				    EFI_RUNTIME_SERVICES_DATA,
				    EFI_MEMORY_WB | EFI_MEMORY_RUNTIME, 0) ?:
	       kexec_efi_add_region(list, d->rt_data_pa + PAGE_SIZE,
				    prefix_end - d->rt_data_pa - PAGE_SIZE,
				    EFI_LOADER_DATA, EFI_MEMORY_WB, 0) ?:
	       kexec_efi_add_region(list, prefix_end,
				    d->base + d->size - prefix_end,
				    EFI_CONVENTIONAL_MEMORY, EFI_MEMORY_WB,
				    EFI_KEXEC_REGION_ALLOCATABLE);
}

/*
 * Map memory holding firmware tables that the image may read: ACPI tables and
 * runtime regions, and the SMBIOS tables, which systemd-stub reads.
 */
static int map_firmware_memory(struct kexec_efi_data *d)
{
	efi_memory_desc_t *md;
	int ret;

	for (int i = 0; i < e820_table_kexec->nr_entries; i++) {
		struct e820_entry *e = &e820_table_kexec->entries[i];

		if (e->type != E820_TYPE_ACPI && e->type != E820_TYPE_NVS)
			continue;
		ret = idmap_map(d, e->addr, e->addr + e->size);
		if (ret)
			return ret;
	}

	for_each_efi_memory_desc(md) {
		if (!(md->attribute & EFI_MEMORY_RUNTIME) ||
		    !(md->attribute & EFI_MEMORY_WB))
			continue;
		ret = idmap_map(d, md->phys_addr,
				md->phys_addr + (md->num_pages << EFI_PAGE_SHIFT));
		if (ret)
			return ret;
	}

	/* The entry points, and the structure tables they refer to (<= 4 GiB) */
	if (efi.smbios3 != EFI_INVALID_TABLE_ADDR) {
		ret = idmap_map(d, efi.smbios3, efi.smbios3 + SZ_4K);
		if (ret)
			return ret;
	}
	if (efi.smbios != EFI_INVALID_TABLE_ADDR) {
		ret = idmap_map(d, efi.smbios, efi.smbios + SZ_4K);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * The configuration tables for the image: the firmware's, see
 * kexec_efi_build_cfgtables(), followed by the runtime properties table.
 */
static int build_cfgtables(struct efi_kexec_cfgtable **tables,
			   unsigned long *nr_tables, const void *rt_prop)
{
	const struct efi_kexec_cfgtable extra = {
		.guid	= EFI_RT_PROPERTIES_TABLE_GUID,
		.table	= (u64)rt_prop,
	};

	return kexec_efi_build_cfgtables(&extra, 1, tables, nr_tables);
}

/*
 * A runtime services table whose services all return EFI_UNSUPPORTED, in
 * runtime services memory of its own. The incoming kernel calls
 * SetVirtualAddressMap() through it, which fails, after which it proceeds
 * without EFI runtime services.
 */
static void setup_rt_stub(struct kexec_efi_data *d)
{
	efi_runtime_services_t *rt = phys_to_virt(d->rt_data_pa);
	u64 *fn = (u64 *)((u8 *)rt + sizeof(efi_table_hdr_t));
	int nr_fn = (sizeof(*rt) - sizeof(efi_table_hdr_t)) / sizeof(u64);

	memcpy(phys_to_virt(d->rt_code_pa), efi_kexec_rt_stub_start,
	       efi_kexec_rt_stub_end - efi_kexec_rt_stub_start);

	memset(rt, 0, sizeof(*rt));
	rt->hdr.signature = EFI_RUNTIME_SERVICES_SIGNATURE;
	rt->hdr.revision = (2 << 16) | 70;
	rt->hdr.headersize = sizeof(*rt);
	for (int i = 0; i < nr_fn; i++)
		fn[i] = d->rt_code_pa;
	/* the CRC32 is not checked by Linux */
}

static void kexec_efi_free(struct kexec_efi_data *d)
{
	if (d->pages)
		free_contig_range(page_to_pfn(d->pages), d->nr_pages);
	kfree(d);
}

struct kexec_efi_run {
	struct kexec_efi_data	*d;
	struct efi_kexec_params	*p;
	struct mm_struct	*mm;
};

/*
 * Run the image in a kernel thread, in a temporary address space that
 * identity maps the region in its lower half, with preemption disabled, until
 * it calls ExitBootServices() or fails. Interrupts remain enabled. Like EFI
 * runtime services calls, the image runs with IBT disabled (it has no ENDBR
 * landing pads) and with IBRS (it is not built with retpolines).
 */
static long kexec_efi_thread(void *arg)
{
	struct kexec_efi_run *run = arg;
	struct efi_kexec_jmpbuf jb;
	struct mm_struct *prev_mm;
	unsigned long lass = 0;
	long ret;
	u64 ibt;

	kernel_fpu_begin_mask(KFPU_387 | KFPU_MXCSR);
	firmware_restrict_branch_speculation_start();
	prev_mm = use_temporary_mm(run->mm);
	if (cpu_feature_enabled(X86_FEATURE_LASS)) {
		lass = cr4_read_shadow() & X86_CR4_LASS;
		cr4_clear_bits(lass);
	}
	ibt = ibt_save(true);

	ret = efi_kexec_call(run->p, &jb);

	ibt_restore(ibt);
	efi_kexec_teardown();
	if (lass)
		cr4_set_bits(lass);
	unuse_temporary_mm(prev_mm);
	firmware_restrict_branch_speculation_end();
	kernel_fpu_end();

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

	/* An address space with the kernel half, plus the identity map */
	run->mm = mm_alloc();
	if (!run->mm) {
		kfree(run);
		return -ENOMEM;
	}
	memcpy(run->mm->pgd, phys_to_virt(d->pgd),
	       KERNEL_PGD_BOUNDARY * sizeof(pgd_t));

	run->d = d;
	run->p = p;
	ret = kexec_efi_run_in_thread(kexec_efi_thread, run);

	/* The lower half page tables belong to the region */
	memset(run->mm->pgd, 0, KERNEL_PGD_BOUNDARY * sizeof(pgd_t));
	mmput(run->mm);
	kfree(run);
	return ret;
}

static struct page *alloc_region(unsigned long nr_pages)
{
	struct page *pages;

	/* Prefer memory below 4 GiB, which the EFI stub needs for LA57 */
	pages = alloc_contig_pages(nr_pages, GFP_KERNEL | __GFP_DMA32 |
				   __GFP_NOWARN, numa_mem_id(), NULL);
	if (!pages)
		pages = alloc_contig_pages(nr_pages, GFP_KERNEL | __GFP_NOWARN,
					   numa_mem_id(), NULL);
	return pages;
}

static void *kexec_efi_load(struct kimage *image, char *kernel,
			    unsigned long kernel_len, char *initrd,
			    unsigned long initrd_len, char *cmdline,
			    unsigned long cmdline_len)
{
	struct efi_kexec_region_list regions = {};
	struct efi_kexec_cfgtable *tables = NULL;
	efi_rt_properties_table_t *rt_prop;
	struct efi_kexec_params params;
	struct kexec_efi_data *d;
	unsigned long nr_tables;
	phys_addr_t next;
	long ret;

	if (image->type == KEXEC_TYPE_CRASH)
		return ERR_PTR(-EOPNOTSUPP);

	if (!efi_enabled(EFI_MEMMAP) || efi_is_mixed()) {
		pr_err("No suitable EFI memory map available\n");
		return ERR_PTR(-ENODEV);
	}

	ret = kexec_efi_prepare_params(&params, kernel, kernel_len, initrd,
				       initrd_len, IMAGE_FILE_MACHINE_AMD64);
	if (ret)
		return ERR_PTR(ret);

	d = kzalloc_obj(*d);
	if (!d) {
		ret = -ENOMEM;
		goto out_release;
	}

	d->size = kexec_efi_region_size(&params);
	d->nr_pages = d->size >> PAGE_SHIFT;
	d->pages = alloc_region(d->nr_pages);
	if (!d->pages) {
		pr_err("Failed to allocate %zu MiB of contiguous memory\n",
		       d->size / SZ_1M);
		ret = -ENOMEM;
		goto out_free;
	}
	d->base = page_to_phys(d->pages);
	if (d->base + d->size > BIT_ULL(__VIRTUAL_MASK_SHIFT)) {
		ret = -ENOMEM;
		goto out_free;
	}

	/*
	 * The stack for the image comes first. Images started by the image
	 * (e.g., the kernel started by an EFI zboot decompressor) run on this
	 * stack too, below the frames of the image that started them.
	 */
	d->stack_top = d->base + THREAD_SIZE;

	/* Then the page tables */
	d->pt_next = d->stack_top;
	d->pt_end = d->pt_next + PT_POOL_SIZE(d->size);
	d->pgd = d->pt_next;
	if (!pt_alloc_page(d)) {
		ret = -ENOMEM;
		goto out_free;
	}
	ret = idmap_map(d, d->base, d->base + d->size) ?:
	      idmap_split(d, d->base, d->base + d->size) ?:
	      map_firmware_memory(d);
	if (ret)
		goto out_free;

	/* Then the resume block and trampoline, and other static allocations */
	next = d->pt_end;
	d->resume = kexec_efi_prefix_alloc(&next, sizeof(struct efi_kexec_resume) +
				 (efi_kexec_resume_end - efi_kexec_resume_start));
	d->trampoline_pa = virt_to_phys(d->resume) + sizeof(*d->resume);
	memcpy(phys_to_virt(d->trampoline_pa), efi_kexec_resume_start,
	       efi_kexec_resume_end - efi_kexec_resume_start);

	/*
	 * The trampoline, and the resume block that it shares its pages with,
	 * are the only memory that is executable initially.
	 */
	for (u64 addr = virt_to_phys(d->resume); addr < next; addr += PAGE_SIZE) {
		pte_t *pte = idmap_pte(d, addr);

		set_pte(pte, idmap_pte_set_perm(*pte, EFI_MEMORY_RO));
	}

	d->rt_code_pa = next;
	kexec_efi_prefix_alloc(&next, PAGE_SIZE);
	d->rt_data_pa = next;
	kexec_efi_prefix_alloc(&next, PAGE_SIZE);
	setup_rt_stub(d);

	rt_prop = kexec_efi_prefix_alloc(&next, sizeof(*rt_prop));
	*rt_prop = (efi_rt_properties_table_t){
		.version = EFI_RT_PROPERTIES_TABLE_VERSION,
		.length	 = sizeof(*rt_prop),
		.runtime_services_supported = 0,
	};

	/* Everything up to here is described as EfiLoaderData */
	d->alloc_start = ALIGN(next, SZ_64K);

	ret = build_regions(d, &regions) ?:
	      build_cfgtables(&tables, &nr_tables, (void *)virt_to_phys(rt_prop));
	if (ret)
		goto out_free;

	params.cmdline = cmdline;
	params.cmdline_size = cmdline_len;
	params.regions = regions.regions;
	params.nr_regions = regions.nr;
	params.tables = tables;
	params.nr_tables = nr_tables;
	params.fw_runtime = d->rt_data_pa;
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

	/* The CPU state for the resume trampoline */
	d->resume->cr3 = d->pgd;
	d->resume->cr4 = X86_CR4_PAE | X86_CR4_OSFXSR | X86_CR4_OSXMMEXCPT |
			 (__read_cr4() & X86_CR4_LA57);

	image->start = d->trampoline_pa;
	image->arch.efi = d;

	pr_info("EFI image suspended at ExitBootServices(), system table @ %#llx\n",
		params.systab);
	pr_info("region %pa-%pa, resume with CR3=%#llx CR4=%#llx (%d-level paging)\n",
		&d->base, &(phys_addr_t){ d->base + d->size - 1 }, d->resume->cr3,
		d->resume->cr4, (d->resume->cr4 & X86_CR4_LA57) ? 5 : 4);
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
	/* The identity map relies on NX to keep writable memory non-executable */
	if (!(__supported_pte_mask & _PAGE_NX))
		return -ENOEXEC;

	return kexec_efi_probe_pe(buf, len, IMAGE_FILE_MACHINE_AMD64);
}

const struct kexec_file_ops kexec_efi_ops = {
	.probe		= kexec_efi_probe,
	.load		= kexec_efi_load,
#ifdef CONFIG_KEXEC_BZIMAGE_VERIFY_SIG
	.verify_sig	= kexec_efi_verify_sig,
#endif
};
