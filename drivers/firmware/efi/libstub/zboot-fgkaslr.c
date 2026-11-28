// SPDX-License-Identifier: GPL-2.0
/*
 * FG-KASLR for EFI zboot: permute the 4 KiB chunks of the randomized text
 * region of the decompressed ELF payload, using the metadata in its
 * PT_GNU_FGKASLR segment.
 *
 * With CONFIG_EFI_ZBOOT_ELF, zboot reconstructs the complete stripped ELF
 * image contiguously at [image_base - head_size, image_base + body_size +
 * tail_size) before zeroing .bss and releasing the surrounding ELF prefix and
 * trailer pages. The permutation is applied in place on that ELF image before
 * cache maintenance and read-only/executable page remapping. libfgk validates
 * every relocation target and table entry before writing any byte, so any
 * check failure cleanly falls back to the canonical layout.
 */
#include <linux/efi.h>
#include <linux/libfdt.h>
#include <linux/string.h>
#include <asm/efi.h>
#include <asm/setup.h>

#include "efistub.h"

#define FGK_MEMCPY(d, s, n)	memcpy((d), (s), (n))
#define FGK_MEMMOVE(d, s, n)	memmove((d), (s), (n))
#define FGK_MEMSET(d, v, n)	memset((d), (v), (n))
#include "libfgk.c"

static bool fgk_nokaslr;
static bool fgk_have_seed;
static u8 fgk_seed[32];
static struct fgk_ctx fgk_ctx;

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c |= 0x20;
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

/* fgkaslr_seed=<64 hex digits>, with CONFIG_FGKASLR_SEED_CMDLINE */
static void fgk_parse_seed(const char *cmdline)
{
	char *buf __free(efi_pool) = NULL;
	efi_status_t status;
	size_t len;
	char *str;

	len = strnlen(cmdline, COMMAND_LINE_SIZE - 1) + 1;
	status = efi_bs_call(allocate_pool, EFI_LOADER_DATA, len, (void **)&buf);
	if (status != EFI_SUCCESS)
		return;
	memcpy(buf, cmdline, len - 1);
	buf[len - 1] = '\0';
	str = skip_spaces(buf);

	while (*str) {
		char *param, *val;
		int i;

		str = next_arg(str, &param, &val);
		if (!val && !strcmp(param, "--"))
			break;
		if (strcmp(param, "fgkaslr_seed") || !val)
			continue;
		for (i = 0; i < 64; i++)
			if (hexval(val[i]) < 0)
				break;
		if (i != 64 || val[64]) {
			/* malformed: keep the seed from EFI_RNG_PROTOCOL */
			efi_warn("FG-KASLR: fgkaslr_seed= needs 64 hex digits, ignored\n");
			continue;
		}
		for (i = 0; i < 32; i++)
			fgk_seed[i] = hexval(val[2 * i]) << 4 | hexval(val[2 * i + 1]);
		fgk_have_seed = true;
	}
	memzero_explicit(buf, len);
}

/*
 * Called after efi_handle_cmdline() has parsed "nokaslr", and before
 * efi_zboot_entry() disables KASLR for lack of EFI_RNG_PROTOCOL.
 */
void efi_fgkaslr_parse_cmdline(const char *cmdline)
{
	fgk_nokaslr = efi_nokaslr;
	if (!IS_ENABLED(CONFIG_FGKASLR_SEED_CMDLINE))
		return;
	if (cmdline && !IS_ENABLED(CONFIG_CMDLINE_FORCE))
		fgk_parse_seed(cmdline);
	if (IS_ENABLED(CONFIG_CMDLINE_EXTEND) ||
	    IS_ENABLED(CONFIG_CMDLINE_FORCE) || !cmdline || !cmdline[0])
		fgk_parse_seed(CONFIG_CMDLINE);
}

static bool fgk_seed_is_zero(const u8 seed[32])
{
	u8 acc = 0;
	int i;

	for (i = 0; i < 32; i++)
		acc |= seed[i];
	return !acc;
}

static bool fgk_get_seed(u8 seed[32], const char **src)
{
	efi_status_t status;

	if (fgk_nokaslr) {
		memzero_explicit(fgk_seed, sizeof(fgk_seed));
		efi_info("FG-KASLR disabled on the kernel command line\n");
		return false;
	}
	if (fgk_have_seed) {
		memcpy(seed, fgk_seed, 32);
		memzero_explicit(fgk_seed, sizeof(fgk_seed));
		*src = "fgkaslr_seed=";
	} else {
		status = efi_get_random_bytes(32, seed);
		if (status != EFI_SUCCESS) {
			efi_warn("FG-KASLR: no seed (EFI_RNG_PROTOCOL: 0x%lx), booting the canonical layout\n",
				 status);
			return false;
		}
		*src = "EFI_RNG_PROTOCOL";
	}
	if (fgk_seed_is_zero(seed)) {
		memzero_explicit(seed, 32);
		efi_info("FG-KASLR: all-zero seed, keeping the canonical layout\n");
		return false;
	}
	return true;
}

static u64 fgk_ticks(void)
{
#if defined(CONFIG_ARM64)
	u64 t;

	asm volatile("isb; mrs %0, cntvct_el0" : "=r"(t) :: "memory");
	return t;
#elif defined(CONFIG_RISCV)
	unsigned long t;

	asm volatile("rdtime %0" : "=r"(t) :: "memory");
	return t;
#else
	return 0;
#endif
}

#ifdef CONFIG_RISCV
/* The time CSR ticks at the /cpus timebase-frequency given by the DT. */
static u64 fgk_timebase_hz(void)
{
	unsigned long fdt_size;
	const fdt32_t *prop;
	void *fdt;
	int node;

	fdt = get_fdt(&fdt_size);
	if (!fdt)
		return 0;
	node = fdt_path_offset(fdt, "/cpus");
	if (node < 0)
		return 0;
	prop = fdt_getprop(fdt, node, "timebase-frequency", NULL);
	return prop ? fdt32_to_cpu(*prop) : 0;
}
#endif

static u64 fgk_us(u64 ticks)
{
#if defined(CONFIG_ARM64)
	u64 f;

	asm("mrs %0, cntfrq_el0" : "=r"(f));
	return f ? ticks * 1000000 / f : 0;
#elif defined(CONFIG_RISCV)
	u64 f = fgk_timebase_hz();

	return f ? ticks * 1000000 / f : 0;
#else
	return 0;
#endif
}

static void fgk_wipe(unsigned long scratch, unsigned long need, u8 seed[32])
{
	if (scratch)
		memzero_explicit((void *)scratch, need);
	if (fgk_ctx.hdr)
		memzero_explicit(fgk_ctx.hdr, sizeof(*fgk_ctx.hdr));
	memzero_explicit(&fgk_ctx, sizeof(fgk_ctx));
	memzero_explicit(seed, 32);
}

static void fgk_report_diag(const struct fgk_diag *d)
{
	if (d->table != FGK_NO_TABLE)
		efi_warn("FG-KASLR: sectref %u table %u entry %llu offset 0x%llx expected 0x%llx found 0x%llx\n",
			 d->sectref, d->table, d->index, d->offset, d->expected, d->found);
	else if (d->sectref != FGK_NO_SECTREF)
		efi_warn("FG-KASLR: sectref %u entry %llu offset 0x%llx expected 0x%llx found 0x%llx\n",
			 d->sectref, d->index, d->offset, d->expected, d->found);
	else if (d->index != FGK_NO_INDEX || d->expected || d->found)
		efi_warn("FG-KASLR: entry %llu expected 0x%llx found 0x%llx\n",
			 d->index, d->expected, d->found);
}

efi_status_t efi_zboot_fgkaslr_apply(void *elf, unsigned long elf_size)
{
	struct fgk_ctx *c = &fgk_ctx;
	unsigned long need, scratch = 0;
	const char *src;
	u64 t1, t2, t3;
	u8 seed[32];
	int err;

	if (!fgk_get_seed(seed, &src))
		return EFI_SUCCESS;

	t1 = fgk_ticks();
	need = fgk_elf_scratch_size(elf, elf_size, FGK_AF_RUNTIME);
	if (!need) {
		efi_warn("FG-KASLR: invalid metadata, booting the canonical layout\n");
		memzero_explicit(seed, sizeof(seed));
		return EFI_SUCCESS;
	}
	if (efi_allocate_pages(need, &scratch, ULONG_MAX) != EFI_SUCCESS) {
		efi_warn("FG-KASLR: no scratch memory, booting the canonical layout\n");
		memzero_explicit(seed, sizeof(seed));
		return EFI_SUCCESS;
	}

	/* Checks only: on failure, the image is still canonical. */
	memset(c, 0, sizeof(*c));
	err = fgk_elf_open(c, elf, elf_size, (void *)scratch, need,
			   FGK_AF_RUNTIME);
	if (!err && (c->hdr->flags & FGK_F_APPLIED))
		err = FAIL(c, FGK_ERR_APPLIED, "a permutation is already applied");
	if (!err)
		err = fgk_ctx_set_seed(c, seed);
	if (!err)
		err = fgk_ctx_verify(c);
	if (err) {
		efi_warn("FG-KASLR: %s (status %d), booting the canonical layout\n",
			 c->diag.what ?: "check failed", err);
		if (c->diag.status)
			fgk_report_diag(&c->diag);
		fgk_wipe(scratch, need, seed);
		efi_free(need, scratch);
		return EFI_SUCCESS;
	}
	memset(&c->stats, 0, sizeof(c->stats));

	/* Modifies the image. */
	t2 = fgk_ticks();
	err = fgk_ctx_move(c);
	if (!err)
		err = fgk_ctx_relocate(c);
	if (!err)
		err = fgk_ctx_resort(c);
	if (!err)
		err = fgk_ctx_finish(c, seed);
	t3 = fgk_ticks();
	if (err) {
		/* cannot happen after a successful fgk_ctx_verify() */
		efi_err("FG-KASLR: failed after the checks passed: %s (status %d)\n",
			c->diag.what ?: "?", err);
		fgk_wipe(scratch, need, seed);
		efi_free(need, scratch);
		return EFI_LOAD_ERROR;
	}

	efi_info("FG-KASLR: %u chunks permuted, seed from %s\n", c->nchunks, src);
	efi_info("FG-KASLR: %llu relocations, %llu table entries; metadata %llu bytes, verify %llu us, apply %llu us\n",
		 c->stats.rela_applied, c->stats.table_entries, c->meta_size,
		 fgk_us(t2 - t1), fgk_us(t3 - t2));
	fgk_wipe(scratch, need, seed);
	efi_free(need, scratch);
	return EFI_SUCCESS;
}
