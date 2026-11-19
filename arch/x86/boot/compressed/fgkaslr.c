// SPDX-License-Identifier: GPL-2.0
/*
 * FG-KASLR: permute the kernel text in the decompressed ELF file image,
 * between __decompress() and parse_elf().
 *
 * The metadata is the PT_GNU_FGKASLR segment of vmlinux.bin. The boot path
 * provides the seed and the scratch memory:
 *  - legacy: choose_random_location() draws the seed from RDSEED, RDRAND and
 *    kaslr_get_random_long(), and the scratch follows the decompressed
 *    image (extract_kernel() and INIT_SIZE in header.S make room for it);
 *  - EFI stub: EFI_RNG_PROTOCOL, and pages from boot services.
 * With CONFIG_FGKASLR_SEED_CMDLINE, fgkaslr_seed=<64 hex digits>
 * overrides the seed. The all-zero seed keeps the canonical layout.
 *
 * Fail closed: libfgk checks the metadata and every field it describes
 * before anything is modified. If that fails, the canonical layout boots.
 */
#include <linux/stringify.h>

#include "misc.h"
#include "error.h"
#include "../string.h"

#include <asm/archrandom.h>
#include <asm/cpuid/api.h>

#include <fgkaslr/libfgk.h>
#include "fgkaslr-scratch.h"

u8 fgkaslr_seed[FGKASLR_SEED_SIZE];
int fgkaslr_seed_src;
void *fgkaslr_scratch;

/*
 * Scratch size for this vmlinux.bin, from fgkaslr-apply --scratch-size.
 * header.S adds z_fgkaslr_scratch_size to INIT_SIZE.
 */
const unsigned long fgkaslr_scratch_size = ALIGN(FGKASLR_SCRATCH_SIZE, PAGE_SIZE);
asm(".globl z_fgkaslr_scratch_size\n\t"
	".set z_fgkaslr_scratch_size, (" __stringify(FGKASLR_SCRATCH_SIZE) " + 4095) & ~4095");

static const char seed_src_name[][24] = {
	[FGKASLR_SEED_NONE]	= "nowhere",
	[FGKASLR_SEED_MIX]	= "kaslr_get_random_long()",
	[FGKASLR_SEED_RDRAND]	= "RDRAND",
	[FGKASLR_SEED_RDSEED]	= "RDSEED",
	[FGKASLR_SEED_EFI]	= "EFI_RNG_PROTOCOL",
	[FGKASLR_SEED_CMDLINE]	= "fgkaslr_seed=",
};

enum {
	T_DECOMPRESS,
	T_OPEN,
	T_PERM,
	T_VERIFY,
	T_MOVE,
	T_RELOCATE,
	T_RESORT,
	T_FINISH,
	T_WIPE,
	T_N,
};

static const char phase_name[T_N][12] = {
	"decompress", "open", "perm", "verify", "move", "relocate", "resort",
	"finish", "wipe",
};

enum { ST_OFF, ST_APPLIED, ST_ZERO, ST_FALLBACK, ST_FATAL };

static struct {
	int state;
	int status;
	int seed_src;
	bool bad_override;
	const char *what;
	struct fgk_diag diag;
	u32 nchunks;
	u64 last;
	u64 cycles[T_N];
} rep;

static struct fgk_ctx ctx;

/* Report lines, for the legacy console and for the EFI stub. */
static char line[192];
static unsigned int pos;

static void put(const char *s)
{
	while (*s && pos < sizeof(line) - 2)
		line[pos++] = *s++;
	line[pos] = 0;
}

static void putu(u64 v)
{
	char b[24];
	int i = sizeof(b) - 1;

	b[i] = 0;
	do {
		b[--i] = '0' + v % 10;
		v /= 10;
	} while (v);
	put(b + i);
}

static void putx(u64 v)
{
	char b[24];
	int i = sizeof(b) - 1;

	b[i] = 0;
	do {
		b[--i] = "0123456789abcdef"[v & 15];
		v >>= 4;
	} while (v);
	put("0x");
	put(b + i);
}

static void flush(void (*out)(const char *))
{
	line[pos++] = '\n';
	line[pos] = 0;
	out(line);
	pos = 0;
	line[0] = 0;
}

u64 fgkaslr_tsc(void)
{
	u32 lo, hi;

	asm volatile("lfence; rdtsc" : "=a" (lo), "=d" (hi));
	return (u64)hi << 32 | lo;
}

static void lap(int phase)
{
	u64 t = fgkaslr_tsc();

	rep.cycles[phase] = t - rep.last;
	rep.last = t;
}

static bool have_rdseed(void)
{
	u32 max, ebx, ignored;

	cpuid_count(0, 0, &max, &ignored, &ignored, &ignored);
	if (max < 7)
		return false;
	cpuid_count(7, 0, &ignored, &ebx, &ignored, &ignored);
	return ebx & BIT(X86_FEATURE_RDSEED & 31);
}

/* The legacy path's seed, and the EFI stub's if EFI_RNG_PROTOCOL fails. */
void fgkaslr_seed_from_cpu(void)
{
	bool rdseed = have_rdseed(), rdrand = has_cpuflag(X86_FEATURE_RDRAND);
	int src = FGKASLR_SEED_RDSEED;
	unsigned long v, r;
	int i;

	for (i = 0; i < FGKASLR_SEED_SIZE; i += sizeof(v)) {
		/* hash of boot_params, RDRAND, RDTSC or the i8254, mixed */
		v = kaslr_get_random_long(NULL);
		if (rdseed && rdseed_long(&r)) {
			v ^= r;
		} else if (rdrand && rdrand_long(&r)) {
			v ^= r;
			src = min(src, FGKASLR_SEED_RDRAND);
		} else {
			src = FGKASLR_SEED_MIX;
		}
		memcpy(fgkaslr_seed + i, &v, sizeof(v));
	}
	fgkaslr_seed_src = src;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c |= 0x20;
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

/* 1: the seed comes from fgkaslr_seed=, 0: no override, -1: malformed */
static int cmdline_seed(void)
{
	char arg[2 * FGKASLR_SEED_SIZE + 2];
	u8 seed[FGKASLR_SEED_SIZE];
	int i, len;

	len = cmdline_find_option("fgkaslr_seed", arg, sizeof(arg));
	if (len < 0)
		return 0;
	if (len != 2 * FGKASLR_SEED_SIZE)
		return -1;
	for (i = 0; i < FGKASLR_SEED_SIZE; i++) {
		int hi = hexval(arg[2 * i]), lo = hexval(arg[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		seed[i] = hi << 4 | lo;
	}
	memcpy(fgkaslr_seed, seed, sizeof(seed));
	memset(seed, 0, sizeof(seed));
	fgkaslr_seed_src = FGKASLR_SEED_CMDLINE;
	return 1;
}

static bool seed_is_zero(void)
{
	u8 acc = 0;
	int i;

	for (i = 0; i < FGKASLR_SEED_SIZE; i++)
		acc |= fgkaslr_seed[i];
	return !acc;
}

/*
 * Only the kernel image and its seed slot may keep the layout: clear the
 * seed, the permutation in the scratch memory and the context, as the
 * memory is reused without being cleared once the kernel runs.
 */
static void wipe(void)
{
	unsigned long used = ctx.scratch_peak;

	if (fgkaslr_scratch)
		memset(fgkaslr_scratch, 0,
		       used && used < fgkaslr_scratch_size ? used : fgkaslr_scratch_size);
	memset(&ctx, 0, sizeof(ctx));
	memset(fgkaslr_seed, 0, sizeof(fgkaslr_seed));
}

static void fail(int state, int status, const char *what)
{
	rep.state = state;
	rep.status = status;
	rep.what = what;
	if (status)
		rep.diag = ctx.diag;
}

/*
 * Called between __decompress() and parse_elf(), with t_start the TSC
 * before __decompress(). Returns 0 to continue with parse_elf(), in the
 * permuted or (after a failed check) the canonical layout, or -1 after
 * error() if the image was left half-permuted.
 */
int fgkaslr_apply(void *elf, unsigned long size, u64 t_start,
		  void (*error)(char *x))
{
	int err;

	if (!(boot_params_ptr->hdr.loadflags & KASLR_FLAG))
		return 0;	/* nokaslr: no permutation either */

	rep.last = t_start;
	lap(T_DECOMPRESS);

	if (IS_ENABLED(CONFIG_FGKASLR_SEED_CMDLINE) && cmdline_seed() < 0)
		rep.bad_override = true;	/* keep the drawn seed */
	rep.seed_src = fgkaslr_seed_src;
	if (!fgkaslr_seed_src) {
		fail(ST_FALLBACK, 0, "no seed");
		goto out;
	}
	if (seed_is_zero()) {
		rep.state = ST_ZERO;
		goto out;
	}
	if (!fgkaslr_scratch) {
		fail(ST_FALLBACK, 0, "no scratch memory");
		goto out;
	}

	/* Checks only: on failure, the image is still canonical. */
	memset(&ctx, 0, sizeof(ctx));
	err = fgk_elf_open(&ctx, elf, size, fgkaslr_scratch, fgkaslr_scratch_size,
			   FGK_AF_RUNTIME);
	lap(T_OPEN);
	if (!err && (ctx.hdr->flags & FGK_F_APPLIED)) {
		fail(ST_FALLBACK, 0, "a permutation is already applied");
		goto out;
	}
	if (!err)
		err = fgk_ctx_set_seed(&ctx, fgkaslr_seed);
	lap(T_PERM);
	if (!err)
		err = fgk_ctx_verify(&ctx);
	lap(T_VERIFY);
	if (err) {
		fail(ST_FALLBACK, err, ctx.diag.what ? ctx.diag.what : "check failed");
		goto out;
	}
	rep.nchunks = ctx.nchunks;
	memset(&ctx.stats, 0, sizeof(ctx.stats));

	/* Modifies the image. */
	err = fgk_ctx_move(&ctx);
	lap(T_MOVE);
	if (!err)
		err = fgk_ctx_relocate(&ctx);
	lap(T_RELOCATE);
	if (!err)
		err = fgk_ctx_resort(&ctx);
	lap(T_RESORT);
	if (!err)
		err = fgk_ctx_finish(&ctx, fgkaslr_seed);
	lap(T_FINISH);
	if (err) {
		fail(ST_FATAL, err, ctx.diag.what ? ctx.diag.what : "?");
		wipe();
		put("FG-KASLR: failed after the checks passed: ");
		put(rep.what);
		error(line);
		return -1;
	}
	rep.state = ST_APPLIED;
out:
	wipe();
	lap(T_WIPE);
	return 0;
}

/* Where a check failed, as far as libfgk recorded it. */
static void report_diag(void (*warn)(const char *))
{
	const struct fgk_diag *d = &rep.diag;

	put("FG-KASLR: failed at");
	if (d->sectref != FGK_NO_SECTREF) {
		put(" sectref ");
		putu(d->sectref);
	}
	if (d->table != FGK_NO_TABLE) {
		put(" table ");
		putu(d->table);
	}
	if (d->index != FGK_NO_INDEX) {
		put(" index ");
		putu(d->index);
	}
	if (d->offset || d->expected || d->found) {
		put(" offset ");
		putx(d->offset);
		put(" expected ");
		putx(d->expected);
		put(" found ");
		putx(d->found);
	}
	if (pos > sizeof("FG-KASLR: failed at") - 1)
		flush(warn);
	pos = 0;
}

void fgkaslr_report(void (*info)(const char *), void (*warn)(const char *))
{
	u64 total = 0;
	int i;

	pos = 0;
	if (rep.bad_override) {
		put("FG-KASLR: fgkaslr_seed= needs 64 hex digits, ignored");
		flush(warn);
	}
	switch (rep.state) {
	case ST_ZERO:
		put("FG-KASLR: all-zero seed, keeping the canonical layout");
		flush(info);
		break;
	case ST_FALLBACK:
	case ST_FATAL:		/* error() reported what failed */
		if (rep.state == ST_FALLBACK) {
			put("FG-KASLR: ");
			put(rep.what);
			if (rep.status) {
				put(" (status ");
				putu(rep.status);
				put(")");
			}
			put(", booting the canonical layout");
			flush(warn);
		}
		if (rep.diag.status)
			report_diag(warn);
		break;
	case ST_APPLIED:
		put("FG-KASLR: ");
		putu(rep.nchunks);
		put(" chunks permuted, seed from ");
		put(seed_src_name[rep.seed_src]);
		flush(info);
		put("FG-KASLR: TSC cycles:");
		for (i = 0; i < T_N; i++) {
			put(" ");
			put(phase_name[i]);
			put(" ");
			putu(rep.cycles[i]);
			if (i != T_DECOMPRESS)
				total += rep.cycles[i];
		}
		put(" total ");
		putu(total);
		flush(info);
		break;
	}
}
