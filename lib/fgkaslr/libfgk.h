/* SPDX-License-Identifier: GPL-2.0 */
/*
 * libfgk -- FG-KASLR permutation, relocation and table re-sort library.
 *
 * Freestanding C99: no libc, no allocation.  The caller supplies scratch
 * memory.  The only external dependencies are memcpy/memmove/memset, which
 * GCC and Clang require of every freestanding environment (they can be
 * overridden with FGK_MEMCPY/FGK_MEMMOVE/FGK_MEMSET).
 *
 * Usage, ELF file image (x86 decompressor, EFI zboot, fgkaslr-apply):
 *
 *	need = fgk_elf_scratch_size(img, size, flags);
 *	err = fgk_apply_elf(img, size, seed, flags, scratch, need, &diag, &stats);
 *
 * With FGK_AF_RUNTIME, or without section headers, the metadata comes from
 * the PT_GNU_FGKASLR segment and sections are found through the PT_LOAD
 * segments; otherwise sections are found by name (which also reaches the
 * file-only entries of .gnu.fgkaslr.rela).
 *
 * Usage, metadata blob plus address mapping (laid-out memory images):
 * fgk_blob_scratch_size() and fgk_apply_blob() take the contents
 * of PT_GNU_FGKASLR (that is, of .gnu.fgkaslr) and a table of canonical
 * address ranges with the pointers where their bytes are.
 *
 * Runtime entries come from the packed stream of .gnu.fgkaslr (final files)
 * or from .gnu.fgkaslr.rela (unpacked form); file-only
 * entries always come from .gnu.fgkaslr.rela. fgk_ctx_verify() keeps its
 * analysis of the sorted tables for fgk_ctx_resort(), and
 * fgk_ctx_relocate() may run before or after fgk_ctx_move().
 *
 * fgk_apply_elf() and fgk_apply_blob() run a verify-only pass first (fail
 * closed: nothing is modified if it fails), unless FGK_AF_NO_PRECHECK.
 * They keep their context in the scratch area, and fgk_elf_open() keeps the
 * address ranges there, so that none of them needs much stack; the scratch
 * sizes include both.  fgk_*_scratch_size() parse the metadata with a
 * struct fgk_ctx (about 1 KiB) on the stack.
 * Step by step (for timing and tools): fgk_elf_open() or fgk_blob_open(),
 * fgk_ctx_set_seed() or fgk_ctx_set_perm(), fgk_ctx_verify(),
 * fgk_ctx_move(), fgk_ctx_relocate(), fgk_ctx_resort(), fgk_ctx_finish().
 *
 * Limitations: little-endian ELF64 only.
 */
#ifndef _LIB_FGKASLR_LIBFGK_H
#define _LIB_FGKASLR_LIBFGK_H

#include <linux/fgkaslr_elf.h>

#ifdef __KERNEL__
typedef s32 fgk_s32;
#else
typedef int32_t fgk_s32;
#endif

/* Status codes (0 = success). */
enum fgk_status {
	FGK_OK = 0,
	FGK_ERR_ELF,		/* malformed or unsupported ELF image */
	FGK_ERR_NOMETA,		/* no .gnu.fgkaslr section */
	FGK_ERR_META,		/* malformed .gnu.fgkaslr contents */
	FGK_ERR_SECT,		/* referenced section does not match its sectref */
	FGK_ERR_RELA,		/* malformed or misordered relocation entry */
	FGK_ERR_KIND,		/* unsupported relocation kind */
	FGK_ERR_VERIFY,		/* decode-before-patch mismatch (stale metadata) */
	FGK_ERR_RANGE,		/* new value does not fit the field */
	FGK_ERR_TABLE,		/* sorted-table descriptor or contents invalid */
	FGK_ERR_SCRATCH,	/* scratch memory too small */
	FGK_ERR_APPLIED,	/* input already has a permutation applied */
	FGK_ERR_PERM,		/* invalid explicit permutation */
	FGK_NSTATUS
};

/* Apply flags. */
#define FGK_AF_RUNTIME		0x01	/* only places in allocated sections */
#define FGK_AF_VERIFY		0x02	/* decode-before-patch validation */
#define FGK_AF_CHECK_ONLY	0x04	/* validate everything, modify nothing */
#define FGK_AF_COPY		0x08	/* move chunks via a copy (rand_size scratch) */
#define FGK_AF_KEEP_GOING	0x10	/* CHECK_ONLY: report all failures */
#define FGK_AF_NO_PRECHECK	0x20	/* fgk_apply_*(): skip the verify-only pass */

#define FGK_NO_INDEX		(~(fgk_u64)0)
#define FGK_NO_SECTREF		0xffffffffu
#define FGK_NO_TABLE		0xffffffffu

/* Details of the first (or, via fgk_ctx.report, every) failure. */
struct fgk_diag {
	int status;
	const char *what;	/* static description of the failed check */
	fgk_u32 sectref;	/* FGK_NO_SECTREF if not applicable */
	fgk_u32 table;		/* sorted-table index, FGK_NO_TABLE if n/a */
	fgk_u64 index;		/* relocation or table entry index */
	fgk_u64 offset;		/* offset within the section */
	fgk_u64 expected;
	fgk_u64 found;
};

struct fgk_stats {
	fgk_u64 rela_total;		/* entries seen */
	fgk_u64 rela_applied;		/* entries patched (or verified) */
	fgk_u64 rela_changed;		/* entries whose field value changed */
	fgk_u64 rela_absent;		/* skipped: section absent or NOBITS */
	fgk_u64 rela_fileonly;		/* skipped: non-alloc place, runtime mode */
	fgk_u64 granules_copied;	/* granules moved (not counting fixed points) */
	fgk_u64 tables_done;
	fgk_u64 tables_absent;
	fgk_u64 table_entries;
	fgk_u64 table_entries_moved;
	fgk_u64 byaddr_fixups;
	fgk_u64 failures;		/* CHECK_ONLY|KEEP_GOING: failures seen */
};

/* A resolved section reference. */
struct fgk_sect {
	fgk_u8 *data;		/* file contents, NULL if absent or NOBITS */
	fgk_u64 addr;		/* canonical sh_addr */
	fgk_u64 size;
	fgk_u32 flags;		/* FGK_SR_* */
	fgk_u32 shndx;		/* ELF section index, 0 if absent */
};

#define FGK_MAX_RELASECS	4
#define FGK_MAX_RANGES		64

/* Canonical address range [va, va + size), whose bytes are at ptr. */
struct fgk_range {
	fgk_u64 va;
	fgk_u64 size;
	fgk_u8 *ptr;
};

struct fgk_relasec {
	const struct fgk_rela *ent;
	fgk_u64 n;
	fgk_u64 nalloc;		/* leading entries with allocated places */
};

struct fgk_tabstate;		/* libfgk internal: sorted-table analysis */
struct fgk_trange;

struct fgk_ctx {
	/* .gnu.fgkaslr */
	struct fgk_hdr *hdr;
	fgk_u8 *meta;
	fgk_u64 meta_size;
	const struct fgk_chunk *chunks;
	const struct fgk_sectref *sectrefs;
	const fgk_u8 *sorted;
	fgk_u64 sorted_size;
	const char *strtab;
	fgk_u64 strtab_size;
	fgk_u32 nchunks, nsectrefs, nsorted, ngranules;
	fgk_u64 rand_start, rand_size;

	/* packed runtime entries (part of .gnu.fgkaslr) */
	const fgk_u8 *packed;
	fgk_u64 packed_size, npacked;

	/* .gnu.fgkaslr.rela instances */
	struct fgk_relasec rela[FGK_MAX_RELASECS];
	unsigned int nrela;

	/* resolved sections, [nsectrefs] */
	struct fgk_sect *sects;
	fgk_u8 *region;		/* file data of the randomized region, or NULL */

	/* permutation state */
	fgk_u32 *perm;		/* perm[k] = canonical chunk in slot k */
	fgk_u32 *new_first;	/* new first granule of each canonical chunk */
	fgk_u32 *gchunk;	/* canonical granule -> chunk */
	fgk_s32 *gdelta;	/* canonical granule -> displacement in granules */
	fgk_s64 dmin, dmax;	/* smallest/largest displacement, including 0 */
	int have_perm;
	int relocated;		/* FG relocations have been applied */
	int moved;		/* the chunks have been moved */

	/* sorted tables, from fgk_ctx_verify() (or fgk_ctx_resort()) */
	struct fgk_tabstate *tabs;
	struct fgk_trange *tr;	/* table ranges, while relocations are scanned */
	unsigned int ntr;
	int tables_ready;

	/* scratch */
	fgk_u8 *scratch;
	fgk_u64 scratch_size, scratch_used, scratch_peak;

	/* ELF image (ELF front end only) */
	fgk_u8 *elf;
	fgk_u64 elf_size;

	/*
	 * address mapping (blob front end), NULL when sections came by name;
	 * fgk_elf_open() keeps the ranges in the scratch area
	 */
	const struct fgk_range *ranges;
	unsigned int nranges;

	unsigned int flags;
	struct fgk_diag diag;
	struct fgk_stats stats;

	/* Optional, set by the caller before fgk_elf_open()/fgk_ctx_init(). */
	void (*report)(void *arg, const struct fgk_diag *d);
	void *report_arg;
};

/* ChaCha20 (RFC 8439). */
struct fgk_chacha {
	fgk_u32 st[16];
	fgk_u32 ks[16];
	unsigned int pos;
};

void fgk_chacha20_block(const fgk_u32 in[16], fgk_u32 out[16]);
void fgk_chacha20_init(struct fgk_chacha *r, const fgk_u8 key[32],
		       const fgk_u8 nonce[12], fgk_u32 counter);
fgk_u32 fgk_chacha20_next(struct fgk_chacha *r);

/* §8.1: perm[k] = canonical index of the chunk placed in slot k. */
void fgk_permute(const fgk_u8 seed[32], fgk_u32 n, fgk_u32 *perm);

/*
 * new_first[c] = new first granule of chunk c under perm.  Returns
 * FGK_ERR_PERM if perm is not a permutation of 0..n-1.
 */
int fgk_layout(const struct fgk_chunk *chunks, fgk_u32 n, const fgk_u32 *perm,
	       fgk_u32 *new_first);

/*
 * Chunk moves (§8.3).  'region' is the randomized region (canonical
 * contents on entry).  The in-place variant needs one granule of bounce
 * buffer and a bitmap of ceil(ngranules / 8) bytes.
 * Both return the number of granules copied.
 */
fgk_u64 fgk_move_copy(fgk_u8 *dst, const fgk_u8 *src,
		      const struct fgk_chunk *chunks, fgk_u32 n,
		      const fgk_u32 *new_first);
fgk_u64 fgk_move_inplace(fgk_u8 *region, const struct fgk_chunk *chunks,
			 fgk_u32 n, const fgk_u32 *perm,
			 const fgk_u32 *new_first, fgk_u8 *bounce,
			 fgk_u8 *bitmap);

/* Context API. */
int fgk_ctx_init_meta(struct fgk_ctx *c, void *meta, fgk_u64 size);
int fgk_ctx_add_rela(struct fgk_ctx *c, const void *data, fgk_u64 size);
int fgk_ctx_set_scratch(struct fgk_ctx *c, void *scratch, fgk_u64 size);
int fgk_ctx_check_rela(struct fgk_ctx *c);
int fgk_ctx_set_seed(struct fgk_ctx *c, const fgk_u8 seed[32]);
int fgk_ctx_set_perm(struct fgk_ctx *c, const fgk_u32 *perm);
int fgk_ctx_move(struct fgk_ctx *c);
int fgk_ctx_relocate(struct fgk_ctx *c);
int fgk_ctx_resort(struct fgk_ctx *c);
int fgk_ctx_verify(struct fgk_ctx *c);	/* CHECK_ONLY relocations + tables */

/* Address lookups. */
fgk_u32 fgk_chunk_of(const struct fgk_ctx *c, fgk_u64 va);
fgk_s64 fgk_delta(const struct fgk_ctx *c, fgk_u32 chunk);
const char *fgk_sectref_name(const struct fgk_ctx *c, fgk_u32 sr);

/*
 * Packed runtime entries, for tools: calls cb (if not NULL) for each entry
 * in stream order, and fills st (if not NULL). Checks the syntax of the
 * stream only. target is explicit in FGK_PB_TARGETS blocks, otherwise it
 * comes from the field if the section is present (a 4 KiB window base for
 * ADRP and FGK_RISCV_PCREL_HI20), see fgk_reloc_target().
 */
struct fgk_pentry {
	fgk_u32 sectref, kind;
	fgk_u32 tchunk;		/* FGK_CHUNK_NONE for none */
	fgk_u64 offset;
	fgk_u64 target;
	int targets;		/* in a FGK_PB_TARGETS block */
	int has_target;		/* 1: explicit, 2: from the canonical field */
	fgk_u64 index;		/* position in the stream */
};

struct fgk_pstats {
	fgk_u64 blocks, groups, entries, targets;
	fgk_u64 block_bytes, group_bytes, entry_bytes, target_bytes;
};

int fgk_packed_walk(struct fgk_ctx *c,
		    int (*cb)(void *arg, const struct fgk_pentry *e), void *arg,
		    struct fgk_pstats *st);

/* Sorted-table descriptor iteration (validated by fgk_ctx_init_meta). */
struct fgk_table {
	const struct fgk_sorted *d;
	const struct fgk_field *f;
	const struct fgk_companion *cp;
};
int fgk_table_get(const struct fgk_ctx *c, fgk_u32 idx, struct fgk_table *t);

/* Relocation kind and table field helpers. */
unsigned int fgk_reloc_width(unsigned int kind);	/* 0 if unsupported */
int fgk_reloc_is_pcrel(unsigned int kind);
unsigned int fgk_fk_width(unsigned int fk);
/* Target a canonical field at P encodes (window base for ADRP/HI20); -1 if it doesn't. */
int fgk_reloc_target(unsigned int kind, fgk_u64 field, fgk_u64 P, fgk_u64 *T);
fgk_u64 fgk_fk_decode(unsigned int fk, const fgk_u8 *p, fgk_u64 pa, fgk_u64 base);

/* Seed slot and header state; also fgk_elf_finish(). */
int fgk_ctx_finish(struct fgk_ctx *c, const fgk_u8 seed[32]);

/* Blob front end: PT_GNU_FGKASLR contents and an address mapping. */
fgk_u64 fgk_blob_scratch_size(void *blob, fgk_u64 size, unsigned int flags);
int fgk_blob_open(struct fgk_ctx *c, void *blob, fgk_u64 size,
		  const struct fgk_range *ranges, unsigned int nranges,
		  void *scratch, fgk_u64 scratch_size, unsigned int flags);
int fgk_apply_blob(void *blob, fgk_u64 size, const struct fgk_range *ranges,
		   unsigned int nranges, const fgk_u8 seed[32], unsigned int flags,
		   void *scratch, fgk_u64 scratch_size, struct fgk_diag *diag,
		   struct fgk_stats *stats);

/*
 * Find PT_GNU_FGKASLR in an ELF file image, and the file ranges of its
 * PT_LOAD segments (up to max; with ranges NULL, only count them).
 * Consecutive PT_LOADs with the same p_vaddr - p_offset are merged into one
 * range. Returns FGK_ERR_NOMETA without the segment, FGK_ERR_ELF if it
 * exists but can't be used.
 */
int fgk_elf_segment(void *elf, fgk_u64 size, void **blob, fgk_u64 *blob_size,
		    struct fgk_range *ranges, unsigned int *nranges, unsigned int max);

/* ELF front end. */
fgk_u64 fgk_elf_scratch_size(void *elf, fgk_u64 size, unsigned int flags);
int fgk_elf_open(struct fgk_ctx *c, void *elf, fgk_u64 size, void *scratch,
		 fgk_u64 scratch_size, unsigned int flags);
int fgk_elf_finish(struct fgk_ctx *c, const fgk_u8 seed[32]);
int fgk_apply_elf(void *elf, fgk_u64 size, const fgk_u8 seed[32],
		  unsigned int flags, void *scratch, fgk_u64 scratch_size,
		  struct fgk_diag *diag, struct fgk_stats *stats);

#endif /* _LIB_FGKASLR_LIBFGK_H */
