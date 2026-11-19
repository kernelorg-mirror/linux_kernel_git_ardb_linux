/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fgkpack -- encoder for the packed runtime entries of .gnu.fgkaslr.
 * Host code (libc); the decoder is in libfgk.
 */
#ifndef FGKPACK_H
#define FGKPACK_H

#include <stddef.h>
#include <linux/fgkaslr_elf.h>

struct fgkpack_ent {
	fgk_u32 sectref;
	fgk_u32 kind;		/* FGK_* relocation kind */
	fgk_u32 tchunk;		/* FGK_CHUNK_NONE or < nchunks */
	fgk_u64 offset;		/* place, within the section */
	fgk_u64 place_va;	/* canonical VA of the place (FGK_RISCV_PCREL_HI20) */
	fgk_u64 target;		/* canonical T (r_addend) */
	int targets;		/* set by fgkpack_encode() */
};

struct fgkpack_geom {
	const struct fgk_chunk *chunks;
	fgk_u32 nchunks;
	fgk_u64 rand_start, rand_size;
};

struct fgkpack_stats {
	fgk_u64 blocks, groups, entries, targets;
	fgk_u64 block_bytes, group_bytes, entry_bytes, target_bytes;
};

/* Place width of kind, 0 if it can't be packed. */
unsigned int fgkpack_width(unsigned int kind);

/* Whether the entry must go into a TARGETS block (canonical form). */
int fgkpack_needs_targets(const struct fgkpack_geom *g, unsigned int kind,
			  fgk_u32 tchunk, fgk_u64 target, fgk_u64 place_va);

/*
 * Encode n entries (sorted in place) into a malloc'ed stream. Returns 0, or
 * -1 with a message in err (duplicate or overlapping places, bad chunk or
 * relocation kind).
 */
int fgkpack_encode(const struct fgkpack_geom *g, struct fgkpack_ent *e,
		   size_t n, fgk_u8 **out, size_t *out_size,
		   struct fgkpack_stats *st, char *err, size_t errlen);

#endif /* FGKPACK_H */
