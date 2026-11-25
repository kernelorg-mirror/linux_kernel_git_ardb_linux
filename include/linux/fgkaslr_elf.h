/* SPDX-License-Identifier: GPL-2.0 */
/*
 * FG-KASLR ELF metadata format.
 *
 * Shared contract between the linker (-z fgkaslr), the pre-kernel boot
 * loaders (libfgk), and the offline randomization tool (fgkaslr-apply).
 * All multi-byte fields use the little-endian byte order of the ELF64 image.
 */
#ifndef _LINUX_FGKASLR_ELF_H
#define _LINUX_FGKASLR_ELF_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u8  fgk_u8;
typedef u16 fgk_u16;
typedef u32 fgk_u32;
typedef u64 fgk_u64;
typedef s64 fgk_s64;
#else
#include <stdint.h>
typedef uint8_t  fgk_u8;
typedef uint16_t fgk_u16;
typedef uint32_t fgk_u32;
typedef uint64_t fgk_u64;
typedef int64_t  fgk_s64;
#endif

/* Section types (OS-specific range, GNU block; provisional, design §7.1). */
#define SHT_GNU_FGKASLR		0x6ffffff3
#define SHT_GNU_FGKASLR_RELA	0x6ffffff2

#define FGK_SEC_META		".gnu.fgkaslr"
#define FGK_SEC_RELA		".gnu.fgkaslr.rela"

/*
 * Program header that lets loaders find the runtime metadata without section
 * headers, e.g. the x86 decompressor and EFI zboot on stripped ELF payloads
 * (provisional value: the first one after binutils' PT_GNU_MBIND
 * range, PT_LOOS + 0x474e555 ... + 0x474f554).
 *
 * PT_GNU_FGKASLR is non-loadable: p_vaddr = p_paddr = p_memsz = 0,
 * p_flags = PF_R, p_align = 8. Its file range [p_offset, p_offset + p_filesz)
 * is exactly the contents of .gnu.fgkaslr, whose packed stream holds every
 * runtime entry (place in an SHF_ALLOC section). Loaders read only that.
 *
 * Two forms of a file exist:
 *  - final (ld.lld -z fgkaslr output): the runtime entries are in the packed
 *    stream, and .gnu.fgkaslr.rela holds the file-only entries (places in
 *    non-allocated sections such as .symtab), outside the segment, so that
 *    stripping the image removes them;
 *  - intermediate (unpacked intermediate form): packed_size = 0, every entry is in
 *    .gnu.fgkaslr.rela, and there is no PT_GNU_FGKASLR, so that a loader
 *    can't mistake it for a final image.
 * A file must not carry runtime entries in both forms.
 */
#define PT_GNU_FGKASLR		0x6474f555

#define FGK_MAGIC		0x524b4746u	/* "FGKR" little-endian */
#define FGK_VERSION		1
#define FGK_GRANULE_SHIFT	12		/* fixed by the format */
#define FGK_GRANULE		(1u << FGK_GRANULE_SHIFT)
#define FGK_F_APPLIED		0x0001
#define FGK_PRNG_CHACHA20_FY_V1	1

/*
 * .gnu.fgkaslr layout:
 *   offset 0          struct fgk_hdr
 *   chunks_off        struct fgk_chunk[nchunks]         (8-byte aligned)
 *   sectrefs_off      struct fgk_sectref[nsectrefs]     (8-byte aligned)
 *   sorted_off        nsorted variable-length records:  (8-byte aligned)
 *                       struct fgk_sorted
 *                       struct fgk_field[nfields]       (padded to 8 bytes)
 *                       struct fgk_companion[ncompanions]
 *   strtab_off        NUL-terminated names, strtab[0] == '\0'
 *   packed_off        packed runtime entries, packed_size bytes (8-byte
 *                     aligned; fgkaslr-annotate puts them last)
 */

/* python: '<IHHIIQQQIIIIQQQQQQQQ32s32s' (184 bytes) */
struct fgk_hdr {
	fgk_u32 magic;
	fgk_u16 version;
	fgk_u16 flags;
	fgk_u32 prng;			/* FGK_PRNG_CHACHA20_FY_V1 */
	fgk_u32 rand_sectref;		/* sectref of the randomized output section */
	fgk_u64 rand_start;		/* canonical VA, FGK_GRANULE aligned */
	fgk_u64 rand_size;		/* multiple of FGK_GRANULE */
	fgk_u64 seed_vaddr;		/* canonical VA of 32-byte seed slot, 0 = none */
	fgk_u32 nchunks;
	fgk_u32 nsectrefs;
	fgk_u32 nsorted;
	fgk_u32 reserved;		/* must be zero */
	fgk_u64 chunks_off;		/* offsets relative to the start of .gnu.fgkaslr */
	fgk_u64 sectrefs_off;
	fgk_u64 sorted_off;
	fgk_u64 strtab_off;
	fgk_u64 strtab_size;
	fgk_u64 packed_off;		/* 0 with packed_size == 0 */
	fgk_u64 packed_size;		/* bytes of the packed stream */
	fgk_u64 npacked;		/* entries in the packed stream */
	fgk_u8  applied_seed[32];	/* valid iff FGK_F_APPLIED */
	fgk_u8  canon_digest[32];	/* optional, zero if unused */
};

/* python: '<II' (8 bytes); units of FGK_GRANULE relative to rand_start */
struct fgk_chunk {
	fgk_u32 first_granule;
	fgk_u32 ngranules;		/* >= 1 */
};

#define FGK_SR_ALLOC		0x1	/* SHF_ALLOC section; places may be PC-relative */

/* python: '<IIQQ' (24 bytes) */
struct fgk_sectref {
	fgk_u32 name;			/* offset into the .gnu.fgkaslr string table */
	fgk_u32 flags;
	fgk_u64 addr;			/* canonical sh_addr (0 for non-alloc) */
	fgk_u64 size;			/* canonical sh_size, for validation */
};

/*
 * .gnu.fgkaslr.rela (SHT_GNU_FGKASLR_RELA): array of struct fgk_rela
 * (Elf64_Rela layout), sh_link -> .gnu.fgkaslr, sh_info = 0,
 * sh_entsize = 24. Sorted by (FGK_SR_ALLOC sections first, sectref,
 * r_offset). In a final file it holds only file-only entries.
 *
 * python: '<QQq' (24 bytes)
 */
struct fgk_rela {
	fgk_u64 r_offset;		/* offset of the place within its section (canonical) */
	fgk_u64 r_info;			/* FGK_R_INFO(target_chunk, sectref, kind) */
	fgk_s64 r_addend;		/* canonical target value, i.e. S + A */
};

#define FGK_CHUNK_NONE		0xffffffffu
#define FGK_R_TCHUNK(i)		((fgk_u32)((i) >> 32))
#define FGK_R_SECTREF(i)	((fgk_u32)(((i) >> 8) & 0xffffffu))
#define FGK_R_KIND(i)		((fgk_u8)((i) & 0xffu))
#define FGK_R_INFO(tchunk, sectref, kind)				\
	(((fgk_u64)(fgk_u32)(tchunk) << 32) |				\
	 (((fgk_u64)(sectref) & 0xffffffu) << 8) |			\
	 ((fgk_u64)(kind) & 0xffu))

/*
 * Single FG-KASLR relocation namespace (design §7.6): transformations that are
 * identical across architectures share a single FGK_* kind, and each kind is
 * defined in terms of its architecture ELF psABI (e_machine, r_type) tuple(s).
 */
enum fgk_reloc_kind {
	FGK_NONE			= 0x00,

	/* Cross-architecture transformations */
	FGK_ABS64			= 0x01,	/* (EM_X86_64=62, R_X86_64_64=1), (EM_AARCH64=183, R_AARCH64_ABS64=257), (EM_RISCV=243, R_RISCV_64=2) */
	FGK_ABS32			= 0x02,	/* (EM_X86_64=62, R_X86_64_32=10), (EM_AARCH64=183, R_AARCH64_ABS32=258), (EM_RISCV=243, R_RISCV_32=1) */
	FGK_REL64			= 0x03,	/* (EM_X86_64=62, R_X86_64_PC64=24), (EM_AARCH64=183, R_AARCH64_PREL64=260) */
	FGK_REL32			= 0x04,	/* (EM_X86_64=62, R_X86_64_PC32=2), (EM_AARCH64=183, R_AARCH64_PREL32=261), (EM_RISCV=243, R_RISCV_32_PCREL=57) */

	/* x86-64 (EM_X86_64 = 62) */
	FGK_X86_64_32S			= 0x10,	/* (EM_X86_64 = 62, R_X86_64_32S = 11) */

	/* AArch64 (EM_AARCH64 = 183) */
	FGK_AARCH64_ADR_PREL_PG_HI21	= 0x20,	/* (EM_AARCH64 = 183, R_AARCH64_ADR_PREL_PG_HI21 = 275) */
	FGK_AARCH64_ADR_PREL_PG_HI21_NC	= 0x21,	/* (EM_AARCH64 = 183, R_AARCH64_ADR_PREL_PG_HI21_NC = 276) */
	FGK_AARCH64_JUMP26		= 0x22,	/* (EM_AARCH64 = 183, R_AARCH64_JUMP26 = 282) */
	FGK_AARCH64_CALL26		= 0x23,	/* (EM_AARCH64 = 183, R_AARCH64_CALL26 = 283) */

	/* RISC-V (EM_RISCV = 243) */
	FGK_RISCV_PCREL_HI20		= 0x40,	/* (EM_RISCV = 243, FGK_RISCV_PCREL_HI20 = 23) */
};

/*
 * Packed runtime entries (design §7.9), at packed_off in .gnu.fgkaslr. All
 * integers are minimal LEB128 (overlong encodings and values that don't fit
 * 64 bits are malformed):
 *
 *   stream := block*
 *   block  := sectref:uleb kind:u8 flags:u8 ngroups:uleb group{ngroups}
 *   group  := tdelta:uleb count:uleb entry{count}
 *   entry  := pdelta:uleb [tdiff:sleb   -- FGK_PB_TARGETS blocks]
 *
 * - Blocks are sorted by (sectref, kind, TARGETS), each combination at
 *   most once, sectref allocated; kind is a supported FGK_* relocation
 *   kind. ngroups and count are >= 1, and the remaining flag bits are 0.
 * - Target chunk t: -1 at the start of a block, then t += tdelta with
 *   tdelta >= 1; t == nchunks means FGK_CHUNK_NONE (closing the block).
 * - Places restart per group: off_0 = pdelta_0 << shift, off_i =
 *   off_(i-1) + (pdelta_i << shift), strictly increasing; loaders also
 *   reject overlap within a group (off_i < off_(i-1) + width).
 * - TARGETS blocks carry T - T_prev per entry: T_prev starts at the
 *   canonical start of chunk t (rand_end for t = NONE), then is the
 *   previous T.
 * - The decoder must consume exactly packed_size bytes and npacked
 *   entries.
 *
 * Without FGK_PB_TARGETS, T is recovered from the canonical field, T =
 * inverse(field, P) (a 4 KiB window for ADRP and FGK_RISCV_PCREL_HI20, which is
 * all the relocation needs); the window of targets the field allows must
 * intersect [start(t) - 16, end(t) + 16), or for t = NONE must not intersect
 * [rand_start, rand_end - 16). An entry goes into a TARGETS block iff its
 * recovered target window does not satisfy that [start(t) - 16, end(t) + 16)
 * consistency check (e.g. large out-of-section addends). shift = min(7,
 * min ctz of the block's offsets), with ctz(0) = 7.
 */
#define FGK_PB_SHIFT		0x07
#define FGK_PB_TARGETS		0x08
#define FGK_GUARD		16	/* bytes around a chunk, see above */

/*
 * Sorted-table descriptors (design §7.8).
 *
 * A descriptor with a FGK_FF_KEY field describes a sorted table: after the
 * FG relocations, its BYADDR fields are fixed up and its entries (and
 * companions) are reordered so that it stays sorted by key.
 *
 * A descriptor without a FGK_FF_KEY field describes an unsorted table:
 * only its BYADDR fields are fixed up (step 2 of the normative re-sort);
 * no key chunks are computed, nothing is checked for order, no entry moves
 * and no companion is touched. It must have ncompanions == 0 and at least
 * one FGK_FF_BYADDR field. As for sorted tables, no field may be subject
 * to base relocation, and no BYADDR field may also carry an FG relocation.
 */

/* python: '<IIQQQII' (40 bytes) */
struct fgk_sorted {
	fgk_u32 sectref;		/* section holding the primary array */
	fgk_u32 entsize;		/* bytes per primary entry */
	fgk_u64 offset;			/* start of the primary array within the section */
	fgk_u64 count;			/* number of entries */
	fgk_u64 base;			/* base for SOFF32/UOFF32 fields */
	fgk_u32 nfields;		/* struct fgk_field[nfields] follow (padded to 8) */
	fgk_u32 ncompanions;		/* then struct fgk_companion[ncompanions] */
};

#define FGK_FF_KEY		0x1	/* the sort key; at most one per descriptor */
#define FGK_FF_BYADDR		0x2	/* chunk by address lookup; descriptor drives the fixup */

/* python: '<HBB' (4 bytes) */
struct fgk_field {
	fgk_u16 offset;			/* offset of the field within an entry */
	fgk_u8  kind;			/* FGK_FK_* */
	fgk_u8  flags;			/* FGK_FF_* */
};

enum fgk_field_kind {
	FGK_FK_REL32		= 1,	/* s32, target - field address */
	FGK_FK_SOFF32		= 2,	/* s32, target - base */
	FGK_FK_UOFF32		= 3,	/* u32, target - base */
	FGK_FK_ABS32		= 4,
	FGK_FK_ABS64		= 5,
};

#define FGK_CF_BIG_ENDIAN	0x1

/* python: '<IBBBBQQII' (32 bytes) */
struct fgk_companion {
	fgk_u32 sectref;
	fgk_u8  kind;			/* FGK_CK_* */
	fgk_u8  width;			/* SAMPLED_OFFSETS, INDEX_REMAP: element size in bytes */
	fgk_u8  flags;			/* FGK_CF_* */
	fgk_u8  stride_log2;		/* SAMPLED_OFFSETS: one element per 2^stride_log2 records */
	fgk_u64 offset;			/* start within the section */
	fgk_u64 size;			/* size in bytes */
	fgk_u32 entsize;		/* PARALLEL: bytes per entry */
	fgk_u32 stream;			/* SAMPLED_OFFSETS: index of the ULEB_RECORDS companion */
};

enum fgk_companion_kind {
	FGK_CK_PARALLEL		= 1,
	FGK_CK_ULEB_RECORDS	= 2,
	FGK_CK_SAMPLED_OFFSETS	= 3,
	FGK_CK_INDEX_REMAP	= 4,
};

/*
 * Link-time FG-KASLR table input descriptors (design §7.8, D12).
 *
 * Emitted from C (__section(".init.rodata.fgkaslr")) or linker-script data
 * commands inside [__fgkaslr_tables_start, __fgkaslr_tables_end) and evaluated
 * by the linker under -z fgkaslr. Each record is a struct fgk_in_table followed
 * by struct fgk_field[nfields] (padded to 8 bytes) and
 * struct fgk_in_companion[ncompanions]. Records with start == end are
 * skipped.
 */
#define FGK_IN_TABLE_MAGIC	0x544b4746u	/* "FGKT" little-endian */
#define FGK_IN_TABLE_VER	1

struct fgk_in_table {
	fgk_u32 magic;
	fgk_u16 version;
	fgk_u16 flags;		/* must be zero */
	fgk_u64 start;		/* canonical VA of primary array start */
	fgk_u64 end;		/* canonical VA of primary array end */
	fgk_u64 base;		/* base VA for SOFF32/UOFF32 fields (0 if unused) */
	fgk_u32 entsize;	/* bytes per primary entry (>= 1) */
	fgk_u16 nfields;	/* struct fgk_field[nfields] follow, padded to 8B */
	fgk_u16 ncompanions;	/* then struct fgk_in_companion[ncompanions] */
};

struct fgk_in_companion {
	fgk_u64 start;		/* canonical VA of companion start */
	fgk_u64 end;		/* canonical VA of companion end */
	fgk_u8  kind;		/* FGK_CK_* */
	fgk_u8  width;
	fgk_u8  flags;		/* FGK_CF_* */
	fgk_u8  stride_log2;
	fgk_u16 entsize;
	fgk_u16 stream;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct fgk_hdr) == 184, "fgk_hdr layout");
_Static_assert(sizeof(struct fgk_chunk) == 8, "fgk_chunk layout");
_Static_assert(sizeof(struct fgk_sectref) == 24, "fgk_sectref layout");
_Static_assert(sizeof(struct fgk_rela) == 24, "fgk_rela layout");
_Static_assert(sizeof(struct fgk_sorted) == 40, "fgk_sorted layout");
_Static_assert(sizeof(struct fgk_field) == 4, "fgk_field layout");
_Static_assert(sizeof(struct fgk_companion) == 32, "fgk_companion layout");
_Static_assert(sizeof(struct fgk_in_table) == 40, "fgk_in_table layout");
_Static_assert(sizeof(struct fgk_in_companion) == 24, "fgk_in_companion layout");
#endif

#endif /* _LINUX_FGKASLR_ELF_H */
