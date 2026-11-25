// SPDX-License-Identifier: GPL-2.0
/*
 * libfgk -- FG-KASLR permutation, relocation and table re-sort library.
 *
 * Freestanding C99, no allocation; see libfgk.h.
 */
#include "libfgk.h"

#ifndef FGK_MEMCPY
#define FGK_MEMCPY(d, s, n)	__builtin_memcpy((d), (s), (n))
#endif
#ifndef FGK_MEMMOVE
#define FGK_MEMMOVE(d, s, n)	__builtin_memmove((d), (s), (n))
#endif
#ifndef FGK_MEMSET
#define FGK_MEMSET(d, v, n)	__builtin_memset((d), (v), (n))
#endif
#ifdef __GNUC__
#define FGK_NOINLINE		__attribute__((__noinline__))
#define FGK_INLINE_ATTR		__attribute__((__always_inline__))
#else
#define FGK_NOINLINE
#define FGK_INLINE_ATTR
#endif

typedef unsigned long fgk_uptr;

/* fgk_ prefixes: libfgk is also built next to the kernel's own headers */
#define FGK_S32_MIN	(-0x7fffffffll - 1)
#define FGK_S32_MAX	0x7fffffffll

/* ------------------------------------------------------------------ */
/* Little-endian field access (fields may be unaligned).               */

static inline fgk_u32 rd32(const void *p)
{
	const fgk_u8 *b = p;

	return (fgk_u32)b[0] | ((fgk_u32)b[1] << 8) | ((fgk_u32)b[2] << 16) |
	       ((fgk_u32)b[3] << 24);
}

static inline fgk_u64 rd64(const void *p)
{
	return (fgk_u64)rd32(p) | ((fgk_u64)rd32((const fgk_u8 *)p + 4) << 32);
}

static inline void wr32(void *p, fgk_u32 v)
{
	fgk_u8 *b = p;

	b[0] = (fgk_u8)v;
	b[1] = (fgk_u8)(v >> 8);
	b[2] = (fgk_u8)(v >> 16);
	b[3] = (fgk_u8)(v >> 24);
}

static inline void wr64(void *p, fgk_u64 v)
{
	wr32(p, (fgk_u32)v);
	wr32((fgk_u8 *)p + 4, (fgk_u32)(v >> 32));
}

/* Element of 1..8 bytes, either byte order (companion arrays). */
static fgk_u64 rdn(const fgk_u8 *p, unsigned int w, int be)
{
	fgk_u64 v = 0;
	unsigned int i;

	for (i = 0; i < w; i++)
		v |= (fgk_u64)p[be ? w - 1 - i : i] << (8 * i);
	return v;
}

static void wrn(fgk_u8 *p, unsigned int w, int be, fgk_u64 v)
{
	unsigned int i;

	for (i = 0; i < w; i++)
		p[be ? w - 1 - i : i] = (fgk_u8)(v >> (8 * i));
}

static int fits_width(fgk_u64 v, unsigned int w)
{
	return w >= 8 || v < ((fgk_u64)1 << (8 * w));
}

/* ------------------------------------------------------------------ */
/* Diagnostics.                                                        */

static int fail(struct fgk_ctx *c, int status, const char *what, fgk_u32 sr,
		fgk_u32 table, fgk_u64 index, fgk_u64 offset, fgk_u64 expected,
		fgk_u64 found)
{
	struct fgk_diag d;

	d.status = status;
	d.what = what;
	d.sectref = sr;
	d.table = table;
	d.index = index;
	d.offset = offset;
	d.expected = expected;
	d.found = found;
	c->stats.failures++;
	if (c->report)
		c->report(c->report_arg, &d);
	if (!c->diag.status)
		c->diag = d;
	return status;
}

#define FAIL(c, st, what) \
	fail((c), (st), (what), FGK_NO_SECTREF, FGK_NO_TABLE, FGK_NO_INDEX, 0, 0, 0)

static int keep_going(const struct fgk_ctx *c)
{
	return (c->flags & (FGK_AF_CHECK_ONLY | FGK_AF_KEEP_GOING)) ==
	       (FGK_AF_CHECK_ONLY | FGK_AF_KEEP_GOING);
}

/* ------------------------------------------------------------------ */
/* ChaCha20 (RFC 8439) and the permutation (§8.1).                     */

#define ROTL32(v, n)	(((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d) do {					\
	a += b; d ^= a; d = ROTL32(d, 16);			\
	c += d; b ^= c; b = ROTL32(b, 12);			\
	a += b; d ^= a; d = ROTL32(d, 8);			\
	c += d; b ^= c; b = ROTL32(b, 7);			\
} while (0)

void fgk_chacha20_block(const fgk_u32 in[16], fgk_u32 out[16])
{
	fgk_u32 x[16];
	int i;

	for (i = 0; i < 16; i++)
		x[i] = in[i];
	for (i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8], x[12]);
		QR(x[1], x[5], x[9], x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8], x[13]);
		QR(x[3], x[4], x[9], x[14]);
	}
	for (i = 0; i < 16; i++)
		out[i] = x[i] + in[i];
}

void fgk_chacha20_init(struct fgk_chacha *r, const fgk_u8 key[32],
		       const fgk_u8 nonce[12], fgk_u32 counter)
{
	int i;

	r->st[0] = 0x61707865;	/* "expand 32-byte k" */
	r->st[1] = 0x3320646e;
	r->st[2] = 0x79622d32;
	r->st[3] = 0x6b206574;
	for (i = 0; i < 8; i++)
		r->st[4 + i] = rd32(key + 4 * i);
	r->st[12] = counter;
	for (i = 0; i < 3; i++)
		r->st[13 + i] = rd32(nonce + 4 * i);
	r->pos = 16;
}

fgk_u32 fgk_chacha20_next(struct fgk_chacha *r)
{
	if (r->pos == 16) {
		fgk_chacha20_block(r->st, r->ks);
		r->st[12]++;
		r->pos = 0;
	}
	return r->ks[r->pos++];
}

void fgk_permute(const fgk_u8 seed[32], fgk_u32 n, fgk_u32 *perm)
{
	struct fgk_chacha r;
	fgk_u8 nonce[12];
	fgk_u32 i, k;

	/* "FGKASLR\0v1\0\0", built without a data object */
	nonce[0] = 'F'; nonce[1] = 'G'; nonce[2] = 'K'; nonce[3] = 'A';
	nonce[4] = 'S'; nonce[5] = 'L'; nonce[6] = 'R'; nonce[7] = 0;
	nonce[8] = 'v'; nonce[9] = '1'; nonce[10] = 0; nonce[11] = 0;
	fgk_chacha20_init(&r, seed, nonce, 0);

	for (k = 0; k < n; k++)
		perm[k] = k;
	for (i = n; i-- > 1; ) {
		fgk_u64 bound = (fgk_u64)i + 1;
		fgk_u64 limit = 0x100000000ull - (0x100000000ull % bound);
		fgk_u32 u, j, t;

		do
			u = fgk_chacha20_next(&r);
		while ((fgk_u64)u >= limit);
		j = (fgk_u32)(u % bound);
		t = perm[i];
		perm[i] = perm[j];
		perm[j] = t;
	}
}

int fgk_layout(const struct fgk_chunk *chunks, fgk_u32 n, const fgk_u32 *perm,
	       fgk_u32 *new_first)
{
	fgk_u32 k, off = 0;

	for (k = 0; k < n; k++)
		new_first[k] = 0xffffffffu;
	for (k = 0; k < n; k++) {
		fgk_u32 c = perm[k];

		if (c >= n || new_first[c] != 0xffffffffu)
			return FGK_ERR_PERM;
		new_first[c] = off;
		off += chunks[c].ngranules;
	}
	return FGK_OK;
}

/* ------------------------------------------------------------------ */
/* Chunk moves (§8.3).                                                 */

fgk_u64 fgk_move_copy(fgk_u8 *dst, const fgk_u8 *src,
		      const struct fgk_chunk *chunks, fgk_u32 n,
		      const fgk_u32 *new_first)
{
	fgk_u64 copied = 0;
	fgk_u32 c;

	for (c = 0; c < n; c++) {
		fgk_u64 len = (fgk_u64)chunks[c].ngranules << FGK_GRANULE_SHIFT;

		FGK_MEMCPY(dst + ((fgk_u64)new_first[c] << FGK_GRANULE_SHIFT),
			   src + ((fgk_u64)chunks[c].first_granule << FGK_GRANULE_SHIFT),
			   len);
		copied += chunks[c].ngranules;
	}
	return copied;
}

/* Canonical granule whose contents end up at new granule p. */
static fgk_u32 granule_src(const struct fgk_chunk *chunks, fgk_u32 n,
			   const fgk_u32 *perm, const fgk_u32 *new_first,
			   fgk_u32 p)
{
	fgk_u32 lo = 0, hi = n - 1, c;

	/* the largest slot k with new_first[perm[k]] <= p */
	while (lo < hi) {
		fgk_u32 mid = lo + (hi - lo + 1) / 2;

		if (new_first[perm[mid]] <= p)
			lo = mid;
		else
			hi = mid - 1;
	}
	c = perm[lo];
	return chunks[c].first_granule + (p - new_first[c]);
}

#define GRAN(base, g)	((base) + ((fgk_u64)(g) << FGK_GRANULE_SHIFT))

fgk_u64 fgk_move_inplace(fgk_u8 *region, const struct fgk_chunk *chunks,
			 fgk_u32 n, const fgk_u32 *perm,
			 const fgk_u32 *new_first, fgk_u8 *bounce,
			 fgk_u8 *bitmap)
{
	fgk_u32 ng = chunks[n - 1].first_granule + chunks[n - 1].ngranules;
	fgk_u64 copied = 0;
	fgk_u32 start;

	FGK_MEMSET(bitmap, 0, (ng + 7) / 8);
	for (start = 0; start < ng; start++) {
		fgk_u32 p, s;

		if (bitmap[start >> 3] & (1u << (start & 7)))
			continue;
		s = granule_src(chunks, n, perm, new_first, start);
		if (s == start) {
			bitmap[start >> 3] |= 1u << (start & 7);
			continue;
		}
		/* follow the cycle backwards: fill p from src(p) */
		FGK_MEMCPY(bounce, GRAN(region, start), FGK_GRANULE);
		p = start;
		for (;;) {
			bitmap[p >> 3] |= 1u << (p & 7);
			s = granule_src(chunks, n, perm, new_first, p);
			copied++;
			if (s == start) {
				FGK_MEMCPY(GRAN(region, p), bounce, FGK_GRANULE);
				break;
			}
			FGK_MEMCPY(GRAN(region, p), GRAN(region, s), FGK_GRANULE);
			p = s;
		}
	}
	return copied;
}

/* ------------------------------------------------------------------ */
/* Scratch (bump allocation from caller memory).                       */

static void *salloc(struct fgk_ctx *c, fgk_u64 size)
{
	fgk_u64 off = (c->scratch_used + 7) & ~(fgk_u64)7;
	void *p;

	if (off > c->scratch_size || size > c->scratch_size - off)
		return 0;
	p = c->scratch + off;
	c->scratch_used = off + size;
	if (c->scratch_used > c->scratch_peak)
		c->scratch_peak = c->scratch_used;
	return p;
}

int fgk_ctx_set_scratch(struct fgk_ctx *c, void *scratch, fgk_u64 size)
{
	fgk_u64 adj = (8 - ((fgk_uptr)scratch & 7)) & 7;

	if (!scratch || size < adj)
		size = adj = 0;
	c->scratch = (fgk_u8 *)scratch + adj;
	c->scratch_size = size - adj;
	c->scratch_used = 0;
	return FGK_OK;
}

/* ------------------------------------------------------------------ */
/* FG-KASLR relocation kinds (§7.6).                                   */

/*
 * Internal relocation operations, mapped once per block (or .gnu.fgkaslr.rela
 * entry) from the single FGK_* namespace without pointer tables.
 */
enum {
	OP_NONE = 0,
	OP_ABS64,		/* u64 = T' */
	OP_ABS32,		/* u32 = T' (unsigned [0, 2^32)) */
	OP_ABS32S,		/* s32 = T' (signed [-2^31, 2^31)) */
	OP_REL32,		/* s32 = T' - P' */
	OP_REL64,		/* s64 = T' - P' */
	OP_A64_CALL26,		/* AArch64 B / BL: imm26 = (T' - P') >> 2 */
	OP_A64_ADRP,		/* AArch64 ADRP: imm21 = (Page(T') - Page(P')) >> 12 */
	OP_A64_ADRP_NC,		/* AArch64 ADRP (_NC): unchecked */
	OP_RV_PCREL_HI20,	/* RISC-V AUIPC: imm20 = (T' - P' + 0x800) >> 12 */
};

static unsigned int reloc_op(unsigned int kind)
{
	switch (kind) {
	case FGK_ABS64:
		return OP_ABS64;
	case FGK_ABS32:
		return OP_ABS32;
	case FGK_REL64:
		return OP_REL64;
	case FGK_REL32:
		return OP_REL32;
	case FGK_X86_64_32S:
		return OP_ABS32S;
	case FGK_AARCH64_ADR_PREL_PG_HI21:
		return OP_A64_ADRP;
	case FGK_AARCH64_ADR_PREL_PG_HI21_NC:
		return OP_A64_ADRP_NC;
	case FGK_AARCH64_JUMP26:
	case FGK_AARCH64_CALL26:
		return OP_A64_CALL26;
	case FGK_RISCV_PCREL_HI20:
		return OP_RV_PCREL_HI20;
	default:
		return OP_NONE;
	}
}

static inline FGK_INLINE_ATTR unsigned int op_width(unsigned int op)
{
	switch (op) {
	case OP_ABS64:
	case OP_REL64:
		return 8;
	case OP_ABS32:
	case OP_ABS32S:
	case OP_REL32:
	case OP_A64_CALL26:
	case OP_A64_ADRP:
	case OP_A64_ADRP_NC:
	case OP_RV_PCREL_HI20:
		return 4;
	default:
		return 0;
	}
}

static int op_is_pcrel(unsigned int op)
{
	switch (op) {
	case OP_REL32:
	case OP_REL64:
	case OP_A64_CALL26:
	case OP_A64_ADRP:
	case OP_A64_ADRP_NC:
	case OP_RV_PCREL_HI20:
		return 1;
	default:
		return 0;
	}
}

static int op_is_insn(unsigned int op)
{
	return op >= OP_A64_CALL26;
}

unsigned int fgk_reloc_width(unsigned int kind)
{
	return op_width(reloc_op(kind));
}

int fgk_reloc_is_pcrel(unsigned int kind)
{
	return op_is_pcrel(reloc_op(kind));
}

/*
 * Instruction operations (§7.6): the value is the immediate field, already
 * scaled and masked; op_get()/op_put() move it in and out of the instruction
 * word. Kept out of line so that op_value() stays small enough to be inlined
 * into the relocation loop for data relocations.
 */
static FGK_NOINLINE int op_value_insn(unsigned int op, fgk_u64 T, fgk_u64 P,
				      fgk_u64 *out)
{
	fgk_s64 d = (fgk_s64)(T - P);

	switch (op) {
	case OP_A64_CALL26:
		if ((d & 3) || d < -(1ll << 27) || d >= (1ll << 27))
			return -1;
		*out = ((fgk_u64)d >> 2) & 0x3ffffff;
		return 0;
	case OP_A64_ADRP:
	case OP_A64_ADRP_NC:
		d = (fgk_s64)((T & ~0xfffull) - (P & ~0xfffull));
		if (op == OP_A64_ADRP && (d < -(1ll << 32) || d >= (1ll << 32)))
			return -1;
		*out = ((fgk_u64)d >> 12) & 0x1fffff;
		return 0;
	case OP_RV_PCREL_HI20:
		d = (fgk_s64)(T - P + 0x800ull) >> 12;
		if (d < -(1ll << 19) || d >= (1ll << 19))
			return -1;
		*out = (fgk_u64)d & 0xfffff;
		return 0;
	default:
		return -1;
	}
}

/* Field value of an op; returns -1 if it doesn't fit (range check). */
static int op_value(unsigned int op, fgk_u64 T, fgk_u64 P, fgk_u64 *out)
{
	fgk_u64 v;

	switch (op) {
	case OP_ABS64:
		*out = T;
		return 0;
	case OP_REL64:
		*out = T - P;
		return 0;
	case OP_ABS32:
		if (T > 0xffffffffull)
			return -1;
		*out = T;
		return 0;
	case OP_ABS32S:
		v = T;
		break;
	case OP_REL32:
		v = T - P;
		break;
	default:
		return op_value_insn(op, T, P, out);
	}
	if ((fgk_s64)v < FGK_S32_MIN || (fgk_s64)v > FGK_S32_MAX)
		return -1;
	*out = (fgk_u32)v;
	return 0;
}

/*
 * Get the value of a field from its current contents. For data operations the
 * field is the value; instruction operations also check the instruction class,
 * so that stale metadata can't patch an unrelated instruction.
 */
static int op_get(unsigned int op, fgk_u64 cur, fgk_u64 *val)
{
	fgk_u32 insn = (fgk_u32)cur;

	switch (op) {
	case OP_A64_CALL26:		/* B, BL */
		if ((insn & 0x7c000000u) != 0x14000000u)
			return -1;
		*val = insn & 0x3ffffffu;
		return 0;
	case OP_A64_ADRP:
	case OP_A64_ADRP_NC:
		if ((insn & 0x9f000000u) != 0x90000000u)
			return -1;
		*val = ((insn >> 3) & 0x1ffffcu) | ((insn >> 29) & 3u);
		return 0;
	case OP_RV_PCREL_HI20:		/* AUIPC */
		if ((insn & 0x7fu) != 0x17u)
			return -1;
		*val = insn >> 12;
		return 0;
	default:
		*val = cur;
		return 0;
	}
}

/* Whether an instruction field with contents cur holds the value want. */
static FGK_NOINLINE int op_insn_holds(unsigned int op, fgk_u64 cur, fgk_u64 want)
{
	fgk_u64 have;

	return !op_get(op, cur, &have) && have == want;
}

/* Field contents with value val, given the current contents. */
static FGK_NOINLINE fgk_u64 op_put(unsigned int op, fgk_u64 cur, fgk_u64 val)
{
	fgk_u32 insn = (fgk_u32)cur;

	switch (op) {
	case OP_A64_CALL26:
		return (insn & ~0x3ffffffu) | (fgk_u32)val;
	case OP_A64_ADRP:
	case OP_A64_ADRP_NC:
		return (insn & 0x9f00001fu) | (fgk_u32)((val & 3) << 29) |
		       (fgk_u32)((val >> 2) << 5);
	case OP_RV_PCREL_HI20:
		return (insn & 0xfffu) | ((fgk_u32)val << 12);
	default:
		return val;
	}
}

unsigned int fgk_fk_width(unsigned int fk)
{
	switch (fk) {
	case FGK_FK_REL32:
	case FGK_FK_SOFF32:
	case FGK_FK_UOFF32:
	case FGK_FK_ABS32:
		return 4;
	case FGK_FK_ABS64:
		return 8;
	default:
		return 0;
	}
}

fgk_u64 fgk_fk_decode(unsigned int fk, const fgk_u8 *p, fgk_u64 pa, fgk_u64 base)
{
	switch (fk) {
	case FGK_FK_REL32:
		return pa + (fgk_u64)(fgk_s64)(fgk_s32)rd32(p);
	case FGK_FK_SOFF32:
		return base + (fgk_u64)(fgk_s64)(fgk_s32)rd32(p);
	case FGK_FK_UOFF32:
		return base + rd32(p);
	case FGK_FK_ABS32:
		return rd32(p);
	default:
		return rd64(p);
	}
}

/* ------------------------------------------------------------------ */
/* Lookups.                                                            */

fgk_u32 fgk_chunk_of(const struct fgk_ctx *c, fgk_u64 va)
{
	fgk_u64 off = va - c->rand_start;
	fgk_u32 g, lo, hi;

	if (off >= c->rand_size)
		return FGK_CHUNK_NONE;
	g = (fgk_u32)(off >> FGK_GRANULE_SHIFT);
	if (c->gchunk)
		return c->gchunk[g];
	lo = 0;
	hi = c->nchunks - 1;
	while (lo < hi) {
		fgk_u32 mid = lo + (hi - lo + 1) / 2;

		if (c->chunks[mid].first_granule <= g)
			lo = mid;
		else
			hi = mid - 1;
	}
	return lo;
}

fgk_s64 fgk_delta(const struct fgk_ctx *c, fgk_u32 ch)
{
	if (ch == FGK_CHUNK_NONE || !c->have_perm)
		return 0;
	return ((fgk_s64)c->new_first[ch] - (fgk_s64)c->chunks[ch].first_granule) *
	       (fgk_s64)FGK_GRANULE;
}

static fgk_u64 chunk_start(const struct fgk_ctx *c, fgk_u32 ch)
{
	return c->rand_start +
	       ((fgk_u64)c->chunks[ch].first_granule << FGK_GRANULE_SHIFT);
}

static fgk_u64 chunk_end(const struct fgk_ctx *c, fgk_u32 ch)
{
	return chunk_start(c, ch) +
	       ((fgk_u64)c->chunks[ch].ngranules << FGK_GRANULE_SHIFT);
}

const char *fgk_sectref_name(const struct fgk_ctx *c, fgk_u32 sr)
{
	if (sr >= c->nsectrefs)
		return "?";
	return c->strtab + c->sectrefs[sr].name;
}

/* Does [off, off + len) overlap the randomized region of the section? */
static int overlaps_region(const struct fgk_ctx *c, fgk_u32 sr, fgk_u64 off,
			   fgk_u64 len)
{
	const struct fgk_sect *s = &c->sects[sr];
	fgk_u64 a;

	if (sr != c->hdr->rand_sectref || !len)
		return 0;
	a = s->addr + off;
	return a < c->rand_start + c->rand_size && c->rand_start < a + len;
}

/* ------------------------------------------------------------------ */
/* Metadata parsing (§7.2-§7.4, §7.8).                                 */

static int str_ok(const char *tab, fgk_u64 size, fgk_u64 off)
{
	fgk_u64 i;

	for (i = off; i < size; i++)
		if (!tab[i])
			return 1;
	return 0;
}

/* Walk descriptor 'idx' (structure validated by fgk_ctx_init_meta). */
int fgk_table_get(const struct fgk_ctx *c, fgk_u32 idx, struct fgk_table *t)
{
	fgk_u64 off = 0;
	fgk_u32 i;

	for (i = 0; ; i++) {
		const struct fgk_sorted *d;
		fgk_u64 fsz, rec;

		if (off > c->sorted_size || c->sorted_size - off < sizeof(*d))
			return FGK_ERR_META;
		d = (const struct fgk_sorted *)(c->sorted + off);
		if (d->nfields > 0x10000 || d->ncompanions > 0x10000)
			return FGK_ERR_META;
		fsz = ((fgk_u64)d->nfields * sizeof(struct fgk_field) + 7) & ~(fgk_u64)7;
		rec = sizeof(*d) + fsz +
		      (fgk_u64)d->ncompanions * sizeof(struct fgk_companion);
		if (c->sorted_size - off < rec)
			return FGK_ERR_META;
		if (i == idx) {
			t->d = d;
			t->f = (const struct fgk_field *)(d + 1);
			t->cp = (const struct fgk_companion *)
				((const fgk_u8 *)(d + 1) + fsz);
			return FGK_OK;
		}
		off += rec;
	}
}

static int check_table(struct fgk_ctx *c, fgk_u32 ti)
{
	struct fgk_table t;
	const struct fgk_sorted *d;
	fgk_u32 i, nkey = 0, nbyaddr = 0;
	int has_off = 0;

	if (fgk_table_get(c, ti, &t))
		return fail(c, FGK_ERR_META, "sorted-table descriptor truncated",
			    FGK_NO_SECTREF, ti, FGK_NO_INDEX, 0, 0, 0);
	d = t.d;
#define TFAIL(what) fail(c, FGK_ERR_TABLE, (what), d->sectref, ti, FGK_NO_INDEX, 0, 0, 0)
	if (d->sectref >= c->nsectrefs)
		return TFAIL("descriptor sectref out of range");
	if (!d->entsize || !d->nfields)
		return TFAIL("descriptor without entsize or fields");
	if (d->count > 0xffffffffull)
		return TFAIL("descriptor count too large");
	if (d->count * d->entsize / d->entsize != d->count)
		return TFAIL("descriptor size overflows");
	for (i = 0; i < d->nfields; i++) {
		const struct fgk_field *f = &t.f[i];
		unsigned int w = fgk_fk_width(f->kind);

		if (!w)
			return TFAIL("unknown field kind");
		if (f->flags & ~(FGK_FF_KEY | FGK_FF_BYADDR))
			return TFAIL("unknown field flags");
		if ((fgk_u32)f->offset + w > d->entsize)
			return TFAIL("field exceeds entry");
		if (f->flags & FGK_FF_KEY)
			nkey++;
		if (f->flags & FGK_FF_BYADDR)
			nbyaddr++;
		if (f->kind == FGK_FK_SOFF32 || f->kind == FGK_FK_UOFF32)
			has_off = 1;
		if (f->kind == FGK_FK_REL32 &&
		    !(c->sectrefs[d->sectref].flags & FGK_SR_ALLOC))
			return TFAIL("REL32 field in a non-allocated section");
	}
	if (nkey > 1)
		return TFAIL("descriptor with more than one key field");
	/* no key: unsorted table, BYADDR fixups only */
	if (!nkey && d->ncompanions)
		return TFAIL("unsorted table (no key field) with companions");
	if (!nkey && !nbyaddr)
		return TFAIL("unsorted table (no key field) without a BYADDR field");
	for (i = 0; i < d->nfields; i++) {
		fgk_u32 j;

		for (j = i + 1; j < d->nfields; j++) {
			fgk_u32 a = t.f[i].offset, b = t.f[j].offset;

			if (a < b + fgk_fk_width(t.f[j].kind) &&
			    b < a + fgk_fk_width(t.f[i].kind))
				return TFAIL("overlapping fields");
		}
	}
	if (has_off && d->base - c->rand_start < c->rand_size)
		return TFAIL("base inside the randomized region");
	for (i = 0; i < d->ncompanions; i++) {
		const struct fgk_companion *cp = &t.cp[i];
		fgk_u64 n;

		if (cp->sectref >= c->nsectrefs)
			return TFAIL("companion sectref out of range");
		if (cp->flags & ~FGK_CF_BIG_ENDIAN)
			return TFAIL("unknown companion flags");
		switch (cp->kind) {
		case FGK_CK_PARALLEL:
			if (!cp->entsize || cp->size != d->count * cp->entsize)
				return TFAIL("PARALLEL size != count * entsize");
			break;
		case FGK_CK_ULEB_RECORDS:
			if (cp->size < d->count)
				return TFAIL("ULEB_RECORDS stream too small");
			break;
		case FGK_CK_SAMPLED_OFFSETS:
			if (cp->width < 1 || cp->width > 8 || cp->stride_log2 > 31)
				return TFAIL("bad SAMPLED_OFFSETS width/stride");
			if (cp->stream >= d->ncompanions ||
			    t.cp[cp->stream].kind != FGK_CK_ULEB_RECORDS)
				return TFAIL("SAMPLED_OFFSETS stream is not ULEB_RECORDS");
			n = (d->count + ((fgk_u64)1 << cp->stride_log2) - 1) >>
			    cp->stride_log2;
			if (cp->size != n * cp->width)
				return TFAIL("SAMPLED_OFFSETS size mismatch");
			break;
		case FGK_CK_INDEX_REMAP:
			if (cp->width < 1 || cp->width > 8 || cp->size % cp->width)
				return TFAIL("bad INDEX_REMAP width/size");
			break;
		default:
			return TFAIL("unknown companion kind");
		}
	}
#undef TFAIL
	return FGK_OK;
}

int fgk_ctx_init_meta(struct fgk_ctx *c, void *meta, fgk_u64 size)
{
	struct fgk_hdr *h = meta;
	fgk_u64 sum = 0;
	fgk_u32 i;
	int err;

	if (((fgk_uptr)meta & 7) || size < sizeof(*h))
		return FAIL(c, FGK_ERR_META, "header truncated or misaligned");
	if (h->magic != FGK_MAGIC)
		return FAIL(c, FGK_ERR_META, "bad magic");
	if (h->version != FGK_VERSION)
		return FAIL(c, FGK_ERR_META, "unsupported version");
	if (h->prng != FGK_PRNG_CHACHA20_FY_V1)
		return FAIL(c, FGK_ERR_META, "unsupported PRNG");
	if (h->reserved)
		return FAIL(c, FGK_ERR_META, "reserved header field not zero");
	if ((h->rand_start | h->rand_size) & (FGK_GRANULE - 1) || !h->rand_size ||
	    h->rand_start + h->rand_size < h->rand_start ||
	    (h->rand_size >> FGK_GRANULE_SHIFT) > 0xffffffffull)
		return FAIL(c, FGK_ERR_META, "bad randomized region");
	if (!h->nchunks)
		return FAIL(c, FGK_ERR_META, "no chunks");
	if (h->nsectrefs > 0x1000000)
		return FAIL(c, FGK_ERR_META, "too many sectrefs");

	c->hdr = h;
	c->meta = meta;
	c->meta_size = size;
	c->rand_start = h->rand_start;
	c->rand_size = h->rand_size;
	c->ngranules = (fgk_u32)(h->rand_size >> FGK_GRANULE_SHIFT);
	c->nchunks = h->nchunks;
	c->nsectrefs = h->nsectrefs;
	c->nsorted = h->nsorted;

	if ((h->chunks_off | h->sectrefs_off | h->sorted_off) & 7 ||
	    h->chunks_off > size ||
	    (size - h->chunks_off) / sizeof(struct fgk_chunk) < h->nchunks ||
	    h->sectrefs_off > size ||
	    (size - h->sectrefs_off) / sizeof(struct fgk_sectref) < h->nsectrefs ||
	    h->sorted_off > size || h->strtab_off > size ||
	    h->strtab_size > size - h->strtab_off)
		return FAIL(c, FGK_ERR_META, "table offsets out of bounds");
	c->chunks = (const struct fgk_chunk *)((fgk_u8 *)meta + h->chunks_off);
	c->sectrefs = (const struct fgk_sectref *)((fgk_u8 *)meta + h->sectrefs_off);
	c->strtab = (const char *)meta + h->strtab_off;
	c->strtab_size = h->strtab_size;
	c->sorted = (const fgk_u8 *)meta + h->sorted_off;
	c->sorted_size = size - h->sorted_off;

	if (!c->strtab_size || c->strtab[0] || c->strtab[c->strtab_size - 1])
		return FAIL(c, FGK_ERR_META, "bad string table");

	/* packed runtime entries: each takes at least one byte */
	if (h->packed_size) {
		if ((h->packed_off & 7) || h->packed_off < sizeof(*h) ||
		    h->packed_off > size || h->packed_size > size - h->packed_off)
			return FAIL(c, FGK_ERR_META, "packed stream out of bounds");
		if (h->npacked > h->packed_size)
			return FAIL(c, FGK_ERR_META, "more packed entries than bytes");
		c->packed = (const fgk_u8 *)meta + h->packed_off;
		c->packed_size = h->packed_size;
		c->npacked = h->npacked;
	} else if (h->packed_off || h->npacked) {
		return FAIL(c, FGK_ERR_META, "packed entries without a packed stream");
	}

	/* §7.3: chunks tile the region exactly */
	for (i = 0; i < h->nchunks; i++) {
		if (c->chunks[i].first_granule != sum || !c->chunks[i].ngranules)
			return fail(c, FGK_ERR_META, "chunk table does not tile the region",
				    FGK_NO_SECTREF, FGK_NO_TABLE, i, 0, sum,
				    c->chunks[i].first_granule);
		sum += c->chunks[i].ngranules;
	}
	if (sum != c->ngranules)
		return fail(c, FGK_ERR_META, "chunks do not cover rand_size",
			    FGK_NO_SECTREF, FGK_NO_TABLE, FGK_NO_INDEX, 0,
			    c->ngranules, sum);

	for (i = 0; i < h->nsectrefs; i++) {
		const struct fgk_sectref *sr = &c->sectrefs[i];

		if (!str_ok(c->strtab, c->strtab_size, sr->name) || !c->strtab[sr->name])
			return fail(c, FGK_ERR_META, "bad sectref name", i,
				    FGK_NO_TABLE, FGK_NO_INDEX, 0, 0, sr->name);
		if (sr->flags & ~FGK_SR_ALLOC)
			return fail(c, FGK_ERR_META, "unknown sectref flags", i,
				    FGK_NO_TABLE, FGK_NO_INDEX, 0, 0, sr->flags);
	}
	if (h->rand_sectref >= h->nsectrefs)
		return FAIL(c, FGK_ERR_META, "rand_sectref out of range");
	{
		const struct fgk_sectref *rs = &c->sectrefs[h->rand_sectref];

		if (!(rs->flags & FGK_SR_ALLOC) || h->rand_start < rs->addr ||
		    h->rand_start + h->rand_size > rs->addr + rs->size)
			return FAIL(c, FGK_ERR_META,
				    "randomized region outside its section");
	}
	if (h->seed_vaddr && h->seed_vaddr < h->rand_start + h->rand_size &&
	    h->rand_start < h->seed_vaddr + 32)
		return FAIL(c, FGK_ERR_META, "seed slot inside the randomized region");

	for (i = 0; i < h->nsorted; i++) {
		err = check_table(c, i);
		if (err)
			return err;
	}
	return FGK_OK;
}

int fgk_ctx_add_rela(struct fgk_ctx *c, const void *data, fgk_u64 size)
{
	struct fgk_relasec *rs;

	if (c->nrela == FGK_MAX_RELASECS)
		return FAIL(c, FGK_ERR_RELA, "too many relocation sections");
	if (size % sizeof(struct fgk_rela) || ((fgk_uptr)data & 7))
		return FAIL(c, FGK_ERR_RELA, "relocation section size or alignment");
	rs = &c->rela[c->nrela++];
	rs->ent = data;
	rs->n = size / sizeof(struct fgk_rela);
	rs->nalloc = 0;
	return FGK_OK;
}

static int sr_alloc(const struct fgk_ctx *c, fgk_u32 sr)
{
	return (c->sectrefs[sr].flags & FGK_SR_ALLOC) != 0;
}

/* (class, sectref, offset) ordering of §7.5; class 0 = allocated. */
static int rela_cmp(const struct fgk_ctx *c, const struct fgk_rela *e,
		    fgk_u32 sr, fgk_u64 off)
{
	fgk_u32 esr = FGK_R_SECTREF(e->r_info);
	int ec = !sr_alloc(c, esr), kc = !sr_alloc(c, sr);

	if (ec != kc)
		return ec < kc ? -1 : 1;
	if (esr != sr)
		return esr < sr ? -1 : 1;
	if (e->r_offset != off)
		return e->r_offset < off ? -1 : 1;
	return 0;
}

/*
 * Validate entry encoding and ordering, and find the allocated prefix.
 * In runtime mode only the allocated prefix is validated.
 */
int fgk_ctx_check_rela(struct fgk_ctx *c)
{
	unsigned int ri;

	for (ri = 0; ri < c->nrela; ri++) {
		struct fgk_relasec *rs = &c->rela[ri];
		const struct fgk_rela *last = 0;
		unsigned int last_w = 0;
		fgk_u64 i;

		rs->nalloc = 0;
		for (i = 0; i < rs->n; i++) {
			const struct fgk_rela *e = &rs->ent[i];
			unsigned int kind = FGK_R_KIND(e->r_info);
			unsigned int op = reloc_op(kind);
			unsigned int w = op_width(op);
			fgk_u32 sr = FGK_R_SECTREF(e->r_info);
			fgk_u32 tc = FGK_R_TCHUNK(e->r_info);

#define RFAIL(st, what) fail(c, (st), (what), sr, FGK_NO_TABLE, i, e->r_offset, 0, kind)
			if (sr >= c->nsectrefs)
				return RFAIL(FGK_ERR_RELA, "sectref out of range");
			if (c->packed_size && sr_alloc(c, sr))
				return RFAIL(FGK_ERR_RELA,
					     "runtime entries both packed and in .gnu.fgkaslr.rela");
			if (!sr_alloc(c, sr)) {
				if (c->flags & FGK_AF_RUNTIME)
					break;
			} else if (i != rs->nalloc) {
				return RFAIL(FGK_ERR_RELA,
					     "allocated place after non-allocated ones");
			} else {
				rs->nalloc = i + 1;
			}
			if (tc != FGK_CHUNK_NONE && tc >= c->nchunks)
				return RFAIL(FGK_ERR_RELA, "target chunk out of range");
			if (!kind)
				return RFAIL(FGK_ERR_RELA, "zero relocation kind");
			if (!w)
				return RFAIL(FGK_ERR_KIND,
					     "unsupported relocation kind");
			if (last) {
				if (rela_cmp(c, last, sr, e->r_offset) >= 0)
					return RFAIL(FGK_ERR_RELA,
						     "relocations not sorted or duplicate place");
				if (FGK_R_SECTREF(last->r_info) == sr &&
				    last->r_offset + last_w > e->r_offset)
					return RFAIL(FGK_ERR_RELA, "overlapping places");
			}
			last = e;
			last_w = w;
#undef RFAIL
		}
	}
	return FGK_OK;
}

/* ------------------------------------------------------------------ */
/* Permutation state.                                                  */

static int prepare_perm(struct fgk_ctx *c)
{
	fgk_u32 i, g;

	if (!c->perm) {
		c->perm = salloc(c, 4ull * c->nchunks);
		c->new_first = salloc(c, 4ull * c->nchunks);
		c->gchunk = salloc(c, 4ull * c->ngranules);
		c->gdelta = salloc(c, 4ull * c->ngranules);
		if (!c->perm || !c->new_first || !c->gchunk || !c->gdelta) {
			c->perm = c->new_first = c->gchunk = 0;
			c->gdelta = 0;
			return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for permutation");
		}
		for (i = 0; i < c->nchunks; i++)
			for (g = 0; g < c->chunks[i].ngranules; g++)
				c->gchunk[c->chunks[i].first_granule + g] = i;
	}
	return FGK_OK;
}

static void tables_perm_changed(struct fgk_ctx *c);

/* After fgk_layout(): the displacement of every granule. */
static void layout_done(struct fgk_ctx *c)
{
	fgk_s64 lo = 0, hi = 0;
	fgk_u32 i, g;

	for (i = 0; i < c->nchunks; i++) {
		fgk_s32 d = (fgk_s32)(c->new_first[i] - c->chunks[i].first_granule);

		for (g = 0; g < c->chunks[i].ngranules; g++)
			c->gdelta[c->chunks[i].first_granule + g] = d;
		if (d < lo)
			lo = d;
		if (d > hi)
			hi = d;
	}
	c->dmin = lo * (fgk_s64)FGK_GRANULE;
	c->dmax = hi * (fgk_s64)FGK_GRANULE;
	c->have_perm = 1;
	tables_perm_changed(c);
}

/* Displacement of the granule at offset ro of the randomized region. */
#define GDELTA(c, ro)	((fgk_s64)(c)->gdelta[(ro) >> FGK_GRANULE_SHIFT] * (fgk_s64)FGK_GRANULE)

int fgk_ctx_set_seed(struct fgk_ctx *c, const fgk_u8 seed[32])
{
	int err = prepare_perm(c);

	if (err)
		return err;
	fgk_permute(seed, c->nchunks, c->perm);
	if (fgk_layout(c->chunks, c->nchunks, c->perm, c->new_first))
		return FAIL(c, FGK_ERR_PERM, "internal: bad permutation");
	layout_done(c);
	return FGK_OK;
}

int fgk_ctx_set_perm(struct fgk_ctx *c, const fgk_u32 *perm)
{
	fgk_u32 k;
	int err = prepare_perm(c);

	if (err)
		return err;
	for (k = 0; k < c->nchunks; k++)
		c->perm[k] = perm[k];
	if (fgk_layout(c->chunks, c->nchunks, c->perm, c->new_first))
		return FAIL(c, FGK_ERR_PERM, "not a permutation of the chunks");
	layout_done(c);
	return FGK_OK;
}

int fgk_ctx_move(struct fgk_ctx *c)
{
	fgk_u64 mark = c->scratch_used;

	if (!c->have_perm)
		return FAIL(c, FGK_ERR_PERM, "no permutation");
	if (!c->region)
		return FGK_OK;	/* randomized section absent (debug file) */
	if (c->flags & FGK_AF_COPY) {
		fgk_u8 *buf = salloc(c, c->rand_size);

		if (!buf)
			return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for copy");
		FGK_MEMCPY(buf, c->region, c->rand_size);
		c->stats.granules_copied +=
			fgk_move_copy(c->region, buf, c->chunks, c->nchunks,
				      c->new_first);
	} else {
		fgk_u8 *bounce = salloc(c, FGK_GRANULE);
		fgk_u8 *bitmap = salloc(c, (c->ngranules + 7) / 8);

		if (!bounce || !bitmap)
			return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for move");
		c->stats.granules_copied +=
			fgk_move_inplace(c->region, c->chunks, c->nchunks, c->perm,
					 c->new_first, bounce, bitmap);
	}
	c->scratch_used = mark;
	c->moved = 1;
	return FGK_OK;
}

/* ------------------------------------------------------------------ */
/* FG relocations in .gnu.fgkaslr.rela (§7.6, §8.2 step 2).            */

static int do_relocs(struct fgk_ctx *c, int check_only)
{
	int verify = check_only || (c->flags & FGK_AF_VERIFY);
	unsigned int ri;

	for (ri = 0; ri < c->nrela; ri++) {
		const struct fgk_relasec *rs = &c->rela[ri];
		fgk_u64 n = (c->flags & FGK_AF_RUNTIME) ? rs->nalloc : rs->n;
		fgk_u64 i;

		c->stats.rela_fileonly += rs->n - n;
		for (i = 0; i < n; i++) {
			const struct fgk_rela *e = &rs->ent[i];
			unsigned int kind = FGK_R_KIND(e->r_info);
			unsigned int op = reloc_op(kind);
			unsigned int w = op_width(op);
			fgk_u32 sr = FGK_R_SECTREF(e->r_info);
			fgk_u32 tc = FGK_R_TCHUNK(e->r_info);
			const struct fgk_sect *s = &c->sects[sr];
			fgk_u64 P = 0, cur, want, nv;
			fgk_s64 dP = 0, dT;
			fgk_u8 *loc;

			c->stats.rela_total++;
			if (!s->data) {
				c->stats.rela_absent++;
				continue;
			}
#define RFAIL(st, what, x, y) fail(c, (st), (what), sr, FGK_NO_TABLE, i, e->r_offset, (x), (y))
			if (!w)
				return RFAIL(FGK_ERR_KIND, "unsupported relocation kind", 0, kind);
			if (e->r_offset > s->size || s->size - e->r_offset < w)
				return RFAIL(FGK_ERR_RELA, "place outside its section", s->size, e->r_offset);
			if (s->flags & FGK_SR_ALLOC) {
				P = s->addr + e->r_offset;
				if (sr == c->hdr->rand_sectref) {
					fgk_u32 pc = fgk_chunk_of(c, P);

					if (fgk_chunk_of(c, P + w - 1) != pc)
						return RFAIL(FGK_ERR_RELA,
							     "place straddles a chunk boundary", 0, P);
					dP = fgk_delta(c, pc);
				}
			} else if (op_is_pcrel(op)) {
				return RFAIL(FGK_ERR_RELA,
					     "PC-relative relocation in a non-allocated section",
					     0, kind);
			}
			dT = fgk_delta(c, tc);
			/* the place moves with its chunk */
			loc = s->data + e->r_offset + (c->moved ? dP : 0);
			cur = w == 8 ? rd64(loc) : rd32(loc);
			/*
			 * Instruction operations go through op_insn_holds() and
			 * op_put(), out of line; for data operations both would
			 * be the identity.
			 */
			if (verify) {
				if (op_value(op, (fgk_u64)e->r_addend, P, &want) ||
				    (op_is_insn(op) ? !op_insn_holds(op, cur, want) :
						      cur != want)) {
					int err = RFAIL(FGK_ERR_VERIFY,
							"field does not decode to the canonical value",
							want, cur);

					if (keep_going(c))
						continue;
					return err;
				}
			}
			if (op_value(op, (fgk_u64)e->r_addend + (fgk_u64)dT,
				     P + (fgk_u64)dP, &nv)) {
				int err = RFAIL(FGK_ERR_RANGE, "new value out of range for the field",
						0, (fgk_u64)e->r_addend + (fgk_u64)dT);

				if (keep_going(c))
					continue;
				return err;
			}
			if (op_is_insn(op))
				nv = op_put(op, cur, nv);
#undef RFAIL
			c->stats.rela_applied++;
			if (check_only)
				continue;
			if (nv != cur) {
				c->stats.rela_changed++;
				if (w == 8)
					wr64(loc, nv);
				else
					wr32(loc, (fgk_u32)nv);
			}
		}
	}
	return FGK_OK;
}

/* ------------------------------------------------------------------ */
/* Sorted-table state (see "Sorted tables" below).                     */

enum { TS_ABSENT, TS_BAD, TS_EMPTY, TS_UNSORTED, TS_SORTED };

struct fgk_ubstate {
	fgk_u32 *start, *len;	/* per chunk: its run of records, in bytes */
	fgk_u64 pre, suf;	/* end of the prefix records, start of the suffix */
};

struct fgk_tabstate {
	struct fgk_table t;
	const struct fgk_field *kf;	/* key field, NULL: unsorted table */
	fgk_u32 *kc;			/* key chunks from the scan (relocated keys) */
	fgk_u32 *run_start, *run_len;	/* per chunk */
	struct fgk_ubstate *ub;		/* per companion, for ULEB_RECORDS */
	fgk_u64 prefix, suffix;		/* runs are entries [prefix, suffix) */
	fgk_s64 smin, smax;		/* canonical values of the changing fields: */
	fgk_u64 umin, umax;		/* signed and unsigned int ones */
	unsigned char state, ready, bound_ok;
};

struct fgk_trange {
	fgk_u64 lo, hi;			/* [lo, hi) within the section */
	fgk_u32 sectref, table;
	fgk_s32 comp;			/* companion index, -1: the primary array */
};

/* ------------------------------------------------------------------ */
/* Packed runtime entries (fgkaslr.h, §7.9).                           */

struct pk_rd {
	const fgk_u8 *p, *end;
};

/* Minimal ULEB128 of at most 64 bits. */
static FGK_NOINLINE int rd_uleb_slow(struct pk_rd *r, fgk_u64 *out)
{
	const fgk_u8 *p = r->p;
	fgk_u64 v = 0;
	unsigned int sh;
	fgk_u8 b;

	for (sh = 0; ; sh += 7) {
		if (p == r->end)
			return -1;
		b = *p++;
		if (sh == 63 && b > 1)
			return -1;	/* more than 64 bits */
		v |= (fgk_u64)(b & 0x7f) << sh;
		if (!(b & 0x80))
			break;
	}
	if (sh && !b)
		return -1;	/* overlong */
	r->p = p;
	*out = v;
	return 0;
}

static inline FGK_INLINE_ATTR int rd_uleb(struct pk_rd *r, fgk_u64 *out)
{
	if (r->p != r->end && !(*r->p & 0x80)) {
		*out = *r->p++;
		return 0;
	}
	return rd_uleb_slow(r, out);
}

/* Minimal SLEB128 of at most 64 bits. */
static FGK_NOINLINE int rd_sleb(struct pk_rd *r, fgk_s64 *out)
{
	const fgk_u8 *p = r->p;
	fgk_u64 v = 0;
	unsigned int sh = 0;
	fgk_u8 b, prev = 0;

	for (;;) {
		if (p == r->end)
			return -1;
		b = *p++;
		if (sh == 63 && b != 0 && b != 0x7f)
			return -1;	/* more than 64 bits */
		v |= (fgk_u64)(b & 0x7f) << sh;
		sh += 7;
		if (!(b & 0x80))
			break;
		prev = b;
	}
	/* a last byte that only repeats the sign of the one before */
	if (sh > 7 && ((b == 0 && !(prev & 0x40)) || (b == 0x7f && (prev & 0x40))))
		return -1;
	if (sh < 64 && (b & 0x40))
		v |= ~(fgk_u64)0 << sh;
	r->p = p;
	*out = (fgk_s64)v;
	return 0;
}

static int rd_u8(struct pk_rd *r, unsigned int *out)
{
	if (r->p == r->end)
		return -1;
	*out = *r->p++;
	return 0;
}

static fgk_s64 sext(fgk_u64 v, unsigned int bits)
{
	fgk_u64 m = (fgk_u64)1 << (bits - 1);

	return (fgk_s64)((v ^ m) - m);
}

enum { PK_CHECK, PK_APPLY, PK_SCAN, PK_WALK };

struct pk_grp {
	struct fgk_ctx *c;
	struct pk_rd *r;
	fgk_u8 *data;		/* section contents, NULL if absent */
	fgk_u64 addr, size;	/* canonical sh_addr, sh_size */
	fgk_u32 sr, kind, t;	/* sectref, FGK_* relocation kind, target chunk */
	unsigned int op, shift;
	int targets, in_rand, verify, none;
	fgk_s64 dT;
	fgk_u64 wlo, wlen;	/* the band a target window must (not, if none) meet */
	fgk_u64 tprev;		/* TARGETS: T_prev of the group's first entry */
	fgk_u64 index;		/* stream position of the current entry */
	fgk_u64 nfail, changed;
	const struct fgk_trange *tr;	/* table ranges in this section */
	unsigned int ntr;
	fgk_u64 tr_lo, tr_len;
	int (*cb)(void *arg, const struct fgk_pentry *e);
	void *arg;
	struct fgk_pstats *st;
};

static int pk_fail(struct pk_grp *g, int status, const char *what, fgk_u64 off,
		   fgk_u64 x, fgk_u64 y)
{
	return fail(g->c, status, what, g->sr, FGK_NO_TABLE, g->index, off, x, y);
}

#define PK_BAD(g, what, off)	pk_fail((g), FGK_ERR_RELA, (what), (off), 0, (g)->kind)

/* A failed check of one entry: stop, or with CHECK_ONLY|KEEP_GOING go on. */
static FGK_NOINLINE int pk_efail(struct pk_grp *g, int status, const char *what,
				 fgk_u64 off, fgk_u64 x, fgk_u64 y)
{
	int err = pk_fail(g, status, what, off, x, y);

	g->nfail++;
	return keep_going(g->c) ? FGK_OK : err;
}

/* Does the window [lo, lo + wlen) of targets fit the group's chunk? */
static inline FGK_INLINE_ATTR int pk_win_ok(const struct pk_grp *g, fgk_u64 lo, fgk_u64 wlen)
{
	return (g->wlo - lo < wlen || lo - g->wlo < g->wlen) != g->none;
}

static FGK_NOINLINE int pk_straddles(const struct fgk_ctx *c, fgk_u64 P, unsigned int w)
{
	return fgk_chunk_of(c, P) != fgk_chunk_of(c, P + w - 1);
}

/*
 * The target an instruction immediate encodes at P, and the width of the
 * window of targets it allows (4 KiB for ADRP and FGK_RISCV_PCREL_HI20).
 */
static int insn_target(unsigned int op, fgk_u64 imm, fgk_u64 P, fgk_u64 *T, fgk_u64 *wlen)
{
	*wlen = 1;
	switch (op) {
	case OP_A64_CALL26:
		*T = P + (fgk_u64)(sext(imm, 26) * 4);
		return 0;
	case OP_A64_ADRP:
	case OP_A64_ADRP_NC:
		*T = (P & ~0xfffull) + (fgk_u64)(sext(imm, 21) * 4096);
		*wlen = 4096;
		return 0;
	case OP_RV_PCREL_HI20:
		*T = P + (fgk_u64)(sext(imm, 20) * 4096) - 0x800ull;
		*wlen = 4096;
		return 0;
	default:
		return -1;
	}
}

int fgk_reloc_target(unsigned int kind, fgk_u64 field, fgk_u64 P, fgk_u64 *T)
{
	unsigned int op = reloc_op(kind);
	fgk_u64 imm, wlen;

	switch (op) {
	case OP_ABS64:
		*T = field;
		return 0;
	case OP_ABS32:
		*T = (fgk_u32)field;
		return 0;
	case OP_ABS32S:
		*T = (fgk_u64)(fgk_s64)(fgk_s32)field;
		return 0;
	case OP_REL32:
		*T = P + (fgk_u64)(fgk_s64)(fgk_s32)field;
		return 0;
	case OP_REL64:
		*T = P + field;
		return 0;
	default:
		if (!op_is_insn(op) || op_get(op, field, &imm))
			return -1;
		return insn_target(op, imm, P, T, &wlen);
	}
}

/* Instruction ops outside TARGETS blocks: T from the field (window base for ADRP/HI20). */
static FGK_NOINLINE int pk_insn(struct pk_grp *g, fgk_u8 *loc, fgk_u64 off,
				fgk_u64 P, fgk_s64 dP, int mode)
{
	unsigned int op = g->op;
	fgk_u32 cur = rd32(loc), nw;
	fgk_u64 imm, T, wlen, nv;

	if (op_get(op, cur, &imm))
		return pk_efail(g, FGK_ERR_VERIFY, "instruction does not match its relocation kind",
				off, g->kind, cur);
	if (insn_target(op, imm, P, &T, &wlen))
		return PK_BAD(g, "relocation kind needs a TARGETS block", off);
	if ((mode == PK_CHECK || g->verify) && !pk_win_ok(g, T, wlen))
		return pk_efail(g, FGK_ERR_VERIFY, "field does not encode a target in its chunk",
				off, g->wlo, T);
	if (op_value_insn(op, T + (fgk_u64)g->dT, P + (fgk_u64)dP, &nv))
		return pk_efail(g, FGK_ERR_RANGE, "new value out of range for the field",
				off, 0, T + (fgk_u64)g->dT);
	if (mode == PK_APPLY) {
		nw = (fgk_u32)op_put(op, cur, nv);
		if (nw != cur) {
			wr32(loc, nw);
			g->changed++;
		}
	}
	return FGK_OK;
}

/* TARGETS entries: T is explicit, the field must decode to it (as for RELA). */
static FGK_NOINLINE int pk_target(struct pk_grp *g, fgk_u8 *loc, fgk_u64 off,
				  fgk_u64 T, fgk_u64 P, fgk_s64 dP, int mode)
{
	unsigned int op = g->op, w = op_width(op);
	fgk_u64 cur = w == 8 ? rd64(loc) : rd32(loc), want = 0, nv;
	int insn = op_is_insn(op);

	if ((mode == PK_CHECK || g->verify) &&
	    (op_value(op, T, P, &want) ||
	     (insn ? !op_insn_holds(op, cur, want) : cur != want)))
		return pk_efail(g, FGK_ERR_VERIFY, "field does not decode to the canonical value",
				off, want, cur);
	if (op_value(op, T + (fgk_u64)g->dT, P + (fgk_u64)dP, &nv))
		return pk_efail(g, FGK_ERR_RANGE, "new value out of range for the field",
				off, 0, T + (fgk_u64)g->dT);
	if (insn)
		nv = op_put(op, cur, nv);
	if (mode == PK_APPLY && nv != cur) {
		if (w == 8)
			wr64(loc, nv);
		else
			wr32(loc, (fgk_u32)nv);
		g->changed++;
	}
	return FGK_OK;
}

static int scan_entry(struct fgk_ctx *c, const struct fgk_trange *r, fgk_u64 off,
		      unsigned int op, unsigned int kind, unsigned int w,
		      fgk_u32 tchunk, fgk_u64 index);

/* A place near a table range: let the table scan see it. */
static FGK_NOINLINE int pk_scan(struct pk_grp *g, fgk_u64 off, unsigned int w)
{
	unsigned int i;
	int err;

	for (i = 0; i < g->ntr; i++) {
		const struct fgk_trange *r = &g->tr[i];

		if (off + w <= r->lo || off >= r->hi)
			continue;
		err = scan_entry(g->c, r, off, g->op, g->kind, w, g->t, g->index);
		if (err)
			return err;
	}
	return FGK_OK;
}

static FGK_NOINLINE int pk_walk_entry(struct pk_grp *g, fgk_u64 off, fgk_u64 T)
{
	struct fgk_pentry e;

	if (!g->cb)
		return 0;
	e.sectref = g->sr;
	e.kind = g->kind;
	e.tchunk = g->t;
	e.offset = off;
	e.targets = g->targets;
	e.has_target = g->targets;
	e.target = g->targets ? T : 0;
	e.index = g->index;
	if (!g->targets && g->data) {
		const fgk_u8 *p = g->data + off;
		unsigned int w = op_width(g->op);

		if (!fgk_reloc_target(g->kind, w == 8 ? rd64(p) : rd32(p),
				      g->addr + off, &e.target))
			e.has_target = 2;
	}
	return g->cb(g->arg, &e);
}

/*
 * The entries of one group. Inlined with constant op, mode and targets
 * for the common data ops, so that the loop has no per-entry dispatch,
 * and with everything it needs in locals: the field stores may alias any
 * memory (the kernel builds with -fno-strict-aliasing), so state behind a
 * pointer would make a chain of reloads through every entry.
 */
static inline FGK_INLINE_ATTR int pk_run(struct pk_grp *g, fgk_u64 count, const unsigned int op,
			     const int mode, const int targets)
{
	struct fgk_ctx *c = g->c;
	struct pk_rd *r = g->r;
	const fgk_u8 *p = r->p, *const end = r->end;
	const unsigned int w = op_width(op), shift = g->shift;
	const fgk_u64 lim = g->size - w;	/* g->size >= w */
	const int check = mode == PK_CHECK || (mode == PK_APPLY && g->verify);
	const fgk_s64 dT = g->dT;
	const fgk_u64 addr = g->addr, wlo = g->wlo, wlen = g->wlen;
	const fgk_u64 tr_lo = g->tr_lo, tr_len = g->tr_len;
	const fgk_u64 rstart = c->rand_start, rsize = c->rand_size;
	const fgk_s32 *const gd = c->have_perm ? c->gdelta : 0;
	fgk_u8 *const data = g->data;
	const int none = g->none, in_rand = g->in_rand, moved = c->moved;
	const fgk_u64 idx0 = g->index;
	fgk_u64 off = 0, T = g->tprev, i, changed = 0;
	const char *what;
	int err = FGK_OK;

#define PK_SYNC()	do { r->p = p; g->index = idx0 + i; } while (0)
#define PK_WIN_OK(lo)	((wlo - (lo) < 1 || (lo) - wlo < wlen) != none)
	for (i = 0; i < count; i++) {
		const fgk_u8 *p0 = p;
		fgk_u64 pd, step, P;
		fgk_s64 dP = 0;
		fgk_u8 *loc;

		if (end - p >= 2 && !(p[0] & p[1] & 0x80)) {
			/*
			 * One or two bytes without a branch on which: a third
			 * of the place deltas need two (and most of the rest
			 * one), unpredictably.
			 */
			unsigned int b0 = p[0], b1 = p[1], c0 = b0 >> 7;

			if (c0 && !b1)
				goto malformed;		/* overlong */
			pd = (b0 & 0x7f) | ((fgk_u64)(b1 & (0u - c0)) << 7);
			p += 1 + c0;
		} else {
			r->p = p;
			if (rd_uleb_slow(r, &pd))
				goto malformed;
			p = r->p;
		}
		if (pd > (lim >> shift))
			goto outside;
		step = pd << shift;
		if (i && step < w)
			goto overlap;
		if (step > lim - off)
			goto outside;
		off += step;
		if (mode == PK_WALK && g->st)
			g->st->entry_bytes += (fgk_u64)(p - p0);
		if (targets) {
			fgk_s64 td;

			p0 = p;
			r->p = p;
			if (rd_sleb(r, &td))
				goto malformed;
			p = r->p;
			T += (fgk_u64)td;
			if (mode == PK_WALK && g->st) {
				g->st->target_bytes += (fgk_u64)(p - p0);
				g->st->targets++;
			}
		}
		if (mode == PK_WALK) {
			PK_SYNC();
			err = pk_walk_entry(g, off, T);
			if (err)
				goto out;
			continue;
		}
		if (mode == PK_SCAN || mode == PK_CHECK) {
			if (off - tr_lo < tr_len) {
				PK_SYNC();
				err = pk_scan(g, off, w);
				if (err)
					goto out;
			}
			if (mode == PK_SCAN)
				continue;
		}
		P = addr + off;
		if (in_rand) {
			fgk_u64 ro = P - rstart;

			if (ro < rsize) {
				if ((ro & (FGK_GRANULE - 1)) > FGK_GRANULE - w &&
				    pk_straddles(c, P, w))
					goto straddle;
				if (gd)
					dP = (fgk_s64)gd[ro >> FGK_GRANULE_SHIFT] * (fgk_s64)FGK_GRANULE;
			} else if (P + (w - 1) - rstart < rsize) {
				goto straddle;
			}
		}
		/* the place moves with its chunk */
		loc = data + off + (moved ? dP : 0);
		if (targets) {
			PK_SYNC();
			err = pk_target(g, loc, off, T, P, dP, mode);
			if (err)
				goto out;
		} else if (op == OP_REL32 || op == OP_ABS32 || op == OP_ABS32S) {
			fgk_u32 cur = rd32(loc);
			fgk_s64 v = op == OP_ABS32 ? (fgk_s64)cur : (fgk_s64)(fgk_s32)cur;
			fgk_u64 t = op == OP_REL32 ? P + (fgk_u64)v : (fgk_u64)v;
			fgk_s64 nv;

			if (check && !PK_WIN_OK(t)) {
				PK_SYNC();
				err = pk_efail(g, FGK_ERR_VERIFY,
					       "field does not encode a target in its chunk",
					       off, wlo, t);
				if (err)
					goto out;
				continue;
			}
			nv = v + dT - (op == OP_REL32 ? dP : 0);
			if (op == OP_ABS32 ? (nv < 0 || nv > 0xffffffffll) :
			    (nv < FGK_S32_MIN || nv > FGK_S32_MAX)) {
				PK_SYNC();
				err = pk_efail(g, FGK_ERR_RANGE, "new value out of range for the field",
					       off, 0, (fgk_u64)nv);
				if (err)
					goto out;
				continue;
			}
			if (mode == PK_APPLY && (fgk_u32)nv != cur) {
				wr32(loc, (fgk_u32)nv);
				changed++;
			}
		} else if (op == OP_ABS64 || op == OP_REL64) {
			fgk_u64 cur = rd64(loc);
			fgk_u64 t = op == OP_REL64 ? P + cur : cur;
			fgk_s64 d = dT - (op == OP_REL64 ? dP : 0);

			if (check && !PK_WIN_OK(t)) {
				PK_SYNC();
				err = pk_efail(g, FGK_ERR_VERIFY,
					       "field does not encode a target in its chunk",
					       off, wlo, t);
				if (err)
					goto out;
				continue;
			}
			if (mode == PK_APPLY && d) {
				wr64(loc, cur + (fgk_u64)d);
				changed++;
			}
		} else {
			PK_SYNC();
			err = pk_insn(g, loc, off, P, dP, mode);
			if (err)
				goto out;
		}
	}
out:
	PK_SYNC();
	g->changed += changed;
	return err;

malformed:
	what = "packed stream malformed";
	goto bad;
outside:
	what = "place outside its section";
	goto bad;
overlap:
	what = "places not increasing or overlapping";
	goto bad;
straddle:
	what = "place straddles a chunk boundary";
bad:
	PK_SYNC();
	g->changed += changed;
	return PK_BAD(g, what, off);
#undef PK_WIN_OK
#undef PK_SYNC
}

static FGK_NOINLINE int pk_group(struct pk_grp *g, fgk_u64 count, int mode)
{
	unsigned int op = g->op;

	if (mode == PK_WALK)
		return pk_run(g, count, op, PK_WALK, g->targets);
	if (mode == PK_SCAN || !g->data)
		return pk_run(g, count, op, PK_SCAN, g->targets);
	if (g->targets)
		return mode == PK_CHECK ? pk_run(g, count, op, PK_CHECK, 1) :
					  pk_run(g, count, op, PK_APPLY, 1);
	if (mode == PK_CHECK) {
		switch (op) {
		case OP_REL32:
			return pk_run(g, count, OP_REL32, PK_CHECK, 0);
		case OP_ABS64:
			return pk_run(g, count, OP_ABS64, PK_CHECK, 0);
		case OP_ABS32:
			return pk_run(g, count, OP_ABS32, PK_CHECK, 0);
		case OP_ABS32S:
			return pk_run(g, count, OP_ABS32S, PK_CHECK, 0);
		case OP_REL64:
			return pk_run(g, count, OP_REL64, PK_CHECK, 0);
		default:
			return pk_run(g, count, op, PK_CHECK, 0);
		}
	}
	switch (op) {
	case OP_REL32:
		return pk_run(g, count, OP_REL32, PK_APPLY, 0);
	case OP_ABS64:
		return pk_run(g, count, OP_ABS64, PK_APPLY, 0);
	case OP_ABS32:
		return pk_run(g, count, OP_ABS32, PK_APPLY, 0);
	case OP_ABS32S:
		return pk_run(g, count, OP_ABS32S, PK_APPLY, 0);
	case OP_REL64:
		return pk_run(g, count, OP_REL64, PK_APPLY, 0);
	default:
		return pk_run(g, count, op, PK_APPLY, 0);
	}
}

/* The table ranges in the block's section, for the scan. */
static void pk_ranges(const struct fgk_ctx *c, struct pk_grp *g, int mode)
{
	fgk_u64 lo = ~0ull, hi = 0;
	unsigned int i, j;

	g->tr = 0;
	g->ntr = 0;
	g->tr_lo = g->tr_len = 0;
	if ((mode != PK_CHECK && mode != PK_SCAN) || !c->tr)
		return;
	for (i = 0; i < c->ntr && c->tr[i].sectref < g->sr; i++)
		;
	for (j = i; j < c->ntr && c->tr[j].sectref == g->sr; j++) {
		if (c->tr[j].lo < lo)
			lo = c->tr[j].lo;
		if (c->tr[j].hi > hi)
			hi = c->tr[j].hi;
	}
	if (i == j)
		return;
	g->tr = &c->tr[i];
	g->ntr = j - i;
	g->tr_lo = lo > 7 ? lo - 7 : 0;		/* places of up to 8 bytes */
	g->tr_len = hi - g->tr_lo;
}

/*
 * One pass over the packed stream: PK_CHECK validates everything (and
 * scans the table ranges), PK_APPLY patches, PK_SCAN only scans the table
 * ranges, PK_WALK reports the entries. The syntax is checked in every mode.
 */
static int pk_pass(struct fgk_ctx *c, int mode,
		   int (*cb)(void *arg, const struct fgk_pentry *e), void *arg,
		   struct fgk_pstats *st)
{
	struct pk_rd r;
	struct pk_grp g;
	fgk_u64 nent = 0, prev_key = 0;
	int first = 1, err;

	FGK_MEMSET(&g, 0, sizeof(g));
	g.c = c;
	g.r = &r;
	g.cb = cb;
	g.arg = arg;
	g.st = st;
	g.verify = mode == PK_APPLY && (c->flags & FGK_AF_VERIFY);
	r.p = c->packed;
	r.end = c->packed + c->packed_size;
	while (r.p != r.end) {
		const fgk_u8 *p0 = r.p;
		fgk_u64 sr, ng, gi, t, key;
		unsigned int kind = 0, op, flags = 0, w;

		g.sr = FGK_NO_SECTREF;
		g.kind = 0;
		g.op = 0;
		g.index = nent;
		if (rd_uleb(&r, &sr) || rd_u8(&r, &kind) || rd_u8(&r, &flags) ||
		    rd_uleb(&r, &ng))
			return PK_BAD(&g, "packed block header truncated or malformed", 0);
		if (!kind)
			return PK_BAD(&g, "zero relocation kind in packed block", 0);
		g.kind = kind;
		if (sr >= c->nsectrefs || !sr_alloc(c, (fgk_u32)sr))
			return pk_fail(&g, FGK_ERR_RELA, "packed block for a bad sectref", 0,
				       c->nsectrefs, sr);
		g.sr = (fgk_u32)sr;
		op = reloc_op(kind);
		w = op_width(op);
		if (!w)
			return pk_fail(&g, FGK_ERR_KIND, "unsupported relocation kind",
				       0, 0, kind);
		g.op = op;
		if (flags & ~(FGK_PB_SHIFT | FGK_PB_TARGETS))
			return PK_BAD(&g, "unknown packed block flags", 0);
		g.targets = !!(flags & FGK_PB_TARGETS);
		g.shift = flags & FGK_PB_SHIFT;
		if (!ng)
			return PK_BAD(&g, "empty packed block", 0);
		key = (sr << 9) | ((fgk_u64)kind << 1) | (fgk_u64)g.targets;
		if (!first && key <= prev_key)
			return PK_BAD(&g, "packed blocks not sorted, or repeated", 0);
		first = 0;
		prev_key = key;
		g.addr = c->sectrefs[sr].addr;
		g.size = c->sectrefs[sr].size;
		g.data = c->sects ? c->sects[sr].data : 0;
		if (g.size < w)
			return PK_BAD(&g, "place outside its section", 0);
		g.in_rand = sr == c->hdr->rand_sectref;
		pk_ranges(c, &g, mode);
		if (st) {
			st->blocks++;
			st->block_bytes += (fgk_u64)(r.p - p0);
		}
		t = ~0ull;
		for (gi = 0; gi < ng; gi++) {
			fgk_u64 td, cnt;

			p0 = r.p;
			g.index = nent;
			if (rd_uleb(&r, &td))
				return PK_BAD(&g, "packed group header truncated or malformed", 0);
			if (!td)
				return PK_BAD(&g, "packed groups not ordered", 0);
			if (td > (fgk_u64)c->nchunks - t)
				return pk_fail(&g, FGK_ERR_RELA, "target chunk out of range", 0,
					       c->nchunks, t + td);
			t += td;
			if (t > c->nchunks)
				return PK_BAD(&g, "target chunk out of range", 0);
			if (rd_uleb(&r, &cnt) || !cnt || cnt > c->npacked - nent)
				return pk_fail(&g, FGK_ERR_RELA, "bad packed group size", 0,
					       c->npacked - nent, cnt);
			g.t = t == c->nchunks ? FGK_CHUNK_NONE : (fgk_u32)t;
			g.dT = fgk_delta(c, g.t);
			g.none = g.t == FGK_CHUNK_NONE;
			if (g.none) {
				g.wlo = c->rand_start;
				g.wlen = c->rand_size - FGK_GUARD;
				g.tprev = c->rand_start + c->rand_size;
			} else {
				g.wlo = chunk_start(c, g.t) - FGK_GUARD;
				g.wlen = ((fgk_u64)c->chunks[g.t].ngranules << FGK_GRANULE_SHIFT) +
					 2 * FGK_GUARD;
				g.tprev = chunk_start(c, g.t);
			}
			if (st) {
				st->groups++;
				st->group_bytes += (fgk_u64)(r.p - p0);
				st->entries += cnt;
			}
			g.nfail = g.changed = 0;
			err = pk_group(&g, cnt, mode);
			nent += cnt;
			if (mode == PK_CHECK || mode == PK_APPLY) {
				c->stats.rela_total += cnt;
				if (!g.data) {
					c->stats.rela_absent += cnt;
				} else {
					c->stats.rela_applied += cnt - g.nfail;
					c->stats.rela_changed += g.changed;
				}
			}
			if (err)
				return err;
		}
	}
	if (nent != c->npacked) {
		g.sr = FGK_NO_SECTREF;
		g.kind = 0;
		g.index = nent;
		return pk_fail(&g, FGK_ERR_RELA, "packed entry count mismatch", 0, c->npacked, nent);
	}
	return FGK_OK;
}

int fgk_packed_walk(struct fgk_ctx *c,
		    int (*cb)(void *arg, const struct fgk_pentry *e), void *arg,
		    struct fgk_pstats *st)
{
	if (st)
		FGK_MEMSET(st, 0, sizeof(*st));
	return pk_pass(c, PK_WALK, cb, arg, st);
}

int fgk_ctx_relocate(struct fgk_ctx *c)
{
	int err = FGK_OK;

	if (!c->have_perm)
		return FAIL(c, FGK_ERR_PERM, "no permutation");
	if (c->packed_size)
		err = pk_pass(c, PK_APPLY, 0, 0, 0);
	if (!err)
		err = do_relocs(c, 0);
	if (!err)
		c->relocated = 1;
	return err;
}

/* ------------------------------------------------------------------ */
/* Sorted tables (§7.8, §8.2 step 3).                                  */

/*
 * fgk_ctx_verify() analyses every table once (key chunks, runs, companion
 * record boundaries, range bounds) and fgk_ctx_resort() reuses that, so
 * that the re-sort needs no checks that could fail halfway.
 */
static void tables_perm_changed(struct fgk_ctx *c)
{
	fgk_u32 ti;

	for (ti = 0; c->tabs && ti < c->nsorted; ti++)
		c->tabs[ti].bound_ok = 0;
}

static fgk_u64 rela_lower_bound(const struct fgk_ctx *c,
				const struct fgk_relasec *rs, fgk_u64 n,
				fgk_u32 sr, fgk_u64 off)
{
	fgk_u64 lo = 0, hi = n;

	while (lo < hi) {
		fgk_u64 mid = lo + (hi - lo) / 2;

		if (rela_cmp(c, &rs->ent[mid], sr, off) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static const struct fgk_field *field_at(const struct fgk_table *t,
					fgk_u64 fo, unsigned int w)
{
	fgk_u32 i;

	for (i = 0; i < t->d->nfields; i++) {
		const struct fgk_field *f = &t->f[i];

		if (fo < (fgk_u64)f->offset + fgk_fk_width(f->kind) &&
		    f->offset < fo + w)
			return f;
	}
	return 0;
}

static int fk_matches_op(unsigned int fk, unsigned int op)
{
	switch (fk) {
	case FGK_FK_REL32:
		return op == OP_REL32;
	case FGK_FK_ABS64:
		return op == OP_ABS64;
	case FGK_FK_ABS32:
		return op == OP_ABS32 || op == OP_ABS32S;
	default:	/* SOFF32/UOFF32 fields must be BYADDR */
		return 0;
	}
}

/*
 * An FG relocation whose place [off, off + w) meets a table range: record
 * the key chunk of a relocated key field, and reject what the re-sort would
 * break (BYADDR fields, PC-relative values in bytes copied verbatim,
 * anything in a companion but absolute values within PARALLEL entries).
 */
static int scan_entry(struct fgk_ctx *c, const struct fgk_trange *r, fgk_u64 off,
		      unsigned int op, unsigned int kind, unsigned int w,
		      fgk_u32 tchunk, fgk_u64 index)
{
	struct fgk_tabstate *ts = &c->tabs[r->table];
	const struct fgk_field *f;
	fgk_u64 es = ts->t.d->entsize, i, fo;

#define XFAIL(what, idx) fail(c, FGK_ERR_TABLE, (what), r->sectref, r->table, (idx), off, 0, kind)
	if (r->comp >= 0) {
		const struct fgk_companion *cp = &ts->t.cp[r->comp];

		if (cp->kind != FGK_CK_PARALLEL || op_is_pcrel(op))
			return XFAIL("FG relocation inside a companion array", index);
		if (off < r->lo || (off - r->lo) % cp->entsize + w > cp->entsize)
			return XFAIL("FG relocation straddles companion entries", index);
		return FGK_OK;
	}
	if (off < r->lo)
		return XFAIL("FG relocation straddles table entries", 0);
	i = (off - r->lo) / es;
	fo = (off - r->lo) % es;
	if (fo + w > es)
		return XFAIL("FG relocation straddles table entries", i);
	f = field_at(&ts->t, fo, w);
	if (!f) {
		if (ts->kf && op_is_pcrel(op))
			return XFAIL("PC-relative FG relocation in an unlisted field", i);
		return FGK_OK;
	}
	if (f->offset != fo || fgk_fk_width(f->kind) != w || !fk_matches_op(f->kind, op))
		return XFAIL("FG relocation does not match the table field", i);
	if (f->flags & FGK_FF_BYADDR)
		return XFAIL("FG relocation on a BYADDR field", i);
	if ((f->flags & FGK_FF_KEY) && ts->kc)
		ts->kc[i] = tchunk;
	return FGK_OK;
#undef XFAIL
}

/* The same for the entries of .gnu.fgkaslr.rela. */
static int scan_rela(struct fgk_ctx *c)
{
	unsigned int i, ri;
	int err;

	for (i = 0; i < c->ntr; i++) {
		const struct fgk_trange *r = &c->tr[i];

		for (ri = 0; ri < c->nrela; ri++) {
			const struct fgk_relasec *rs = &c->rela[ri];
			fgk_u64 n = (c->flags & FGK_AF_RUNTIME) ? rs->nalloc : rs->n;
			fgk_u64 k = rela_lower_bound(c, rs, n, r->sectref, r->lo > 7 ? r->lo - 7 : 0);

			for (; k < n; k++) {
				const struct fgk_rela *e = &rs->ent[k];
				unsigned int kind = FGK_R_KIND(e->r_info);
				unsigned int op = reloc_op(kind);
				unsigned int w = op_width(op);

				if (FGK_R_SECTREF(e->r_info) != r->sectref || e->r_offset >= r->hi)
					break;
				if (e->r_offset + w <= r->lo)
					continue;
				err = scan_entry(c, r, e->r_offset, op, kind, w,
						 FGK_R_TCHUNK(e->r_info), k);
				if (err)
					return err;
			}
		}
	}
	return FGK_OK;
}

/* Parse one ULEB128 record header at s[off]; returns the record size. */
static FGK_NOINLINE int uleb_record_slow(const fgk_u8 *s, fgk_u64 size, fgk_u64 off,
					 fgk_u64 *len);

static inline FGK_INLINE_ATTR int uleb_record(const fgk_u8 *s, fgk_u64 size, fgk_u64 off, fgk_u64 *len)
{
	if (off < size && !(s[off] & 0x80)) {
		if (s[off] > size - off - 1)
			return -1;
		*len = 1 + (fgk_u64)s[off];
		return 0;
	}
	return uleb_record_slow(s, size, off, len);
}

static FGK_NOINLINE int uleb_record_slow(const fgk_u8 *s, fgk_u64 size, fgk_u64 off,
					 fgk_u64 *len)
{
	fgk_u64 v = 0;
	unsigned int shift = 0;
	fgk_u64 p = off;

	for (;;) {
		fgk_u8 b;

		if (p >= size || shift > 56)
			return -1;
		b = s[p++];
		v |= (fgk_u64)(b & 0x7f) << shift;
		if (!(b & 0x80))
			break;
		shift += 7;
	}
	if (v > size - p)
		return -1;
	*len = (p - off) + v;
	return 0;
}

/* Per-table state kept from the analysis to the re-sort: once per context. */
static int tables_alloc(struct fgk_ctx *c)
{
	fgk_u64 n4 = 4ull * c->nchunks;
	fgk_u32 ti, j;

	if (c->tabs || !c->nsorted)
		return FGK_OK;
	c->tabs = salloc(c, (fgk_u64)c->nsorted * sizeof(*c->tabs));
	if (!c->tabs)
		return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the tables");
	FGK_MEMSET(c->tabs, 0, (fgk_u64)c->nsorted * sizeof(*c->tabs));
	for (ti = 0; ti < c->nsorted; ti++) {
		struct fgk_tabstate *ts = &c->tabs[ti];

		fgk_table_get(c, ti, &ts->t);	/* validated by fgk_ctx_init_meta() */
		for (j = 0; j < ts->t.d->nfields; j++)
			if (ts->t.f[j].flags & FGK_FF_KEY)
				ts->kf = &ts->t.f[j];
		if (!ts->kf)
			continue;
		ts->run_start = salloc(c, n4);
		ts->run_len = salloc(c, n4);
		ts->ub = salloc(c, ts->t.d->ncompanions * (fgk_u64)sizeof(*ts->ub));
		if (!ts->run_start || !ts->run_len || !ts->ub)
			return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the tables");
		for (j = 0; j < ts->t.d->ncompanions; j++) {
			ts->ub[j].start = ts->ub[j].len = 0;
			if (ts->t.cp[j].kind != FGK_CK_ULEB_RECORDS)
				continue;
			ts->ub[j].start = salloc(c, n4);
			ts->ub[j].len = salloc(c, n4);
			if (!ts->ub[j].start || !ts->ub[j].len)
				return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the tables");
		}
	}
	return FGK_OK;
}

/* Arrays of a table: inside their sections, outside the region, disjoint. */
static int table_preamble(struct fgk_ctx *c, fgk_u32 ti, struct fgk_tabstate *ts)
{
	const struct fgk_sorted *d = ts->t.d;
	const struct fgk_sect *s = &c->sects[d->sectref];
	fgk_u64 count = d->count, es = d->entsize;
	fgk_u32 j, k;

	ts->ready = 0;
	ts->state = TS_BAD;
	if (!s->data || ((c->flags & FGK_AF_RUNTIME) && !(s->flags & FGK_SR_ALLOC))) {
		ts->state = TS_ABSENT;
		return FGK_OK;
	}
#define TFAIL(what, x, y) fail(c, FGK_ERR_TABLE, (what), d->sectref, ti, FGK_NO_INDEX, d->offset, (x), (y))
	if (d->offset > s->size || count * es > s->size - d->offset)
		return TFAIL("primary array outside its section", s->size, d->offset);
	if (overlaps_region(c, d->sectref, d->offset, count * es))
		return TFAIL("primary array inside the randomized region", 0, 0);
#undef TFAIL
	for (j = 0; j < d->ncompanions; j++) {
		const struct fgk_companion *cp = &ts->t.cp[j];
		const struct fgk_sect *cs = &c->sects[cp->sectref];

#define CFAIL(what, x, y) fail(c, FGK_ERR_TABLE, (what), cp->sectref, ti, j, cp->offset, (x), (y))
		if (!cs->data)
			return CFAIL("companion section absent", 0, 0);
		if (cp->offset > cs->size || cp->size > cs->size - cp->offset)
			return CFAIL("companion outside its section", cs->size, cp->size);
		if (overlaps_region(c, cp->sectref, cp->offset, cp->size))
			return CFAIL("companion inside the randomized region", 0, 0);
		if (cp->sectref == d->sectref && cp->offset < d->offset + count * es &&
		    d->offset < cp->offset + cp->size)
			return CFAIL("companion overlaps the primary array", 0, 0);
		for (k = 0; k < j; k++) {
			const struct fgk_companion *o = &ts->t.cp[k];

			if (o->sectref == cp->sectref && o->offset < cp->offset + cp->size &&
			    cp->offset < o->offset + o->size)
				return CFAIL("companions overlap", 0, 0);
		}
		if (cp->kind == FGK_CK_ULEB_RECORDS && cp->size > 0xffffffffull)
			return CFAIL("ULEB_RECORDS stream too large", 0, cp->size);
#undef CFAIL
	}
	ts->state = !count ? TS_EMPTY : ts->kf ? TS_SORTED : TS_UNSORTED;
	return FGK_OK;
}

/*
 * Transient state while the relocations are scanned: the table ranges, and
 * the key chunks of tables whose key carries FG relocations.
 */
static int tables_scan_begin(struct fgk_ctx *c)
{
	fgk_u32 ti, j;
	unsigned int n = 0, i, k;

	for (ti = 0; ti < c->nsorted; ti++)
		if (c->tabs[ti].state >= TS_UNSORTED)
			n += 1 + c->tabs[ti].t.d->ncompanions;
	c->tr = salloc(c, (fgk_u64)n * sizeof(*c->tr) + 1);
	if (!c->tr)
		return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the table scan");
	c->ntr = 0;
	for (ti = 0; ti < c->nsorted; ti++) {
		struct fgk_tabstate *ts = &c->tabs[ti];
		const struct fgk_sorted *d = ts->t.d;

		ts->kc = 0;
		if (ts->state < TS_UNSORTED)
			continue;
		c->tr[c->ntr].lo = d->offset;
		c->tr[c->ntr].hi = d->offset + d->count * d->entsize;
		c->tr[c->ntr].sectref = d->sectref;
		c->tr[c->ntr].table = ti;
		c->tr[c->ntr++].comp = -1;
		for (j = 0; j < d->ncompanions; j++) {
			c->tr[c->ntr].lo = ts->t.cp[j].offset;
			c->tr[c->ntr].hi = ts->t.cp[j].offset + ts->t.cp[j].size;
			c->tr[c->ntr].sectref = ts->t.cp[j].sectref;
			c->tr[c->ntr].table = ti;
			c->tr[c->ntr++].comp = (fgk_s32)j;
		}
		if (ts->state == TS_SORTED && !(ts->kf->flags & FGK_FF_BYADDR)) {
			fgk_u64 x;

			ts->kc = salloc(c, 4 * d->count);
			if (!ts->kc)
				return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the table scan");
			for (x = 0; x < d->count; x++)
				ts->kc[x] = FGK_CHUNK_NONE;
		}
	}
	/* by (sectref, lo), for the packed decoder */
	for (i = 1; i < c->ntr; i++) {
		struct fgk_trange x = c->tr[i];

		for (k = i; k > 0 && (c->tr[k - 1].sectref > x.sectref ||
				      (c->tr[k - 1].sectref == x.sectref && c->tr[k - 1].lo > x.lo)); k--)
			c->tr[k] = c->tr[k - 1];
		c->tr[k] = x;
	}
	return FGK_OK;
}

static void tables_scan_end(struct fgk_ctx *c, fgk_u64 mark)
{
	fgk_u32 ti;

	for (ti = 0; c->tabs && ti < c->nsorted; ti++)
		c->tabs[ti].kc = 0;
	c->tr = 0;
	c->ntr = 0;
	c->scratch_used = mark;
}

/* Fields that the re-sort changes: BYADDR fields and, as entries move, REL32. */
static int field_changes(const struct fgk_field *f)
{
	return (f->flags & FGK_FF_BYADDR) || f->kind == FGK_FK_REL32;
}

static inline FGK_INLINE_ATTR void bound_add(struct fgk_tabstate *ts, const struct fgk_field *f,
				 const fgk_u8 *e)
{
	switch (f->kind) {
	case FGK_FK_REL32:
	case FGK_FK_SOFF32: {
		fgk_s64 v = (fgk_s32)rd32(e + f->offset);

		if (v < ts->smin)
			ts->smin = v;
		if (v > ts->smax)
			ts->smax = v;
		break;
	}
	case FGK_FK_UOFF32:
	case FGK_FK_ABS32: {
		fgk_u64 v = rd32(e + f->offset);

		if (v < ts->umin)
			ts->umin = v;
		if (v > ts->umax)
			ts->umax = v;
		break;
	}
	default:
		break;		/* 64-bit fields can't overflow */
	}
}

static void bound_init(struct fgk_tabstate *ts)
{
	ts->smin = FGK_S32_MAX + 1;
	ts->smax = FGK_S32_MIN - 1;
	ts->umin = 0x100000000ull;
	ts->umax = 0;
}

/*
 * Every changing field ends up within [value + dmin - A, value + dmax + A],
 * with A the largest distance an entry moves: if that fits, no new value
 * can be out of range.
 */
static int bound_holds(const struct fgk_ctx *c, const struct fgk_tabstate *ts, fgk_u64 A)
{
	if (ts->smin <= ts->smax &&
	    (ts->smin + c->dmin - (fgk_s64)A < FGK_S32_MIN ||
	     ts->smax + c->dmax + (fgk_s64)A > FGK_S32_MAX))
		return 0;
	if (ts->umin <= ts->umax &&
	    ((fgk_s64)ts->umin + c->dmin < 0 || (fgk_s64)ts->umax + c->dmax > 0xffffffffll))
		return 0;
	return 1;
}

/* The value of a field after adding add, or -1 if it doesn't fit. */
static inline FGK_INLINE_ATTR int fk_add(unsigned int fk, fgk_u8 *p, fgk_s64 add, int write)
{
	fgk_s64 v;

	switch (fk) {
	case FGK_FK_REL32:
	case FGK_FK_SOFF32:
		v = (fgk_s32)rd32(p) + add;
		if (v < FGK_S32_MIN || v > FGK_S32_MAX)
			return -1;
		break;
	case FGK_FK_UOFF32:
	case FGK_FK_ABS32:
		v = (fgk_s64)rd32(p) + add;
		if (v < 0 || v > 0xffffffffll)
			return -1;
		break;
	default:
		if (write)
			wr64(p, rd64(p) + (fgk_u64)add);
		return 0;
	}
	if (write)
		wr32(p, (fgk_u32)v);
	return 0;
}

/* Where entries move: newrun[ch] = first new index of chunk ch's run. */
static void table_newrun(const struct fgk_ctx *c, const struct fgk_tabstate *ts,
			 fgk_u32 *newrun, fgk_u64 *maxmove)
{
	fgk_u64 p = ts->prefix, m = 0;
	fgk_u32 k;

	for (k = 0; k < c->nchunks; k++) {
		fgk_u32 ch = c->perm[k];

		if (newrun)
			newrun[ch] = (fgk_u32)p;
		if (ts->run_len[ch]) {
			fgk_u64 d = p > ts->run_start[ch] ? p - ts->run_start[ch] :
							    ts->run_start[ch] - p;

			if (d > m)
				m = d;
		}
		p += ts->run_len[ch];
	}
	if (maxmove)
		*maxmove = m;
}

/*
 * Exact new values, when bound_holds() is inconclusive. ch and adj give the
 * key chunk and the REL32 adjustment of entries [i0, i0 + n).
 */
static int precise_range(struct fgk_ctx *c, fgk_u32 ti, const struct fgk_tabstate *ts,
			 fgk_u64 i0, fgk_u64 n, fgk_u32 ch, fgk_s64 adj)
{
	const struct fgk_sorted *d = ts->t.d;
	const struct fgk_sect *s = &c->sects[d->sectref];
	fgk_u64 va0 = s->addr + d->offset, es = d->entsize, i;
	fgk_u32 j;

	for (i = i0; i < i0 + n; i++) {
		fgk_u8 *e = s->data + d->offset + i * es;

		for (j = 0; j < d->nfields; j++) {
			const struct fgk_field *f = &ts->t.f[j];
			fgk_s64 a = f->kind == FGK_FK_REL32 ? adj : 0, lo, hi;

			if (!field_changes(f) || (!ts->kf && !(f->flags & FGK_FF_BYADDR)))
				continue;
			if ((f->flags & FGK_FF_BYADDR) && (f->flags & FGK_FF_KEY)) {
				lo = hi = fgk_delta(c, ch);
			} else if (f->flags & FGK_FF_BYADDR) {
				fgk_u64 t = fgk_fk_decode(f->kind, e + f->offset,
							  va0 + i * es + f->offset, d->base);

				lo = hi = fgk_delta(c, fgk_chunk_of(c, t));
			} else if ((f->flags & FGK_FF_KEY) && ch != FGK_CHUNK_NONE) {
				lo = hi = c->relocated ? 0 : fgk_delta(c, ch);
			} else {
				lo = c->relocated ? 0 : c->dmin;	/* FG relocation unknown */
				hi = c->relocated ? 0 : c->dmax;
			}
			if (fk_add(f->kind, e + f->offset, lo + a, 0) ||
			    fk_add(f->kind, e + f->offset, hi + a, 0))
				return fail(c, FGK_ERR_RANGE, "table field out of range after the re-sort",
					    d->sectref, ti, i, d->offset + i * es + f->offset, 0,
					    (fgk_u64)(hi + a));
		}
	}
	return FGK_OK;
}

/* Checks companions; records the record boundaries of ULEB_RECORDS runs. */
static int walk_uleb(struct fgk_ctx *c, fgk_u32 ti, struct fgk_tabstate *ts, fgk_u32 j)
{
	const struct fgk_companion *cp = &ts->t.cp[j];
	const fgk_u8 *p = c->sects[cp->sectref].data + cp->offset;
	struct fgk_ubstate *ub = &ts->ub[j];
	const fgk_u32 *rs = ts->run_start, *rl = ts->run_len;
	fgk_u64 count = ts->t.d->count, i, off = 0, len;
	fgk_u32 smp[4], ns = 0, k, ch;

	for (k = 0; k < ts->t.d->ncompanions; k++) {
		const struct fgk_companion *sc = &ts->t.cp[k];

		if (sc->kind != FGK_CK_SAMPLED_OFFSETS || sc->stream != j)
			continue;
		if (ns == 4)
			return fail(c, FGK_ERR_TABLE, "more than 4 SAMPLED_OFFSETS per stream",
				    cp->sectref, ti, k, cp->offset, 4, k);
		smp[ns++] = k;
	}
	for (ch = 0; ch < c->nchunks && !rl[ch]; ch++)
		;
	ub->pre = ub->suf = cp->size;
#define CFAIL(what, idx, x, y) fail(c, FGK_ERR_TABLE, (what), cp->sectref, ti, (idx), cp->offset, (x), (y))
	for (i = 0; i < count; i++) {
		if (i == ts->prefix)
			ub->pre = off;
		if (i == ts->suffix)
			ub->suf = off;
		if (ch < c->nchunks && i == rs[ch])
			ub->start[ch] = (fgk_u32)off;
		for (k = 0; k < ns; k++) {
			const struct fgk_companion *sc = &ts->t.cp[smp[k]];

			if (!(i & (((fgk_u64)1 << sc->stride_log2) - 1))) {
				fgk_u64 v = rdn(c->sects[sc->sectref].data + sc->offset +
						(i >> sc->stride_log2) * sc->width, sc->width,
						sc->flags & FGK_CF_BIG_ENDIAN);

				if (v != off)
					return CFAIL("SAMPLED_OFFSETS value mismatch", i, off, v);
			}
		}
		if (uleb_record(p, cp->size, off, &len))
			return CFAIL("ULEB_RECORDS stream truncated", i, cp->size, off);
		off += len;
		if (ch < c->nchunks && i + 1 == (fgk_u64)rs[ch] + rl[ch]) {
			ub->len[ch] = (fgk_u32)(off - ub->start[ch]);
			for (ch++; ch < c->nchunks && !rl[ch]; ch++)
				;
		}
	}
	if (off != cp->size)
		return CFAIL("ULEB_RECORDS size mismatch", count, cp->size, off);
#undef CFAIL
	return FGK_OK;
}

static int check_remap(struct fgk_ctx *c, fgk_u32 ti, const struct fgk_tabstate *ts, fgk_u32 j)
{
	const struct fgk_companion *cp = &ts->t.cp[j];
	const fgk_u8 *p = c->sects[cp->sectref].data + cp->offset;
	int be = cp->flags & FGK_CF_BIG_ENDIAN;
	fgk_u64 i;

	for (i = 0; i < cp->size / cp->width; i++) {
		fgk_u64 v = rdn(p + i * cp->width, cp->width, be);

		if (v >= ts->t.d->count)
			return fail(c, FGK_ERR_TABLE, "INDEX_REMAP value out of range",
				    cp->sectref, ti, i, cp->offset, ts->t.d->count, v);
	}
	return FGK_OK;
}

/* Step 1 of the normative re-sort, the companions and the range bounds. */
static int analyse_sorted(struct fgk_ctx *c, fgk_u32 ti, struct fgk_tabstate *ts)
{
	const struct fgk_sorted *d = ts->t.d;
	const struct fgk_field *kf = ts->kf;
	const struct fgk_sect *s = &c->sects[d->sectref];
	const fgk_u8 *base = s->data + d->offset;
	fgk_u64 va0 = s->addr + d->offset, es = d->entsize, count = d->count, i, nrun = 0;
	fgk_u64 rand_end = c->rand_start + c->rand_size, prev_key = 0;
	fgk_s64 prev_rank = -1;
	fgk_u32 *rs = ts->run_start, *rl = ts->run_len, j;
	int byaddr = kf->flags & FGK_FF_BYADDR, err, ok = 1;

#define TFAIL(what, idx, x, y) fail(c, FGK_ERR_TABLE, (what), d->sectref, ti, (idx), d->offset, (x), (y))
	FGK_MEMSET(rl, 0, 4ull * c->nchunks);
	ts->prefix = 0;
	bound_init(ts);
	if (byaddr && kf->kind == FGK_FK_REL32 && d->nfields == 1 && c->gchunk) {
		/*
		 * The common case (ORC, kallsyms, ex_table-like tables with one
		 * field): the granule table gives the key chunk, and a key is
		 * always inside its chunk.
		 */
		const fgk_u8 *e = base + kf->offset;
		fgk_u64 pa = va0 + kf->offset;
		fgk_s64 smin = ts->smin, smax = ts->smax;

		for (i = 0; i < count; i++, e += es, pa += es) {
			fgk_s64 v = (fgk_s32)rd32(e);
			fgk_u64 key = pa + (fgk_u64)v, ro = key - c->rand_start;
			fgk_s64 rank;

			if (v < smin)
				smin = v;
			if (v > smax)
				smax = v;
			if (ro < c->rand_size) {
				fgk_u32 ch = c->gchunk[ro >> FGK_GRANULE_SHIFT];

				rank = ch;
				if (!rl[ch]++)
					rs[ch] = (fgk_u32)i;
				nrun++;
			} else {
				rank = key < c->rand_start ? -1 : (fgk_s64)c->nchunks;
				ts->prefix += rank < 0;
			}
			if ((i && key < prev_key) || rank < prev_rank) {
				err = TFAIL(key < prev_key ? "canonical keys not sorted" :
					    "key-chunk runs not contiguous", i, prev_key, key);
				if (!keep_going(c))
					return err;
				ok = 0;
			}
			prev_key = key;
			prev_rank = rank;
		}
		ts->smin = smin;
		ts->smax = smax;
		goto step1_done;
	}
	for (i = 0; i < count; i++) {
		const fgk_u8 *e = base + i * es;
		fgk_u64 a = fgk_fk_decode(kf->kind, e + kf->offset, va0 + i * es + kf->offset,
					  d->base);
		fgk_u64 key;
		fgk_s64 rank;
		fgk_u32 ch;

		if (byaddr) {
			ch = fgk_chunk_of(c, a);
			key = a;
		} else {
			ch = ts->kc[i];
			key = a - (c->relocated ? (fgk_u64)fgk_delta(c, ch) : 0);
		}
		if (ch == FGK_CHUNK_NONE) {
			if (key < c->rand_start)
				rank = -1;
			else if (key >= rand_end)
				rank = c->nchunks;
			else
				return TFAIL("key in the randomized region without FG relocation",
					     i, 0, key);
		} else {
			if (key < chunk_start(c, ch) || key >= chunk_end(c, ch))
				return TFAIL("key outside its key chunk", i, ch, key);
			rank = ch;
		}
		if (i && key < prev_key) {
			err = TFAIL("canonical keys not sorted", i, prev_key, key);
			if (!keep_going(c))
				return err;
			ok = 0;
		}
		if (rank < prev_rank) {
			err = TFAIL("key-chunk runs not contiguous", i, prev_rank, rank);
			if (!keep_going(c))
				return err;
			ok = 0;
		}
		prev_key = key;
		prev_rank = rank;
		if (rank < 0) {
			ts->prefix++;
		} else if (ch != FGK_CHUNK_NONE) {
			if (!rl[ch]++)
				rs[ch] = (fgk_u32)i;
			nrun++;
		}
		for (j = 0; j < d->nfields; j++)
			if (field_changes(&ts->t.f[j]))
				bound_add(ts, &ts->t.f[j], e);
	}
step1_done:
#undef TFAIL
	ts->suffix = ts->prefix + nrun;
	if (!ok)
		return c->diag.status ? c->diag.status : FGK_ERR_TABLE;

	/* companions, against the canonical order */
	for (j = 0; j < d->ncompanions; j++) {
		switch (ts->t.cp[j].kind) {
		case FGK_CK_ULEB_RECORDS:
			err = walk_uleb(c, ti, ts, j);
			break;
		case FGK_CK_INDEX_REMAP:
			err = check_remap(c, ti, ts, j);
			break;
		default:	/* PARALLEL: nothing; SAMPLED: with its stream */
			err = FGK_OK;
			break;
		}
		if (err && !keep_going(c))
			return err;
		if (err)
			ok = 0;
	}
	if (!ok)
		return c->diag.status ? c->diag.status : FGK_ERR_TABLE;

	/* with a permutation: no new value can be out of range */
	if (c->have_perm) {
		fgk_u64 mm, mark = c->scratch_used;
		fgk_u32 *newrun, k;

		table_newrun(c, ts, 0, &mm);
		ts->bound_ok = bound_holds(c, ts, mm * es);
		if (!ts->bound_ok) {
			newrun = salloc(c, 4ull * c->nchunks);
			if (!newrun)
				return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the table check");
			table_newrun(c, ts, newrun, 0);
			err = precise_range(c, ti, ts, 0, ts->prefix, FGK_CHUNK_NONE, 0);
			for (k = 0; k < c->nchunks && !err; k++)
				if (rl[k])
					err = precise_range(c, ti, ts, rs[k], rl[k], k,
							    ((fgk_s64)rs[k] - (fgk_s64)newrun[k]) *
							    (fgk_s64)es);
			if (!err)
				err = precise_range(c, ti, ts, ts->suffix, count - ts->suffix,
						    FGK_CHUNK_NONE, 0);
			c->scratch_used = mark;
			if (err)
				return err;
		}
	}
	return FGK_OK;
}

/* Unsorted tables: only the range of the BYADDR fixups. */
static int analyse_unsorted(struct fgk_ctx *c, fgk_u32 ti, struct fgk_tabstate *ts)
{
	const struct fgk_sorted *d = ts->t.d;
	const fgk_u8 *base = c->sects[d->sectref].data + d->offset;
	fgk_u64 i;
	fgk_u32 j;

	if (!c->have_perm)
		return FGK_OK;
	bound_init(ts);
	for (i = 0; i < d->count; i++)
		for (j = 0; j < d->nfields; j++)
			if (ts->t.f[j].flags & FGK_FF_BYADDR)
				bound_add(ts, &ts->t.f[j], base + i * d->entsize);
	ts->bound_ok = bound_holds(c, ts, 0);
	if (ts->bound_ok)
		return FGK_OK;
	return precise_range(c, ti, ts, 0, d->count, FGK_CHUNK_NONE, 0);
}

/*
 * Analyse the tables, after the relocations have been scanned (from
 * tables_scan_begin() on). count: account in the statistics.
 */
static int tables_analyse(struct fgk_ctx *c, int count)
{
	int err, first = 0;
	fgk_u32 ti;

	err = scan_rela(c);
	if (err)
		return err;
	for (ti = 0; ti < c->nsorted; ti++) {
		struct fgk_tabstate *ts = &c->tabs[ti];

		switch (ts->state) {
		case TS_ABSENT:
			c->stats.tables_absent += count;
			continue;
		case TS_BAD:
			continue;
		case TS_EMPTY:
			err = FGK_OK;
			break;
		case TS_UNSORTED:
			err = analyse_unsorted(c, ti, ts);
			break;
		default:
			err = analyse_sorted(c, ti, ts);
			break;
		}
		if (err) {
			if (!first)
				first = err;
			if (!keep_going(c))
				return err;
			continue;
		}
		ts->ready = 1;
		if (count) {
			c->stats.table_entries += ts->t.d->count;
			c->stats.tables_done++;
		}
	}
	return first;
}

/* Reorder fixed-size entries: prefix, runs in slot order, suffix. */
static void reorder_fixed(const struct fgk_ctx *c, const struct fgk_tabstate *ts,
			  fgk_u8 *dst, const fgk_u8 *src, fgk_u64 es, fgk_u64 count)
{
	fgk_u64 p = ts->prefix;
	fgk_u32 k;

	FGK_MEMCPY(dst, src, ts->prefix * es);
	for (k = 0; k < c->nchunks; k++) {
		fgk_u32 ch = c->perm[k];
		fgk_u64 len = ts->run_len[ch];

		if (!len)
			continue;
		FGK_MEMCPY(dst + p * es, src + (fgk_u64)ts->run_start[ch] * es, len * es);
		p += len;
	}
	FGK_MEMCPY(dst + p * es, src + p * es, (count - p) * es);
}

/*
 * Fix the fields of entries [ni, ni + n) of buf, which came from canonical
 * index oi on: BYADDR fields get the displacement of their target (ch for
 * the key), REL32 fields the adjustment adj for their new place.
 */
static int fix_range(struct fgk_ctx *c, fgk_u32 ti, const struct fgk_tabstate *ts,
		     fgk_u8 *buf, fgk_u64 ni, fgk_u64 oi, fgk_u64 n, fgk_u32 ch, fgk_s64 adj)
{
	const struct fgk_sorted *d = ts->t.d;
	fgk_u64 va0 = c->sects[d->sectref].addr + d->offset, es = d->entsize, i;
	int check = !ts->bound_ok;
	fgk_u32 j;

	for (j = 0; j < d->nfields; j++) {
		const struct fgk_field *f = &ts->t.f[j];
		fgk_s64 a = f->kind == FGK_FK_REL32 ? adj : 0;
		fgk_u8 *fp = buf + ni * es + f->offset;

		if (!field_changes(f))
			continue;
		if ((f->flags & FGK_FF_BYADDR) && (f->flags & FGK_FF_KEY)) {
			fgk_s64 add = fgk_delta(c, ch) + a;

			if (ch != FGK_CHUNK_NONE)
				c->stats.byaddr_fixups += n;
			if (!add)
				continue;
			if (f->kind == FGK_FK_REL32 && !check) {
				for (i = 0; i < n; i++, fp += es)
					wr32(fp, rd32(fp) + (fgk_u32)add);
				continue;
			}
			for (i = 0; i < n; i++, fp += es)
				if (fk_add(f->kind, fp, add, 1))
					goto range;
		} else if (f->flags & FGK_FF_BYADDR) {
			for (i = 0; i < n; i++, fp += es) {
				fgk_u64 t = fgk_fk_decode(f->kind, fp, va0 + (oi + i) * es + f->offset,
							  d->base);
				fgk_u32 tc = fgk_chunk_of(c, t);
				fgk_s64 add = fgk_delta(c, tc) + a;

				if (tc != FGK_CHUNK_NONE)
					c->stats.byaddr_fixups++;
				if (add && fk_add(f->kind, fp, add, 1))
					goto range;
			}
		} else if (a) {
			for (i = 0; i < n; i++, fp += es)
				if (fk_add(f->kind, fp, a, 1))
					goto range;
		}
		continue;
range:
		return fail(c, FGK_ERR_RANGE, "table field out of range after the re-sort",
			    d->sectref, ti, oi + i, d->offset + (oi + i) * es + f->offset, 0, 0);
	}
	return FGK_OK;
}

/* Rewrite a companion into the new order. */
static int move_companion(struct fgk_ctx *c, fgk_u32 ti, const struct fgk_tabstate *ts,
			  fgk_u32 j, fgk_u8 *buf, const fgk_u32 *map)
{
	const struct fgk_companion *cp = &ts->t.cp[j];
	fgk_u8 *p = c->sects[cp->sectref].data + cp->offset;
	int be = cp->flags & FGK_CF_BIG_ENDIAN;
	fgk_u64 count = ts->t.d->count, i, off, len, q;
	fgk_u32 k;

	switch (cp->kind) {
	case FGK_CK_PARALLEL:
		reorder_fixed(c, ts, buf, p, cp->entsize, count);
		FGK_MEMCPY(p, buf, cp->size);
		break;
	case FGK_CK_ULEB_RECORDS: {
		const struct fgk_ubstate *ub = &ts->ub[j];

		FGK_MEMCPY(buf, p, ub->pre);
		q = ub->pre;
		for (k = 0; k < c->nchunks; k++) {
			fgk_u32 ch = c->perm[k];

			if (!ts->run_len[ch])
				continue;
			FGK_MEMCPY(buf + q, p + ub->start[ch], ub->len[ch]);
			q += ub->len[ch];
		}
		if (q != ub->suf)
			return fail(c, FGK_ERR_TABLE, "internal: ULEB run sizes", cp->sectref,
				    ti, j, cp->offset, ub->suf, q);
		FGK_MEMCPY(buf + q, p + q, cp->size - q);
		FGK_MEMCPY(p, buf, cp->size);
		break;
	}
	case FGK_CK_INDEX_REMAP:
		for (i = 0; i < cp->size / cp->width; i++) {
			fgk_u8 *e = p + i * cp->width;
			fgk_u64 v = rdn(e, cp->width, be), nv = map[v];	/* v < count: checked */

			if (!fits_width(nv, cp->width))
				return FAIL(c, FGK_ERR_RANGE, "INDEX_REMAP value too large");
			wrn(e, cp->width, be, nv);
		}
		break;
	case FGK_CK_SAMPLED_OFFSETS: {
		const struct fgk_companion *st = &ts->t.cp[cp->stream];
		const fgk_u8 *sp = c->sects[st->sectref].data + st->offset;
		fgk_u64 mask = ((fgk_u64)1 << cp->stride_log2) - 1;

		for (i = 0, off = 0; i < count; i++) {
			if (!(i & mask)) {
				if (!fits_width(off, cp->width))
					return FAIL(c, FGK_ERR_RANGE, "SAMPLED_OFFSETS value too large");
				wrn(p + (i >> cp->stride_log2) * cp->width, cp->width, be, off);
			}
			if (uleb_record(sp, st->size, off, &len))
				return FAIL(c, FGK_ERR_TABLE, "ULEB_RECORDS stream truncated");
			off += len;
		}
		break;
	}
	}
	return FGK_OK;
}

static int resort_sorted(struct fgk_ctx *c, fgk_u32 ti, const struct fgk_tabstate *ts)
{
	const struct fgk_sorted *d = ts->t.d;
	fgk_u8 *base = c->sects[d->sectref].data + d->offset;
	fgk_u64 mark = c->scratch_used, count = d->count, es = d->entsize, bufsz = count * es;
	fgk_u32 *newrun, *map = 0, j, k;
	fgk_u8 *buf;
	int err, remap = 0;

	for (j = 0; j < d->ncompanions; j++) {
		if (ts->t.cp[j].size > bufsz)
			bufsz = ts->t.cp[j].size;
		if (ts->t.cp[j].kind == FGK_CK_INDEX_REMAP)
			remap = 1;
	}
	newrun = salloc(c, 4ull * c->nchunks);
	buf = salloc(c, bufsz);
	if (remap)
		map = salloc(c, 4 * count);
	if (!newrun || !buf || (remap && !map))
		return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for table re-sort");
	table_newrun(c, ts, newrun, 0);

	/* primary array: prefix, runs in slot order, suffix; then the fields */
	reorder_fixed(c, ts, buf, base, es, count);
	err = fix_range(c, ti, ts, buf, 0, 0, ts->prefix, FGK_CHUNK_NONE, 0);
	for (k = 0; k < c->nchunks && !err; k++) {
		fgk_u32 ch = c->perm[k];
		fgk_s64 adj = ((fgk_s64)ts->run_start[ch] - (fgk_s64)newrun[ch]) * (fgk_s64)es;

		if (!ts->run_len[ch])
			continue;
		if (adj)
			c->stats.table_entries_moved += ts->run_len[ch];
		err = fix_range(c, ti, ts, buf, newrun[ch], ts->run_start[ch], ts->run_len[ch],
				ch, adj);
	}
	if (!err)
		err = fix_range(c, ti, ts, buf, ts->suffix, ts->suffix, count - ts->suffix,
				FGK_CHUNK_NONE, 0);
	if (err)
		return err;
	FGK_MEMCPY(base, buf, count * es);

	if (remap) {
		fgk_u64 i;

		for (i = 0; i < count; i++)
			map[i] = (fgk_u32)i;
		for (k = 0; k < c->nchunks; k++)
			for (i = 0; i < ts->run_len[k]; i++)
				map[ts->run_start[k] + i] = newrun[k] + (fgk_u32)i;
	}
	/* companions, the SAMPLED_OFFSETS last (they index the new streams) */
	for (j = 0; j < d->ncompanions; j++) {
		if (ts->t.cp[j].kind == FGK_CK_SAMPLED_OFFSETS)
			continue;
		err = move_companion(c, ti, ts, j, buf, map);
		if (err)
			return err;
	}
	for (j = 0; j < d->ncompanions; j++) {
		if (ts->t.cp[j].kind != FGK_CK_SAMPLED_OFFSETS)
			continue;
		err = move_companion(c, ti, ts, j, buf, map);
		if (err)
			return err;
	}
	c->scratch_used = mark;
	return FGK_OK;
}

/* Unsorted table: BYADDR fixups only, nothing moves. */
static int resort_unsorted(struct fgk_ctx *c, fgk_u32 ti, const struct fgk_tabstate *ts)
{
	const struct fgk_sorted *d = ts->t.d;
	const struct fgk_sect *s = &c->sects[d->sectref];
	fgk_u64 es = d->entsize, i;
	fgk_u32 j;

	for (j = 0; j < d->nfields; j++) {
		const struct fgk_field *f = &ts->t.f[j];
		fgk_u8 *fp = s->data + d->offset + f->offset;
		fgk_u64 pa = s->addr + d->offset + f->offset;

		if (!(f->flags & FGK_FF_BYADDR))
			continue;
		if (f->kind == FGK_FK_REL32) {
			for (i = 0; i < d->count; i++, fp += es, pa += es) {
				fgk_s64 v = (fgk_s32)rd32(fp);
				fgk_u64 ro = pa + (fgk_u64)v - c->rand_start;
				fgk_s64 dl;

				if (ro >= c->rand_size)
					continue;
				c->stats.byaddr_fixups++;
				dl = GDELTA(c, ro);
				if (!dl)
					continue;
				v += dl;
				if (!ts->bound_ok && (v < FGK_S32_MIN || v > FGK_S32_MAX))
					goto range;
				wr32(fp, (fgk_u32)v);
			}
			continue;
		}
		for (i = 0; i < d->count; i++, fp += es, pa += es) {
			fgk_u32 tc = fgk_chunk_of(c, fgk_fk_decode(f->kind, fp, pa, d->base));

			if (tc == FGK_CHUNK_NONE)
				continue;
			c->stats.byaddr_fixups++;
			if (fk_add(f->kind, fp, fgk_delta(c, tc), 1))
				goto range;
		}
		continue;
range:
		return fail(c, FGK_ERR_RANGE, "BYADDR fixup out of range", d->sectref, ti, i,
			    d->offset + i * es + f->offset, 0, 0);
	}
	return FGK_OK;
}

/* The analysis, when fgk_ctx_verify() didn't run (FGK_AF_NO_PRECHECK). */
static int tables_analysis(struct fgk_ctx *c)
{
	fgk_u64 mark;
	fgk_u32 ti;
	int err;

	err = tables_alloc(c);
	if (err)
		return err;
	for (ti = 0; ti < c->nsorted; ti++) {
		err = table_preamble(c, ti, &c->tabs[ti]);
		if (err)
			return err;
	}
	mark = c->scratch_used;
	err = tables_scan_begin(c);
	if (!err && c->packed_size)
		err = pk_pass(c, PK_SCAN, 0, 0, 0);
	if (!err)
		err = tables_analyse(c, 0);
	tables_scan_end(c, mark);
	if (!err)
		c->tables_ready = 1;
	return err;
}

int fgk_ctx_resort(struct fgk_ctx *c)
{
	fgk_u32 ti;
	int err;

	if (!c->have_perm)
		return FAIL(c, FGK_ERR_PERM, "no permutation");
	if (!c->tables_ready) {
		err = tables_analysis(c);
		if (err)
			return err;
	}
	for (ti = 0; ti < c->nsorted; ti++) {
		const struct fgk_tabstate *ts = &c->tabs[ti];

		switch (ts->state) {
		case TS_ABSENT:
			c->stats.tables_absent++;
			continue;
		case TS_EMPTY:
			err = FGK_OK;
			break;
		case TS_UNSORTED:
			err = resort_unsorted(c, ti, ts);
			break;
		case TS_SORTED:
			err = resort_sorted(c, ti, ts);
			break;
		default:
			err = FAIL(c, FGK_ERR_TABLE, "internal: table not analysed");
			break;
		}
		if (err)
			return err;
		c->stats.table_entries += ts->t.d->count;
		c->stats.tables_done++;
	}
	return FGK_OK;
}

int fgk_ctx_verify(struct fgk_ctx *c)
{
	unsigned int saved = c->flags;
	fgk_u64 failures = c->stats.failures, mark;
	int err, first = 0;
	fgk_u32 ti;

	/*
	 * Runs on the canonical image, before anything moves: fields decode to
	 * their canonical values. With a permutation set, the new values are
	 * range-checked too, so that applying it cannot fail halfway.
	 */
	if (c->relocated || c->moved)
		return FAIL(c, FGK_ERR_PERM, "verify after relocation or move");
	c->flags |= FGK_AF_CHECK_ONLY;
	c->tables_ready = 0;
	err = tables_alloc(c);
	if (err)
		goto out;
	for (ti = 0; ti < c->nsorted; ti++) {
		err = table_preamble(c, ti, &c->tabs[ti]);
		if (err && !first)
			first = err;
		if (err && !keep_going(c))
			goto out;
	}
	mark = c->scratch_used;
	err = tables_scan_begin(c);
	if (err)
		goto out_scan;
	if (c->packed_size) {
		err = pk_pass(c, PK_CHECK, 0, 0, 0);
		if (err && !first)
			first = err;
		if (err)
			goto out_scan;	/* the table scan is incomplete */
	}
	err = do_relocs(c, 1);
	if (err && !first)
		first = err;
	if (err && !keep_going(c))
		goto out_scan;
	err = tables_analyse(c, 1);
	if (err && !first)
		first = err;
out_scan:
	tables_scan_end(c, mark);
	if (!err)
		err = first;
	if (!err && c->stats.failures != failures)
		err = c->diag.status ? c->diag.status : FGK_ERR_VERIFY;
	if (!err)
		c->tables_ready = 1;
out:
	c->flags = saved;
	return err;
}

/* ------------------------------------------------------------------ */
/* ELF front end.                                                      */

#define ELF_SHT_NOBITS	8
#define ELF_SHF_ALLOC	0x2

struct fgk_elf64_ehdr {
	fgk_u8  e_ident[16];
	fgk_u16 e_type, e_machine;
	fgk_u32 e_version;
	fgk_u64 e_entry, e_phoff, e_shoff;
	fgk_u32 e_flags;
	fgk_u16 e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
};

struct fgk_elf64_shdr {
	fgk_u32 sh_name, sh_type;
	fgk_u64 sh_flags, sh_addr, sh_offset, sh_size;
	fgk_u32 sh_link, sh_info;
	fgk_u64 sh_addralign, sh_entsize;
};

struct elf_view {
	const struct fgk_elf64_shdr *sh;
	fgk_u32 shnum;
	const char *shstr;
	fgk_u64 shstr_size;
	fgk_u32 meta_idx;
};

static int sec_in_file(const struct fgk_elf64_shdr *sh, fgk_u64 size)
{
	if (sh->sh_type == ELF_SHT_NOBITS)
		return 1;
	return sh->sh_offset <= size && sh->sh_size <= size - sh->sh_offset;
}

static int elf_view(struct fgk_ctx *c, fgk_u8 *elf, fgk_u64 size,
		    struct elf_view *v)
{
	const struct fgk_elf64_ehdr *eh = (const struct fgk_elf64_ehdr *)elf;
	const struct fgk_elf64_shdr *ss;
	fgk_u32 i, shstrndx;

	if (((fgk_uptr)elf & 7) || size < sizeof(*eh) ||
	    eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
	    eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F')
		return FAIL(c, FGK_ERR_ELF, "not an ELF image (or misaligned)");
	if (eh->e_ident[4] != 2 || eh->e_ident[5] != 1)
		return FAIL(c, FGK_ERR_ELF, "not little-endian ELF64");
	if (eh->e_shentsize != sizeof(struct fgk_elf64_shdr) || (eh->e_shoff & 7) ||
	    eh->e_shoff > size || eh->e_shoff + sizeof(*ss) > size)
		return FAIL(c, FGK_ERR_ELF, "bad section header table");
	v->sh = (const struct fgk_elf64_shdr *)(elf + eh->e_shoff);
	v->shnum = eh->e_shnum ? eh->e_shnum : (fgk_u32)v->sh[0].sh_size;
	shstrndx = eh->e_shstrndx == 0xffff ? v->sh[0].sh_link : eh->e_shstrndx;
	if (!v->shnum || (size - eh->e_shoff) / sizeof(*ss) < v->shnum ||
	    shstrndx >= v->shnum)
		return FAIL(c, FGK_ERR_ELF, "bad section header table");
	ss = &v->sh[shstrndx];
	if (ss->sh_type == ELF_SHT_NOBITS || !sec_in_file(ss, size) || !ss->sh_size ||
	    elf[ss->sh_offset + ss->sh_size - 1])
		return FAIL(c, FGK_ERR_ELF, "bad section name table");
	v->shstr = (const char *)elf + ss->sh_offset;
	v->shstr_size = ss->sh_size;

	v->meta_idx = 0;
	for (i = 1; i < v->shnum; i++) {
		if (v->sh[i].sh_type != SHT_GNU_FGKASLR)
			continue;
		if (v->meta_idx)
			return FAIL(c, FGK_ERR_ELF, "more than one .gnu.fgkaslr section");
		v->meta_idx = i;
	}
	if (!v->meta_idx)
		return FAIL(c, FGK_ERR_NOMETA, "no .gnu.fgkaslr section");
	return FGK_OK;
}

static int elf_open_meta(struct fgk_ctx *c, fgk_u8 *elf, fgk_u64 size,
			 struct elf_view *v)
{
	const struct fgk_elf64_shdr *m;
	fgk_u32 i;
	int err;

	err = elf_view(c, elf, size, v);
	if (err)
		return err;
	m = &v->sh[v->meta_idx];
	if (m->sh_type == ELF_SHT_NOBITS || !sec_in_file(m, size))
		return FAIL(c, FGK_ERR_ELF, ".gnu.fgkaslr outside the file");
	err = fgk_ctx_init_meta(c, elf + m->sh_offset, m->sh_size);
	if (err)
		return err;
	for (i = 1; i < v->shnum; i++) {
		const struct fgk_elf64_shdr *r = &v->sh[i];

		if (r->sh_type != SHT_GNU_FGKASLR_RELA ||
		    (r->sh_link && r->sh_link != v->meta_idx))
			continue;
		if (!sec_in_file(r, size) || r->sh_type == ELF_SHT_NOBITS)
			return FAIL(c, FGK_ERR_ELF, ".gnu.fgkaslr.rela outside the file");
		err = fgk_ctx_add_rela(c, elf + r->sh_offset, r->sh_size);
		if (err)
			return err;
	}
	return FGK_OK;
}

static int name_eq(const char *a, const char *b, fgk_u64 bmax)
{
	fgk_u64 i;

	for (i = 0; i < bmax; i++) {
		if (a[i] != b[i])
			return 0;
		if (!a[i])
			return 1;
	}
	return 0;
}

/*
 * Scratch for the sorted tables: *keep for the state that fgk_ctx_verify()
 * passes to fgk_ctx_resort(), *peak for the largest transient use (the
 * relocation scan, or the re-sort of one table).
 */
static void table_scratch(const struct fgk_ctx *c, fgk_u64 *keep, fgk_u64 *peak)
{
	fgk_u64 n4 = 4ull * c->nchunks + 8, k, scan = 0, p = 0, ntr = 0;
	fgk_u32 ti, j;

	k = (fgk_u64)c->nsorted * sizeof(struct fgk_tabstate) + 8;
	for (ti = 0; ti < c->nsorted; ti++) {
		const struct fgk_field *kf = 0;
		struct fgk_table t;
		fgk_u64 buf, n;
		int remap = 0;

		if (fgk_table_get(c, ti, &t))
			continue;
		ntr += 1 + t.d->ncompanions;
		for (j = 0; j < t.d->nfields; j++)
			if (t.f[j].flags & FGK_FF_KEY)
				kf = &t.f[j];
		if (!kf)
			continue;
		k += 2 * n4 + t.d->ncompanions * (fgk_u64)sizeof(struct fgk_ubstate) + 8;
		buf = t.d->count * t.d->entsize;
		for (j = 0; j < t.d->ncompanions; j++) {
			if (t.cp[j].kind == FGK_CK_ULEB_RECORDS)
				k += 2 * n4;
			if (t.cp[j].kind == FGK_CK_INDEX_REMAP)
				remap = 1;
			if (t.cp[j].size > buf)
				buf = t.cp[j].size;
		}
		if (!(kf->flags & FGK_FF_BYADDR))
			scan += 4 * t.d->count + 8;
		n = n4 + buf + 8 + (remap ? 4 * t.d->count + 8 : 0);
		if (n > p)
			p = n;
	}
	scan += ntr * sizeof(struct fgk_trange) + 8 + n4;	/* + precise_range() */
	*keep = k;
	*peak = scan > p ? scan : p;
}

/* Scratch needed once the metadata is parsed (any front end). */
static fgk_u64 ctx_scratch(const struct fgk_ctx *c, unsigned int flags)
{
	fgk_u64 need, move, keep, tab;

	table_scratch(c, &keep, &tab);
	need = c->nsectrefs * (fgk_u64)sizeof(struct fgk_sect) + 8;
	need += 2 * (4ull * c->nchunks + 8) + 2 * (4ull * c->ngranules + 8);
	need += keep;
	move = (flags & FGK_AF_COPY) ? c->rand_size + 8 :
	       FGK_GRANULE + (c->ngranules + 7) / 8 + 16;
	need += move > tab ? move : tab;
	return need + 64;
}

static int elf_open_sections(struct fgk_ctx *c, void *elf, fgk_u64 size,
			     void *scratch, fgk_u64 scratch_size, unsigned int flags)
{
	struct elf_view v;
	fgk_u32 i, j;
	int err;

	c->flags = flags;
	c->elf = elf;
	c->elf_size = size;
	err = elf_open_meta(c, elf, size, &v);
	if (err)
		return err;
	fgk_ctx_set_scratch(c, scratch, scratch_size);
	c->sects = salloc(c, c->nsectrefs * (fgk_u64)sizeof(struct fgk_sect));
	if (!c->sects && c->nsectrefs)
		return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for sectrefs");

	/* §7.4: resolve section references by name */
	for (i = 0; i < c->nsectrefs; i++) {
		const struct fgk_sectref *sr = &c->sectrefs[i];
		const char *name = c->strtab + sr->name;
		struct fgk_sect *s = &c->sects[i];
		const struct fgk_elf64_shdr *sh = 0;

		s->data = 0;
		s->addr = sr->addr;
		s->size = sr->size;
		s->flags = sr->flags;
		s->shndx = 0;
		for (j = 1; j < v.shnum; j++) {
			if (v.sh[j].sh_name >= v.shstr_size ||
			    !name_eq(name, v.shstr + v.sh[j].sh_name,
				     v.shstr_size - v.sh[j].sh_name))
				continue;
			if (sh)
				return fail(c, FGK_ERR_SECT, "duplicate section name", i,
					    FGK_NO_TABLE, FGK_NO_INDEX, 0, s->shndx, j);
			sh = &v.sh[j];
			s->shndx = j;
		}
		if (!sh)
			continue;	/* absent: entries are skipped */
		if (sh->sh_size != sr->size)
			return fail(c, FGK_ERR_SECT, "section size differs from sectref", i,
				    FGK_NO_TABLE, FGK_NO_INDEX, 0, sr->size, sh->sh_size);
		if (!!(sh->sh_flags & ELF_SHF_ALLOC) != !!(sr->flags & FGK_SR_ALLOC))
			return fail(c, FGK_ERR_SECT, "section SHF_ALLOC differs from sectref",
				    i, FGK_NO_TABLE, FGK_NO_INDEX, 0, sr->flags, sh->sh_flags);
		if ((sr->flags & FGK_SR_ALLOC) && sh->sh_addr != sr->addr)
			return fail(c, FGK_ERR_SECT, "section address differs from sectref",
				    i, FGK_NO_TABLE, FGK_NO_INDEX, 0, sr->addr, sh->sh_addr);
		if (sh->sh_type == ELF_SHT_NOBITS)
			continue;	/* e.g. .text in a separate debug file */
		if (!sec_in_file(sh, size))
			return fail(c, FGK_ERR_ELF, "section outside the file", i,
				    FGK_NO_TABLE, FGK_NO_INDEX, 0, size, sh->sh_offset);
		s->data = (fgk_u8 *)elf + sh->sh_offset;
	}
	if (c->sects[c->hdr->rand_sectref].data)
		c->region = c->sects[c->hdr->rand_sectref].data +
			    (c->rand_start - c->sects[c->hdr->rand_sectref].addr);
	return fgk_ctx_check_rela(c);
}

/* ------------------------------------------------------------------ */
/* PT_GNU_FGKASLR and the blob front end.                              */

#define ELF_PT_LOAD	1

struct fgk_elf64_phdr {
	fgk_u32 p_type, p_flags;
	fgk_u64 p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
};

int fgk_elf_segment(void *elf, fgk_u64 size, void **blob, fgk_u64 *blob_size,
		    struct fgk_range *ranges, unsigned int *nranges, unsigned int max)
{
	const struct fgk_elf64_ehdr *eh = elf;
	const struct fgk_elf64_phdr *ph;
	struct fgk_range last = { 0, 0, 0 };
	unsigned int n = 0;
	fgk_u32 i;

	*blob = 0;
	*blob_size = 0;
	*nranges = 0;
	if (((fgk_uptr)elf & 7) || size < sizeof(*eh) || eh->e_ident[0] != 0x7f ||
	    eh->e_ident[1] != 'E' || eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
	    eh->e_ident[4] != 2 || eh->e_ident[5] != 1)
		return FGK_ERR_ELF;
	if (!eh->e_phnum)
		return FGK_ERR_NOMETA;
	if (eh->e_phentsize != sizeof(*ph) || (eh->e_phoff & 7) || eh->e_phoff > size ||
	    (size - eh->e_phoff) / sizeof(*ph) < eh->e_phnum)
		return FGK_ERR_ELF;
	ph = (const struct fgk_elf64_phdr *)((const fgk_u8 *)elf + eh->e_phoff);
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_GNU_FGKASLR)
			continue;
		if (*blob || ph[i].p_offset > size || ph[i].p_filesz > size - ph[i].p_offset)
			return FGK_ERR_ELF;	/* more than one, or outside the file */
		*blob = (fgk_u8 *)elf + ph[i].p_offset;
		*blob_size = ph[i].p_filesz;
	}
	if (!*blob)
		return FGK_ERR_NOMETA;
	for (i = 0; i < eh->e_phnum; i++, ph++) {
		fgk_u64 off;

		if (ph->p_type != ELF_PT_LOAD || !ph->p_filesz)
			continue;
		if (ph->p_offset > size || ph->p_filesz > size - ph->p_offset)
			return FGK_ERR_ELF;
		/* same p_vaddr - p_offset as the previous one: extend it */
		off = (fgk_u64)(n ? last.ptr - (fgk_u8 *)elf : 0);
		if (n && ph->p_offset >= off && ph->p_vaddr - ph->p_offset == last.va - off) {
			if (ph->p_offset + ph->p_filesz - off > last.size)
				last.size = ph->p_offset + ph->p_filesz - off;
		} else {
			if (n == max)
				return FGK_ERR_ELF;
			last.va = ph->p_vaddr;
			last.size = ph->p_filesz;
			last.ptr = (fgk_u8 *)elf + ph->p_offset;
			n++;
		}
		if (ranges)
			ranges[n - 1] = last;
	}
	*nranges = n;
	return FGK_OK;
}

/*
 * Take an 8-byte aligned block from the front of the caller's scratch area,
 * for the context of fgk_apply_*() and the address ranges of fgk_elf_open(),
 * which would be too large for the stack of a boot loader.
 */
#define TAKE_SIZE(n)	((fgk_u64)(n) + 8)

static void *scratch_take(void **scratch, fgk_u64 *size, fgk_u64 n)
{
	fgk_u64 adj = (8 - ((fgk_uptr)*scratch & 7)) & 7;
	fgk_u8 *p = (fgk_u8 *)*scratch + adj;

	if (!*scratch || *size < adj || *size - adj < n)
		return 0;
	*scratch = p + n;
	*size -= adj + n;
	return p;
}

/* PT_GNU_FGKASLR: .gnu.fgkaslr, with the runtime entries in its packed stream. */
static int blob_open_meta(struct fgk_ctx *c, fgk_u8 *blob, fgk_u64 size)
{
	if (((fgk_uptr)blob & 7) || size < sizeof(struct fgk_hdr))
		return FAIL(c, FGK_ERR_META, "metadata blob truncated or misaligned");
	return fgk_ctx_init_meta(c, blob, size);
}

/* Parses the metadata into c, which needn't be initialized. */
static fgk_u64 blob_scratch(struct fgk_ctx *c, void *blob, fgk_u64 size,
			    unsigned int flags)
{
	FGK_MEMSET(c, 0, sizeof(*c));
	c->flags = flags | FGK_AF_RUNTIME;
	if (blob_open_meta(c, blob, size))
		return 0;
	return ctx_scratch(c, flags) + TAKE_SIZE(sizeof(struct fgk_ctx));
}

fgk_u64 fgk_blob_scratch_size(void *blob, fgk_u64 size, unsigned int flags)
{
	struct fgk_ctx c;

	return blob_scratch(&c, blob, size, flags);
}

static fgk_u8 *map_va(const struct fgk_ctx *c, fgk_u64 va, fgk_u64 size)
{
	unsigned int i;

	for (i = 0; i < c->nranges; i++) {
		const struct fgk_range *r = &c->ranges[i];

		if (va >= r->va && size <= r->size && va - r->va <= r->size - size)
			return r->ptr + (va - r->va);
	}
	return 0;
}

int fgk_blob_open(struct fgk_ctx *c, void *blob, fgk_u64 size,
		  const struct fgk_range *ranges, unsigned int nranges,
		  void *scratch, fgk_u64 scratch_size, unsigned int flags)
{
	fgk_u32 i;
	int err;

	c->flags = flags | FGK_AF_RUNTIME;	/* the blob has the runtime part only */
	c->ranges = ranges;
	c->nranges = nranges;
	err = blob_open_meta(c, blob, size);
	if (err)
		return err;
	fgk_ctx_set_scratch(c, scratch, scratch_size);
	c->sects = salloc(c, c->nsectrefs * (fgk_u64)sizeof(struct fgk_sect));
	if (!c->sects && c->nsectrefs)
		return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for sectrefs");

	/* allocated sections by canonical address; others are absent */
	for (i = 0; i < c->nsectrefs; i++) {
		const struct fgk_sectref *sr = &c->sectrefs[i];
		struct fgk_sect *s = &c->sects[i];

		s->addr = sr->addr;
		s->size = sr->size;
		s->flags = sr->flags;
		s->shndx = 0;
		s->data = 0;
		if (!(sr->flags & FGK_SR_ALLOC))
			continue;
		s->data = map_va(c, sr->addr, sr->size);
		if (!s->data)
			return fail(c, FGK_ERR_SECT,
				    "allocated section outside the address mapping", i,
				    FGK_NO_TABLE, FGK_NO_INDEX, 0, sr->size, sr->addr);
		s->shndx = 1;
	}
	/* fgk_ctx_finish() writes it after everything else has moved */
	if (c->hdr->seed_vaddr && !map_va(c, c->hdr->seed_vaddr, 32))
		return fail(c, FGK_ERR_SECT, "seed slot outside the address mapping",
			    FGK_NO_SECTREF, FGK_NO_TABLE, FGK_NO_INDEX, 0, 32,
			    c->hdr->seed_vaddr);
	c->region = c->sects[c->hdr->rand_sectref].data +
		    (c->rand_start - c->sects[c->hdr->rand_sectref].addr);
	return fgk_ctx_check_rela(c);
}

int fgk_ctx_finish(struct fgk_ctx *c, const fgk_u8 seed[32])
{
	struct elf_view v;
	fgk_u32 i;
	int err;

	if (!seed)
		return FGK_OK;
	if (c->hdr->seed_vaddr) {
		fgk_u64 a = c->hdr->seed_vaddr;

		if (c->ranges) {
			fgk_u8 *p = map_va(c, a, 32);

			if (!p)
				return FAIL(c, FGK_ERR_SECT, "seed slot outside the address mapping");
			FGK_MEMCPY(p, seed, 32);
		} else {
			err = elf_view(c, c->elf, c->elf_size, &v);
			if (err)
				return err;
			for (i = 1; i < v.shnum; i++) {
				const struct fgk_elf64_shdr *sh = &v.sh[i];

				if (!(sh->sh_flags & ELF_SHF_ALLOC) || a < sh->sh_addr ||
				    a + 32 > sh->sh_addr + sh->sh_size)
					continue;
				if (sh->sh_type != ELF_SHT_NOBITS)
					FGK_MEMCPY(c->elf + sh->sh_offset + (a - sh->sh_addr),
						   seed, 32);
				break;
			}
		}
	}
	c->hdr->flags |= FGK_F_APPLIED;
	FGK_MEMCPY(c->hdr->applied_seed, seed, 32);
	return FGK_OK;
}

int fgk_elf_finish(struct fgk_ctx *c, const fgk_u8 seed[32])
{
	return fgk_ctx_finish(c, seed);
}

/*
 * Locate the metadata: the PT_GNU_FGKASLR segment for the runtime subset
 * (or when there are no section headers), otherwise the sections by name.
 */
fgk_u64 fgk_elf_scratch_size(void *elf, fgk_u64 size, unsigned int flags)
{
	struct fgk_ctx c;
	struct elf_view v;
	unsigned int nr;
	void *blob;
	fgk_u64 bsize, ranges;
	int seg = fgk_elf_segment(elf, size, &blob, &bsize, 0, &nr, FGK_MAX_RANGES);

	ranges = TAKE_SIZE(nr * (fgk_u64)sizeof(struct fgk_range));
	if (seg == FGK_OK && (flags & FGK_AF_RUNTIME)) {
		bsize = blob_scratch(&c, blob, bsize, flags);
		return bsize ? bsize + ranges : 0;
	}
	if (seg == FGK_ERR_ELF && (flags & FGK_AF_RUNTIME))
		return 0;	/* the segment exists but can't be used */
	FGK_MEMSET(&c, 0, sizeof(c));
	c.flags = flags;
	if (!elf_open_meta(&c, elf, size, &v))
		return ctx_scratch(&c, flags) + TAKE_SIZE(sizeof(struct fgk_ctx)) + ranges;
	if (seg == FGK_OK) {
		bsize = blob_scratch(&c, blob, bsize, flags);
		return bsize ? bsize + ranges : 0;
	}
	return 0;
}

int fgk_elf_open(struct fgk_ctx *c, void *elf, fgk_u64 size, void *scratch,
		 fgk_u64 scratch_size, unsigned int flags)
{
	struct fgk_range *r = 0;
	unsigned int nr;
	void *blob;
	fgk_u64 bsize;
	int seg = fgk_elf_segment(elf, size, &blob, &bsize, 0, &nr, FGK_MAX_RANGES);
	int err;

	c->elf = elf;
	c->elf_size = size;
	if (seg == FGK_OK) {
		/* the address ranges live in the scratch area, ahead of the rest */
		r = scratch_take(&scratch, &scratch_size, nr * (fgk_u64)sizeof(*r));
		if (!r)
			return FAIL(c, FGK_ERR_SCRATCH, "scratch too small for the address ranges");
		fgk_elf_segment(elf, size, &blob, &bsize, r, &nr, nr);
	}
	if (seg == FGK_OK && (flags & FGK_AF_RUNTIME))
		return fgk_blob_open(c, blob, bsize, r, nr, scratch, scratch_size, flags);
	if (seg == FGK_ERR_ELF && (flags & FGK_AF_RUNTIME))
		return FAIL(c, FGK_ERR_ELF,
			    "PT_GNU_FGKASLR present but the PT_LOAD segments can't be used");
	err = elf_open_sections(c, elf, size, scratch, scratch_size, flags);
	if (err == FGK_ERR_NOMETA && seg == FGK_OK) {
		FGK_MEMSET(&c->diag, 0, sizeof(c->diag));
		err = fgk_blob_open(c, blob, bsize, r, nr, scratch, scratch_size, flags);
	}
	return err;
}

/* Verify (unless FGK_AF_NO_PRECHECK), then apply: shared by both front ends. */
static int apply_ctx(struct fgk_ctx *c, const fgk_u8 seed[32], unsigned int flags)
{
	int err = FGK_OK;

	if (c->hdr->flags & FGK_F_APPLIED)
		return FAIL(c, FGK_ERR_APPLIED, "a permutation is already applied");
	err = fgk_ctx_set_seed(c, seed);
	if (!err && !(flags & FGK_AF_NO_PRECHECK)) {
		err = fgk_ctx_verify(c);	/* nothing modified yet */
		FGK_MEMSET(&c->stats, 0, sizeof(c->stats));
	}
	if (!err)
		err = fgk_ctx_move(c);
	if (!err)
		err = fgk_ctx_relocate(c);
	if (!err)
		err = fgk_ctx_resort(c);
	if (!err)
		err = fgk_ctx_finish(c, seed);
	return err;
}

/* The context of fgk_apply_*() lives at the start of the scratch area. */
static struct fgk_ctx *apply_ctx_take(void **scratch, fgk_u64 *scratch_size,
				      struct fgk_diag *diag, struct fgk_stats *stats)
{
	struct fgk_ctx *c = scratch_take(scratch, scratch_size, sizeof(*c));

	if (c) {
		FGK_MEMSET(c, 0, sizeof(*c));
		return c;
	}
	if (diag) {
		FGK_MEMSET(diag, 0, sizeof(*diag));
		diag->status = FGK_ERR_SCRATCH;
		diag->what = "scratch too small for the context";
		diag->sectref = FGK_NO_SECTREF;
		diag->table = FGK_NO_TABLE;
		diag->index = FGK_NO_INDEX;
	}
	if (stats)
		FGK_MEMSET(stats, 0, sizeof(*stats));
	return 0;
}

static int apply_ctx_done(struct fgk_ctx *c, int err, struct fgk_diag *diag,
			  struct fgk_stats *stats)
{
	if (diag)
		*diag = c->diag;
	if (stats)
		*stats = c->stats;
	return err;
}

int fgk_apply_blob(void *blob, fgk_u64 size, const struct fgk_range *ranges,
		   unsigned int nranges, const fgk_u8 seed[32], unsigned int flags,
		   void *scratch, fgk_u64 scratch_size, struct fgk_diag *diag,
		   struct fgk_stats *stats)
{
	struct fgk_ctx *c = apply_ctx_take(&scratch, &scratch_size, diag, stats);
	int err;

	if (!c)
		return FGK_ERR_SCRATCH;
	flags &= ~(FGK_AF_CHECK_ONLY | FGK_AF_KEEP_GOING);
	err = fgk_blob_open(c, blob, size, ranges, nranges, scratch, scratch_size, flags);
	if (!err)
		err = apply_ctx(c, seed, flags);
	return apply_ctx_done(c, err, diag, stats);
}

int fgk_apply_elf(void *elf, fgk_u64 size, const fgk_u8 seed[32],
		  unsigned int flags, void *scratch, fgk_u64 scratch_size,
		  struct fgk_diag *diag, struct fgk_stats *stats)
{
	struct fgk_ctx *c = apply_ctx_take(&scratch, &scratch_size, diag, stats);
	int err;

	if (!c)
		return FGK_ERR_SCRATCH;
	flags &= ~(FGK_AF_CHECK_ONLY | FGK_AF_KEEP_GOING);
	err = fgk_elf_open(c, elf, size, scratch, scratch_size, flags);
	if (!err)
		err = apply_ctx(c, seed, flags);
	return apply_ctx_done(c, err, diag, stats);
}
