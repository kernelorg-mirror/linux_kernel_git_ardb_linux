// SPDX-License-Identifier: GPL-2.0
/*
 * Host unit test for the AArch64 ELF psABI instruction relocations of libfgk
 * (design §7.6): R_AARCH64_CALL26, R_AARCH64_JUMP26,
 * R_AARCH64_ADR_PREL_PG_HI21, and R_AARCH64_ADR_PREL_PG_HI21_NC.
 *
 * A synthetic image (pinned head, chunks, pinned tail) holds instructions
 * of every supported AArch64 relocation type that refer to random targets.
 * The expected result of a permutation is computed here with an encoder
 * independent of libfgk, and compared against both .gnu.fgkaslr.rela and
 * packed runtime stream application. Also checked:
 *  - decode-before-patch catches stale immediates and foreign instructions,
 *  - range overflow rejection (FGK_ERR_RANGE) on CALL26, JUMP26, and ADRP,
 *  - out-of-window FGK_PB_TARGETS entries for CALL26, JUMP26, and ADRP, and
 *  - unsupported-type rejection (FGK_ERR_KIND) on narrow/non-PIC psABI codes.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fgkpack.h"
#include "libfgk.h"

static int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		failures++;						\
		fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);	\
		fprintf(stderr, __VA_ARGS__);				\
		fputc('\n', stderr);					\
	}								\
} while (0)

static uint64_t rng = 0x9e3779b97f4a7c15ull;

static uint64_t rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

static uint64_t rndn(uint64_t n)
{
	return rnd() % n;
}

static void put32(uint8_t *p, uint32_t v)
{
	memcpy(p, &v, 4);
}

static uint32_t get32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, 4);
	return v;
}

#define TEXT_VA		0xffff800080010000ull
#define HEAD		0x2000ull
#define TAIL		0x2000ull
#define MAXREL		4096

struct img {
	uint32_t n;
	struct fgk_chunk ch[64];
	uint64_t rand_start, rand_size, text_size;
	uint8_t *text;			/* canonical .text */
	struct fgk_rela rel[MAXREL];
	unsigned int nrel;
};

static uint32_t chunk_of(const struct img *m, uint64_t a)
{
	uint32_t c;

	if (a < m->rand_start || a >= m->rand_start + m->rand_size)
		return FGK_CHUNK_NONE;
	for (c = 0; c < m->n; c++) {
		uint64_t s = m->rand_start + (uint64_t)m->ch[c].first_granule * FGK_GRANULE;

		if (a >= s && a < s + (uint64_t)m->ch[c].ngranules * FGK_GRANULE)
			return c;
	}
	return FGK_CHUNK_NONE;
}

/* A 4-byte aligned address in a chunk (avoiding its trap padding) or pinned. */
static uint64_t rnd_addr(const struct img *m, uint32_t *c)
{
	unsigned int r = (unsigned int)rndn(10);
	uint64_t a;

	if (r == 0) {
		a = TEXT_VA + 4 * rndn((HEAD - 16) / 4);
	} else if (r == 1) {
		a = m->rand_start + m->rand_size + 4 * rndn(TAIL / 4);
	} else {
		uint32_t k = (uint32_t)rndn(m->n);
		uint64_t s = m->rand_start + (uint64_t)m->ch[k].first_granule * FGK_GRANULE;

		a = s + 4 * rndn(((uint64_t)m->ch[k].ngranules * FGK_GRANULE - 16) / 4);
	}
	*c = chunk_of(m, a);
	return a;
}

/* ---- independent AArch64 encoder ------------------------------------- */

/* immediate of type for T, P; 0 if it doesn't fit */
static int a64_imm(unsigned int type, uint64_t T, uint64_t P, uint32_t *imm)
{
	int64_t d = (int64_t)(T - P);

	switch (type) {
	case FGK_AARCH64_CALL26:
	case FGK_AARCH64_JUMP26:
		if (d % 4 || d < -134217728ll || d > 134217724ll)
			return 0;
		*imm = (uint32_t)(d / 4) & 0x3ffffff;
		return 1;
	case FGK_AARCH64_ADR_PREL_PG_HI21:
	case FGK_AARCH64_ADR_PREL_PG_HI21_NC:
		d = (int64_t)((T & ~0xfffull) - (P & ~0xfffull)) >> 12;
		if (type == FGK_AARCH64_ADR_PREL_PG_HI21 &&
		    (d < -1048576ll || d > 1048575ll))
			return 0;
		*imm = (uint32_t)d & 0x1fffff;
		return 1;
	default:
		return 0;
	}
}

/* a random instruction of the type's class, immediate zero */
static uint32_t a64_base(unsigned int type)
{
	uint32_t rd = (uint32_t)rndn(31);

	switch (type) {
	case FGK_AARCH64_CALL26:
		return 0x94000000u;
	case FGK_AARCH64_JUMP26:
		return (rnd() & 1) ? 0x14000000u : 0x94000000u;
	case FGK_AARCH64_ADR_PREL_PG_HI21:
	case FGK_AARCH64_ADR_PREL_PG_HI21_NC:
		return 0x90000000u | rd;
	default:
		return 0;
	}
}

static uint32_t a64_put(unsigned int type, uint32_t insn, uint32_t imm)
{
	switch (type) {
	case FGK_AARCH64_CALL26:
	case FGK_AARCH64_JUMP26:
		return (insn & 0xfc000000u) | imm;
	case FGK_AARCH64_ADR_PREL_PG_HI21:
	case FGK_AARCH64_ADR_PREL_PG_HI21_NC:
		return (insn & 0x9f00001fu) | ((imm & 3) << 29) | ((imm >> 2) << 5);
	default:
		return insn;
	}
}

/* ---- image construction ------------------------------------------------ */

static const unsigned int types[] = {
	FGK_AARCH64_CALL26,
	FGK_AARCH64_JUMP26,
	FGK_AARCH64_ADR_PREL_PG_HI21,
	FGK_AARCH64_ADR_PREL_PG_HI21_NC,
};

static int rela_cmp(const void *a, const void *b)
{
	const struct fgk_rela *x = a, *y = b;

	return x->r_offset < y->r_offset ? -1 : x->r_offset > y->r_offset;
}

static void build(struct img *m, uint32_t n)
{
	uint64_t used_words;
	uint8_t *used;
	unsigned int i, k;
	uint32_t g = 0;

	memset(m, 0, sizeof(*m));
	m->n = n;
	for (i = 0; i < n; i++) {
		m->ch[i].first_granule = g;
		m->ch[i].ngranules = 1 + (uint32_t)rndn(3);
		g += m->ch[i].ngranules;
	}
	m->rand_start = TEXT_VA + HEAD;
	m->rand_size = (uint64_t)g * FGK_GRANULE;
	m->text_size = HEAD + m->rand_size + TAIL;
	m->text = malloc(m->text_size);
	for (i = 0; i < m->text_size; i += 4)
		put32(m->text + i, 0xd503201fu);		/* nop */
	used_words = m->text_size / 4;
	used = calloc(used_words, 1);

	for (k = 0; m->nrel < MAXREL - 64 && k < 200000; k++) {
		unsigned int type = types[rndn(sizeof(types) / sizeof(types[0]))];
		uint32_t pc, tc;
		uint64_t P = rnd_addr(m, &pc), T;
		uint32_t imm, insn;
		struct fgk_rela *r;

		if (used[(P - TEXT_VA) / 4])
			continue;
		if (type == FGK_AARCH64_ADR_PREL_PG_HI21 ||
		    type == FGK_AARCH64_ADR_PREL_PG_HI21_NC) {
			/* any address: text (with arbitrary byte offset), or data elsewhere */
			if (rnd() & 1) {
				T = rnd_addr(m, &tc) + rndn(4);
			} else {
				T = TEXT_VA + m->text_size + 0x100000ull + rndn(0x10000000ull);
				tc = FGK_CHUNK_NONE;
			}
		} else {
			T = rnd_addr(m, &tc);
			/* also exercise out-of-window anchor+offset targets via TARGETS */
			if ((rnd() & 15) == 0 && tc != FGK_CHUNK_NONE)
				T += 0x8000ull;
		}
		if (!a64_imm(type, T, P, &imm))
			continue;
		insn = a64_put(type, a64_base(type), imm);
		put32(m->text + (P - TEXT_VA), insn);
		used[(P - TEXT_VA) / 4] = 1;
		r = &m->rel[m->nrel++];
		r->r_offset = P - TEXT_VA;
		r->r_info = FGK_R_INFO(tc, 0, type);
		r->r_addend = (int64_t)T;
	}
	qsort(m->rel, m->nrel, sizeof(m->rel[0]), rela_cmp);
	free(used);
}

struct blob {
	uint8_t *p;
	size_t n;
};

static size_t put(struct blob *b, const void *d, size_t n, size_t align)
{
	size_t off = (b->n + align - 1) & ~(align - 1);

	b->p = realloc(b->p, off + n);
	memset(b->p + b->n, 0, off - b->n);
	memcpy(b->p + off, d, n);
	b->n = off + n;
	return off;
}

struct shdr {
	uint32_t sh_name, sh_type;
	uint64_t sh_flags, sh_addr, sh_offset, sh_size;
	uint32_t sh_link, sh_info;
	uint64_t sh_addralign, sh_entsize;
};

static struct blob build_meta(const struct img *m, const uint8_t *packed,
			      size_t psize, uint64_t npacked)
{
	struct fgk_hdr h;
	struct fgk_sectref sr;
	struct blob meta = { 0 };

	memset(&h, 0, sizeof(h));
	h.magic = FGK_MAGIC;
	h.version = FGK_VERSION;
	h.prng = FGK_PRNG_CHACHA20_FY_V1;
	h.rand_sectref = 0;
	h.rand_start = m->rand_start;
	h.rand_size = m->rand_size;
	h.nchunks = m->n;
	h.nsectrefs = 1;
	h.chunks_off = sizeof(h);
	h.sectrefs_off = h.chunks_off + 8ull * m->n;
	h.sorted_off = h.sectrefs_off + sizeof(sr);
	h.strtab_off = h.sorted_off;
	h.strtab_size = 7;
	put(&meta, &h, sizeof(h), 8);
	put(&meta, m->ch, 8ull * m->n, 8);
	memset(&sr, 0, sizeof(sr));
	sr.name = 1;
	sr.flags = FGK_SR_ALLOC;
	sr.addr = TEXT_VA;
	sr.size = m->text_size;
	put(&meta, &sr, sizeof(sr), 8);
	put(&meta, "\0.text\0", 7, 1);
	if (psize) {
		size_t poff = put(&meta, packed, psize, 8);

		put(&meta, "", 0, 8);
		h.packed_off = poff;
		h.packed_size = psize;
		h.npacked = npacked;
		memcpy(meta.p, &h, sizeof(h));
	}
	return meta;
}

/* ELF64 with .text, .gnu.fgkaslr, .gnu.fgkaslr.rela and .shstrtab */
static struct blob elf(const struct img *m)
{
	static const char shstr[] = "\0.text\0.gnu.fgkaslr\0.gnu.fgkaslr.rela\0.shstrtab";
	struct blob b = { 0 }, meta = build_meta(m, NULL, 0, 0);
	struct shdr sh[5];
	uint8_t ehdr[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };
	size_t text_off, meta_off, rela_off, str_off, sh_off;
	uint16_t v16;
	uint32_t v32;
	uint64_t v64;

	put(&b, ehdr, 64, 8);
	text_off = put(&b, m->text, m->text_size, 4096);
	meta_off = put(&b, meta.p, meta.n, 8);
	rela_off = put(&b, m->rel, m->nrel * sizeof(m->rel[0]), 8);
	str_off = put(&b, shstr, sizeof(shstr), 1);
	memset(sh, 0, sizeof(sh));
	sh[1] = (struct shdr){ 1, 1, 6, TEXT_VA, text_off, m->text_size, 0, 0, 4096, 0 };
	sh[2] = (struct shdr){ 7, SHT_GNU_FGKASLR, 0, 0, meta_off, meta.n, 0, 0, 8, 0 };
	sh[3] = (struct shdr){ 20, SHT_GNU_FGKASLR_RELA, 0, 0, rela_off,
			       m->nrel * sizeof(m->rel[0]), 2, 0, 8, 24 };
	sh[4] = (struct shdr){ 38, 3, 0, 0, str_off, sizeof(shstr), 0, 0, 1, 0 };
	sh_off = put(&b, sh, sizeof(sh), 8);
	v16 = 2;
	memcpy(b.p + 16, &v16, 2);		/* ET_EXEC */
	v16 = 183;
	memcpy(b.p + 18, &v16, 2);		/* EM_AARCH64 */
	v32 = 1;
	memcpy(b.p + 20, &v32, 4);
	v64 = sh_off;
	memcpy(b.p + 40, &v64, 8);
	v16 = 64;
	memcpy(b.p + 52, &v16, 2);
	v16 = 64;
	memcpy(b.p + 58, &v16, 2);		/* e_shentsize */
	v16 = 5;
	memcpy(b.p + 60, &v16, 2);		/* e_shnum */
	v16 = 4;
	memcpy(b.p + 62, &v16, 2);		/* e_shstrndx */
	free(meta.p);
	return b;
}

static struct blob pack_img_meta(const struct img *m)
{
	struct fgkpack_geom g = { m->ch, m->n, m->rand_start, m->rand_size };
	struct fgkpack_ent *pe = calloc(m->nrel + 1, sizeof(*pe));
	uint8_t *packed = NULL;
	size_t psize = 0;
	char ebuf[128];
	struct blob meta, aligned = { 0 };
	unsigned int i;

	for (i = 0; i < m->nrel; i++) {
		pe[i].sectref = FGK_R_SECTREF(m->rel[i].r_info);
		pe[i].kind = FGK_R_KIND(m->rel[i].r_info);
		pe[i].tchunk = FGK_R_TCHUNK(m->rel[i].r_info);
		pe[i].offset = m->rel[i].r_offset;
		pe[i].place_va = TEXT_VA + m->rel[i].r_offset;
		pe[i].target = (uint64_t)m->rel[i].r_addend;
	}
	CHECK(!fgkpack_encode(&g, pe, m->nrel, &packed, &psize, NULL, ebuf, sizeof(ebuf)),
	      "fgkpack_encode failed: %s", ebuf);
	meta = build_meta(m, packed, psize, m->nrel);
	if (posix_memalign((void **)&aligned.p, 8, meta.n))
		abort();
	memcpy(aligned.p, meta.p, meta.n);
	aligned.n = meta.n;
	free(meta.p);
	free(packed);
	free(pe);
	return aligned;
}

/* ---- tests ------------------------------------------------------------- */

static int64_t delta(const struct img *m, const uint32_t *nf, uint32_t c)
{
	if (c == FGK_CHUNK_NONE)
		return 0;
	return ((int64_t)nf[c] - (int64_t)m->ch[c].first_granule) * FGK_GRANULE;
}

static int run_elf(struct blob *b, const uint32_t *perm, const uint8_t *seed,
		   unsigned int flags, struct fgk_diag *diag)
{
	struct fgk_ctx c;
	uint64_t need = fgk_elf_scratch_size(b->p, b->n, flags);
	void *scratch = need ? malloc(need) : NULL;
	int err;

	memset(&c, 0, sizeof(c));
	err = fgk_elf_open(&c, b->p, b->n, scratch, need, flags);
	if (!err)
		err = perm ? fgk_ctx_set_perm(&c, perm) : fgk_ctx_set_seed(&c, seed);
	if (!err && (flags & FGK_AF_VERIFY))
		err = fgk_ctx_verify(&c);
	if (!err)
		err = fgk_ctx_move(&c);
	if (!err)
		err = fgk_ctx_relocate(&c);
	*diag = c.diag;
	free(scratch);
	return err;
}

static int run_packed(const struct blob *meta, uint8_t *text, size_t text_size,
		      const uint32_t *perm, const uint8_t *seed,
		      unsigned int flags, struct fgk_diag *diag)
{
	struct fgk_range range = { TEXT_VA, text_size, text };
	struct fgk_ctx c;
	uint64_t need = fgk_blob_scratch_size(meta->p, meta->n, flags);
	void *scratch = need ? malloc(need) : NULL;
	int err;

	memset(&c, 0, sizeof(c));
	err = fgk_blob_open(&c, meta->p, meta->n, &range, 1, scratch, need, flags);
	if (!err)
		err = perm ? fgk_ctx_set_perm(&c, perm) : fgk_ctx_set_seed(&c, seed);
	if (!err && (flags & FGK_AF_VERIFY))
		err = fgk_ctx_verify(&c);
	if (!err)
		err = fgk_ctx_move(&c);
	if (!err)
		err = fgk_ctx_relocate(&c);
	*diag = c.diag;
	free(scratch);
	return err;
}

static void test_apply(void)
{
	unsigned int iter;

	for (iter = 0; iter < 20; iter++) {
		struct img *m = malloc(sizeof(*m));
		uint8_t seed[32];
		uint32_t perm[64], nf[64];
		struct blob b, meta;
		struct fgk_diag diag;
		uint8_t *want, *pbuf;
		unsigned int i;
		const char *what;
		int err;

		build(m, 8 + (uint32_t)rndn(56));
		for (i = 0; i < 32; i++)
			seed[i] = (uint8_t)rnd();
		fgk_permute(seed, m->n, perm);
		CHECK(!fgk_layout(m->ch, m->n, perm, nf), "layout");

		/* expected: move the chunks, re-encode every instruction */
		want = malloc(m->text_size);
		memcpy(want, m->text, m->text_size);
		for (i = 0; i < m->n; i++)
			memcpy(want + HEAD + (uint64_t)nf[i] * FGK_GRANULE,
			       m->text + HEAD + (uint64_t)m->ch[i].first_granule * FGK_GRANULE,
			       (uint64_t)m->ch[i].ngranules * FGK_GRANULE);
		for (i = 0; i < m->nrel; i++) {
			const struct fgk_rela *r = &m->rel[i];
			unsigned int type = FGK_R_KIND(r->r_info);
			uint64_t P = TEXT_VA + r->r_offset;
			uint64_t Pn = P + delta(m, nf, chunk_of(m, P));
			uint64_t Tn = (uint64_t)r->r_addend +
				      delta(m, nf, FGK_R_TCHUNK(r->r_info));
			uint32_t imm, insn = get32(m->text + r->r_offset);

			CHECK(a64_imm(type, Tn, Pn, &imm), "test model out of range");
			put32(want + (Pn - TEXT_VA), a64_put(type, insn, imm));
		}

		/* 1. File-only RELA path */
		b = elf(m);
		err = run_elf(&b, NULL, seed, FGK_AF_VERIFY, &diag);
		what = diag.what ? diag.what : "";
		CHECK(!err, "elf apply failed: %d %s at %#llx", err, what,
		      (unsigned long long)diag.offset);
		if (!err) {
			const uint8_t *got = b.p + 4096;

			CHECK(!memcmp(got, want, m->text_size),
			      "iteration %u: RELA text mismatch", iter);
		}
		free(b.p);

		/* 2. Packed runtime stream path (including out-of-window TARGETS) */
		meta = pack_img_meta(m);
		pbuf = malloc(m->text_size);
		memcpy(pbuf, m->text, m->text_size);
		err = run_packed(&meta, pbuf, m->text_size, NULL, seed, FGK_AF_VERIFY, &diag);
		what = diag.what ? diag.what : "";
		CHECK(!err, "packed apply failed: %d %s at %#llx", err, what,
		      (unsigned long long)diag.offset);
		if (!err)
			CHECK(!memcmp(pbuf, want, m->text_size),
			      "iteration %u: packed text mismatch", iter);
		free(pbuf);
		free(meta.p);

		free(want);
		free(m->text);
		free(m);
	}
}

static void test_verify_and_range(void)
{
	struct img *m = malloc(sizeof(*m));
	uint32_t perm[64];
	struct fgk_diag diag;
	struct blob b, meta;
	const char *what;
	unsigned int i, k;
	int err;

	build(m, 32);
	for (k = 0; k < m->n; k++)
		perm[k] = k;

	/* identity permutation: verify passes, nothing changes */
	b = elf(m);
	err = run_elf(&b, perm, NULL, FGK_AF_VERIFY, &diag);
	what = diag.what ? diag.what : "";
	CHECK(!err, "identity: %d %s", err, what);
	CHECK(!memcmp(b.p + 4096, m->text, m->text_size), "identity changed .text");
	free(b.p);

	/* a stale immediate and a foreign instruction are caught */
	for (k = 0; k < 2; k++) {
		const struct fgk_rela *r = &m->rel[m->nrel / 2];
		uint32_t insn = get32(m->text + r->r_offset);
		uint32_t bad = k ? 0x8b020020u /* add x0, x1, x2 */ : (insn ^ (1u << 5));
		const char *label = k ? "foreign instruction" : "stale immediate";

		if (!k && FGK_R_KIND(r->r_info) != FGK_AARCH64_ADR_PREL_PG_HI21 &&
		    FGK_R_KIND(r->r_info) != FGK_AARCH64_ADR_PREL_PG_HI21_NC)
			bad = insn ^ 1u;
		b = elf(m);
		put32(b.p + 4096 + r->r_offset, bad);
		err = run_elf(&b, perm, NULL, FGK_AF_VERIFY, &diag);
		CHECK(err == FGK_ERR_VERIFY, "%s (RELA) not caught: %d", label, err);
		free(b.p);
	}

	/*
	 * Range overflow rejection (FGK_ERR_RANGE) on the three range-checked
	 * AArch64 instruction relocations (CALL26, JUMP26, ADR_PREL_PG_HI21),
	 * and unchecked wraparound on ADR_PREL_PG_HI21_NC:
	 * place an instruction at the start of chunk 0 targeting the exact
	 * negative displacement boundary (-128 MiB for CALL26/JUMP26, -4 GiB
	 * for ADRP) with tchunk = NONE; moving chunk 0 forward pushes T' - P'
	 * past the minimum signed displacement.
	 */
	for (k = 0; k < sizeof(types) / sizeof(types[0]); k++) {
		unsigned int type = types[k];
		int want = type == FGK_AARCH64_ADR_PREL_PG_HI21_NC ? FGK_OK : FGK_ERR_RANGE;
		struct img sm;
		uint64_t P, T;
		uint32_t imm = 0, sp[2] = { 1, 0 };
		uint8_t *pbuf;

		memset(&sm, 0, sizeof(sm));
		sm.n = 2;
		sm.ch[0].first_granule = 0;
		sm.ch[0].ngranules = 1;
		sm.ch[1].first_granule = 1;
		sm.ch[1].ngranules = 1;
		sm.rand_start = TEXT_VA + HEAD;
		sm.rand_size = 2 * FGK_GRANULE;
		sm.text_size = HEAD + sm.rand_size + TAIL;
		sm.text = calloc(sm.text_size, 1);
		for (i = 0; i < sm.text_size; i += 4)
			put32(sm.text + i, 0xd503201fu);

		P = sm.rand_start;
		T = (type == FGK_AARCH64_ADR_PREL_PG_HI21 ||
		     type == FGK_AARCH64_ADR_PREL_PG_HI21_NC) ?
		    P - (1ull << 32) : P - (1ull << 27);
		CHECK(a64_imm(type, T, P, &imm), "boundary imm for type %#x", type);
		put32(sm.text + (P - TEXT_VA), a64_put(type, a64_base(type), imm));
		sm.nrel = 1;
		sm.rel[0].r_offset = P - TEXT_VA;
		sm.rel[0].r_info = FGK_R_INFO(FGK_CHUNK_NONE, 0, type);
		sm.rel[0].r_addend = (int64_t)T;

		b = elf(&sm);
		err = run_elf(&b, sp, NULL, FGK_AF_VERIFY, &diag);
		CHECK(err == want, "RELA range check for type %#x: got %d, want %d",
		      type, err, want);
		free(b.p);

		meta = pack_img_meta(&sm);
		pbuf = malloc(sm.text_size);
		memcpy(pbuf, sm.text, sm.text_size);
		err = run_packed(&meta, pbuf, sm.text_size, sp, NULL, FGK_AF_VERIFY, &diag);
		CHECK(err == want, "packed range check for type %#x: got %d, want %d",
		      type, err, want);
		free(pbuf);
		free(meta.p);
		free(sm.text);
	}

	free(m->text);
	free(m);
}

static void test_targets_and_unsupported_types(void)
{
	/*
	 * Out-of-window TARGETS entries for CALL26, JUMP26, and ADRP, plus
	 * rejection of narrow/non-PIC AArch64 psABI relocation types.
	 */
	static const unsigned int unsupported[] = {
		0x05, 0x11, 0x24, 0x3f, 0x41, 0xff,
	};
	struct img sm;
	struct fgkpack_geom g;
	uint32_t sp[3] = { 2, 0, 1 }, nf[3];
	struct blob meta, b;
	struct fgk_diag diag;
	uint8_t *pbuf;
	unsigned int i;
	int err;

	memset(&sm, 0, sizeof(sm));
	sm.n = 3;
	for (i = 0; i < 3; i++) {
		sm.ch[i].first_granule = i;
		sm.ch[i].ngranules = 1;
	}
	sm.rand_start = TEXT_VA + HEAD;
	sm.rand_size = 3 * FGK_GRANULE;
	sm.text_size = HEAD + sm.rand_size + TAIL;
	sm.text = malloc(sm.text_size);
	for (i = 0; i < sm.text_size; i += 4)
		put32(sm.text + i, 0xd503201fu);

	g.chunks = sm.ch;
	g.nchunks = sm.n;
	g.rand_start = sm.rand_start;
	g.rand_size = sm.rand_size;

	/* Place CALL26, JUMP26, ADRP in chunk 0 with tchunk = 1 but T far past chunk 1 */
	for (i = 0; i < 4; i++) {
		unsigned int type = types[i];
		uint64_t P = sm.rand_start + 16ull * i;
		uint64_t T = sm.rand_start + FGK_GRANULE + 0x8000ull + 4ull * i;
		uint32_t imm = 0;

		CHECK(fgkpack_needs_targets(&g, type, 1, T, P) == 1,
		      "type %#x out-of-window should require TARGETS", type);
		CHECK(a64_imm(type, T, P, &imm), "TARGETS imm for type %#x", type);
		put32(sm.text + (P - TEXT_VA), a64_put(type, a64_base(type), imm));
		sm.rel[i].r_offset = P - TEXT_VA;
		sm.rel[i].r_info = FGK_R_INFO(1, 0, type);
		sm.rel[i].r_addend = (int64_t)T;
	}
	sm.nrel = 4;

	CHECK(!fgk_layout(sm.ch, sm.n, sp, nf), "TARGETS layout");
	meta = pack_img_meta(&sm);
	pbuf = malloc(sm.text_size);
	memcpy(pbuf, sm.text, sm.text_size);
	err = run_packed(&meta, pbuf, sm.text_size, sp, NULL, FGK_AF_VERIFY, &diag);
	CHECK(!err, "TARGETS packed apply failed: %d", err);
	for (i = 0; i < 4 && !err; i++) {
		unsigned int type = types[i];
		uint64_t P = sm.rand_start + 16ull * i;
		uint64_t Pn = P + delta(&sm, nf, 0);
		uint64_t Tn = (uint64_t)sm.rel[i].r_addend + delta(&sm, nf, 1);
		uint32_t imm = 0, orig = get32(sm.text + (P - TEXT_VA));

		CHECK(a64_imm(type, Tn, Pn, &imm), "TARGETS permuted imm");
		CHECK(get32(pbuf + (Pn - TEXT_VA)) == a64_put(type, orig, imm),
		      "TARGETS type %#x patched word mismatch", type);
	}
	free(pbuf);
	free(meta.p);

	/* Unsupported psABI opcodes must be rejected with FGK_ERR_KIND */
	for (i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
		unsigned int bad_type = unsupported[i];
		uint8_t raw_packed[7] = {
			0, (uint8_t)bad_type, 0, 1, 1, 1, 0,
		};
		struct blob bad_meta, bad_aligned = { 0 };
		char ebuf[128];
		struct fgkpack_ent pe;
		uint8_t *pk_out = NULL;
		size_t pk_sz = 0;

		sm.nrel = 1;
		sm.rel[0].r_offset = HEAD;
		sm.rel[0].r_info = FGK_R_INFO(1, 0, bad_type);
		sm.rel[0].r_addend = (int64_t)(sm.rand_start + FGK_GRANULE);

		b = elf(&sm);
		err = run_elf(&b, sp, NULL, FGK_AF_VERIFY, &diag);
		CHECK(err == FGK_ERR_KIND, "RELA accepted unsupported type %#x: %d", bad_type, err);
		free(b.p);

		memset(&pe, 0, sizeof(pe));
		pe.kind = bad_type;
		pe.tchunk = 1;
		pe.offset = HEAD;
		pe.place_va = TEXT_VA + HEAD;
		CHECK(fgkpack_encode(&g, &pe, 1, &pk_out, &pk_sz, NULL, ebuf, sizeof(ebuf)) < 0,
		      "fgkpack_encode accepted unsupported type %#x", bad_type);

		bad_meta = build_meta(&sm, raw_packed, 7, 1);
		if (posix_memalign((void **)&bad_aligned.p, 8, bad_meta.n))
			abort();
		memcpy(bad_aligned.p, bad_meta.p, bad_meta.n);
		bad_aligned.n = bad_meta.n;
		pbuf = malloc(sm.text_size);
		memcpy(pbuf, sm.text, sm.text_size);
		err = run_packed(&bad_aligned, pbuf, sm.text_size, sp, NULL, FGK_AF_VERIFY, &diag);
		CHECK(err == FGK_ERR_KIND, "packed accepted unsupported type %#x: %d",
		      bad_type, err);
		free(pbuf);
		free(bad_aligned.p);
		free(bad_meta.p);
	}

	free(sm.text);
}

int main(void)
{
	test_apply();
	test_verify_and_range();
	test_targets_and_unsupported_types();
	if (failures) {
		fprintf(stderr, "test-a64: %d failures\n", failures);
		return 1;
	}
	printf("test-a64: AArch64 relocations ok\n");
	return 0;
}
