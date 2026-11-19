// SPDX-License-Identifier: GPL-2.0
/*
 * Host unit tests for libfgk.
 *
 *   test-libfgk                     run all tests
 *   test-libfgk perm SEEDHEX N      print the permutation (cross-check)
 *   test-libfgk keystream SEEDHEX N print N keystream words
 *   test-libfgk gen-elf SEED PREFIX write PREFIX.canon / PREFIX.expect
 *                                   synthetic ELF pair for fgkaslr-apply
 *
 * The synthetic images come from a small independent "linker" model: the
 * canonical image and the expected randomized image are both built from an
 * abstract description (chunks, references, tables) by naive code that
 * shares nothing with libfgk except the permutation (whose keystream is
 * checked against RFC 8439 vectors and an independent reference).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "libfgk.h"
#include "fgkpack.h"

static int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		failures++;						\
		fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);	\
		fprintf(stderr, __VA_ARGS__);				\
		fprintf(stderr, "\n");					\
	}								\
} while (0)

/* ------------------------------------------------------------------ */
/* Test RNG (splitmix64), independent of ChaCha20.                     */

static uint64_t rng_state;

static uint64_t rnd(void)
{
	uint64_t z = (rng_state += 0x9e3779b97f4a7c15ull);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
	return z ^ (z >> 31);
}

static uint64_t rndn(uint64_t n)	/* [0, n) */
{
	return n ? rnd() % n : 0;
}

static void rnd_fill(uint8_t *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (uint8_t)rnd();
}

static int parse_hex(const char *s, uint8_t *out, size_t n)
{
	size_t i;

	if (strlen(s) != 2 * n)
		return -1;
	for (i = 0; i < n; i++) {
		unsigned int v;

		if (sscanf(s + 2 * i, "%2x", &v) != 1)
			return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* 1. ChaCha20 (RFC 8439).                                             */

static void test_chacha20(void)
{
	/* §2.3.2 block function test vector */
	static const uint32_t expect232[16] = {
		0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3,
		0xc7f4d1c7, 0x0368c033, 0x9aaa2204, 0x4e6cd4c3,
		0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9,
		0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2,
	};
	/* §A.1 test vectors #1 and #2 (all-zero key and nonce) */
	static const uint8_t a1_1[64] = {
		0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5,
		0x53, 0x86, 0xbd, 0x28, 0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a,
		0xa8, 0x36, 0xef, 0xcc, 0x8b, 0x77, 0x0d, 0xc7, 0xda, 0x41, 0x59, 0x7c,
		0x51, 0x57, 0x48, 0x8d, 0x77, 0x24, 0xe0, 0x3f, 0xb8, 0xd8, 0x4a, 0x37,
		0x6a, 0x43, 0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69,
		0xb2, 0xee, 0x65, 0x86,
	};
	static const uint8_t a1_2[64] = {
		0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a, 0x98, 0xba, 0x97, 0x7c,
		0x73, 0x2d, 0x08, 0x0d, 0xcb, 0x0f, 0x29, 0xa0, 0x48, 0xe3, 0x65, 0x69,
		0x12, 0xc6, 0x53, 0x3e, 0x32, 0xee, 0x7a, 0xed, 0x29, 0xb7, 0x21, 0x76,
		0x9c, 0xe6, 0x4e, 0x43, 0xd5, 0x71, 0x33, 0xb0, 0x74, 0xd8, 0x39, 0xd5,
		0x31, 0xed, 0x1f, 0x28, 0x51, 0x0a, 0xfb, 0x45, 0xac, 0xe1, 0x0a, 0x1f,
		0x4b, 0x79, 0x4d, 0x6f,
	};
	uint8_t key[32], nonce[12] = { 0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0 };
	struct fgk_chacha r;
	uint8_t zero[32] = { 0 };
	int i, ok;

	for (i = 0; i < 32; i++)
		key[i] = (uint8_t)i;
	fgk_chacha20_init(&r, key, nonce, 1);
	for (i = 0, ok = 1; i < 16; i++)
		ok &= fgk_chacha20_next(&r) == expect232[i];
	CHECK(ok, "RFC 8439 2.3.2 block test vector");

	fgk_chacha20_init(&r, zero, zero, 0);
	for (i = 0, ok = 1; i < 32; i++) {
		uint32_t w = fgk_chacha20_next(&r);
		const uint8_t *e = i < 16 ? a1_1 + 4 * i : a1_2 + 4 * (i - 16);

		ok &= w == ((uint32_t)e[0] | (uint32_t)e[1] << 8 |
			    (uint32_t)e[2] << 16 | (uint32_t)e[3] << 24);
	}
	CHECK(ok, "RFC 8439 A.1 test vectors 1 and 2 (block counter increment)");
}

/* ------------------------------------------------------------------ */
/* 2. Permutation.                                                     */

static int is_perm(const uint32_t *p, uint32_t n)
{
	uint8_t *seen = calloc(n ? n : 1, 1);
	uint32_t i;
	int ok = 1;

	for (i = 0; i < n; i++) {
		if (p[i] >= n || seen[p[i]])
			ok = 0;
		else
			seen[p[i]] = 1;
	}
	free(seen);
	return ok;
}

static void test_permutation(void)
{
	uint32_t ns[] = { 0, 1, 2, 3, 7, 64, 1000, 4099 };
	uint8_t seed[32], seed2[32];
	unsigned int t, i;

	for (t = 0; t < sizeof(ns) / sizeof(ns[0]); t++) {
		uint32_t n = ns[t];
		uint32_t *a = malloc(4 * (n + 1)), *b = malloc(4 * (n + 1));

		rnd_fill(seed, 32);
		fgk_permute(seed, n, a);
		fgk_permute(seed, n, b);
		CHECK(is_perm(a, n), "permutation valid n=%u", n);
		CHECK(!memcmp(a, b, 4 * n), "permutation deterministic n=%u", n);
		memcpy(seed2, seed, 32);
		seed2[31] ^= 1;
		fgk_permute(seed2, n, b);
		if (n >= 7)
			CHECK(memcmp(a, b, 4 * n), "seed change changes permutation n=%u", n);
		free(a);
		free(b);
	}

	/* Rough uniformity: position of element 0 over many seeds, n = 5. */
	{
		unsigned int hist[5] = { 0 }, trials = 20000;
		uint32_t p[5];

		for (i = 0; i < trials; i++) {
			unsigned int k;

			rnd_fill(seed, 32);
			fgk_permute(seed, 5, p);
			for (k = 0; k < 5; k++)
				if (p[k] == 0)
					hist[k]++;
		}
		for (i = 0; i < 5; i++)
			CHECK(hist[i] > trials / 5 - 600 && hist[i] < trials / 5 + 600,
			      "uniformity slot %u: %u", i, hist[i]);
	}

	/* fgk_layout rejects non-permutations */
	{
		struct fgk_chunk ch[3] = { { 0, 1 }, { 1, 2 }, { 3, 1 } };
		uint32_t bad[3] = { 0, 0, 2 }, good[3] = { 2, 0, 1 }, nf[3];

		CHECK(fgk_layout(ch, 3, bad, nf) == FGK_ERR_PERM, "layout rejects bad perm");
		CHECK(fgk_layout(ch, 3, good, nf) == FGK_OK && nf[2] == 0 && nf[0] == 1 &&
		      nf[1] == 2, "layout of {2,0,1}");
	}
}

/* ------------------------------------------------------------------ */
/* 3. Granule cycle-following vs a naive copy.                         */

static void random_chunks(struct fgk_chunk *ch, uint32_t n, unsigned int maxg)
{
	uint32_t i, g = 0;

	for (i = 0; i < n; i++) {
		unsigned int r = (unsigned int)rndn(10);

		ch[i].first_granule = g;
		/* mostly small chunks, a few large ones */
		ch[i].ngranules = r < 7 ? 1 : (uint32_t)(1 + rndn(maxg));
		g += ch[i].ngranules;
	}
}

static uint32_t total_granules(const struct fgk_chunk *ch, uint32_t n)
{
	return ch[n - 1].first_granule + ch[n - 1].ngranules;
}

static void test_moves(void)
{
	unsigned int t;

	for (t = 0; t < 200; t++) {
		uint32_t n = 1 + (uint32_t)rndn(t < 100 ? 12 : 300);
		struct fgk_chunk *ch = malloc(n * sizeof(*ch));
		uint32_t *perm = malloc(4 * n), *nf = malloc(4 * n), ng, c;
		uint8_t seed[32], bounce[FGK_GRANULE], *bitmap;
		uint8_t *orig, *inpl, *copy, *naive;
		size_t sz;

		random_chunks(ch, n, t % 3 ? 4 : 40);
		ng = total_granules(ch, n);
		sz = (size_t)ng * FGK_GRANULE;
		orig = malloc(sz);
		inpl = malloc(sz);
		copy = malloc(sz);
		naive = malloc(sz);
		bitmap = malloc((ng + 7) / 8);
		rnd_fill(orig, sz);
		rnd_fill(seed, 32);
		fgk_permute(seed, n, perm);
		CHECK(fgk_layout(ch, n, perm, nf) == FGK_OK, "layout");

		/* naive: chunk by chunk to its new slot, computed independently */
		{
			size_t off = 0;
			uint32_t k;

			for (k = 0; k < n; k++) {
				c = perm[k];
				memcpy(naive + off, orig + (size_t)ch[c].first_granule * FGK_GRANULE,
				       (size_t)ch[c].ngranules * FGK_GRANULE);
				off += (size_t)ch[c].ngranules * FGK_GRANULE;
			}
		}
		memcpy(inpl, orig, sz);
		fgk_move_inplace(inpl, ch, n, perm, nf, bounce, bitmap);
		fgk_move_copy(copy, orig, ch, n, nf);
		CHECK(!memcmp(inpl, naive, sz), "in-place move n=%u ng=%u", n, ng);
		CHECK(!memcmp(copy, naive, sz), "copy move n=%u ng=%u", n, ng);

		/* identity permutation is a no-op */
		for (c = 0; c < n; c++)
			perm[c] = c;
		fgk_layout(ch, n, perm, nf);
		memcpy(inpl, orig, sz);
		CHECK(fgk_move_inplace(inpl, ch, n, perm, nf, bounce, bitmap) == 0 &&
		      !memcmp(inpl, orig, sz), "identity move");
		free(ch); free(perm); free(nf); free(orig); free(inpl); free(copy);
		free(naive); free(bitmap);
	}
}

/* ------------------------------------------------------------------ */
/* Synthetic image model ("mini-linker").                              */

enum { S_TEXT, S_RODATA, S_DATA, S_SITES, S_DEBUG, S_ABSENT, NSECT };

static const char *sect_names[NSECT] = {
	".text", ".rodata", ".data", ".sites", ".debug_info", ".debug_absent"
};

/*
 * Negative variants of the unsorted .sites table: 1 = with a companion,
 * 2 = without a BYADDR field, 3 = FG relocations on its BYADDR field,
 * 4 = a descriptor with two key fields.
 */
static int m_bad;
static int m_raw;	/* emit no sorted-table descriptors (annotate input) */

struct model_rel {
	unsigned int type;
	unsigned int sect;
	uint64_t off;		/* canonical offset in section */
	uint32_t tchunk;
	uint64_t T;
};

struct ex_ent {			/* ex_table-like, keys BYADDR */
	uint64_t insn, fixup;
	uint32_t data;
};

struct orc_ent {
	uint64_t ip;
	uint8_t u[6];
};

struct sym_ent {
	uint64_t addr;
	uint32_t chunk;		/* FG relocation target chunk or NONE */
	char name[300];
	unsigned int len;
};

struct old_ent {		/* pre-v7.0 kallsyms style: UOFF32 key + ABS64 field */
	uint64_t addr, other;
};

struct model {
	uint64_t text_addr, text_size;
	uint64_t rand_start, rand_size;
	uint64_t addr[NSECT], size[NSECT];
	uint32_t n;
	struct fgk_chunk *ch;
	uint8_t *canon[NSECT];
	/* relocations */
	struct model_rel *rel;
	size_t nrel, relcap;
	/* tables in .rodata */
	uint64_t ex_off, orc_ip_off, orc_off, ks_off, kn_off, km_off, kq_off, old_off;
	size_t nex, norc, nsym, nold, nsite;
	uint64_t *site;		/* unsorted table in .sites: REL32 BYADDR targets */
	struct ex_ent *ex;
	struct orc_ent *orc;
	struct sym_ent *sym;
	struct old_ent *old;
	uint32_t *by_name;	/* kallsyms_seqs_of_names order */
	uint64_t kn_size, km_size;
	uint8_t *slot_used[NSECT];	/* 8-byte slot allocator */
	int split;		/* final form (packed, PT_GNU_FGKASLR), else intermediate */
};

static uint64_t m_chunk_start(const struct model *m, uint32_t c)
{
	return m->rand_start + (uint64_t)m->ch[c].first_granule * FGK_GRANULE;
}

static uint64_t m_chunk_size(const struct model *m, uint32_t c)
{
	return (uint64_t)m->ch[c].ngranules * FGK_GRANULE;
}

static uint32_t m_chunk_of(const struct model *m, uint64_t a)
{
	uint32_t c;

	for (c = 0; c < m->n; c++)
		if (a >= m_chunk_start(m, c) && a < m_chunk_start(m, c) + m_chunk_size(m, c))
			return c;
	return FGK_CHUNK_NONE;
}

/* A plausible code address: pinned head, a chunk (not its last 16 bytes), or tail. */
static uint64_t m_code_addr(const struct model *m, uint32_t *chunk)
{
	unsigned int r = (unsigned int)rndn(20);
	uint32_t c;

	if (r == 0) {
		*chunk = FGK_CHUNK_NONE;
		return m->text_addr + rndn(m->rand_start - m->text_addr - 16);
	}
	if (r == 1) {
		*chunk = FGK_CHUNK_NONE;
		return m->rand_start + m->rand_size +
		       rndn(m->text_addr + m->text_size - m->rand_start - m->rand_size);
	}
	c = (uint32_t)rndn(m->n);
	*chunk = c;
	return m_chunk_start(m, c) + rndn(m_chunk_size(m, c) - 16);
}

static uint64_t m_alloc_slot(struct model *m, unsigned int s, unsigned int align)
{
	uint64_t nslots = m->size[s] / 8, i;

	for (;;) {
		i = rndn(nslots);
		if (s == S_TEXT) {
			/* keep 4-byte fields inside one chunk or one pinned area */
			uint64_t a = m->addr[s] + i * 8;

			if (a >= m->rand_start - 8 && a < m->rand_start)
				continue;
		}
		if (m->slot_used[s][i])
			continue;
		m->slot_used[s][i] = 1;
		return i * 8 + (align == 4 && (rnd() & 1) ? 4 : 0);
	}
}

static void m_add_rel(struct model *m, struct model_rel r)
{
	if (m->nrel == m->relcap) {
		m->relcap = m->relcap ? 2 * m->relcap : 256;
		m->rel = realloc(m->rel, m->relcap * sizeof(*m->rel));
	}
	m->rel[m->nrel++] = r;
}

static uint64_t m_va(const struct model *m, unsigned int s, uint64_t off)
{
	return m->addr[s] + off;
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v)
{
	put32(p, (uint32_t)v);
	put32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	       (uint32_t)p[3] << 24;
}

/* Value of a model relocation for given T, P (naive, independent). */
static int m_value(unsigned int type, uint64_t T, uint64_t P, uint64_t *v)
{
	int64_t d;

	switch (type) {
	case FGK_ABS64:
		*v = T;
		return 8;
	case FGK_REL64:
		*v = T - P;
		return 8;
	case FGK_ABS32:
	case FGK_X86_64_32S:
		*v = T;
		return 4;
	case FGK_REL32:
		d = (int64_t)(T - P);
		*v = (uint64_t)d;
		return 4;
	}
	abort();
}

static struct model *m_cur;

static int cmp_ex(const void *a, const void *b)
{
	const struct ex_ent *x = a, *y = b;

	return x->insn < y->insn ? -1 : x->insn > y->insn;
}

static int cmp_orc(const void *a, const void *b)
{
	const struct orc_ent *x = a, *y = b;

	return x->ip < y->ip ? -1 : x->ip > y->ip;
}

static int cmp_sym(const void *a, const void *b)
{
	const struct sym_ent *x = a, *y = b;

	return x->addr < y->addr ? -1 : x->addr > y->addr;
}

static int cmp_old(const void *a, const void *b)
{
	const struct old_ent *x = a, *y = b;

	return x->addr < y->addr ? -1 : x->addr > y->addr;
}

static int cmp_byname(const void *a, const void *b)
{
	uint32_t i = *(const uint32_t *)a, j = *(const uint32_t *)b;
	const struct sym_ent *x = &m_cur->sym[i], *y = &m_cur->sym[j];
	int r = strcmp(x->name, y->name);

	if (r)
		return r;
	if (x->addr != y->addr)
		return x->addr < y->addr ? -1 : 1;
	return i < j ? -1 : i > j;
}

/* qsort is not stable: sort an index array with an index tie-break. */
struct keyed {
	uint64_t key;
	uint32_t idx;
};

static int cmp_keyed(const void *a, const void *b)
{
	const struct keyed *x = a, *y = b;

	if (x->key != y->key)
		return x->key < y->key ? -1 : 1;
	return x->idx < y->idx ? -1 : x->idx > y->idx;
}

static void uleb_put(uint8_t **p, unsigned int v)
{
	do {
		uint8_t b = v & 0x7f;

		v >>= 7;
		*(*p)++ = b | (v ? 0x80 : 0);
	} while (v);
}

/* Build the model: layout, contents, relocations, tables. */
static struct model *m_build(uint32_t n, int kernel_va, int split)
{
	struct model *m = calloc(1, sizeof(*m));
	uint64_t ro, i;
	unsigned int s;

	m->split = split;
	m->n = n;
	m->ch = malloc(n * sizeof(*m->ch));
	random_chunks(m->ch, n, 5);
	m->text_addr = kernel_va ? 0xffffffff81000000ull : 0x400000ull;
	m->rand_start = m->text_addr + 0x2000;
	m->rand_size = (uint64_t)total_granules(m->ch, n) * FGK_GRANULE;
	m->text_size = 0x2000 + m->rand_size + 0x1800;
	m->addr[S_TEXT] = m->text_addr;
	m->size[S_TEXT] = m->text_size;
	m->addr[S_RODATA] = (m->text_addr + m->text_size + 0x1fff) & ~0xfffull;
	m->size[S_RODATA] = 0;	/* set below */
	m->addr[S_DEBUG] = 0;
	m->size[S_DEBUG] = 0x4000;
	m->addr[S_ABSENT] = 0;
	m->size[S_ABSENT] = 0x1000;

	/* tables first, at the start of .rodata */
	m->nex = 50 + rndn(400);
	m->norc = 100 + rndn(800);
	m->nsym = 30 + rndn(1500);
	m->nold = 20 + rndn(300);
	ro = 64;
	m->ex_off = ro;		ro += 12 * m->nex;	ro = (ro + 15) & ~15ull;
	m->orc_ip_off = ro;	ro += 4 * m->norc;	ro = (ro + 15) & ~15ull;
	m->orc_off = ro;	ro += 6 * m->norc;	ro = (ro + 15) & ~15ull;
	m->ks_off = ro;		ro += 4 * m->nsym;	ro = (ro + 15) & ~15ull;
	m->old_off = ro;	ro += 16 * m->nold;	ro = (ro + 15) & ~15ull;
	m->kq_off = ro;		ro += 3 * m->nsym;	ro = (ro + 15) & ~15ull;
	m->km_off = ro;		m->km_size = 4 * ((m->nsym + 3) / 4);
	ro += m->km_size;	ro = (ro + 15) & ~15ull;
	m->kn_off = ro;		/* names last; size known after generation */

	m->ex = calloc(m->nex, sizeof(*m->ex));
	m->orc = calloc(m->norc, sizeof(*m->orc));
	m->sym = calloc(m->nsym, sizeof(*m->sym));
	m->old = calloc(m->nold, sizeof(*m->old));
	m->by_name = calloc(m->nsym, sizeof(uint32_t));
	for (i = 0; i < m->nex; i++) {
		uint32_t c;

		m->ex[i].insn = (i && rndn(10) == 0) ? m->ex[i - 1].insn : m_code_addr(m, &c);
		m->ex[i].fixup = m_code_addr(m, &c);
		m->ex[i].data = (uint32_t)rnd();
	}
	qsort(m->ex, m->nex, sizeof(*m->ex), cmp_ex);
	for (i = 0; i < m->norc; i++) {
		uint32_t c;

		m->orc[i].ip = (i && rndn(8) == 0) ? m->orc[i - 1].ip : m_code_addr(m, &c);
		rnd_fill(m->orc[i].u, 6);
	}
	/* stable by ip: sort an index */
	{
		struct keyed *k = malloc(m->norc * sizeof(*k));
		struct orc_ent *tmp = malloc(m->norc * sizeof(*tmp));

		for (i = 0; i < m->norc; i++) {
			k[i].key = m->orc[i].ip;
			k[i].idx = (uint32_t)i;
		}
		qsort(k, m->norc, sizeof(*k), cmp_keyed);
		for (i = 0; i < m->norc; i++)
			tmp[i] = m->orc[k[i].idx];
		memcpy(m->orc, tmp, m->norc * sizeof(*tmp));
		free(k);
		free(tmp);
	}
	(void)cmp_orc;
	for (i = 0; i < m->nsym; i++) {
		struct sym_ent *y = &m->sym[i];
		unsigned int j, r = (unsigned int)rndn(30);

		if (r == 0) {	/* data symbol after the text */
			y->addr = m->addr[S_RODATA] + rndn(0x10000);
		} else {
			y->addr = m_code_addr(m, &y->chunk);
		}
		y->len = (unsigned int)(r == 1 ? 128 + rndn(150) : 1 + rndn(24));
		for (j = 0; j < y->len; j++)
			y->name[j] = (char)('a' + rndn(r == 2 ? 2 : 26));
		y->name[y->len] = 0;
		if (rndn(15) == 0 && i)	/* duplicate names */
			memcpy(y->name, m->sym[i - 1].name, sizeof(y->name)), y->len = m->sym[i - 1].len;
	}
	qsort(m->sym, m->nsym, sizeof(*m->sym), cmp_sym);
	for (i = 0; i < m->nsym; i++) {
		m->sym[i].chunk = m_chunk_of(m, m->sym[i].addr);
		m->by_name[i] = (uint32_t)i;
	}
	m_cur = m;
	qsort(m->by_name, m->nsym, sizeof(uint32_t), cmp_byname);
	m->kn_size = 0;
	for (i = 0; i < m->nsym; i++)
		m->kn_size += m->sym[i].len + (m->sym[i].len < 128 ? 1 : 2);
	for (i = 0; i < m->nold; i++) {
		uint32_t c;

		m->old[i].addr = m_code_addr(m, &c);
		m->old[i].other = m_code_addr(m, &c);
	}
	qsort(m->old, m->nold, sizeof(*m->old), cmp_old);
	ro = m->kn_off + m->kn_size;
	ro = (ro + 0xfff) & ~0xfffull;
	m->size[S_RODATA] = ro + 0x3000;	/* free space for other places */
	m->addr[S_DATA] = (m->addr[S_RODATA] + m->size[S_RODATA] + 0xfff) & ~0xfffull;
	m->size[S_DATA] = 0x3000;
	m->nsite = 20 + rndn(500);
	m->site = calloc(m->nsite, sizeof(*m->site));
	for (i = 0; i < m->nsite; i++) {
		uint32_t c;

		m->site[i] = m_code_addr(m, &c);	/* any order, ties allowed */
	}
	m->addr[S_SITES] = (m->addr[S_DATA] + m->size[S_DATA] + 0xfff) & ~0xfffull;
	m->size[S_SITES] = 4 * m->nsite;

	for (s = 0; s < NSECT; s++) {
		m->canon[s] = malloc(m->size[s]);
		rnd_fill(m->canon[s], m->size[s]);
		m->slot_used[s] = calloc(m->size[s] / 8, 1);
	}
	/* reserve the table area of .rodata */
	for (i = 0; i < ro / 8; i++)
		m->slot_used[S_RODATA][i] = 1;
	/* reserve the 32-byte seed slot at .data + 0x40 */
	for (i = 8; i < 12; i++)
		m->slot_used[S_DATA][i] = 1;

	/* random references */
	{
		unsigned int nrefs = 300 + (unsigned int)rndn(600), k;

		for (k = 0; k < nrefs; k++) {
			struct model_rel r;
			unsigned int pick = (unsigned int)rndn(10);

			memset(&r, 0, sizeof(r));
			r.T = m_code_addr(m, &r.tchunk);
			if (rndn(10) == 0 && r.tchunk != FGK_CHUNK_NONE)
				r.T = m_chunk_start(m, r.tchunk) - 4;	/* biased (call/jmp) */
			switch (pick) {
			case 0: case 1:		/* code -> code, PC32 */
				r.type = FGK_REL32;
				r.sect = S_TEXT;
				break;
			case 2:			/* code -> code, PLT32 */
				r.type = FGK_REL32;
				r.sect = S_TEXT;
				break;
			case 3:			/* code -> data, PC32 */
				r.type = FGK_REL32;
				r.sect = S_TEXT;
				r.T = m->addr[S_DATA] + rndn(m->size[S_DATA]);
				r.tchunk = FGK_CHUNK_NONE;
				break;
			case 4:
				r.type = FGK_ABS64;
				r.sect = S_DATA;
				break;
			case 5:
				r.type = kernel_va ? FGK_X86_64_32S : FGK_ABS32;
				r.sect = S_RODATA;
				break;
			case 6:
				r.type = FGK_REL32;
				r.sect = S_RODATA;
				break;
			case 7:
				r.type = FGK_REL64;
				r.sect = S_DATA;
				break;
			case 8:
				r.type = FGK_ABS64;
				r.sect = S_DEBUG;
				break;
			default:
				r.type = FGK_ABS64;
				r.sect = S_ABSENT;
				break;
			}
			if (r.sect == S_DEBUG && r.T == 0)
				r.T = 1;
			r.off = m_alloc_slot(m, r.sect,
					     fgk_reloc_width(r.type) == 4 ? 4 : 8);
			m_add_rel(m, r);
		}
	}
	/* site table FG relocations, as LLD emits them for objtool's tables */
	if (m_raw || m_bad == 3) {
		for (i = 0; i < m->nsite; i++) {
			struct model_rel r;
			uint32_t c = m_chunk_of(m, m->site[i]);

			if (c == FGK_CHUNK_NONE)
				continue;
			memset(&r, 0, sizeof(r));
			r.type = FGK_REL32;
			r.sect = S_SITES;
			r.off = 4 * i;
			r.T = m->site[i];
			r.tchunk = c;
			m_add_rel(m, r);
		}
	}
	/* kallsyms_offsets FG relocations (key field, not BYADDR) */
	for (i = 0; i < m->nsym; i++) {
		struct model_rel r;

		if (m->sym[i].chunk == FGK_CHUNK_NONE)
			continue;
		memset(&r, 0, sizeof(r));
		r.type = FGK_REL32;
		r.sect = S_RODATA;
		r.off = m->ks_off + 4 * i;
		r.T = m->sym[i].addr;
		r.tchunk = m->sym[i].chunk;
		m_add_rel(m, r);
	}
	return m;
}

static void m_free(struct model *m)
{
	unsigned int s;

	for (s = 0; s < NSECT; s++) {
		free(m->canon[s]);
		free(m->slot_used[s]);
	}
	free(m->ch); free(m->rel); free(m->ex); free(m->orc); free(m->sym);
	free(m->old); free(m->by_name); free(m->site); free(m);
}

/*
 * Render section contents for a layout given by new_first (NULL =
 * canonical) and per-section "apply relocations" switches.
 */
static int64_t m_delta(const struct model *m, const uint32_t *nf, uint32_t c)
{
	if (!nf || c == FGK_CHUNK_NONE)
		return 0;
	return ((int64_t)nf[c] - (int64_t)m->ch[c].first_granule) * FGK_GRANULE;
}

static uint64_t m_moved(const struct model *m, const uint32_t *nf, uint64_t a)
{
	return a + (uint64_t)m_delta(m, nf, m_chunk_of(m, a));
}

static void m_render(const struct model *m, const uint32_t *nf, int runtime_only,
		     uint8_t *out[NSECT])
{
	unsigned int s;
	size_t i;

	for (s = 0; s < NSECT; s++)
		memcpy(out[s], m->canon[s], m->size[s]);
	/* chunk contents */
	if (nf) {
		uint32_t c;

		for (c = 0; c < m->n; c++)
			memcpy(out[S_TEXT] + (m->rand_start - m->text_addr) +
			       (uint64_t)nf[c] * FGK_GRANULE,
			       m->canon[S_TEXT] + (m_chunk_start(m, c) - m->text_addr),
			       m_chunk_size(m, c));
	}
	/* references */
	for (i = 0; i < m->nrel; i++) {
		const struct model_rel *r = &m->rel[i];
		int alloc = r->sect != S_DEBUG && r->sect != S_ABSENT;
		const uint32_t *lnf = (runtime_only && !alloc) ? NULL : nf;
		uint64_t P = alloc ? m_va(m, r->sect, r->off) : 0, v;
		int64_t dP = 0;
		int w;

		if (r->sect == S_TEXT)
			dP = m_delta(m, lnf, m_chunk_of(m, P));
		w = m_value(r->type, r->T + (uint64_t)m_delta(m, lnf, r->tchunk),
			    P + (uint64_t)dP, &v);
		if (w == 8)
			put64(out[r->sect] + r->off + dP, v);
		else
			put32(out[r->sect] + r->off + dP, (uint32_t)v);
	}
	/* unsorted site table: entries stay, targets move */
	for (i = 0; i < m->nsite; i++)
		put32(out[S_SITES] + 4 * i,
		      (uint32_t)(m_moved(m, nf, m->site[i]) - (m->addr[S_SITES] + 4 * i)));
	/* tables, in sorted order of the moved keys (stable) */
	put32(out[S_RODATA], (uint32_t)m->nsym);	/* kallsyms_num_syms */
	{
		uint8_t *ro = out[S_RODATA];
		uint64_t ro_va = m->addr[S_RODATA];
		struct keyed *k;
		size_t n;

		/* ex_table */
		n = m->nex;
		k = malloc(n * sizeof(*k));
		for (i = 0; i < n; i++) {
			k[i].key = m_moved(m, nf, m->ex[i].insn);
			k[i].idx = (uint32_t)i;
		}
		qsort(k, n, sizeof(*k), cmp_keyed);
		for (i = 0; i < n; i++) {
			const struct ex_ent *e = &m->ex[k[i].idx];
			uint64_t pa = ro_va + m->ex_off + 12 * i;

			put32(ro + m->ex_off + 12 * i, (uint32_t)(m_moved(m, nf, e->insn) - pa));
			put32(ro + m->ex_off + 12 * i + 4,
			      (uint32_t)(m_moved(m, nf, e->fixup) - (pa + 4)));
			put32(ro + m->ex_off + 12 * i + 8, e->data);
		}
		free(k);

		/* ORC */
		n = m->norc;
		k = malloc(n * sizeof(*k));
		for (i = 0; i < n; i++) {
			k[i].key = m_moved(m, nf, m->orc[i].ip);
			k[i].idx = (uint32_t)i;
		}
		qsort(k, n, sizeof(*k), cmp_keyed);
		for (i = 0; i < n; i++) {
			const struct orc_ent *e = &m->orc[k[i].idx];
			uint64_t pa = ro_va + m->orc_ip_off + 4 * i;

			put32(ro + m->orc_ip_off + 4 * i, (uint32_t)(m_moved(m, nf, e->ip) - pa));
			memcpy(ro + m->orc_off + 6 * i, e->u, 6);
		}
		free(k);

		/* kallsyms */
		{
			uint32_t *newidx = malloc(m->nsym * sizeof(uint32_t));
			uint8_t *np = ro + m->kn_off;
			uint64_t off = 0;

			n = m->nsym;
			k = malloc(n * sizeof(*k));
			for (i = 0; i < n; i++) {
				/* only symbols with an FG relocation move (runtime: always alloc) */
				uint64_t a = m->sym[i].addr;

				k[i].key = a + (uint64_t)m_delta(m, nf, m->sym[i].chunk);
				k[i].idx = (uint32_t)i;
			}
			qsort(k, n, sizeof(*k), cmp_keyed);
			for (i = 0; i < n; i++) {
				const struct sym_ent *y = &m->sym[k[i].idx];
				uint64_t pa = ro_va + m->ks_off + 4 * i;

				newidx[k[i].idx] = (uint32_t)i;
				put32(ro + m->ks_off + 4 * i, (uint32_t)(k[i].key - pa));
				if ((i & 3) == 0)
					put32(ro + m->km_off + 4 * (i >> 2), (uint32_t)off);
				uleb_put(&np, y->len);
				memcpy(np, y->name, y->len);
				np += y->len;
				off += y->len + (y->len < 128 ? 1 : 2);
			}
			for (i = 0; i < n; i++) {
				uint32_t v = newidx[m->by_name[i]];
				uint8_t *q = ro + m->kq_off + 3 * i;

				q[0] = (uint8_t)(v >> 16);
				q[1] = (uint8_t)(v >> 8);
				q[2] = (uint8_t)v;
			}
			free(k);
			free(newidx);
		}

		/* old-style table: UOFF32 key from text_addr, ABS64 field, both BYADDR */
		n = m->nold;
		k = malloc(n * sizeof(*k));
		for (i = 0; i < n; i++) {
			k[i].key = m_moved(m, nf, m->old[i].addr);
			k[i].idx = (uint32_t)i;
		}
		qsort(k, n, sizeof(*k), cmp_keyed);
		for (i = 0; i < n; i++) {
			const struct old_ent *e = &m->old[k[i].idx];

			put32(ro + m->old_off + 16 * i, (uint32_t)(k[i].key - m->text_addr));
			put32(ro + m->old_off + 16 * i + 4, 0xdeadbeef);
			put64(ro + m->old_off + 16 * i + 8, m_moved(m, nf, e->other));
		}
		free(k);
	}
}

/*
 * .gnu.fgkaslr + .gnu.fgkaslr.rela for the model: in the final form (split)
 * the runtime entries are packed (fgkpack) and the section holds the
 * file-only ones, in the intermediate form it holds every entry.
 */
struct blob {
	uint8_t *p;
	size_t n, cap;
};

static size_t b_put(struct blob *b, const void *d, size_t n)
{
	size_t off = b->n;

	if (b->n + n > b->cap) {
		b->cap = (b->n + n) * 2 + 256;
		b->p = realloc(b->p, b->cap);
	}
	if (d)
		memcpy(b->p + b->n, d, n);
	else
		memset(b->p + b->n, 0, n);
	b->n += n;
	return off;
}

static void b_align(struct blob *b, size_t a)
{
	while (b->n % a)
		b_put(b, "", 1);
}

static int m_rela_cmp(const void *a, const void *b)
{
	const struct fgk_rela *x = a, *y = b;
	uint32_t sx = FGK_R_SECTREF(x->r_info), sy = FGK_R_SECTREF(y->r_info);
	int ax = sx == S_DEBUG || sx == S_ABSENT, ay = sy == S_DEBUG || sy == S_ABSENT;

	if (ax != ay)
		return ax - ay;
	if (sx != sy)
		return sx < sy ? -1 : 1;
	if (x->r_offset != y->r_offset)
		return x->r_offset < y->r_offset ? -1 : 1;
	return 0;
}

static void m_meta(const struct model *m, struct blob *meta, struct blob *rela)
{
	struct fgk_hdr h;
	struct blob strtab = { 0 };
	size_t name_off[NSECT], i;
	struct fgk_rela *r;
	size_t nr = 0, nalloc;
	unsigned int s;

	b_put(&strtab, "", 1);
	for (s = 0; s < NSECT; s++)
		name_off[s] = b_put(&strtab, sect_names[s], strlen(sect_names[s]) + 1);

	memset(&h, 0, sizeof(h));
	h.magic = FGK_MAGIC;
	h.version = FGK_VERSION;
	h.prng = FGK_PRNG_CHACHA20_FY_V1;
	h.rand_sectref = S_TEXT;
	h.rand_start = m->rand_start;
	h.rand_size = m->rand_size;
	h.seed_vaddr = m->addr[S_DATA] + 0x40;	/* reserved in m_build? see below */
	h.nchunks = m->n;
	h.nsectrefs = NSECT;
	h.nsorted = m_raw ? 0 : 5;
	b_put(meta, &h, sizeof(h));
	b_align(meta, 8);
	h.chunks_off = b_put(meta, m->ch, m->n * sizeof(struct fgk_chunk));
	b_align(meta, 8);
	h.sectrefs_off = meta->n;
	for (s = 0; s < NSECT; s++) {
		struct fgk_sectref sr;

		sr.name = (uint32_t)name_off[s];
		sr.flags = (s == S_DEBUG || s == S_ABSENT) ? 0 : FGK_SR_ALLOC;
		sr.addr = m->addr[s];
		sr.size = m->size[s];
		b_put(meta, &sr, sizeof(sr));
	}
	b_align(meta, 8);
	h.sorted_off = meta->n;
	if (!m_raw) {
		struct fgk_sorted d;
		struct fgk_field f[2];
		struct fgk_companion cp[3];

		/* ex_table */
		memset(&d, 0, sizeof(d));
		d.sectref = S_RODATA; d.entsize = 12; d.offset = m->ex_off; d.count = m->nex;
		d.nfields = 2; d.ncompanions = 0;
		b_put(meta, &d, sizeof(d));
		f[0].offset = 0; f[0].kind = FGK_FK_REL32; f[0].flags = FGK_FF_KEY | FGK_FF_BYADDR;
		f[1].offset = 4; f[1].kind = FGK_FK_REL32; f[1].flags = FGK_FF_BYADDR;
		b_put(meta, f, sizeof(f));
		b_align(meta, 8);

		/* ORC */
		memset(&d, 0, sizeof(d));
		d.sectref = S_RODATA; d.entsize = 4; d.offset = m->orc_ip_off; d.count = m->norc;
		d.nfields = 1; d.ncompanions = 1;
		b_put(meta, &d, sizeof(d));
		f[0].offset = 0; f[0].kind = FGK_FK_REL32; f[0].flags = FGK_FF_KEY | FGK_FF_BYADDR;
		b_put(meta, f, sizeof(f[0]));
		b_align(meta, 8);
		memset(cp, 0, sizeof(cp));
		cp[0].sectref = S_RODATA; cp[0].kind = FGK_CK_PARALLEL;
		cp[0].offset = m->orc_off; cp[0].size = 6 * m->norc; cp[0].entsize = 6;
		b_put(meta, cp, sizeof(cp[0]));

		/* kallsyms: relocated key, companions */
		memset(&d, 0, sizeof(d));
		d.sectref = S_RODATA; d.entsize = 4; d.offset = m->ks_off; d.count = m->nsym;
		d.nfields = 1; d.ncompanions = 3;
		b_put(meta, &d, sizeof(d));
		f[0].offset = 0; f[0].kind = FGK_FK_REL32; f[0].flags = FGK_FF_KEY;
		b_put(meta, f, sizeof(f[0]));
		b_align(meta, 8);
		memset(cp, 0, sizeof(cp));
		/* SAMPLED first, to exercise stream ordering */
		cp[0].sectref = S_RODATA; cp[0].kind = FGK_CK_SAMPLED_OFFSETS;
		cp[0].width = 4; cp[0].stride_log2 = 2; cp[0].stream = 2;
		cp[0].offset = m->km_off; cp[0].size = m->km_size;
		cp[1].sectref = S_RODATA; cp[1].kind = FGK_CK_INDEX_REMAP;
		cp[1].width = 3; cp[1].flags = FGK_CF_BIG_ENDIAN;
		cp[1].offset = m->kq_off; cp[1].size = 3 * m->nsym;
		cp[2].sectref = S_RODATA; cp[2].kind = FGK_CK_ULEB_RECORDS;
		cp[2].offset = m->kn_off; cp[2].size = m->kn_size;
		b_put(meta, cp, sizeof(cp));

		/* old-style */
		memset(&d, 0, sizeof(d));
		d.sectref = S_RODATA; d.entsize = 16; d.offset = m->old_off; d.count = m->nold;
		d.base = m->text_addr;
		d.nfields = 2; d.ncompanions = 0;
		b_put(meta, &d, sizeof(d));
		f[0].offset = 0; f[0].kind = FGK_FK_UOFF32; f[0].flags = FGK_FF_KEY | FGK_FF_BYADDR;
		f[1].offset = 8; f[1].kind = FGK_FK_ABS64;
		f[1].flags = FGK_FF_BYADDR | (m_bad == 4 ? FGK_FF_KEY : 0);
		b_put(meta, f, sizeof(f));
		b_align(meta, 8);

		/* unsorted site table: no key, BYADDR fixups only */
		memset(&d, 0, sizeof(d));
		d.sectref = S_SITES; d.entsize = 4; d.offset = 0; d.count = m->nsite;
		d.nfields = 1; d.ncompanions = m_bad == 1 ? 1 : 0;
		b_put(meta, &d, sizeof(d));
		f[0].offset = 0; f[0].kind = FGK_FK_REL32;
		f[0].flags = m_bad == 2 ? 0 : FGK_FF_BYADDR;
		b_put(meta, f, sizeof(f[0]));
		b_align(meta, 8);
		if (m_bad == 1) {
			memset(cp, 0, sizeof(cp));
			cp[0].sectref = S_RODATA; cp[0].kind = FGK_CK_PARALLEL;
			cp[0].offset = m->orc_off; cp[0].size = 6 * m->nsite; cp[0].entsize = 6;
			b_put(meta, cp, sizeof(cp[0]));
		}
	}
	h.strtab_off = b_put(meta, strtab.p, strtab.n);
	h.strtab_size = strtab.n;
	b_align(meta, 8);
	free(strtab.p);
	if (m->split) {
		struct fgkpack_ent *pe = calloc(m->nrel + 1, sizeof(*pe));
		struct fgkpack_geom g = { m->ch, m->n, m->rand_start, m->rand_size };
		uint8_t *packed;
		size_t np = 0, psize;
		char err[200];

		for (i = 0; i < m->nrel; i++) {
			const struct model_rel *x = &m->rel[i];

			if (x->sect == S_DEBUG || x->sect == S_ABSENT)
				continue;
			pe[np].sectref = x->sect;
			pe[np].kind = x->type;
			pe[np].tchunk = x->tchunk;
			pe[np].offset = x->off;
			pe[np].place_va = m->addr[x->sect] + x->off;
			pe[np++].target = x->T;
		}
		if (fgkpack_encode(&g, pe, np, &packed, &psize, NULL, err, sizeof(err))) {
			fprintf(stderr, "model: %s\n", err);
			abort();
		}
		h.packed_off = b_put(meta, packed, psize);
		h.packed_size = psize;
		h.npacked = np;
		b_align(meta, 8);
		free(packed);
		free(pe);
	}
	memcpy(meta->p, &h, sizeof(h));

	r = calloc(m->nrel + 1, sizeof(*r));
	for (i = 0; i < m->nrel; i++) {
		const struct model_rel *x = &m->rel[i];

		r[nr].r_offset = x->off;
		r[nr].r_info = FGK_R_INFO(x->tchunk, x->sect, x->type);
		r[nr].r_addend = (int64_t)x->T;
		nr++;
	}
	qsort(r, nr, sizeof(*r), m_rela_cmp);
	for (nalloc = 0; nalloc < nr; nalloc++) {
		uint32_t sr = FGK_R_SECTREF(r[nalloc].r_info);

		if (sr == S_DEBUG || sr == S_ABSENT)
			break;
	}
	if (m->split)
		b_put(rela, r + nalloc, (nr - nalloc) * sizeof(*r));	/* file-only */
	else
		b_put(rela, r, nr * sizeof(*r));
	free(r);
}

/* Minimal ELF64 writer. */
#define SHT_PROGBITS 1
#define SHT_STRTAB 3

struct elf_out {
	struct blob b;
	uint8_t shdr[16][64];
	unsigned int nsh;
	struct blob shstr;
	unsigned int align;		/* alignment of the next section, 0 = 16 */
};

static void eo_section(struct elf_out *e, const char *name, uint32_t type, uint64_t flags,
		       uint64_t addr, const void *data, size_t size, uint32_t link)
{
	uint8_t *sh = e->shdr[e->nsh++];
	uint64_t off;

	b_align(&e->b, e->align ? e->align : 16);
	e->align = 0;
	off = b_put(&e->b, data, size);
	memset(sh, 0, 64);
	put32(sh + 0, (uint32_t)b_put(&e->shstr, name, strlen(name) + 1));
	put32(sh + 4, type);
	put64(sh + 8, flags);
	put64(sh + 16, addr);
	put64(sh + 24, off);
	put64(sh + 32, size);
	put32(sh + 40, link);
	put64(sh + 48, 8);
}

static struct blob m_elf(const struct model *m, uint8_t *sect[NSECT], const struct blob *meta,
			 const struct blob *rela)
{
	struct elf_out e;
	uint8_t eh[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };
	uint64_t shoff;
	unsigned int i, meta_idx, nph = m->split ? 5 : 4;

	memset(&e, 0, sizeof(e));
	b_put(&e.shstr, "", 1);
	b_put(&e.b, eh, 64);
	/*
	 * Program headers, filled in below, with room for PT_GNU_FGKASLR in
	 * the intermediate form too, which fgkaslr-annotate adds (vmlinux has
	 * the alignment gap before its first segment).
	 */
	b_put(&e.b, NULL, 56 * 5);
	e.nsh = 1;
	memset(e.shdr[0], 0, 64);
	eo_section(&e, ".text", SHT_PROGBITS, 0x6, m->addr[S_TEXT], sect[S_TEXT], m->size[S_TEXT], 0);
	eo_section(&e, ".rodata", SHT_PROGBITS, 0x2, m->addr[S_RODATA], sect[S_RODATA],
		   m->size[S_RODATA], 0);
	eo_section(&e, ".data", SHT_PROGBITS, 0x3, m->addr[S_DATA], sect[S_DATA], m->size[S_DATA], 0);
	eo_section(&e, ".sites", SHT_PROGBITS, 0x2, m->addr[S_SITES], sect[S_SITES],
		   m->size[S_SITES], 0);
	eo_section(&e, ".debug_info", SHT_PROGBITS, 0, 0, sect[S_DEBUG], m->size[S_DEBUG], 0);
	meta_idx = e.nsh;
	eo_section(&e, FGK_SEC_META, SHT_GNU_FGKASLR, 0, 0, meta->p, meta->n, 0);
	e.align = 8;
	eo_section(&e, FGK_SEC_RELA, SHT_GNU_FGKASLR_RELA, 0, 0, rela->p, rela->n, meta_idx);
	{
		/* PT_LOAD per allocated section; PT_GNU_FGKASLR over .gnu.fgkaslr */
		static const unsigned int load[4] = { S_TEXT, S_RODATA, S_DATA, S_SITES };
		static const uint32_t pflags[4] = { 5, 4, 6, 4 };
		uint8_t *ph = e.b.p + 64;
		unsigned int k;

		for (k = 0; k < 4; k++, ph += 56) {
			const uint8_t *sh = e.shdr[1 + k];
			uint64_t off;

			memcpy(&off, sh + 24, 8);
			put32(ph, 1);			/* PT_LOAD */
			put32(ph + 4, pflags[k]);
			put64(ph + 8, off);
			put64(ph + 16, m->addr[load[k]]);
			put64(ph + 24, m->addr[load[k]]);
			put64(ph + 32, m->size[load[k]]);
			put64(ph + 40, m->size[load[k]]);
			put64(ph + 48, 1);
		}
		if (m->split) {
			uint64_t off;

			memcpy(&off, e.shdr[meta_idx] + 24, 8);
			put32(ph, PT_GNU_FGKASLR);
			put32(ph + 4, 4);		/* PF_R */
			put64(ph + 8, off);
			put64(ph + 32, meta->n);
			put64(ph + 48, 8);
		}
	}
	if (m_raw) {
		struct blob st = { 0 }, ss = { 0 };
		uint64_t ro = m->addr[S_RODATA];
		struct { const char *n; uint64_t v, sz; unsigned int shndx; } syms[] = {
			{ "_text", m->text_addr, 0, 1 },
			{ "__start___ex_table", ro + m->ex_off, 0, 2 },
			{ "__stop___ex_table", ro + m->ex_off + 12 * m->nex, 0, 2 },
			{ "__start_orc_unwind_ip", ro + m->orc_ip_off, 0, 2 },
			{ "__stop_orc_unwind_ip", ro + m->orc_ip_off + 4 * m->norc, 0, 2 },
			{ "__start_orc_unwind", ro + m->orc_off, 0, 2 },
			{ "__stop_orc_unwind", ro + m->orc_off + 6 * m->norc, 0, 2 },
			{ "kallsyms_num_syms", ro, 4, 2 },
			{ "kallsyms_offsets", ro + m->ks_off, 4 * m->nsym, 2 },
			{ "kallsyms_names", ro + m->kn_off, m->kn_size, 2 },
			{ "kallsyms_markers", ro + m->km_off, m->km_size, 2 },
			{ "kallsyms_seqs_of_names", ro + m->kq_off, 0, 2 },
			{ "old_start", ro + m->old_off, 16 * m->nold, 2 },
		};
		unsigned int k, symtab_idx;
		uint8_t sym[24];

		b_put(&ss, "", 1);
		memset(sym, 0, 24);
		b_put(&st, sym, 24);
		for (k = 0; k < sizeof(syms) / sizeof(syms[0]); k++) {
			memset(sym, 0, 24);
			put32(sym, (uint32_t)b_put(&ss, syms[k].n, strlen(syms[k].n) + 1));
			sym[4] = 0x11;	/* STB_GLOBAL, STT_OBJECT */
			sym[6] = (uint8_t)syms[k].shndx;
			put64(sym + 8, syms[k].v);
			put64(sym + 16, syms[k].sz);
			b_put(&st, sym, 24);
		}
		symtab_idx = e.nsh;
		eo_section(&e, ".symtab", 2, 0, 0, st.p, st.n, symtab_idx + 1);
		put32(e.shdr[symtab_idx] + 44, 1);	/* sh_info: first global */
		put64(e.shdr[symtab_idx] + 56, 24);
		eo_section(&e, ".strtab", SHT_STRTAB, 0, 0, ss.p, ss.n, 0);
		free(st.p);
		free(ss.p);
	}
	{
		/* .shstrtab: add the name first so it's included */
		size_t name = b_put(&e.shstr, ".shstrtab", 10);
		uint8_t *sh = e.shdr[e.nsh++];

		b_align(&e.b, 16);
		memset(sh, 0, 64);
		put32(sh + 0, (uint32_t)name);
		put32(sh + 4, SHT_STRTAB);
		put64(sh + 24, b_put(&e.b, e.shstr.p, e.shstr.n));
		put64(sh + 32, e.shstr.n);
		put64(sh + 48, 1);
	}
	b_align(&e.b, 8);
	shoff = e.b.n;
	for (i = 0; i < e.nsh; i++)
		b_put(&e.b, e.shdr[i], 64);
	/* ELF header */
	put32(e.b.p + 16, 0x3e0002);	/* ET_EXEC, EM_X86_64 */
	put32(e.b.p + 20, 1);
	put64(e.b.p + 32, 64);		/* e_phoff */
	put64(e.b.p + 40, shoff);
	e.b.p[54] = 56;			/* e_phentsize */
	e.b.p[56] = (uint8_t)nph;	/* e_phnum */
	e.b.p[52] = 64;
	e.b.p[58] = 64;			/* e_shentsize */
	e.b.p[60] = (uint8_t)e.nsh;
	e.b.p[62] = (uint8_t)(e.nsh - 1);
	free(e.shstr.p);
	return e.b;
}

/* Locate the .gnu.fgkaslr header inside an image built by m_elf. */
static struct fgk_hdr *find_hdr(uint8_t *img)
{
	uint64_t shoff;
	unsigned int i, n;

	memcpy(&shoff, img + 40, 8);
	n = img[60];
	for (i = 0; i < n; i++) {
		uint8_t *sh = img + shoff + 64 * i;

		if (get32(sh + 4) == SHT_GNU_FGKASLR) {
			uint64_t off;

			memcpy(&off, sh + 24, 8);
			return (struct fgk_hdr *)(img + off);
		}
	}
	return NULL;
}

struct pair {
	struct blob canon, expect, expect_rt;
	uint32_t *perm, *nf;
	uint8_t seed[32];
};

static struct pair m_pair(struct model *m, const uint8_t seed[32])
{
	struct pair p;
	uint8_t *sect[NSECT];
	struct blob meta = { 0 }, rela = { 0 };
	unsigned int s;
	uint32_t k, off = 0;
	struct fgk_hdr *h;

	memcpy(p.seed, seed, 32);
	p.perm = malloc(4 * m->n);
	p.nf = malloc(4 * m->n);
	fgk_permute(seed, m->n, p.perm);
	for (k = 0; k < m->n; k++) {	/* naive layout */
		p.nf[p.perm[k]] = off;
		off += m->ch[p.perm[k]].ngranules;
	}
	for (s = 0; s < NSECT; s++)
		sect[s] = malloc(m->size[s]);
	m_meta(m, &meta, &rela);
	m_render(m, NULL, 0, sect);
	p.canon = m_elf(m, sect, &meta, &rela);
	m_render(m, p.nf, 0, sect);
	memcpy(sect[S_DATA] + 0x40, seed, 32);
	p.expect = m_elf(m, sect, &meta, &rela);
	h = find_hdr(p.expect.p);
	h->flags |= FGK_F_APPLIED;
	memcpy(h->applied_seed, seed, 32);
	m_render(m, p.nf, 1, sect);
	memcpy(sect[S_DATA] + 0x40, seed, 32);
	p.expect_rt = m_elf(m, sect, &meta, &rela);
	h = find_hdr(p.expect_rt.p);
	h->flags |= FGK_F_APPLIED;
	memcpy(h->applied_seed, seed, 32);
	for (s = 0; s < NSECT; s++)
		free(sect[s]);
	free(meta.p);
	free(rela.p);
	return p;
}

static void pair_free(struct pair *p)
{
	free(p->canon.p);
	free(p->expect.p);
	free(p->expect_rt.p);
	free(p->perm);
	free(p->nf);
}

static size_t first_diff(const uint8_t *a, const uint8_t *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return i;
	return n;
}

static void *aligned_copy(const struct blob *b)
{
	void *p;

	if (posix_memalign(&p, 16, (b->n + 15) & ~(size_t)15))
		abort();

	memcpy(p, b->p, b->n);
	return p;
}

/* ------------------------------------------------------------------ */
/* 4/5. fgk_apply_elf on synthetic images vs the model.                */

static void report_cb(void *arg, const struct fgk_diag *d)
{
	(void)arg;
	if (getenv("FGK_TEST_VERBOSE"))
		fprintf(stderr, "  diag: %s (status %d sr %u table %u idx %llu off %#llx exp %#llx got %#llx)\n",
			d->what, d->status, d->sectref, d->table,
			(unsigned long long)d->index, (unsigned long long)d->offset,
			(unsigned long long)d->expected, (unsigned long long)d->found);
}

static void test_apply_elf(void)
{
	unsigned int t;

	for (t = 0; t < 60; t++) {
		uint32_t n = 1 + (uint32_t)rndn(t < 20 ? 6 : 120);
		struct model *m = m_build(n, t % 4 != 3, t % 2);
		uint8_t seed[32];
		struct pair p;
		uint8_t *img, *scratch;
		uint64_t need;
		struct fgk_diag diag;
		struct fgk_stats st;
		int err;
		unsigned int flags;

		rnd_fill(seed, 32);
		p = m_pair(m, seed);

		for (flags = 0; flags < 4; flags++) {
			unsigned int f = FGK_AF_VERIFY | (flags & 1 ? FGK_AF_COPY : 0) |
				     (flags & 2 ? FGK_AF_RUNTIME : 0);
			const struct blob *exp = (flags & 2) ? &p.expect_rt : &p.expect;

			img = aligned_copy(&p.canon);
			need = fgk_elf_scratch_size(img, p.canon.n, f);
			CHECK(need > 0, "scratch size");
			scratch = malloc(need);
			err = fgk_apply_elf(img, p.canon.n, seed, f, scratch, need, &diag, &st);
			CHECK(err == FGK_OK, "apply t=%u n=%u flags=%#x: err %d %s idx %llu",
			      t, n, f, err, diag.what ? diag.what : "",
			      (unsigned long long)diag.index);
			if (!err) {
				size_t d = first_diff(img, exp->p, exp->n);

				CHECK(d == exp->n, "apply t=%u n=%u flags=%#x: differs at file offset %#zx",
				      t, n, f, d);
				CHECK(st.tables_done == 5, "tables done %llu",
				      (unsigned long long)st.tables_done);
			}
			free(scratch);
			free(img);
		}

		/* scratch exactly as reported must suffice; less must fail cleanly */
		img = aligned_copy(&p.canon);
		need = fgk_elf_scratch_size(img, p.canon.n, 0);
		scratch = malloc(need);
		err = fgk_apply_elf(img, p.canon.n, seed, 0, scratch, need / 4, &diag, &st);
		CHECK(err == FGK_ERR_SCRATCH, "short scratch: err %d", err);
		free(img);

		/* already applied */
		img = aligned_copy(&p.expect);
		err = fgk_apply_elf(img, p.expect.n, seed, 0, scratch, need, &diag, &st);
		CHECK(err == FGK_ERR_APPLIED, "applied input: err %d", err);
		free(img);

		/* identity permutation: bit-identical */
		{
			struct fgk_ctx c;
			uint32_t *id = malloc(4 * n), k;

			for (k = 0; k < n; k++)
				id[k] = k;
			img = aligned_copy(&p.canon);
			memset(&c, 0, sizeof(c));
			err = fgk_elf_open(&c, img, p.canon.n, scratch, need, FGK_AF_VERIFY);
			if (!err)
				err = fgk_ctx_set_perm(&c, id);
			if (!err)
				err = fgk_ctx_move(&c);
			if (!err)
				err = fgk_ctx_relocate(&c);
			if (!err)
				err = fgk_ctx_resort(&c);
			CHECK(!err && !memcmp(img, p.canon.p, p.canon.n), "identity apply (err %d)", err);
			free(id);
			free(img);
		}

		/* verify: clean, then a corrupted field and a corrupted table */
		{
			struct fgk_ctx c;

			img = aligned_copy(&p.canon);
			memset(&c, 0, sizeof(c));
			c.report = report_cb;
			err = fgk_elf_open(&c, img, p.canon.n, scratch, need, 0);
			if (!err)
				err = fgk_ctx_verify(&c);
			CHECK(err == FGK_OK, "verify canonical: %d %s", err, c.diag.what ? c.diag.what : "");
			free(img);
		}
		{
			/*
			 * Move the target of the first .data entry with a target
			 * chunk out of its chunk (byte 2: by 4 MiB): a packed
			 * entry checks that its field's target is in its chunk.
			 */
			struct fgk_ctx c;
			size_t i;

			for (i = 0; i < m->nrel; i++)
				if (m->rel[i].sect == S_DATA && m->rel[i].tchunk != FGK_CHUNK_NONE)
					break;
			if (i < m->nrel) {
				uint8_t *sec;

				img = aligned_copy(&p.canon);
				memset(&c, 0, sizeof(c));
				c.report = report_cb;
				err = fgk_elf_open(&c, img, p.canon.n, scratch, need,
						   FGK_AF_KEEP_GOING);
				sec = c.sects[S_DATA].data;
				sec[m->rel[i].off + 2] ^= 0x40;
				err = fgk_ctx_verify(&c);
				CHECK(err == FGK_ERR_VERIFY && c.stats.failures == 1,
				      "verify detects stale field: err %d failures %llu", err,
				      (unsigned long long)c.stats.failures);
				free(img);

				/* and apply refuses it */
				img = aligned_copy(&p.canon);
				memset(&c, 0, sizeof(c));
				fgk_elf_open(&c, img, p.canon.n, scratch, need, 0);
				c.sects[S_DATA].data[m->rel[i].off + 2] ^= 0x40;
				err = fgk_apply_elf(img, p.canon.n, seed, FGK_AF_VERIFY, scratch,
						    need, &diag, &st);
				CHECK(err == FGK_ERR_VERIFY, "apply detects stale field: %d", err);
				free(img);
			}
		}
		if (m->nex > 3) {
			/* unsorted ex_table */
			struct fgk_ctx c;
			uint8_t *e0;
			uint32_t a, b;

			img = aligned_copy(&p.canon);
			memset(&c, 0, sizeof(c));
			fgk_elf_open(&c, img, p.canon.n, scratch, need, 0);
			e0 = c.sects[S_RODATA].data + m->ex_off;
			/* swap the insn targets of entries 0 and nex-1 (re-encode) */
			a = get32(e0) - 0;
			b = get32(e0 + 12 * (m->nex - 1));
			{
				uint64_t ta = m->addr[S_RODATA] + m->ex_off + (int32_t)a;
				uint64_t tb = m->addr[S_RODATA] + m->ex_off + 12 * (m->nex - 1) + (int32_t)b;

				if (ta != tb) {
					put32(e0, (uint32_t)(tb - (m->addr[S_RODATA] + m->ex_off)));
					put32(e0 + 12 * (m->nex - 1),
					      (uint32_t)(ta - (m->addr[S_RODATA] + m->ex_off + 12 * (m->nex - 1))));
					err = fgk_ctx_verify(&c);
					CHECK(err == FGK_ERR_TABLE, "verify detects unsorted table: %d", err);
				}
			}
			free(img);
		}
		free(scratch);
		pair_free(&p);
		m_free(m);
	}
}

/* Section contents by name in an image built by m_elf. */
static uint8_t *sec_ptr(uint8_t *img, const char *name, uint64_t *size)
{
	uint64_t shoff, off, nameoff, stroff;
	unsigned int i, n = img[60], shstrndx = img[62];

	memcpy(&shoff, img + 40, 8);
	memcpy(&stroff, img + shoff + 64 * shstrndx + 24, 8);
	for (i = 1; i < n; i++) {
		uint8_t *sh = img + shoff + 64 * i;

		nameoff = get32(sh);
		if (strcmp((char *)img + stroff + nameoff, name))
			continue;
		memcpy(&off, sh + 24, 8);
		memcpy(size, sh + 32, 8);
		return img + off;
	}
	return NULL;
}

/*
 * Blob front end on a laid-out memory image: every allocated section in its
 * own buffer, the PT_GNU_FGKASLR contents in another, as EFI zboot would
 * have them. The result must equal the runtime-only model image; a stale
 * field must be caught before anything is modified (fail closed).
 */
static void test_blob_memory(void)
{
	static const char *const names[4] = { ".text", ".rodata", ".data", ".sites" };
	unsigned int t;

	for (t = 0; t < 20; t++) {
		struct model *m = m_build(1 + (uint32_t)rndn(80), t % 3 != 2, 1);
		uint8_t seed[32], *buf[4], *orig[4], *blob, *scratch, *mbase;
		uint64_t sz[4], msz, rsz, need;
		struct fgk_range r[4];
		struct fgk_diag diag;
		struct fgk_stats st;
		struct pair p;
		unsigned int k;
		int err;

		rnd_fill(seed, 32);
		p = m_pair(m, seed);
		for (k = 0; k < 4; k++) {
			uint8_t *src = sec_ptr(p.canon.p, names[k], &sz[k]);

			buf[k] = malloc(sz[k]);
			orig[k] = malloc(sz[k]);
			memcpy(buf[k], src, sz[k]);
			memcpy(orig[k], src, sz[k]);
			r[k].va = m->addr[k == 3 ? S_SITES : k];
			r[k].size = sz[k];
			r[k].ptr = buf[k];
		}
		mbase = sec_ptr(p.canon.p, FGK_SEC_META, &msz);
		rsz = 0;	/* PT_GNU_FGKASLR is .gnu.fgkaslr, packed entries included */
		CHECK(((struct fgk_hdr *)mbase)->packed_size, "the model packs its runtime entries");
		if (posix_memalign((void **)&blob, 8, msz + rsz))
			abort();
		memcpy(blob, mbase, msz + rsz);
		need = fgk_blob_scratch_size(blob, msz + rsz, 0);
		CHECK(need > 0, "blob scratch size");
		scratch = malloc(need);

		/* fail closed: a stale field in .data is caught by the precheck */
		{
			size_t i;

			for (i = 0; i < m->nrel; i++)
				if (m->rel[i].sect == S_DATA && m->rel[i].tchunk != FGK_CHUNK_NONE)
					break;
			if (i < m->nrel) {
				buf[2][m->rel[i].off + 2] ^= 0x10;
				orig[2][m->rel[i].off + 2] ^= 0x10;
				err = fgk_apply_blob(blob, msz + rsz, r, 4, seed, 0, scratch, need,
						     &diag, &st);
				CHECK(err == FGK_ERR_VERIFY, "blob: stale field: err %d", err);
				for (k = 0; k < 4; k++)
					CHECK(!memcmp(buf[k], orig[k], sz[k]),
					      "blob: image modified despite failed verify (%s)", names[k]);
				buf[2][m->rel[i].off + 2] ^= 0x10;
				orig[2][m->rel[i].off + 2] ^= 0x10;
				memcpy(blob, mbase, msz + rsz);
			}
		}
		/* an allocated section missing from the mapping is an error */
		err = fgk_apply_blob(blob, msz + rsz, r, 3, seed, 0, scratch, need, &diag, &st);
		CHECK(err == FGK_ERR_SECT, "blob: unmapped section: err %d", err);

		/* so is an unmapped seed slot, before anything moves */
		((struct fgk_hdr *)blob)->seed_vaddr = 0x1000;
		err = fgk_apply_blob(blob, msz + rsz, r, 4, seed, 0, scratch, need, &diag, &st);
		CHECK(err == FGK_ERR_SECT && diag.what && strstr(diag.what, "seed slot"),
		      "blob: unmapped seed slot: err %d", err);
		for (k = 0; k < 4; k++)
			CHECK(!memcmp(buf[k], orig[k], sz[k]),
			      "blob: image modified despite an unmapped seed slot (%s)", names[k]);
		memcpy(blob, mbase, msz + rsz);

		err = fgk_apply_blob(blob, msz + rsz, r, 4, seed, 0, scratch, need, &diag, &st);
		CHECK(err == FGK_OK, "blob apply t=%u: err %d %s", t, err, diag.what ? diag.what : "");
		for (k = 0; k < 4 && !err; k++) {
			uint64_t esz;
			uint8_t *exp = sec_ptr(p.expect_rt.p, names[k], &esz);

			CHECK(esz == sz[k] && !memcmp(buf[k], exp, sz[k]),
			      "blob apply t=%u: %s differs from the model at %#zx", t, names[k],
			      first_diff(buf[k], exp, sz[k]));
		}
		CHECK(((struct fgk_hdr *)blob)->flags & FGK_F_APPLIED, "blob header marked applied");
		for (k = 0; k < 4; k++) {
			free(buf[k]);
			free(orig[k]);
		}
		free(blob);
		free(scratch);
		pair_free(&p);
		m_free(m);
	}
}

/* fgk_elf_segment(): PT_LOAD merging, limits, reported errors. */
static void put_phdr(uint8_t *p, uint32_t type, uint64_t off, uint64_t va, uint64_t filesz)
{
	memset(p, 0, 56);
	put32(p, type);
	put32(p + 4, 4);
	put64(p + 8, off);
	put64(p + 16, va);
	put64(p + 24, va);
	put64(p + 32, filesz);
	put64(p + 40, filesz);
}

static uint8_t *mini_elf(unsigned int nph, size_t size)
{
	uint8_t *e;

	if (posix_memalign((void **)&e, 16, size))
		abort();
	memset(e, 0, size);
	memcpy(e, "\x7f" "ELF\x02\x01\x01", 7);
	put32(e + 16, 0x3e0002);
	put64(e + 32, 64);		/* e_phoff */
	e[54] = 56;
	e[56] = (uint8_t)nph;
	e[57] = (uint8_t)(nph >> 8);
	return e;
}

static void test_segment_ranges(void)
{
	struct fgk_range r[FGK_MAX_RANGES];
	struct fgk_ctx c;
	unsigned int nr, k;
	void *blob;
	uint64_t bsize;
	uint8_t *e, scratch[64];
	int err;

	/* two PT_LOADs with equal p_vaddr - p_offset merge, a third doesn't */
	e = mini_elf(4, 0x5000);
	put_phdr(e + 64, 1, 0x1000, 0x10000, 0x100);
	put_phdr(e + 120, 1, 0x2000, 0x11000, 0x80);
	put_phdr(e + 176, 1, 0x3000, 0x20000, 0x40);
	put_phdr(e + 232, PT_GNU_FGKASLR, 0x4000, 0, 8);
	err = fgk_elf_segment(e, 0x5000, &blob, &bsize, r, &nr, FGK_MAX_RANGES);
	CHECK(err == FGK_OK && nr == 2 && blob == e + 0x4000 && bsize == 8 &&
	      r[0].va == 0x10000 && r[0].size == 0x1080 && r[0].ptr == e + 0x1000 &&
	      r[1].va == 0x20000 && r[1].size == 0x40 && r[1].ptr == e + 0x3000,
	      "PT_LOAD merging: err %d nr %u", err, nr);
	/* without PT_GNU_FGKASLR */
	put32(e + 232, 4);	/* PT_NOTE */
	err = fgk_elf_segment(e, 0x5000, &blob, &bsize, r, &nr, FGK_MAX_RANGES);
	CHECK(err == FGK_ERR_NOMETA, "no PT_GNU_FGKASLR: err %d", err);
	free(e);

	/* more distinct ranges than the limit: an error, reported by fgk_elf_open */
	e = mini_elf(FGK_MAX_RANGES + 3, 0x100000);
	for (k = 0; k < FGK_MAX_RANGES + 2; k++)
		put_phdr(e + 64 + 56 * k, 1, 0x10000 + 0x100 * k, 0x1000000 + 0x10000 * k, 0x10);
	put_phdr(e + 64 + 56 * k, PT_GNU_FGKASLR, 0x20000, 0, 8);
	err = fgk_elf_segment(e, 0x100000, &blob, &bsize, r, &nr, FGK_MAX_RANGES);
	CHECK(err == FGK_ERR_ELF, "too many ranges: err %d", err);
	memset(&c, 0, sizeof(c));
	err = fgk_elf_open(&c, e, 0x100000, scratch, sizeof(scratch), FGK_AF_RUNTIME);
	CHECK(err == FGK_ERR_ELF && c.diag.status == FGK_ERR_ELF,
	      "unusable PT_GNU_FGKASLR is reported, not ignored: err %d", err);
	CHECK(fgk_elf_scratch_size(e, 0x100000, FGK_AF_RUNTIME) == 0,
	      "scratch size of an unusable PT_GNU_FGKASLR");
	free(e);
}

/* Malformed unsorted (and multi-key) descriptors are rejected. */
static void test_bad_descriptors(void)
{
	static const struct { int bad; const char *what; } cases[] = {
		{ 1, "unsorted table with a companion" },
		{ 2, "unsorted table without a BYADDR field" },
		{ 3, "FG relocation on an unsorted BYADDR field" },
		{ 4, "descriptor with two key fields" },
	};
	unsigned int k;

	for (k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
		struct model *m;
		uint8_t seed[32];
		struct pair p;
		uint8_t *img, *scratch;
		uint64_t need;
		struct fgk_ctx c;
		struct fgk_diag diag;
		int err;

		m_bad = cases[k].bad;
		m = m_build(8, 1, 0);
		rnd_fill(seed, 32);
		p = m_pair(m, seed);
		img = aligned_copy(&p.canon);
		need = fgk_elf_scratch_size(img, p.canon.n, 0);
		scratch = malloc(need ? need : 1 << 20);
		memset(&c, 0, sizeof(c));
		err = fgk_elf_open(&c, img, p.canon.n, scratch, need ? need : 1 << 20, 0);
		if (!err)
			err = fgk_ctx_verify(&c);
		{
			const char *w = c.diag.what ? c.diag.what : "";

			CHECK(err == FGK_ERR_TABLE, "%s: verify returns %d (%s)",
			      cases[k].what, err, w);
		}
		free(img);
		img = aligned_copy(&p.canon);
		err = fgk_apply_elf(img, p.canon.n, seed, FGK_AF_VERIFY, scratch,
				    need ? need : 1 << 20, &diag, NULL);
		{
			const char *w = diag.what ? diag.what : "";

			CHECK(err == FGK_ERR_TABLE, "%s: apply returns %d (%s)",
			      cases[k].what, err, w);
		}
		free(img);
		free(scratch);
		pair_free(&p);
		m_free(m);
		m_bad = 0;
	}
}

/*
 * Header reserved-field checks, single FGK_* namespace validation,
 * and RISC-V FGK_RISCV_PCREL_HI20 (AUIPC) end-to-end verification.
 */
static void test_arch_kinds(void)
{
	struct model *m = m_build(4, 1, 0);
	uint8_t seed[32] = { 1 };
	struct pair p = m_pair(m, seed);
	uint8_t *img = aligned_copy(&p.canon), *scratch;
	uint64_t need = fgk_elf_scratch_size(img, p.canon.n, 0);
	struct fgk_hdr *hdr = find_hdr(img);
	struct fgk_rela *r = NULL;
	struct fgk_diag diag;
	int err;

	{
		uint64_t shoff;
		unsigned int i;

		memcpy(&shoff, img + 40, 8);
		for (i = 0; i < img[60]; i++) {
			uint8_t *sh = img + shoff + 64 * i;

			if (get32(sh + 4) == SHT_GNU_FGKASLR_RELA) {
				uint64_t off;

				memcpy(&off, sh + 24, 8);
				r = (struct fgk_rela *)(img + off);
				break;
			}
		}
	}
	scratch = malloc(need);
	/* Non-zero hdr->reserved is FGK_ERR_META */
	hdr->reserved = 1;
	CHECK(fgk_elf_scratch_size(img, p.canon.n, 0) == 0, "reserved header scratch size");
	err = fgk_apply_elf(img, p.canon.n, seed, 0, scratch, need, &diag, NULL);
	CHECK(err == FGK_ERR_META, "non-zero reserved rejected: %d", err);
	hdr->reserved = 0;

	/* FGK_NONE (0) -> FGK_ERR_RELA; unallocated kind -> FGK_ERR_KIND */
	r[0].r_info &= ~0xffull;
	err = fgk_apply_elf(img, p.canon.n, seed, 0, scratch, need, &diag, NULL);
	CHECK(err == FGK_ERR_RELA, "zero relocation kind rejected: %d", err);
	r[0].r_info = (r[0].r_info & ~0xffull) | 0x05;
	err = fgk_apply_elf(img, p.canon.n, seed, 0, scratch, need, &diag, NULL);
	CHECK(err == FGK_ERR_KIND, "unallocated relocation kind rejected: %d", err);
	free(scratch);
	free(img);
	pair_free(&p);
	m_free(m);

	/* RISC-V FGK_RISCV_PCREL_HI20 (AUIPC) + shared FGK_REL32 / FGK_ABS64 */
	{
		static const struct fgk_chunk ch[2] = { { 0, 1 }, { 1, 2 } };
		static const char names[] = "\0.text";
		const uint64_t text_va = 0xffffffff80000000ull, rand_start = text_va + 0x1000;
		struct fgkpack_geom g = { ch, 2, rand_start, 3 * FGK_GRANULE };
		struct fgkpack_ent pe[3];
		uint8_t text[4 * FGK_GRANULE], *packed = NULL, *maligned;
		struct blob meta = { 0 };
		struct fgk_hdr h;
		struct fgk_sectref sr;
		struct fgk_range range = { text_va, sizeof(text), text };
		struct fgk_ctx c;
		uint32_t sp[2] = { 1, 0 }, nf[2];
		size_t psize = 0, sc_sz;
		void *sc;
		uint64_t P0 = rand_start + 0x20, T0 = rand_start + FGK_GRANULE + 0x900;
		uint64_t P1 = rand_start + 0x40, T1 = rand_start + FGK_GRANULE + 0x8000;
		uint64_t P2 = 0x100, T2 = rand_start + FGK_GRANULE + 0x10;
		uint32_t hi0 = (uint32_t)(((int64_t)(T0 - P0 + 0x800) >> 12) & 0xfffff);
		uint32_t hi1 = (uint32_t)(((int64_t)(T1 - P1 + 0x800) >> 12) & 0xfffff);

		memset(text, 0x13, sizeof(text));
		put32(text + (P0 - text_va), 0x00000097u | (hi0 << 12)); /* auipc ra, hi0 */
		put32(text + (P1 - text_va), 0x00000317u | (hi1 << 12)); /* auipc t1, hi1 */
		put32(text + P2, (uint32_t)(T2 - (text_va + P2))); /* FGK_REL32 word */
		memset(pe, 0, sizeof(pe));
		pe[0].sectref = 0; pe[0].kind = FGK_RISCV_PCREL_HI20; pe[0].tchunk = 1;
		pe[0].offset = P0 - text_va; pe[0].place_va = P0; pe[0].target = T0;
		pe[1].sectref = 0; pe[1].kind = FGK_RISCV_PCREL_HI20; pe[1].tchunk = 1;
		pe[1].offset = P1 - text_va; pe[1].place_va = P1; pe[1].target = T1;
		pe[2].sectref = 0; pe[2].kind = FGK_REL32; pe[2].tchunk = 1;
		pe[2].offset = P2; pe[2].place_va = text_va + P2; pe[2].target = T2;
		CHECK(!fgkpack_needs_targets(&g, FGK_RISCV_PCREL_HI20, 1, T0, P0) &&
		      fgkpack_needs_targets(&g, FGK_RISCV_PCREL_HI20, 1, T1, P1) &&
		      !fgkpack_needs_targets(&g, FGK_REL32, 1, T2, text_va + P2),
		      "RISC-V HI20/REL32 TARGETS classification");
		CHECK(!fgkpack_encode(&g, pe, 3, &packed, &psize, NULL, NULL, 0),
		      "RISC-V HI20 fgkpack_encode");

		memset(&h, 0, sizeof(h));
		h.magic = FGK_MAGIC; h.version = FGK_VERSION;
		h.prng = FGK_PRNG_CHACHA20_FY_V1;
		h.rand_sectref = 0; h.rand_start = rand_start;
		h.rand_size = 3 * FGK_GRANULE; h.nchunks = 2; h.nsectrefs = 1;
		b_put(&meta, &h, sizeof(h));
		h.chunks_off = b_put(&meta, ch, sizeof(ch));
		b_align(&meta, 8);
		memset(&sr, 0, sizeof(sr));
		sr.name = 1; sr.flags = FGK_SR_ALLOC; sr.addr = text_va; sr.size = sizeof(text);
		h.sectrefs_off = b_put(&meta, &sr, sizeof(sr));
		h.sorted_off = meta.n;
		h.strtab_off = b_put(&meta, names, sizeof(names));
		h.strtab_size = sizeof(names);
		b_align(&meta, 8);
		h.packed_off = b_put(&meta, packed, psize);
		b_align(&meta, 8);
		h.packed_size = psize; h.npacked = 3;
		memcpy(meta.p, &h, sizeof(h));
		if (posix_memalign((void **)&maligned, 8, meta.n))
			abort();
		memcpy(maligned, meta.p, meta.n);
		sc_sz = (size_t)fgk_blob_scratch_size(maligned, meta.n, FGK_AF_VERIFY);
		sc = malloc(sc_sz);

		/* Non-AUIPC opcode is caught by decode-before-patch */
		put32(text + (P0 - text_va), 0x00000013u);	/* nop (ADDI) */
		memset(&c, 0, sizeof(c));
		err = fgk_blob_open(&c, maligned, meta.n, &range, 1, sc, sc_sz, FGK_AF_VERIFY);
		if (!err)
			err = fgk_ctx_set_perm(&c, sp);
		if (!err)
			err = fgk_ctx_verify(&c);
		CHECK(err == FGK_ERR_VERIFY, "RISC-V non-AUIPC rejected: %d", err);

		/* Restore AUIPC and apply swap {1, 0} */
		put32(text + (P0 - text_va), 0x00000097u | (hi0 << 12));
		fgk_layout(ch, 2, sp, nf);
		memset(&c, 0, sizeof(c));
		err = fgk_blob_open(&c, maligned, meta.n, &range, 1, sc, sc_sz, FGK_AF_VERIFY);
		if (!err)
			err = fgk_ctx_set_perm(&c, sp);
		if (!err)
			err = fgk_ctx_verify(&c);
		if (!err)
			err = fgk_ctx_move(&c);
		if (!err)
			err = fgk_ctx_relocate(&c);
		CHECK(!err, "RISC-V HI20 apply: %d", err);
		if (!err) {
			uint64_t d0 = 2 * FGK_GRANULE, d1 = -(uint64_t)FGK_GRANULE;
			uint32_t w0 = (uint32_t)(((int64_t)((T0 + d1) - (P0 + d0) + 0x800) >> 12) &
						 0xfffff);
			uint32_t w1 = (uint32_t)(((int64_t)((T1 + d1) - (P1 + d0) + 0x800) >> 12) &
						 0xfffff);

			CHECK(get32(text + (P0 + d0 - text_va)) == (0x00000097u | (w0 << 12)) &&
			      get32(text + (P1 + d0 - text_va)) == (0x00000317u | (w1 << 12)) &&
			      get32(text + P2) == (uint32_t)((T2 + d1) - (text_va + P2)),
			      "RISC-V HI20 and REL32 patched words match");
		}
		free(sc);
		free(maligned);
		free(packed);
		free(meta.p);
	}
}

/* ------------------------------------------------------------------ */
/* Packed stream codec: fgkpack (encoder) against libfgk (decoder).    */

enum { P_TEXT, P_DATA, P_DEBUG, P_NSR };

#define P_RAND_START	0xffffffff81002000ull
#define P_SECT_SIZE	0x400000ull

struct pk_list {
	struct fgk_pentry *e;
	size_t n, cap;
};

static int pk_list_cb(void *arg, const struct fgk_pentry *e)
{
	struct pk_list *l = arg;

	if (l->n == l->cap) {
		l->cap = l->cap ? 2 * l->cap : 256;
		l->e = realloc(l->e, l->cap * sizeof(*l->e));
	}
	l->e[l->n++] = *e;
	return 0;
}

/* A minimal .gnu.fgkaslr: .text (randomized), .data, a debug section. */
static uint8_t *pk_meta(const struct fgk_chunk *ch, uint32_t n,
			const uint8_t *packed, size_t psize, uint64_t npacked,
			size_t *size)
{
	static const char names[] = "\0.text\0.data\0.debug";
	struct blob b = { 0 };
	struct fgk_hdr h;
	struct fgk_sectref sr[P_NSR];
	uint8_t *out;
	unsigned int k;

	memset(&h, 0, sizeof(h));
	h.magic = FGK_MAGIC;
	h.version = FGK_VERSION;
	h.prng = FGK_PRNG_CHACHA20_FY_V1;
	h.rand_sectref = P_TEXT;
	h.rand_start = P_RAND_START;
	h.rand_size = (uint64_t)total_granules(ch, n) * FGK_GRANULE;
	h.nchunks = n;
	h.nsectrefs = P_NSR;
	b_put(&b, &h, sizeof(h));
	h.chunks_off = b_put(&b, ch, n * sizeof(*ch));
	b_align(&b, 8);
	memset(sr, 0, sizeof(sr));
	sr[P_TEXT].name = 1;
	sr[P_TEXT].flags = FGK_SR_ALLOC;
	sr[P_TEXT].addr = P_RAND_START - 0x2000;
	sr[P_TEXT].size = P_SECT_SIZE;
	sr[P_DATA].name = 7;
	sr[P_DATA].flags = FGK_SR_ALLOC;
	sr[P_DATA].addr = 0xffffffff82000000ull;
	sr[P_DATA].size = P_SECT_SIZE;
	sr[P_DEBUG].name = 13;
	sr[P_DEBUG].size = P_SECT_SIZE;
	h.sectrefs_off = b_put(&b, sr, sizeof(sr));
	h.sorted_off = b.n;
	h.strtab_off = b_put(&b, names, sizeof(names));
	h.strtab_size = sizeof(names);
	b_align(&b, 8);
	if (psize) {
		h.packed_off = b_put(&b, packed, psize);
		b_align(&b, 8);
	}
	h.packed_size = psize;
	h.npacked = npacked;
	memcpy(b.p, &h, sizeof(h));
	if (posix_memalign((void **)&out, 8, b.n + 8))
		abort();
	memcpy(out, b.p, b.n);
	for (k = 0; k < 8; k++)
		out[b.n + k] = 0xee;
	*size = b.n;
	free(b.p);
	return out;
}

/* Decode a stream with the walker; returns its status. */
static int pk_decode(const struct fgk_chunk *ch, uint32_t n,
		     const uint8_t *packed, size_t psize, uint64_t npacked,
		     struct pk_list *l, struct fgk_pstats *st)
{
	struct fgk_ctx c;
	size_t size;
	uint8_t *meta = pk_meta(ch, n, packed, psize, npacked, &size);
	int err;

	memset(&c, 0, sizeof(c));
	c.report = report_cb;
	err = fgk_ctx_init_meta(&c, meta, size);
	if (!err)
		err = fgk_packed_walk(&c, l ? pk_list_cb : NULL, l, st);
	free(meta);
	return err;
}

static void ub_put(struct blob *b, uint64_t v)
{
	do {
		uint8_t x = v & 0x7f;

		v >>= 7;
		x |= v ? 0x80 : 0;
		b_put(b, &x, 1);
	} while (v);
}

static void u8_put(struct blob *b, unsigned int v)
{
	uint8_t x = (uint8_t)v;

	b_put(b, &x, 1);
}

static uint64_t pk_chunk_start(const struct fgk_chunk *ch, uint32_t c)
{
	return P_RAND_START + (uint64_t)ch[c].first_granule * FGK_GRANULE;
}

/* Round trips: all 10 FGK_* kinds across x86-64/AArch64/RISC-V, NONE, TARGETS, shifts. */
static void test_packed_roundtrip(void)
{
	static const unsigned int all_kinds[] = {
		FGK_ABS64, FGK_ABS32, FGK_REL64, FGK_REL32,
		FGK_X86_64_32S,
		FGK_AARCH64_ADR_PREL_PG_HI21, FGK_AARCH64_ADR_PREL_PG_HI21_NC,
		FGK_AARCH64_JUMP26, FGK_AARCH64_CALL26,
		FGK_RISCV_PCREL_HI20,
	};
	size_t nnone = 0, ntargets = 0, nnone_tg = 0;
	unsigned int t;

	for (t = 0; t < 60; t++) {
		uint32_t n = 1 + (uint32_t)rndn(40);
		struct fgk_chunk ch[64];
		struct fgkpack_geom g;
		size_t ne = 1 + rndn(t < 10 ? 20 : 3000), i, psize, psize2, ntg = 0;
		struct fgkpack_ent *e = calloc(ne, sizeof(*e)), *e2 = calloc(ne, sizeof(*e2));
		uint8_t *used = calloc(2 * P_SECT_SIZE / 8, 1), *packed, *packed2;
		unsigned int shift = (unsigned int)rndn(8);
		struct pk_list l = { 0 };
		struct fgk_pstats st;
		char err[200];
		int status;
		uint64_t rand_end;

		random_chunks(ch, n, 5);
		g.chunks = ch;
		g.nchunks = n;
		g.rand_start = P_RAND_START;
		g.rand_size = (uint64_t)total_granules(ch, n) * FGK_GRANULE;
		rand_end = g.rand_start + g.rand_size;
		for (i = 0; i < ne; i++) {
			struct fgkpack_ent *x = &e[i];
			uint64_t slot, sva;
			unsigned int r = (unsigned int)rndn(16);

			x->sectref = rndn(2) ? P_DATA : P_TEXT;
			x->kind = all_kinds[rndn(sizeof(all_kinds) / sizeof(all_kinds[0]))];
			do {	/* 8-byte slots, aligned to 1 << shift */
				slot = rndn(P_SECT_SIZE / 8 - 4);
				slot &= ~(((uint64_t)1 << (shift > 3 ? shift - 3 : 0)) - 1);
			} while (used[x->sectref * (P_SECT_SIZE / 8) + slot]);
			used[x->sectref * (P_SECT_SIZE / 8) + slot] = 1;
			x->offset = slot * 8 + (shift < 3 ? ((uint64_t)1 << shift) * rndn(8 >> shift) & 7 &
						~(uint64_t)(fgkpack_width(x->kind) - 1) : 0);
			sva = x->sectref == P_TEXT ? P_RAND_START - 0x2000 : 0xffffffff82000000ull;
			x->place_va = sva + x->offset;
			x->tchunk = r == 0 ? FGK_CHUNK_NONE : (uint32_t)rndn(n);
			if (x->tchunk == FGK_CHUNK_NONE) {
				/* outside the region, the bias zone, or (TARGETS) inside */
				x->target = r == 0 && rndn(2) ? rand_end - 1 - rndn(16) :
					    rndn(3) ? rand_end + rndn(1 << 20) :
					    g.rand_start + rndn(g.rand_size - 16);
			} else {
				uint64_t cs = pk_chunk_start(ch, x->tchunk);
				uint64_t cl = (uint64_t)ch[x->tchunk].ngranules * FGK_GRANULE;

				/* mostly in the guard band, sometimes far away (TARGETS) */
				x->target = rndn(10) ? cs - 16 + rndn(cl + 32) : cs + cl + 4096 + rndn(1 << 16);
			}
			if (x->kind == FGK_AARCH64_CALL26 || x->kind == FGK_AARCH64_JUMP26)
				x->target &= ~3ull;
		}
		memcpy(e2, e, ne * sizeof(*e));
		if (fgkpack_encode(&g, e, ne, &packed, &psize, NULL, err, sizeof(err))) {
			CHECK(0, "round trip %u: encode: %s", t, err);
			goto next;
		}
		/* canonical: the input order doesn't matter */
		for (i = ne; i > 1; i--) {
			size_t j = rndn(i);
			struct fgkpack_ent x = e2[i - 1];

			e2[i - 1] = e2[j];
			e2[j] = x;
		}
		if (!fgkpack_encode(&g, e2, ne, &packed2, &psize2, NULL, err, sizeof(err))) {
			CHECK(psize2 == psize && !memcmp(packed, packed2, psize),
			      "round trip %u: encoding depends on the input order", t);
			free(packed2);
		}
		status = pk_decode(ch, n, packed, psize, ne, &l, &st);
		CHECK(status == FGK_OK && l.n == ne, "round trip %u: decode: %d, %zu of %zu entries",
		      t, status, l.n, ne);
		for (i = 0; !status && i < ne && i < l.n; i++) {
			const struct fgkpack_ent *x = &e[i];	/* sorted by the encoder */
			const struct fgk_pentry *y = &l.e[i];

			ntg += x->targets;
			if (y->sectref != x->sectref || y->kind != x->kind || y->tchunk != x->tchunk ||
			    y->offset != x->offset || y->targets != x->targets ||
			    (x->targets && y->target != x->target)) {
				CHECK(0, "round trip %u: entry %zu differs", t, i);
				break;
			}
		}
		CHECK(!status || (st.entries == ne && st.targets == ntg &&
				  st.block_bytes + st.group_bytes + st.entry_bytes +
				  st.target_bytes == psize),
		      "round trip %u: statistics", t);
		for (i = 0; i < ne; i++) {
			nnone += e[i].tchunk == FGK_CHUNK_NONE;
			ntargets += e[i].targets;
			nnone_tg += e[i].targets && e[i].tchunk == FGK_CHUNK_NONE;
		}
		free(packed);
next:
		free(l.e);
		free(e);
		free(e2);
		free(used);
	}
	CHECK(nnone > 100 && ntargets > 100 && nnone_tg > 10,
	      "round trips cover NONE (%zu), TARGETS (%zu), NONE TARGETS (%zu) entries",
	      nnone, ntargets, nnone_tg);
	if (getenv("FGK_TEST_VERBOSE"))
		fprintf(stderr, "round trips: %zu NONE, %zu TARGETS, %zu NONE TARGETS entries\n",
			nnone, ntargets, nnone_tg);
}

/* One block: given its flags byte, offsets with known alignment. */
static void test_packed_shift(void)
{
	struct fgk_chunk ch[2] = { { 0, 1 }, { 1, 2 } };
	struct fgkpack_geom g = { ch, 2, P_RAND_START, 3 * FGK_GRANULE };
	static const struct { uint64_t off[3]; unsigned int shift; } cases[] = {
		{ { 0x10, 0x30, 0x1000 }, 4 },
		{ { 0x0, 0x80, 0x100 }, 7 },		/* 0 counts as ctz 7 */
		{ { 0x0, 0x400, 0x800 }, 7 },		/* at most 7 */
		{ { 0x8, 0x14, 0x20 }, 2 },
		{ { 0x3, 0x100, 0x200 }, 0 },
	};
	unsigned int k;

	for (k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
		struct fgkpack_ent e[3];
		uint8_t *packed;
		size_t psize, i;
		struct pk_list l = { 0 };
		char err[200];
		int status;

		memset(e, 0, sizeof(e));
		for (i = 0; i < 3; i++) {
			e[i].sectref = P_DATA;
			e[i].kind = FGK_ABS64;
			e[i].tchunk = (uint32_t)(i & 1);
			e[i].offset = cases[k].off[i];
			e[i].place_va = 0xffffffff82000000ull + e[i].offset;
			e[i].target = pk_chunk_start(ch, (uint32_t)(i & 1)) + 8;
		}
		if (cases[k].shift == 0)
			for (i = 0; i < 3; i++)
				e[i].kind = FGK_REL32;	/* any alignment */
		if (fgkpack_encode(&g, e, 3, &packed, &psize, NULL, err, sizeof(err))) {
			CHECK(0, "shift %u: %s", k, err);
			continue;
		}
		/* sectref (1 byte), kind (1 byte), flags */
		CHECK((packed[2] & FGK_PB_SHIFT) == cases[k].shift, "shift %u: flags %#x, want %u",
		      k, packed[2], cases[k].shift);
		status = pk_decode(ch, 2, packed, psize, 3, &l, NULL);
		CHECK(status == FGK_OK && l.n == 3, "shift %u: decode %d", k, status);
		free(packed);
		free(l.e);
	}
}

/* Malformed streams fail closed. */
static void test_packed_malformed(void)
{
	struct fgk_chunk ch[3] = { { 0, 1 }, { 1, 2 }, { 3, 1 } };
	enum { OK, TRUNC, OVERLONG, KINDZERO, BADKIND_GEN, BADKIND_X86, BADKIND_A64, BADKIND_RV,
	       ZEROPD, OVERLAP, TBIG, TAFTERNONE, NPLUS, NMINUS, UNSORTED, REPEAT, FLAGS,
	       NOGROUPS, NOCOUNT, NONALLOC, OUTSIDE, BIG64, TDZERO, SLEBLONG, SLEBOK, NCASES };
	static const char *const names[NCASES] = {
		"valid", "truncated", "overlong ULEB", "zero kind",
		"unallocated generic kind", "unallocated x86_64 kind",
		"unallocated AArch64 kind", "unallocated RISC-V kind",
		"zero place delta", "overlapping places", "target chunk out of range",
		"group after NONE", "npacked too large", "npacked too small",
		"blocks not sorted", "block repeated", "unknown flags", "no groups",
		"empty group", "non-allocated sectref", "place outside its section",
		"ULEB over 64 bits", "tdelta 0", "overlong SLEB", "valid SLEB",
	};
	unsigned int k;

	for (k = 0; k < NCASES; k++) {
		struct blob b = { 0 };
		uint64_t np = 2;
		int status, want = k == OK || k == SLEBOK ? FGK_OK :
				   (k == BADKIND_GEN || k == BADKIND_X86 ||
				    k == BADKIND_A64 || k == BADKIND_RV) ?
				   FGK_ERR_KIND : FGK_ERR_RELA;

		switch (k) {
		case UNSORTED:
		case REPEAT:
			ub_put(&b, k == UNSORTED ? P_DATA : P_TEXT);
			u8_put(&b, FGK_REL32); u8_put(&b, 0); ub_put(&b, 1);
			ub_put(&b, 1); ub_put(&b, 1); ub_put(&b, 0x10);
			ub_put(&b, P_TEXT);
			u8_put(&b, FGK_REL32); u8_put(&b, 0); ub_put(&b, 1);
			ub_put(&b, 1); ub_put(&b, 1); ub_put(&b, 0x20);
			break;
		case SLEBOK:
		case SLEBLONG:
			ub_put(&b, P_TEXT);
			u8_put(&b, FGK_REL32); u8_put(&b, FGK_PB_TARGETS); ub_put(&b, 1);
			ub_put(&b, 1); ub_put(&b, 2);
			ub_put(&b, 0x10);
			if (k == SLEBLONG) {
				u8_put(&b, 0xff); u8_put(&b, 0x7f);	/* -1 in 2 bytes */
			} else {
				u8_put(&b, 0x7f);			/* -1 */
			}
			ub_put(&b, 0x10); u8_put(&b, 0);
			break;
		default:
			/* REL32 places 0x10 and 0x18 in .text, target chunk 0 */
			ub_put(&b, k == NONALLOC ? P_DEBUG : P_TEXT);
			u8_put(&b, k == KINDZERO ? 0 :
				   k == BADKIND_GEN ? 0x05 :
				   k == BADKIND_X86 ? 0x11 :
				   k == BADKIND_A64 ? 0x24 :
				   k == BADKIND_RV ? 0x41 :
				   FGK_REL32);
			u8_put(&b, k == FLAGS ? 0x10 : 0);
			ub_put(&b, k == NOGROUPS ? 0 : k == TAFTERNONE ? 2 : 1);
			if (k == TAFTERNONE) {
				ub_put(&b, 4);		/* t = 3 = nchunks: NONE */
				ub_put(&b, 1); ub_put(&b, 0x8);
				ub_put(&b, 1);		/* t = 4 */
				ub_put(&b, 1); ub_put(&b, 0x40);
				break;
			}
			ub_put(&b, k == TBIG ? 5 : k == TDZERO ? 0 : 1);
			if (k == OVERLONG) {
				u8_put(&b, 0x82); u8_put(&b, 0x00);
			} else {
				ub_put(&b, k == NOCOUNT ? 0 : 2);
			}
			if (k == BIG64) {
				unsigned int i;

				for (i = 0; i < 9; i++)
					u8_put(&b, 0xff);
				u8_put(&b, 0x7f);
			} else {
				ub_put(&b, k == OUTSIDE ? P_SECT_SIZE : 0x10);
			}
			ub_put(&b, k == ZEROPD ? 0 : k == OVERLAP ? 2 : 8);
			break;
		}
		if (k == TRUNC)
			b.n--;
		if (k == NPLUS)
			np = 3;
		if (k == NMINUS)
			np = 1;
		status = pk_decode(ch, 3, b.p, b.n, np, NULL, NULL);
		CHECK(status == want, "malformed stream (%s): status %d, want %d", names[k],
		      status, want);
		free(b.p);
	}
	/* random truncations and byte flips of a valid stream never crash */
	{
		struct fgkpack_geom g = { ch, 3, P_RAND_START, 4 * FGK_GRANULE };
		struct fgkpack_ent e[200];
		uint8_t *packed, *bad;
		size_t psize, i, x;
		char err[200];

		memset(e, 0, sizeof(e));
		for (i = 0; i < 200; i++) {
			e[i].sectref = i & 1 ? P_DATA : P_TEXT;
			e[i].kind = i % 3 ? FGK_REL32 : FGK_ABS64;
			e[i].tchunk = i % 7 ? (uint32_t)(i % 3) : FGK_CHUNK_NONE;
			e[i].offset = 16 * i + (i % 3 ? 4 : 0);
			e[i].place_va = (e[i].sectref == P_TEXT ? P_RAND_START - 0x2000 :
					 0xffffffff82000000ull) + e[i].offset;
			e[i].target = e[i].tchunk == FGK_CHUNK_NONE ? 0x1000 :
				      pk_chunk_start(ch, e[i].tchunk) + 8;
		}
		if (fgkpack_encode(&g, e, 200, &packed, &psize, NULL, err, sizeof(err))) {
			CHECK(0, "fuzz: %s", err);
			return;
		}
		CHECK(pk_decode(ch, 3, packed, psize, 200, NULL, NULL) == FGK_OK,
		      "fuzz: valid stream");
		bad = malloc(psize);
		for (x = 0; x < 2000; x++) {
			size_t len = psize;

			memcpy(bad, packed, psize);
			if (x & 1)
				len = rndn(psize);
			else
				bad[rndn(psize)] ^= (uint8_t)(1 + rndn(255));
			(void)pk_decode(ch, 3, bad, len, 200, NULL, NULL);
			if (len < psize)
				CHECK(pk_decode(ch, 3, bad, len, 200, NULL, NULL) != FGK_OK,
				      "fuzz: truncated stream accepted");
		}
		free(bad);
		free(packed);
	}
}

/* ------------------------------------------------------------------ */
/* .eh_frame_hdr descriptor (SOFF32 BYADDR key).                       */

static void test_eh_frame_hdr(void)
{
	static const struct fgk_chunk ch[3] = { { 0, 1 }, { 1, 2 }, { 3, 1 } };
	static const char names[] = "\0.text\0.eh_frame_hdr";
	const uint64_t text_va = 0x401000, rand_start = 0x402000, eh_va = 0x400200;
	/* 6 FDE entries: pinned head, chunk 0 (x2), chunk 1, chunk 2, pinned tail */
	static const struct { uint64_t pc, fde; uint32_t c; } ent[6] = {
		{ 0x401100, 0x410010, FGK_CHUNK_NONE },
		{ 0x402080, 0x410030, 0 },
		{ 0x402400, 0x410050, 0 },
		{ 0x403800, 0x410070, 1 },
		{ 0x405100, 0x410090, 2 },
		{ 0x406020, 0x4100b0, FGK_CHUNK_NONE },
	};
	struct blob meta = { 0 };
	struct fgk_hdr h;
	struct fgk_sectref sr[2];
	struct fgk_sorted d;
	struct fgk_field f;
	uint8_t *maligned;
	size_t i, sc_sz;
	uint8_t text[6 * FGK_GRANULE], eh[12 + 6 * 8];
	uint8_t seed[32];
	uint32_t perm[3], nf[3];
	struct fgk_range ranges[2];
	void *sc;
	struct keyed k[6];
	int err;

	CHECK(sizeof(struct fgk_in_table) == 40 && sizeof(struct fgk_in_companion) == 24,
	      "fgk_in_table / fgk_in_companion sizes");
	CHECK(FGK_VERSION == 1 && FGK_IN_TABLE_MAGIC == 0x544b4746u && FGK_IN_TABLE_VER == 1,
	      "FGK_VERSION and FGK_IN_TABLE_* constants");

	memset(text, 0xcc, sizeof(text));
	memset(eh, 0, sizeof(eh));
	eh[0] = 1; eh[1] = 0x1b; eh[2] = 0x03; eh[3] = 0x3b;
	put32(eh + 8, 6);
	for (i = 0; i < 6; i++) {
		put32(eh + 12 + 8 * i, (uint32_t)(ent[i].pc - eh_va));
		put32(eh + 12 + 8 * i + 4, (uint32_t)(ent[i].fde - eh_va));
	}
	memset(&h, 0, sizeof(h));
	h.magic = FGK_MAGIC;
	h.version = FGK_VERSION;
	h.prng = FGK_PRNG_CHACHA20_FY_V1;
	h.rand_sectref = 0;
	h.rand_start = rand_start;
	h.rand_size = 4 * FGK_GRANULE;
	h.nchunks = 3;
	h.nsectrefs = 2;
	h.nsorted = 1;
	b_put(&meta, &h, sizeof(h));
	h.chunks_off = b_put(&meta, ch, sizeof(ch));
	b_align(&meta, 8);
	memset(sr, 0, sizeof(sr));
	sr[0].name = 1; sr[0].flags = FGK_SR_ALLOC;
	sr[0].addr = text_va; sr[0].size = sizeof(text);
	sr[1].name = 7; sr[1].flags = FGK_SR_ALLOC;
	sr[1].addr = eh_va; sr[1].size = sizeof(eh);
	h.sectrefs_off = b_put(&meta, sr, sizeof(sr));
	h.sorted_off = meta.n;
	memset(&d, 0, sizeof(d));
	d.sectref = 1; d.entsize = 8; d.offset = 12; d.count = 6;
	d.base = eh_va; d.nfields = 1; d.ncompanions = 0;
	b_put(&meta, &d, sizeof(d));
	f.offset = 0; f.kind = FGK_FK_SOFF32;
	f.flags = FGK_FF_KEY | FGK_FF_BYADDR;
	b_put(&meta, &f, sizeof(f));
	b_align(&meta, 8);
	h.strtab_off = b_put(&meta, names, sizeof(names));
	h.strtab_size = sizeof(names);
	b_align(&meta, 8);
	memcpy(meta.p, &h, sizeof(h));
	if (posix_memalign((void **)&maligned, 8, meta.n))
		abort();
	memcpy(maligned, meta.p, meta.n);

	rnd_fill(seed, 32);
	fgk_permute(seed, 3, perm);
	fgk_layout(ch, 3, perm, nf);
	ranges[0].va = text_va; ranges[0].size = sizeof(text); ranges[0].ptr = text;
	ranges[1].va = eh_va; ranges[1].size = sizeof(eh); ranges[1].ptr = eh;
	sc_sz = (size_t)fgk_blob_scratch_size(maligned, meta.n, FGK_AF_VERIFY);
	CHECK(sc_sz > 0, "eh_frame_hdr scratch size");
	sc = malloc(sc_sz);
	err = fgk_apply_blob(maligned, meta.n, ranges, 2, seed, FGK_AF_VERIFY,
			     sc, sc_sz, NULL, NULL);
	CHECK(err == FGK_OK, "eh_frame_hdr apply: err=%d", err);

	for (i = 0; i < 6; i++) {
		int64_t dl = ent[i].c == FGK_CHUNK_NONE ? 0 :
			     ((int64_t)nf[ent[i].c] - (int64_t)ch[ent[i].c].first_granule) *
			     FGK_GRANULE;
		k[i].key = ent[i].pc + (uint64_t)dl;
		k[i].idx = (uint32_t)i;
	}
	qsort(k, 6, sizeof(*k), cmp_keyed);
	for (i = 0; i < 6; i++) {
		uint32_t got_pc = get32(eh + 12 + 8 * i);
		uint32_t got_fde = get32(eh + 12 + 8 * i + 4);

		CHECK(got_pc == (uint32_t)(k[i].key - eh_va) &&
		      got_fde == (uint32_t)(ent[k[i].idx].fde - eh_va),
		      "eh_frame_hdr entry %zu mismatch", i);
	}
	free(sc);
	free(maligned);
	free(meta.p);
}

/* ------------------------------------------------------------------ */

static int write_file(const char *path, const struct blob *b)
{
	FILE *f = fopen(path, "wb");

	if (!f || fwrite(b->p, 1, b->n, f) != b->n || fclose(f)) {
		perror(path);
		return 1;
	}
	return 0;
}

static void b_put_note(struct blob *b, const char *name, uint32_t type,
		       const void *desc, size_t descsz)
{
	uint32_t namesz = (uint32_t)strlen(name) + 1;
	uint8_t nh[12];

	put32(nh, namesz);
	put32(nh + 4, (uint32_t)descsz);
	put32(nh + 8, type);
	b_put(b, nh, sizeof(nh));
	b_put(b, name, namesz);
	b_align(b, 4);
	b_put(b, desc, descsz);
	b_align(b, 4);
}

/*
 * Generate a minimal synthetic ELF64 ET_CORE image mimicking /proc/kcore and
 * /proc/vmcore: a PT_NOTE segment plus a 128 TiB PT_LOAD header (never backed
 * on disk) to ensure --seed-from only reads Ehdr, Phdrs, and PT_NOTE.
 */
static int gen_kcore(const char *mode, const char *arg, const char *out)
{
	uint8_t eh[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };
	uint8_t dummy_prstatus[34] = { 0x5a };
	struct blob notes = { 0 }, core = { 0 };
	uint8_t ph[2 * 56];
	char vmci[512];
	int rc;

	b_put_note(&notes, "CORE", 1, dummy_prstatus, sizeof(dummy_prstatus));
	if (!strcmp(mode, "valid") || !strcmp(mode, "custom-seed")) {
		int n = snprintf(vmci, sizeof(vmci),
				 "OSRELEASE=7.4.0\nPAGESIZE=4096\n"
				 "FGKASLR_SEED=%s\nCRASHTIME=1700000000\n",
				 arg);

		if (n < 0 || (size_t)n >= sizeof(vmci))
			return 2;
		b_put_note(&notes, "VMCOREINFO", 0, vmci, (size_t)n);
		b_put(&notes, NULL, 12);	/* trailing zero final_note */
	} else if (!strcmp(mode, "no-seed")) {
		static const char s[] =
			"OSRELEASE=7.4.0\nOTHER_FGKASLR_SEED=0000\nPAGESIZE=4096\n";

		b_put_note(&notes, "VMCOREINFO", 0, s, sizeof(s) - 1);
	} else if (strcmp(mode, "no-vmcoreinfo") && strcmp(mode, "huge-note")) {
		return 2;
	}

	put32(eh + 16, 0x3e0004);	/* ET_CORE, EM_X86_64 */
	put32(eh + 20, 1);
	put64(eh + 32, 64);		/* e_phoff */
	eh[52] = 64;			/* e_ehsize */
	eh[54] = 56;			/* e_phentsize */
	eh[56] = 2;			/* e_phnum */
	b_put(&core, eh, sizeof(eh));

	memset(ph, 0, sizeof(ph));
	put32(ph + 0, 4);		/* PT_NOTE */
	put32(ph + 4, 4);		/* PF_R */
	put64(ph + 8, 64 + sizeof(ph));
	put64(ph + 32, !strcmp(mode, "huge-note") ? (32ull << 20) : notes.n);
	put64(ph + 48, 4);

	put32(ph + 56 + 0, 1);		/* PT_LOAD (~128 TiB logical kcore span) */
	put32(ph + 56 + 4, 7);
	put64(ph + 56 + 8, 0x100000000000ull);
	put64(ph + 56 + 16, 0xffffffff80000000ull);
	put64(ph + 56 + 32, 0x800000000000ull);
	put64(ph + 56 + 40, 0x800000000000ull);
	put64(ph + 56 + 48, 4096);
	b_put(&core, ph, sizeof(ph));
	b_put(&core, notes.p, notes.n);

	rc = write_file(out, &core);
	free(notes.p);
	free(core.p);
	return rc;
}

int main(int argc, char **argv)
{
	rng_state = 0x5eed;
	if (argc == 5 && !strcmp(argv[1], "gen-kcore"))
		return gen_kcore(argv[2], argv[3], argv[4]);
	if (argc == 4 && !strcmp(argv[1], "perm")) {
		uint8_t seed[32];
		uint32_t n = (uint32_t)strtoul(argv[3], NULL, 0), *p, i;

		if (parse_hex(argv[2], seed, 32))
			return 2;
		p = malloc(4 * (n + 1));
		fgk_permute(seed, n, p);
		for (i = 0; i < n; i++)
			printf("%u\n", p[i]);
		return 0;
	}
	if (argc == 4 && !strcmp(argv[1], "keystream")) {
		uint8_t seed[32], nonce[12] = { 'F', 'G', 'K', 'A', 'S', 'L', 'R', 0, 'v', '1', 0, 0 };
		struct fgk_chacha r;
		uint32_t n = (uint32_t)strtoul(argv[3], NULL, 0), i;

		if (parse_hex(argv[2], seed, 32))
			return 2;
		fgk_chacha20_init(&r, seed, nonce, 0);
		for (i = 0; i < n; i++)
			printf("%08x\n", fgk_chacha20_next(&r));
		return 0;
	}
	if (argc == 4 && (!strcmp(argv[1], "gen-elf") || !strcmp(argv[1], "gen-elf-raw"))) {
		uint8_t seed[32];
		char path[4096];
		struct model *m;
		struct pair p;
		uint64_t ts = strtoull(argv[2], NULL, 0);

		rng_state = ts;
		rnd_fill(seed, 32);
		m_raw = !strcmp(argv[1], "gen-elf-raw");
		m = m_build(20 + (uint32_t)rndn(200), 1, (int)(ts & 1));
		p = m_pair(m, seed);
		snprintf(path, sizeof(path), "%s.canon", argv[3]);
		if (write_file(path, &p.canon))
			return 1;
		snprintf(path, sizeof(path), "%s.expect", argv[3]);
		if (write_file(path, &p.expect))
			return 1;
		snprintf(path, sizeof(path), "%s.expect-rt", argv[3]);
		if (write_file(path, &p.expect_rt))
			return 1;
		{
			unsigned int i;

			for (i = 0; i < 32; i++)
				printf("%02x", seed[i]);
			printf("\n");
		}
		pair_free(&p);
		m_free(m);
		return 0;
	}

	test_chacha20();
	test_permutation();
	test_moves();
	test_packed_roundtrip();
	test_packed_shift();
	test_packed_malformed();
	test_apply_elf();
	test_blob_memory();
	test_segment_ranges();
	test_bad_descriptors();
	test_arch_kinds();
	test_eh_frame_hdr();
	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("test-libfgk: all tests passed\n");
	return 0;
}
