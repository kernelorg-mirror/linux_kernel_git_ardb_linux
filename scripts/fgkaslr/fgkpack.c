// SPDX-License-Identifier: GPL-2.0
/*
 * fgkpack -- encoder for the packed runtime entries (see fgkpack.h).
 *
 * The output is canonical: the same entries always give the same bytes,
 * whatever their input order, so that a stream decoded and packed again
 * comes out unchanged.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fgkpack.h"

unsigned int fgkpack_width(unsigned int kind)
{
	switch (kind) {
	case FGK_ABS64:
	case FGK_REL64:
		return 8;
	case FGK_ABS32:
	case FGK_REL32:
	case FGK_X86_64_32S:
	case FGK_AARCH64_ADR_PREL_PG_HI21:
	case FGK_AARCH64_ADR_PREL_PG_HI21_NC:
	case FGK_AARCH64_JUMP26:
	case FGK_AARCH64_CALL26:
	case FGK_RISCV_PCREL_HI20:
		return 4;
	default:
		return 0;
	}
}

/* Does the window [lo, lo + wlen) meet [a, a + alen)? (modular) */
static int win_hits(fgk_u64 lo, fgk_u64 wlen, fgk_u64 a, fgk_u64 alen)
{
	return a - lo < wlen || lo - a < alen;
}

int fgkpack_needs_targets(const struct fgkpack_geom *g, unsigned int kind,
			  fgk_u32 tchunk, fgk_u64 target, fgk_u64 place_va)
{
	fgk_u64 lo = target, wlen = 1;

	if (kind == FGK_AARCH64_ADR_PREL_PG_HI21 ||
	    kind == FGK_AARCH64_ADR_PREL_PG_HI21_NC) {
		lo = target & ~0xfffull;	/* the loader sees Page(T) only */
		wlen = 0x1000;
	} else if (kind == FGK_RISCV_PCREL_HI20) {
		lo = ((target - place_va + 0x800) & ~0xfffull) + place_va - 0x800;
		wlen = 0x1000;
	}
	if (tchunk == FGK_CHUNK_NONE)
		return win_hits(lo, wlen, g->rand_start, g->rand_size - FGK_GUARD);
	return !win_hits(lo, wlen,
			 g->rand_start + ((fgk_u64)g->chunks[tchunk].first_granule <<
					  FGK_GRANULE_SHIFT) - FGK_GUARD,
			 ((fgk_u64)g->chunks[tchunk].ngranules << FGK_GRANULE_SHIFT) +
			 2 * FGK_GUARD);
}

static fgk_u32 g_nchunks;

static fgk_u64 tkey(fgk_u32 c)
{
	return c == FGK_CHUNK_NONE ? g_nchunks : c;
}

static int ent_cmp(const void *pa, const void *pb)
{
	const struct fgkpack_ent *a = pa, *b = pb;
	fgk_u64 x, y;

	if (a->sectref != b->sectref)
		return a->sectref < b->sectref ? -1 : 1;
	if (a->kind != b->kind)
		return a->kind < b->kind ? -1 : 1;
	if (a->targets != b->targets)
		return a->targets < b->targets ? -1 : 1;
	x = tkey(a->tchunk);
	y = tkey(b->tchunk);
	if (x != y)
		return x < y ? -1 : 1;
	if (a->offset != b->offset)
		return a->offset < b->offset ? -1 : 1;
	return 0;
}

struct obuf {
	fgk_u8 *p;
	size_t n, cap;
};

struct place {
	fgk_u64 off;
	fgk_u32 sr, w;
};

static int pl_cmp(const void *pa, const void *pb)
{
	const struct place *a = pa, *b = pb;

	if (a->sr != b->sr)
		return a->sr < b->sr ? -1 : 1;
	if (a->off != b->off)
		return a->off < b->off ? -1 : 1;
	return 0;
}

static void put8(struct obuf *o, fgk_u8 v)
{
	if (o->n == o->cap) {
		o->cap = o->cap ? 2 * o->cap : 65536;
		o->p = realloc(o->p, o->cap);
		if (!o->p)
			abort();
	}
	o->p[o->n++] = v;
}

static size_t put_uleb(struct obuf *o, fgk_u64 v)
{
	size_t n = o->n;

	do {
		fgk_u8 b = v & 0x7f;

		v >>= 7;
		put8(o, b | (v ? 0x80 : 0));
	} while (v);
	return o->n - n;
}

static size_t put_sleb(struct obuf *o, fgk_s64 v)
{
	size_t n = o->n;

	for (;;) {
		fgk_u8 b = v & 0x7f;

		v >>= 7;	/* arithmetic */
		if ((v == 0 && !(b & 0x40)) || (v == -1 && (b & 0x40))) {
			put8(o, b);
			break;
		}
		put8(o, b | 0x80);
	}
	return o->n - n;
}

static int ctz7(fgk_u64 v)
{
	int n = 0;

	if (!v)
		return 7;
	while (!(v & 1) && n < 7) {
		v >>= 1;
		n++;
	}
	return n;
}

static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	if (err && errlen)
		vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

int fgkpack_encode(const struct fgkpack_geom *g, struct fgkpack_ent *e,
		   size_t n, fgk_u8 **out, size_t *out_size,
		   struct fgkpack_stats *st, char *err, size_t errlen)
{
	struct fgkpack_stats s;
	struct obuf o = { 0 };
	size_t i, j, k;

	memset(&s, 0, sizeof(s));
	for (i = 0; i < n; i++) {
		if (e[i].kind > 0xffu || !fgkpack_width(e[i].kind))
			return fail(err, errlen, "entry %zu: relocation kind %#x can't be packed",
				    i, e[i].kind);
		if (e[i].tchunk != FGK_CHUNK_NONE && e[i].tchunk >= g->nchunks)
			return fail(err, errlen, "entry %zu: chunk out of range", i);
		e[i].targets = fgkpack_needs_targets(g, e[i].kind, e[i].tchunk,
						     e[i].target, e[i].place_va);
	}
	g_nchunks = g->nchunks;
	qsort(e, n, sizeof(*e), ent_cmp);

	for (i = 0; i < n; i = j) {
		unsigned int kind = e[i].kind, w = fgkpack_width(kind), shift = 7;
		int tg = e[i].targets;
		fgk_u64 ngroups = 0, t_prev = (fgk_u64)-1;

		/* the block: same (sectref, kind, targets) */
		for (j = i; j < n && e[j].sectref == e[i].sectref && e[j].kind == kind &&
			    e[j].targets == tg; j++) {
			int z = ctz7(e[j].offset);

			if (z < (int)shift)
				shift = z;
			if (j == i || tkey(e[j].tchunk) != tkey(e[j - 1].tchunk))
				ngroups++;
		}
		s.blocks++;
		s.block_bytes += put_uleb(&o, e[i].sectref);
		put8(&o, (fgk_u8)kind);
		put8(&o, (fgk_u8)(shift | (tg ? FGK_PB_TARGETS : 0)));
		s.block_bytes += 2 + put_uleb(&o, ngroups);

		for (k = i; k < j; ) {
			fgk_u64 t = tkey(e[k].tchunk);
			fgk_u64 off = 0, tp, count = 0;
			size_t m;

			for (m = k; m < j && tkey(e[m].tchunk) == t; m++)
				count++;
			s.groups++;
			s.group_bytes += put_uleb(&o, t - t_prev);
			s.group_bytes += put_uleb(&o, count);
			t_prev = t;
			tp = t == g->nchunks ? g->rand_start + g->rand_size :
			     g->rand_start + ((fgk_u64)g->chunks[t].first_granule <<
					      FGK_GRANULE_SHIFT);
			for (m = k; m < k + count; m++) {
				if (m > k && e[m].offset < e[m - 1].offset + w)
					return fail(err, errlen,
						    "sectref %u: places %#llx and %#llx overlap",
						    e[m].sectref,
						    (unsigned long long)e[m - 1].offset,
						    (unsigned long long)e[m].offset);
				s.entry_bytes += put_uleb(&o, (e[m].offset - off) >> shift);
				off = e[m].offset;
				if (tg) {
					s.target_bytes += put_sleb(&o, (fgk_s64)(e[m].target - tp));
					tp = e[m].target;
					s.targets++;
				}
				s.entries++;
			}
			k += count;
		}
	}
	/* places must not overlap across blocks and groups either */
	{
		struct place *pl = malloc((n + 1) * sizeof(*pl));
		int bad = 0;

		if (!pl)
			abort();
		for (i = 0; i < n; i++) {
			pl[i].off = e[i].offset;
			pl[i].sr = e[i].sectref;
			pl[i].w = fgkpack_width(e[i].kind);
		}
		qsort(pl, n, sizeof(*pl), pl_cmp);
		for (i = 1; i < n && !bad; i++)
			if (pl[i].sr == pl[i - 1].sr && pl[i].off < pl[i - 1].off + pl[i - 1].w)
				bad = fail(err, errlen, "sectref %u: places %#llx and %#llx overlap",
					   pl[i].sr, (unsigned long long)pl[i - 1].off,
					   (unsigned long long)pl[i].off);
		free(pl);
		if (bad) {
			free(o.p);
			return -1;
		}
	}
	*out = o.p;
	*out_size = o.n;
	if (st)
		*st = s;
	return 0;
}
