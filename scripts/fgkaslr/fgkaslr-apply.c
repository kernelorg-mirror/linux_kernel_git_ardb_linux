// SPDX-License-Identifier: GPL-2.0
/*
 * fgkaslr-apply -- apply an FG-KASLR permutation to an ELF file.
 *
 *   fgkaslr-apply (--seed=HEX64 | --seed-from=ELF) [--runtime] [--copy]
 *                 [--no-verify] IN -o OUT
 *   fgkaslr-apply (--seed=HEX64 | --seed-from=ELF) --print-perm IN
 *   fgkaslr-apply --verify [--runtime] IN
 *   fgkaslr-apply --dump [--seed=HEX64 | --seed-from=ELF] IN
 *   fgkaslr-apply (--seed=HEX64 | --seed-from=ELF) --time[=N] [--copy]
 *                 [--verify-runtime] IN
 *   fgkaslr-apply --scratch-size IN
 *
 * --seed-from=ELF extracts FGKASLR_SEED= from the VMCOREINFO ELF note of a
 * live /proc/kcore or post-mortem /proc/vmcore image via pread() without
 * mapping or reading PT_LOAD segments.
 *
 * The transformation itself is fgk_apply_elf() in libfgk, the same code the
 * decompressors run.  By default all relocations are applied (the offline
 * subset) with decode-before-patch validation; --runtime restricts the
 * application to places in allocated sections, as a boot loader does.
 * --scratch-size prints the scratch memory (in bytes) a boot loader needs
 * for that, applying in place.
 */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "libfgk.h"
#include "fgkpack.h"

static const char *prog = "fgkaslr-apply";
static unsigned int max_reports = 50;
static unsigned int nreports;

static const char *status_name(int s)
{
	switch (s) {
	case FGK_OK: return "ok";
	case FGK_ERR_ELF: return "bad ELF";
	case FGK_ERR_NOMETA: return "no FG metadata";
	case FGK_ERR_META: return "bad FG metadata";
	case FGK_ERR_SECT: return "section mismatch";
	case FGK_ERR_RELA: return "bad relocation";
	case FGK_ERR_KIND: return "unsupported relocation kind";
	case FGK_ERR_VERIFY: return "validation failed";
	case FGK_ERR_RANGE: return "out of range";
	case FGK_ERR_TABLE: return "bad sorted table";
	case FGK_ERR_SCRATCH: return "scratch too small";
	case FGK_ERR_APPLIED: return "already applied";
	case FGK_ERR_PERM: return "bad permutation";
	}
	return "?";
}

static const char *kind_name(unsigned int k)
{
	switch (k) {
	case FGK_NONE: return "FGK_NONE";
	case FGK_ABS64: return "FGK_ABS64";
	case FGK_ABS32: return "FGK_ABS32";
	case FGK_REL64: return "FGK_REL64";
	case FGK_REL32: return "FGK_REL32";
	case FGK_X86_64_32S: return "FGK_X86_64_32S";
	case FGK_AARCH64_ADR_PREL_PG_HI21: return "FGK_AARCH64_ADR_PREL_PG_HI21";
	case FGK_AARCH64_ADR_PREL_PG_HI21_NC: return "FGK_AARCH64_ADR_PREL_PG_HI21_NC";
	case FGK_AARCH64_JUMP26: return "FGK_AARCH64_JUMP26";
	case FGK_AARCH64_CALL26: return "FGK_AARCH64_CALL26";
	case FGK_RISCV_PCREL_HI20: return "FGK_RISCV_PCREL_HI20";
	}
	return "?";
}

static const char *fk_name(unsigned int k)
{
	switch (k) {
	case FGK_FK_REL32: return "rel32";
	case FGK_FK_SOFF32: return "soff32";
	case FGK_FK_UOFF32: return "uoff32";
	case FGK_FK_ABS32: return "abs32";
	case FGK_FK_ABS64: return "abs64";
	}
	return "?";
}

static const char *ck_name(unsigned int k)
{
	switch (k) {
	case FGK_CK_PARALLEL: return "PARALLEL";
	case FGK_CK_ULEB_RECORDS: return "ULEB_RECORDS";
	case FGK_CK_SAMPLED_OFFSETS: return "SAMPLED_OFFSETS";
	case FGK_CK_INDEX_REMAP: return "INDEX_REMAP";
	}
	return "?";
}

static struct fgk_ctx *report_ctx;

static void print_diag(const struct fgk_ctx *c, const struct fgk_diag *d)
{
	fprintf(stderr, "%s: %s: %s", prog, status_name(d->status), d->what ? d->what : "");
	/* the details that apply, if any (none for most header checks) */
	if (d->sectref != FGK_NO_SECTREF || d->table != FGK_NO_TABLE ||
	    d->index != FGK_NO_INDEX || d->offset || d->expected || d->found) {
		if (d->sectref != FGK_NO_SECTREF && c && c->strtab)
			fprintf(stderr, " [%s", fgk_sectref_name(c, d->sectref));
		else
			fprintf(stderr, " [-");
		if (d->table != FGK_NO_TABLE)
			fprintf(stderr, " table %u", d->table);
		if (d->index != FGK_NO_INDEX)
			fprintf(stderr, " entry %llu", (unsigned long long)d->index);
		fprintf(stderr, " offset %#llx expected %#llx found %#llx]",
			(unsigned long long)d->offset, (unsigned long long)d->expected,
			(unsigned long long)d->found);
	}
	fprintf(stderr, "\n");
}

static void report_cb(void *arg, const struct fgk_diag *d)
{
	(void)arg;
	if (nreports++ < max_reports)
		print_diag(report_ctx, d);
	else if (nreports == max_reports + 1)
		fprintf(stderr, "%s: further failures not shown\n", prog);
}

static int hex_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int parse_seed_n(const char *s, size_t len, fgk_u8 seed[32])
{
	unsigned int i;

	if (len != 64)
		return -1;
	for (i = 0; i < 32; i++) {
		int hi = hex_nibble((unsigned char)s[2 * i]);
		int lo = hex_nibble((unsigned char)s[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		seed[i] = (fgk_u8)((hi << 4) | lo);
	}
	return 0;
}

static int parse_seed(const char *s, fgk_u8 seed[32])
{
	return parse_seed_n(s, strlen(s), seed);
}

#define FGK_MAX_NOTE_SEG	(16u << 20)

static int pread_exact(int fd, void *buf, size_t len, fgk_u64 off)
{
	size_t done = 0;

	if ((off_t)off < 0 || off + len < off || (off_t)(off + len) < 0) {
		errno = EOVERFLOW;
		return -1;
	}
	while (done < len) {
		ssize_t r = pread(fd, (char *)buf + done, len - done,
				  (off_t)(off + done));

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0) {
			errno = 0;
			return -1;
		}
		done += (size_t)r;
	}
	return 0;
}

static int parse_vmcoreinfo_seed(const char *desc, size_t len, fgk_u8 seed[32])
{
	static const char prefix[] = "FGKASLR_SEED=";
	const size_t plen = sizeof(prefix) - 1;
	size_t pos = 0;

	while (pos < len) {
		const char *line = desc + pos;
		const char *nl = memchr(line, '\n', len - pos);
		size_t llen = nl ? (size_t)(nl - line) : (len - pos);

		pos += nl ? llen + 1 : llen;
		if (llen && line[llen - 1] == '\r')
			llen--;
		if (llen == 1 && line[0] == '\0')
			break;
		if (llen >= plen && !memcmp(line, prefix, plen)) {
			const char *val = line + plen;
			size_t vlen = llen - plen;

			if (!nl && vlen && val[vlen - 1] == '\0')
				vlen--;
			return parse_seed_n(val, vlen, seed) ? -2 : 0;
		}
	}
	return -1;
}

/*
 * Read FGKASLR_SEED= from the VMCOREINFO PT_NOTE of an ELF64 core image
 * (/proc/kcore or /proc/vmcore).  Uses pread() on Ehdr, Phdrs, and PT_NOTE
 * segments only: /proc/kcore reports a ~128 TiB logical size and cannot be
 * mmap'd or slurped.
 */
static int read_seed_from_elf(const char *path, fgk_u8 seed[32])
{
	int fd, saw_vmcoreinfo = 0, ret = -1;
	fgk_u8 *phtab = NULL;
	size_t phtab_sz;
	fgk_u32 phnum, i;
	Elf64_Ehdr eh;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "%s: %s: %s\n", prog, path, strerror(errno));
		return -1;
	}
	if (pread_exact(fd, &eh, sizeof(eh), 0)) {
		fprintf(stderr, "%s: %s: %s\n", prog, path,
			errno ? strerror(errno) : "truncated ELF header");
		goto out;
	}
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh.e_ident[EI_DATA] != ELFDATA2LSB) {
		fprintf(stderr, "%s: %s: not a little-endian ELF64 image\n",
			prog, path);
		goto out;
	}

	phnum = eh.e_phnum;
	if (phnum == PN_XNUM) {
		Elf64_Shdr sh0;

		if (!eh.e_shoff || eh.e_shentsize < sizeof(sh0) ||
		    pread_exact(fd, &sh0, sizeof(sh0), eh.e_shoff)) {
			fprintf(stderr, "%s: %s: bad extended program header count\n",
				prog, path);
			goto out;
		}
		phnum = sh0.sh_info;
	}
	if (!eh.e_phoff || !phnum || eh.e_phentsize < sizeof(Elf64_Phdr) ||
	    eh.e_phentsize > 4096 || phnum > FGK_MAX_NOTE_SEG / eh.e_phentsize) {
		fprintf(stderr, "%s: %s: bad ELF program header table\n",
			prog, path);
		goto out;
	}

	phtab_sz = (size_t)phnum * eh.e_phentsize;
	phtab = malloc(phtab_sz);
	if (!phtab) {
		fprintf(stderr, "%s: out of memory\n", prog);
		goto out;
	}
	if (pread_exact(fd, phtab, phtab_sz, eh.e_phoff)) {
		fprintf(stderr, "%s: %s: %s\n", prog, path,
			errno ? strerror(errno) : "truncated program header table");
		goto out;
	}

	for (i = 0; i < phnum; i++) {
		size_t pos = 0, seg_sz;
		fgk_u8 *nbuf;
		Elf64_Phdr ph;

		memcpy(&ph, phtab + (size_t)i * eh.e_phentsize, sizeof(ph));
		if (ph.p_type != PT_NOTE || !ph.p_filesz)
			continue;
		if (ph.p_filesz > FGK_MAX_NOTE_SEG) {
			fprintf(stderr, "%s: %s: PT_NOTE segment too large (%llu bytes)\n",
				prog, path, (unsigned long long)ph.p_filesz);
			goto out;
		}
		seg_sz = (size_t)ph.p_filesz;
		nbuf = malloc(seg_sz);
		if (!nbuf) {
			fprintf(stderr, "%s: out of memory\n", prog);
			goto out;
		}
		if (pread_exact(fd, nbuf, seg_sz, ph.p_offset)) {
			fprintf(stderr, "%s: %s: %s\n", prog, path,
				errno ? strerror(errno) : "truncated PT_NOTE segment");
			free(nbuf);
			goto out;
		}
		while (pos + sizeof(Elf64_Nhdr) <= seg_sz) {
			size_t namesz_al, descsz_al, hdr_and_name;
			const char *name, *desc;
			Elf64_Nhdr nh;

			memcpy(&nh, nbuf + pos, sizeof(nh));
			if (!nh.n_namesz && !nh.n_descsz && !nh.n_type) {
				pos += sizeof(nh);
				continue;
			}
			namesz_al = ((size_t)nh.n_namesz + 3u) & ~(size_t)3u;
			descsz_al = ((size_t)nh.n_descsz + 3u) & ~(size_t)3u;
			if (namesz_al < nh.n_namesz || descsz_al < nh.n_descsz ||
			    namesz_al > seg_sz - pos - sizeof(nh) ||
			    nh.n_descsz > seg_sz - pos - sizeof(nh) - namesz_al) {
				fprintf(stderr, "%s: %s: malformed ELF note in PT_NOTE\n",
					prog, path);
				free(nbuf);
				goto out;
			}
			hdr_and_name = sizeof(nh) + namesz_al;
			name = (const char *)(nbuf + pos + sizeof(nh));
			desc = (const char *)(nbuf + pos + hdr_and_name);
			if (nh.n_namesz == 11 && !memcmp(name, "VMCOREINFO", 11)) {
				int r = parse_vmcoreinfo_seed(desc, nh.n_descsz, seed);

				saw_vmcoreinfo = 1;
				if (r == 0) {
					free(nbuf);
					ret = 0;
					goto out;
				}
				if (r < -1) {
					fprintf(stderr,
						"%s: %s: malformed FGKASLR_SEED= in VMCOREINFO\n",
						prog, path);
					free(nbuf);
					goto out;
				}
			}
			if (descsz_al > seg_sz - pos - hdr_and_name)
				pos = seg_sz;
			else
				pos += hdr_and_name + descsz_al;
		}
		free(nbuf);
	}

	fprintf(stderr, "%s: %s: %s\n", prog, path,
		saw_vmcoreinfo ? "no FGKASLR_SEED= entry in VMCOREINFO" :
				 "no VMCOREINFO note found");
out:
	free(phtab);
	close(fd);
	return ret;
}

static void *read_file(const char *path, size_t *size, mode_t *mode)
{
	struct stat st;
	void *buf;
	size_t done = 0;
	int fd = open(path, O_RDONLY);

	if (fd < 0 || fstat(fd, &st)) {
		fprintf(stderr, "%s: %s: %s\n", prog, path, strerror(errno));
		exit(1);
	}
	if (posix_memalign(&buf, 4096, st.st_size + 1)) {
		fprintf(stderr, "%s: out of memory\n", prog);
		exit(1);
	}
	while (done < (size_t)st.st_size) {
		ssize_t r = read(fd, (char *)buf + done, st.st_size - done);

		if (r <= 0) {
			fprintf(stderr, "%s: %s: read error\n", prog, path);
			exit(1);
		}
		done += r;
	}
	close(fd);
	*size = st.st_size;
	if (mode)
		*mode = st.st_mode & 07777;
	return buf;
}

static int write_out(const char *path, const void *buf, size_t size, mode_t mode)
{
	char tmp[4096];
	size_t done = 0;
	int fd;

	snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode ? mode : 0644);
	if (fd < 0) {
		fprintf(stderr, "%s: %s: %s\n", prog, tmp, strerror(errno));
		return 1;
	}
	while (done < size) {
		ssize_t w = write(fd, (const char *)buf + done, size - done);

		if (w <= 0) {
			fprintf(stderr, "%s: %s: write error\n", prog, tmp);
			close(fd);
			unlink(tmp);
			return 1;
		}
		done += w;
	}
	if (fchmod(fd, mode ? mode : 0644) || close(fd) || rename(tmp, path)) {
		fprintf(stderr, "%s: %s: %s\n", prog, path, strerror(errno));
		unlink(tmp);
		return 1;
	}
	return 0;
}

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

static int open_ctx(struct fgk_ctx *c, void *img, size_t size, unsigned int flags,
		    void **scratch)
{
	fgk_u64 need = fgk_elf_scratch_size(img, size, flags);
	int err;

	/*
	 * No size: the metadata can't be parsed; open it anyway, with some
	 * scratch, so that libfgk says why.
	 */
	if (!need)
		need = 1 << 20;
	memset(c, 0, sizeof(*c));
	c->report = report_cb;
	report_ctx = c;
	*scratch = malloc(need);
	err = fgk_elf_open(c, img, size, *scratch, need, flags);
	if (err && !nreports)
		print_diag(c, &c->diag);
	return err;
}

/* ------------------------------------------------------------------ */

/* All entries, packed or not, by place: for statistics and checks. */
struct place {
	fgk_u32 sectref, kind, tchunk, width;
	fgk_u64 offset;
};

struct places {
	const struct fgk_ctx *c;
	struct place *p;
	size_t n, cap;
	struct fgkpack_ent *pe;	/* packed entries, for re-encoding */
	size_t npe, nopt;
};

static void place_add(struct places *pl, fgk_u32 sr, fgk_u32 kind, fgk_u32 tc, fgk_u64 off)
{
	if (pl->n == pl->cap) {
		pl->cap = pl->cap ? 2 * pl->cap : 65536;
		pl->p = realloc(pl->p, pl->cap * sizeof(*pl->p));
		if (!pl->p)
			abort();
	}
	pl->p[pl->n].sectref = sr;
	pl->p[pl->n].kind = kind;
	pl->p[pl->n].tchunk = tc;
	pl->p[pl->n].width = fgk_reloc_width(kind);
	pl->p[pl->n++].offset = off;
}

static int place_walk_cb(void *arg, const struct fgk_pentry *e)
{
	struct places *pl = arg;

	place_add(pl, e->sectref, e->kind, e->tchunk, e->offset);
	if (pl->pe) {
		struct fgkpack_ent *x = &pl->pe[pl->npe++];

		x->sectref = e->sectref;
		x->kind = e->kind;
		x->tchunk = e->tchunk;
		x->offset = e->offset;
		x->place_va = pl->c->sectrefs[e->sectref].addr + e->offset;
		x->target = e->target;
		if (!e->has_target)
			pl->nopt++;
	}
	return 0;
}

/* Every entry; also the packed ones as fgkpack input if pe. */
static int collect(struct fgk_ctx *c, struct places *pl, struct fgk_pstats *ps, int pe)
{
	unsigned int ri;
	fgk_u64 j;

	memset(pl, 0, sizeof(*pl));
	pl->c = c;
	if (pe)
		pl->pe = calloc(c->npacked + 1, sizeof(*pl->pe));
	for (ri = 0; ri < c->nrela; ri++)
		for (j = 0; j < c->rela[ri].n; j++) {
			const struct fgk_rela *e = &c->rela[ri].ent[j];

			place_add(pl, FGK_R_SECTREF(e->r_info), FGK_R_KIND(e->r_info),
				  FGK_R_TCHUNK(e->r_info), e->r_offset);
		}
	memset(ps, 0, sizeof(*ps));
	return c->packed_size ? fgk_packed_walk(c, place_walk_cb, pl, ps) : 0;
}

static int cmp_place(const void *a, const void *b)
{
	const struct place *x = a, *y = b;

	if (x->sectref != y->sectref)
		return x->sectref < y->sectref ? -1 : 1;
	return x->offset < y->offset ? -1 : x->offset > y->offset;
}

/* Overlapping places, across groups, blocks and both forms. */
static fgk_u64 overlaps(struct places *pl, const struct fgk_ctx *c)
{
	fgk_u64 bad = 0;
	size_t i;

	qsort(pl->p, pl->n, sizeof(*pl->p), cmp_place);
	for (i = 1; i < pl->n; i++) {
		const struct place *x = &pl->p[i - 1], *y = &pl->p[i];

		if (x->sectref != y->sectref || x->offset + x->width <= y->offset)
			continue;
		if (bad++ < 10)
			fprintf(stderr, "%s: %s: places %#llx and %#llx overlap\n", prog,
				fgk_sectref_name(c, y->sectref), (unsigned long long)x->offset,
				(unsigned long long)y->offset);
	}
	return bad;
}

/* Is the packed stream what fgkpack makes of its own entries? */
static int canonical(struct fgk_ctx *c, struct places *pl)
{
	struct fgkpack_geom g;
	fgk_u8 *out;
	size_t n;
	char err[256];
	int same;

	if (pl->nopt) {
		fprintf(stderr, "%s: %zu packed entries without a target\n", prog, pl->nopt);
		return 0;
	}
	g.chunks = c->chunks;
	g.nchunks = c->nchunks;
	g.rand_start = c->rand_start;
	g.rand_size = c->rand_size;
	if (fgkpack_encode(&g, pl->pe, pl->npe, &out, &n, NULL, err, sizeof(err))) {
		fprintf(stderr, "%s: packed entries: %s\n", prog, err);
		return 0;
	}
	same = n == c->packed_size && !memcmp(out, c->packed, n);
	free(out);
	return same;
}

static void dump(struct fgk_ctx *c, size_t file_size, const fgk_u8 *seed)
{
	const struct fgk_hdr *h = c->hdr;
	fgk_u64 hist[8] = { 0 }, nalloc = 0, ntotal = 0, none_t = 0, rela_bytes = 0;
	fgk_u64 kind_rt[256] = { 0 }, kind_fo[256] = { 0 }, *per_sr_rt, *per_sr_fo;
	unsigned int i, ri;
	fgk_u32 k;

	(void)file_size;
	printf("FG-KASLR metadata\n");
	printf("  version %u flags %#x%s prng %u\n", h->version, h->flags,
	       h->flags & FGK_F_APPLIED ? " (APPLIED)" : "", h->prng);
	if (h->flags & FGK_F_APPLIED) {
		printf("  applied_seed ");
		for (i = 0; i < 32; i++)
			printf("%02x", h->applied_seed[i]);
		printf("\n");
	}
	printf("  randomized region: %s [%#llx, %#llx) %llu KiB, %u granules\n",
	       fgk_sectref_name(c, h->rand_sectref), (unsigned long long)h->rand_start,
	       (unsigned long long)(h->rand_start + h->rand_size),
	       (unsigned long long)(h->rand_size >> 10), c->ngranules);
	printf("  seed slot: %#llx\n", (unsigned long long)h->seed_vaddr);
	{
		struct fgk_range r[FGK_MAX_RANGES];
		unsigned int nr;
		void *blob;
		fgk_u64 bsize;

		if (c->elf && fgk_elf_segment(c->elf, c->elf_size, &blob, &bsize, r, &nr,
					      FGK_MAX_RANGES) == FGK_OK)
			printf("  PT_GNU_FGKASLR: %llu bytes at file offset %#llx (%u PT_LOAD range(s))%s\n",
			       (unsigned long long)bsize,
			       (unsigned long long)((fgk_u8 *)blob - c->elf), nr,
			       c->ranges ? ", used for this dump" : "");
		else
			printf("  PT_GNU_FGKASLR: none\n");
	}
	for (k = 0; k < c->nchunks; k++) {
		fgk_u32 g = c->chunks[k].ngranules;

		hist[g == 1 ? 0 : g == 2 ? 1 : g <= 4 ? 2 : g <= 8 ? 3 : g <= 16 ? 4 :
		     g <= 64 ? 5 : 6]++;
	}
	printf("  chunks: %u (granules per chunk: 1: %llu, 2: %llu, 3-4: %llu, 5-8: %llu, "
	       "9-16: %llu, 17-64: %llu, >64: %llu)\n", c->nchunks,
	       (unsigned long long)hist[0], (unsigned long long)hist[1],
	       (unsigned long long)hist[2], (unsigned long long)hist[3],
	       (unsigned long long)hist[4], (unsigned long long)hist[5],
	       (unsigned long long)hist[6]);
	printf("  .gnu.fgkaslr: %llu bytes (header %zu, chunks %llu, sectrefs %llu, "
	       "descriptors %u, strtab %llu, packed %llu)\n", (unsigned long long)c->meta_size,
	       sizeof(struct fgk_hdr), (unsigned long long)c->nchunks * 8,
	       (unsigned long long)c->nsectrefs * 24, c->nsorted,
	       (unsigned long long)c->strtab_size, (unsigned long long)c->packed_size);
	if (c->packed_size) {
		struct places pl;
		struct fgk_pstats ps;
		int err = collect(c, &pl, &ps, 0);

		if (err)
			printf("  packed stream: malformed (status %d: %s)\n", err,
			       c->diag.what ? c->diag.what : "?");
		else
			printf("  packed stream: %llu entries in %llu bytes (%.3f B/entry): "
			       "%llu blocks (%llu B), %llu groups (%llu B), place deltas %llu B, "
			       "%llu TARGETS entries (%llu B)\n",
			       (unsigned long long)ps.entries, (unsigned long long)c->packed_size,
			       ps.entries ? (double)c->packed_size / ps.entries : 0.0,
			       (unsigned long long)ps.blocks, (unsigned long long)ps.block_bytes,
			       (unsigned long long)ps.groups, (unsigned long long)ps.group_bytes,
			       (unsigned long long)ps.entry_bytes, (unsigned long long)ps.targets,
			       (unsigned long long)ps.target_bytes);
		free(pl.p);
	}

	per_sr_rt = calloc(c->nsectrefs, sizeof(fgk_u64));
	per_sr_fo = calloc(c->nsectrefs, sizeof(fgk_u64));
	if (c->packed_size) {
		struct places pl;
		struct fgk_pstats ps;
		size_t j;

		if (!collect(c, &pl, &ps, 0)) {
			for (j = 0; j < pl.n; j++) {
				const struct place *x = &pl.p[j];

				if (!(c->sectrefs[x->sectref].flags & FGK_SR_ALLOC))
					continue;	/* from .gnu.fgkaslr.rela, counted below */
				nalloc++;
				ntotal++;
				if (x->kind < 256)
					kind_rt[x->kind]++;
				per_sr_rt[x->sectref]++;
				if (x->tchunk == FGK_CHUNK_NONE)
					none_t++;
			}
		}
		free(pl.p);
	}
	for (ri = 0; ri < c->nrela; ri++) {
		const struct fgk_relasec *rs = &c->rela[ri];
		fgk_u64 j;

		rela_bytes += rs->n * sizeof(struct fgk_rela);
		for (j = 0; j < rs->n; j++) {
			const struct fgk_rela *e = &rs->ent[j];
			fgk_u32 sr = FGK_R_SECTREF(e->r_info);
			unsigned int kind = FGK_R_KIND(e->r_info);
			int alloc = sr < c->nsectrefs && (c->sectrefs[sr].flags & FGK_SR_ALLOC);

			ntotal++;
			if (alloc) {
				nalloc++;
				kind_rt[kind]++;
				if (sr < c->nsectrefs)
					per_sr_rt[sr]++;
			} else {
				kind_fo[kind]++;
				if (sr < c->nsectrefs)
					per_sr_fo[sr]++;
			}
			if (FGK_R_TCHUNK(e->r_info) == FGK_CHUNK_NONE)
				none_t++;
		}
	}
	printf("  .gnu.fgkaslr.rela: %u section(s), %llu bytes\n", c->nrela,
	       (unsigned long long)rela_bytes);
	printf("  entries: %llu\n", (unsigned long long)ntotal);
	printf("    runtime (allocated places): %llu, %s\n", (unsigned long long)nalloc,
	       c->packed_size ? "packed" : "in .gnu.fgkaslr.rela (intermediate file)");
	printf("    file-only subset: %llu entries\n", (unsigned long long)(ntotal - nalloc));
	printf("    target chunk NONE: %llu\n", (unsigned long long)none_t);
	printf("    per relocation kind (runtime / file-only):\n");
	for (i = 0; i < 256; i++)
		if (kind_rt[i] || kind_fo[i])
			printf("      %-30s %10llu %10llu\n", kind_name(i),
			       (unsigned long long)kind_rt[i], (unsigned long long)kind_fo[i]);
	printf("    per section (runtime / file-only):\n");
	for (k = 0; k < c->nsectrefs; k++) {
		const struct fgk_sect *s = &c->sects[k];

		printf("      %-28s %c %#18llx %10llu  %10llu %10llu%s\n", fgk_sectref_name(c, k),
		       c->sectrefs[k].flags & FGK_SR_ALLOC ? 'A' : '-',
		       (unsigned long long)c->sectrefs[k].addr,
		       (unsigned long long)c->sectrefs[k].size,
		       (unsigned long long)per_sr_rt[k], (unsigned long long)per_sr_fo[k],
		       !s->shndx ? "  (absent)" : !s->data ? "  (NOBITS)" : "");
	}
	free(per_sr_rt);
	free(per_sr_fo);

	printf("  sorted tables: %u\n", c->nsorted);
	for (k = 0; k < c->nsorted; k++) {
		struct fgk_table t;
		fgk_u32 j;

		if (fgk_table_get(c, k, &t))
			break;
		{
			int sorted = 0;

			for (j = 0; j < t.d->nfields; j++)
				sorted |= t.f[j].flags & FGK_FF_KEY;
			printf("    [%u] %s+%#llx count %llu entsize %u base %#llx%s\n", k,
			       fgk_sectref_name(c, t.d->sectref), (unsigned long long)t.d->offset,
			       (unsigned long long)t.d->count, t.d->entsize,
			       (unsigned long long)t.d->base, sorted ? "" : " (unsorted)");
		}
		for (j = 0; j < t.d->nfields; j++)
			printf("        field +%u %s%s%s\n", t.f[j].offset, fk_name(t.f[j].kind),
			       t.f[j].flags & FGK_FF_KEY ? " key" : "",
			       t.f[j].flags & FGK_FF_BYADDR ? " byaddr" : "");
		for (j = 0; j < t.d->ncompanions; j++) {
			const struct fgk_companion *cp = &t.cp[j];

			printf("        companion %s %s+%#llx size %llu", ck_name(cp->kind),
			       fgk_sectref_name(c, cp->sectref), (unsigned long long)cp->offset,
			       (unsigned long long)cp->size);
			if (cp->kind == FGK_CK_PARALLEL)
				printf(" entsize %u", cp->entsize);
			if (cp->kind == FGK_CK_SAMPLED_OFFSETS)
				printf(" width %u stride 2^%u stream %u", cp->width,
				       cp->stride_log2, cp->stream);
			if (cp->kind == FGK_CK_INDEX_REMAP)
				printf(" width %u%s", cp->width,
				       cp->flags & FGK_CF_BIG_ENDIAN ? " be" : "");
			printf("\n");
		}
	}
	if (seed) {
		fgk_s64 dmin = 0, dmax = 0;
		fgk_u32 fixed = 0;

		if (fgk_ctx_set_seed(c, seed) == FGK_OK) {
			for (k = 0; k < c->nchunks; k++) {
				fgk_s64 d = fgk_delta(c, k);

				if (d < dmin)
					dmin = d;
				if (d > dmax)
					dmax = d;
				if (!d)
					fixed++;
			}
			printf("  seed: delta range [-%#llx, +%#llx], %u chunks unmoved\n",
			       (unsigned long long)-dmin, (unsigned long long)dmax, fixed);
		}
	}
}

/* ------------------------------------------------------------------ */

static int do_apply(struct fgk_ctx *c, const fgk_u8 *seed, const fgk_u32 *perm)
{
	int err;

	if (c->hdr->flags & FGK_F_APPLIED) {
		fprintf(stderr, "%s: input already has a permutation applied\n", prog);
		return FGK_ERR_APPLIED;
	}
	err = perm ? fgk_ctx_set_perm(c, perm) : fgk_ctx_set_seed(c, seed);
	if (!err && (c->flags & FGK_AF_VERIFY))
		err = fgk_ctx_verify(c);	/* nothing modified yet */
	if (!err)
		err = fgk_ctx_move(c);
	if (!err)
		err = fgk_ctx_relocate(c);
	if (!err)
		err = fgk_ctx_resort(c);
	if (!err)
		err = fgk_elf_finish(c, perm ? NULL : seed);
	return err;
}

static int do_time(void *img0, size_t size, const fgk_u8 *seed, unsigned int flags,
		   unsigned int iters)
{
	enum { T_OPEN, T_PERM, T_VERIFY, T_MOVE, T_RELOC, T_SORT, T_FINISH, T_TOTAL, NT };
	static const char *names[NT] = {
		"open+validate", "permutation", "verify", "chunk move", "relocations",
		"table re-sort", "finish", "total"
	};
	double *t[NT];
	fgk_u64 need = fgk_elf_scratch_size(img0, size, flags);
	void *img, *scratch;
	struct fgk_stats st;
	fgk_u64 peak = 0;
	unsigned int i, k;

	if (!need) {
		fprintf(stderr, "%s: cannot size scratch\n", prog);
		return 1;
	}
	for (k = 0; k < NT; k++)
		t[k] = calloc(iters, sizeof(double));
	if (posix_memalign(&img, 4096, size)) {
		fprintf(stderr, "%s: out of memory\n", prog);
		return 1;
	}
	scratch = malloc(need);
	memset(scratch, 0, need);
	memset(&st, 0, sizeof(st));
	for (i = 0; i < iters; i++) {
		struct fgk_ctx c;
		double t0, t1;
		int err;

		memcpy(img, img0, size);	/* also faults the pages in */
		memset(&c, 0, sizeof(c));
		t0 = now();
		err = fgk_elf_open(&c, img, size, scratch, need, flags);
		t1 = now(); t[T_OPEN][i] = t1 - t0; t0 = t1;
		if (!err)
			err = fgk_ctx_set_seed(&c, seed);
		t1 = now(); t[T_PERM][i] = t1 - t0; t0 = t1;
		if (!err)
			err = fgk_ctx_verify(&c);
		if (!err)
			memset(&c.stats, 0, sizeof(c.stats));
		t1 = now(); t[T_VERIFY][i] = t1 - t0; t0 = t1;
		if (!err)
			err = fgk_ctx_move(&c);
		t1 = now(); t[T_MOVE][i] = t1 - t0; t0 = t1;
		if (!err)
			err = fgk_ctx_relocate(&c);
		t1 = now(); t[T_RELOC][i] = t1 - t0; t0 = t1;
		if (!err)
			err = fgk_ctx_resort(&c);
		t1 = now(); t[T_SORT][i] = t1 - t0; t0 = t1;
		if (!err)
			err = fgk_elf_finish(&c, seed);
		t1 = now(); t[T_FINISH][i] = t1 - t0;
		if (err) {
			print_diag(&c, &c.diag);
			return 1;
		}
		t[T_TOTAL][i] = t[T_OPEN][i] + t[T_PERM][i] + t[T_VERIFY][i] + t[T_MOVE][i] +
				t[T_RELOC][i] + t[T_SORT][i] + t[T_FINISH][i];
		st = c.stats;
		peak = c.scratch_peak;
	}
	printf("fgk_apply_elf timing, %u iterations, flags%s%s%s\n", iters,
	       flags & FGK_AF_RUNTIME ? " runtime" : " all",
	       flags & FGK_AF_COPY ? " copy" : " in-place",
	       flags & FGK_AF_VERIFY ? " verify" : "");
	for (k = 0; k < NT; k++) {
		qsort(t[k], iters, sizeof(double), cmp_double);
		printf("  %-14s min %8.3f ms  median %8.3f ms\n", names[k], t[k][0] * 1e3,
		       t[k][iters / 2] * 1e3);
	}
	printf("  relocations applied %llu (changed %llu), skipped file-only %llu, absent %llu\n",
	       (unsigned long long)st.rela_applied, (unsigned long long)st.rela_changed,
	       (unsigned long long)st.rela_fileonly, (unsigned long long)st.rela_absent);
	printf("  granules copied %llu, tables %llu (%llu entries, %llu moved), "
	       "BYADDR fixups %llu\n", (unsigned long long)st.granules_copied,
	       (unsigned long long)st.tables_done, (unsigned long long)st.table_entries,
	       (unsigned long long)st.table_entries_moved,
	       (unsigned long long)st.byaddr_fixups);
	printf("  scratch: %llu bytes sized, %llu bytes peak\n", (unsigned long long)need,
	       (unsigned long long)peak);
	for (k = 0; k < NT; k++)
		free(t[k]);
	free(img);
	free(scratch);
	return 0;
}

static fgk_u32 *read_perm_file(const char *path, fgk_u32 n)
{
	FILE *f = fopen(path, "r");
	fgk_u32 *p = malloc(4ull * n + 4), i;

	if (!f) {
		fprintf(stderr, "%s: %s: %s\n", prog, path, strerror(errno));
		exit(1);
	}
	for (i = 0; i < n; i++) {
		if (fscanf(f, "%u", &p[i]) != 1) {
			fprintf(stderr, "%s: %s: expected %u entries\n", prog, path, n);
			exit(1);
		}
	}
	fclose(f);
	return p;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: %s (--seed=HEX64 | --seed-from=ELF) [--runtime] [--copy] [--no-verify] IN -o OUT\n"
		"       %s (--seed=HEX64 | --seed-from=ELF) --print-perm IN\n"
		"       %s --verify [--runtime] IN\n"
		"       %s --dump [--seed=HEX64 | --seed-from=ELF] IN\n"
		"       %s (--seed=HEX64 | --seed-from=ELF) --time[=N] [--copy] [--verify-runtime] IN\n"
		"       %s --scratch-size IN\n"
		"       %s --perm-file=FILE ... (explicit permutation, testing only)\n",
		prog, prog, prog, prog, prog, prog, prog);
	exit(2);
}

int main(int argc, char **argv)
{
	enum { O_SEED = 256, O_SEEDFROM, O_PRINT, O_VERIFY, O_DUMP, O_TIME,
	       O_RUNTIME, O_COPY, O_NOVERIFY, O_PERMFILE, O_VERIFYRT, O_MAXREP,
	       O_SCRATCH };
	static const struct option opts[] = {
		{ "seed", required_argument, 0, O_SEED },
		{ "seed-from", required_argument, 0, O_SEEDFROM },
		{ "print-perm", no_argument, 0, O_PRINT },
		{ "verify", no_argument, 0, O_VERIFY },
		{ "dump", no_argument, 0, O_DUMP },
		{ "time", optional_argument, 0, O_TIME },
		{ "runtime", no_argument, 0, O_RUNTIME },
		{ "copy", no_argument, 0, O_COPY },
		{ "no-verify", no_argument, 0, O_NOVERIFY },
		{ "verify-runtime", no_argument, 0, O_VERIFYRT },
		{ "perm-file", required_argument, 0, O_PERMFILE },
		{ "max-reports", required_argument, 0, O_MAXREP },
		{ "scratch-size", no_argument, 0, O_SCRATCH },
		{ 0, 0, 0, 0 }
	};
	const char *in = NULL, *out = NULL, *permfile = NULL, *seed_from = NULL;
	int have_seed = 0, got_seed_opt = 0, print_perm = 0, verify = 0, dodump = 0;
	int runtime = 0, copy = 0, noverify = 0, verify_rt = 0, scratch_size = 0;
	int opt, err;
	unsigned int time_iters = 0;
	fgk_u8 seed[32];
	struct fgk_ctx c;
	void *img, *scratch;
	size_t size;
	mode_t mode;

	while ((opt = getopt_long(argc, argv, "o:h", opts, NULL)) != -1) {
		switch (opt) {
		case O_SEED:
			if (seed_from) {
				fprintf(stderr,
					"%s: --seed and --seed-from are mutually exclusive\n",
					prog);
				return 2;
			}
			if (parse_seed(optarg, seed)) {
				fprintf(stderr, "%s: --seed needs 64 hex digits\n", prog);
				return 2;
			}
			have_seed = 1;
			got_seed_opt = 1;
			break;
		case O_SEEDFROM:
			if (got_seed_opt) {
				fprintf(stderr,
					"%s: --seed and --seed-from are mutually exclusive\n",
					prog);
				return 2;
			}
			seed_from = optarg;
			break;
		case O_PRINT:
			print_perm = 1;
			break;
		case O_VERIFY:
			verify = 1;
			break;
		case O_DUMP:
			dodump = 1;
			break;
		case O_TIME:
			time_iters = optarg ? (unsigned int)atoi(optarg) : 20;
			break;
		case O_RUNTIME:
			runtime = 1;
			break;
		case O_COPY:
			copy = 1;
			break;
		case O_NOVERIFY:
			noverify = 1;
			break;
		case O_VERIFYRT:
			verify_rt = 1;
			break;
		case O_PERMFILE:
			permfile = optarg;
			break;
		case O_MAXREP:
			max_reports = (unsigned int)atoi(optarg);
			break;
		case O_SCRATCH:
			scratch_size = 1;
			break;
		case 'o':
			out = optarg;
			break;
		default:
			usage();
		}
	}
	if (optind != argc - 1)
		usage();
	if (seed_from) {
		if (read_seed_from_elf(seed_from, seed))
			return 1;
		have_seed = 1;
	}
	in = argv[optind];
	img = read_file(in, &size, &mode);

	if (scratch_size) {
		/* what a boot loader needs: runtime subset, in-place moves */
		fgk_u64 need = fgk_elf_scratch_size(img, size, FGK_AF_RUNTIME);

		if (!need) {
			fprintf(stderr, "%s: %s: no usable FG-KASLR metadata\n", prog, in);
			return 1;
		}
		printf("%llu\n", (unsigned long long)need);
		return 0;
	}
	if (print_perm) {
		fgk_u32 *perm, k;

		if (!have_seed)
			usage();
		if (open_ctx(&c, img, size, FGK_AF_CHECK_ONLY, &scratch))
			return 1;
		perm = malloc(4ull * c.nchunks + 4);
		fgk_permute(seed, c.nchunks, perm);
		for (k = 0; k < c.nchunks; k++)
			printf("%u\n", perm[k]);
		return 0;
	}
	if (dodump) {
		if (open_ctx(&c, img, size, 0, &scratch))
			return 1;
		dump(&c, size, have_seed ? seed : NULL);
		return 0;
	}
	if (verify && !have_seed) {
		if (open_ctx(&c, img, size, FGK_AF_CHECK_ONLY | FGK_AF_KEEP_GOING |
			     (runtime ? FGK_AF_RUNTIME : 0), &scratch))
			return 1;
		if (c.hdr->flags & FGK_F_APPLIED) {
			fprintf(stderr, "%s: --verify needs a canonical (unapplied) input\n", prog);
			return 1;
		}
		err = fgk_ctx_verify(&c);
		printf("%s: %s%llu relocations checked (%llu in absent sections), "
		       "%llu tables (%llu entries), %llu failures\n", in,
		       c.ranges ? "PT_GNU_FGKASLR: " : "",
		       (unsigned long long)c.stats.rela_applied,
		       (unsigned long long)c.stats.rela_absent,
		       (unsigned long long)c.stats.tables_done,
		       (unsigned long long)c.stats.table_entries,
		       (unsigned long long)c.stats.failures);
		{
			/* what loaders don't check: overlap across groups, canonical form */
			struct places pl;
			struct fgk_pstats ps;
			fgk_u64 nov;
			int e2 = collect(&c, &pl, &ps, 1), canon = 1;

			if (e2) {
				err = e2;
			} else {
				nov = overlaps(&pl, &c);
				if (c.packed_size)
					canon = canonical(&c, &pl);
				printf("%s: %zu places, %llu overlapping%s\n", in, pl.n,
				       (unsigned long long)nov,
				       !c.packed_size ? "" : canon ? "; packed stream canonical" :
				       "; packed stream NOT canonical");
				if (nov || !canon)
					err = FGK_ERR_RELA;
			}
			free(pl.p);
			free(pl.pe);
		}
		return err ? 1 : 0;
	}
	if (time_iters) {
		if (!have_seed)
			usage();
		return do_time(img, size, seed, FGK_AF_RUNTIME | (copy ? FGK_AF_COPY : 0) |
			       (verify_rt ? FGK_AF_VERIFY : 0), time_iters);
	}
	if ((!have_seed && !permfile) || !out)
		usage();

	if (open_ctx(&c, img, size, (noverify ? 0 : FGK_AF_VERIFY) |
		     (runtime ? FGK_AF_RUNTIME : 0) | (copy ? FGK_AF_COPY : 0), &scratch))
		return 1;
	{
		fgk_u32 *perm = permfile ? read_perm_file(permfile, c.nchunks) : NULL;

		err = do_apply(&c, have_seed ? seed : NULL, perm);
		if (err) {
			if (!nreports)
				print_diag(&c, &c.diag);
			return 1;
		}
	}
	if (write_out(out, img, size, mode))
		return 1;
	return 0;
}

#ifdef FGK_HOST_SINGLE_TU
#include <fgkaslr/libfgk.c>
#endif
