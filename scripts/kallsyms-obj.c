// SPDX-License-Identifier: GPL-2.0-only
/*
 * kallsyms tables built from vmlinux.o and the objects that the final link
 * adds to it, instead of from preliminary links of vmlinux.
 *
 * kallsyms --object [--all-symbols] [--pc-relative] [--tokens=FILE] foo.o
 *
 *	Gives each section of the relocatable object foo.o that has symbols
 *	for kallsyms two more sections, both SHF_LINK_ORDER and linked to it:
 *
 *	.kallsyms_offsets<section>: a 32-bit reference to each symbol in
 *	address order, relocated against the symbol itself: place-relative
 *	with --pc-relative, absolute otherwise. The linker resolves it to
 *	wherever the symbol ends up, even if the symbol moves within its
 *	section, as it does with linker relaxation.
 *
 *	.kallsyms_names<section>: the type and name of each symbol, in the
 *	same order and in the format of kallsyms_names[]: uncompressed, or
 *	compressed with the token table in FILE that --compress wrote.
 *
 *	The linker emits these in the order of the sections they describe, so
 *	that they make up kallsyms_offsets[] and kallsyms_names[], and drops
 *	them together with their sections, e.g. with --gc-sections.
 *
 * kallsyms --object --compress=FILE --lds=LDS [--all-symbols] [--pc-relative]
 *	vmlinux.o
 *
 *	Describes the symbols of vmlinux.o, after objtool if that runs on it,
 *	with all names compressed with the token table that suits them,
 *	which goes in vmlinux.o for kallsyms_token_table[] and
 *	kallsyms_token_index[], and in FILE for the objects that the final
 *	link adds to vmlinux.o. Also describes what link order cannot place,
 *	in .kallsyms_lds_offsets and .kallsyms_lds_names: the symbols that the
 *	linker script LDS assigns addresses to, the __start_ and __stop_
 *	symbols that the linker defines, and those of SHF_MERGE sections.
 *
 * kallsyms --post-link [--all-symbols] [--pc-relative] vmlinux
 *
 *	Types the latter as nm does in vmlinux, drops those that kallsyms
 *	leaves out, sorts them in, and fills in what depends on the order of
 *	all symbols, in the space that the linker script reserves after
 *	kallsyms_num_syms: kallsyms_markers[] and kallsyms_seqs_of_names[].
 */

#include <ctype.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <hash.h>
#include <xalloc.h>

#include "elf-parse.h"
#include "kallsyms.h"

#define OFFSETS_PREFIX		".kallsyms_offsets"
#define NAMES_PREFIX		".kallsyms_names"
/*
 * For the exit sections, which some architectures discard at link time:
 * names that the linker script can discard with them.
 */
#define EXIT_OFFSETS_PREFIX	".kallsyms_exit_offsets"
#define EXIT_NAMES_PREFIX	".kallsyms_exit_names"
#define TOKEN_INDEX_SECTION	".kallsyms_token_index"
#define TOKEN_TABLE_SECTION	".kallsyms_token_table"
/* For the symbols that the linker script or the linker define */
#define LDS_OFFSETS_SECTION	".kallsyms_lds_offsets"
#define LDS_NAMES_SECTION	".kallsyms_lds_names"

/* The relocation types of a 32-bit reference to a symbol, per machine. */
struct reloc_types {
	uint16_t machine;
	uint32_t abs32;		/* S + A */
	uint32_t rel32;		/* S + A - P */
	bool rela;
};

static const struct reloc_types reloc_types[] = {
	{ EM_386,	   1 /* R_386_32 */,	    2 /* R_386_PC32 */,       false },
	{ EM_X86_64,	  10 /* R_X86_64_32 */,	    2 /* R_X86_64_PC32 */,    true },
	{ EM_ARM,	   2 /* R_ARM_ABS32 */,	    3 /* R_ARM_REL32 */,      false },
	{ EM_AARCH64,	 258 /* R_AARCH64_ABS32 */, 261 /* R_AARCH64_PREL32 */, true },
	{ EM_PPC,	   1 /* R_PPC_ADDR32 */,   26 /* R_PPC_REL32 */,      true },
	{ EM_PPC64,	   1 /* R_PPC64_ADDR32 */, 26 /* R_PPC64_REL32 */,    true },
	{ EM_S390,	   4 /* R_390_32 */,	    5 /* R_390_PC32 */,       true },
	{ 243 /* EM_RISCV */,	  1 /* R_RISCV_32 */, 57 /* R_RISCV_32_PCREL */, true },
	{ 258 /* EM_LOONGARCH */, 1 /* R_LARCH_32 */, 99 /* R_LARCH_32_PCREL */, true },
};

static bool is64, big_endian;

static void put16(void *p, uint16_t val)
{
	unsigned char *b = p;

	b[big_endian ? 0 : 1] = val >> 8;
	b[big_endian ? 1 : 0] = val;
}

static void put32(void *p, uint32_t val)
{
	elf_parser.w(val, p);
}

static void put64(void *p, uint64_t val)
{
	elf_parser.w8(val, p);
}

static void put_word(void *p, uint64_t val)
{
	if (is64)
		put64(p, val);
	else
		put32(p, val);
}

static void set_byte_order(const void *base)
{
	const Elf_Ehdr *ehdr = base;

	is64 = ehdr->e32.e_ident[EI_CLASS] == ELFCLASS64;
	big_endian = ehdr->e32.e_ident[EI_DATA] == ELFDATA2MSB;
}

/* A section added to the object. */
struct new_section {
	char *name;
	uint32_t type, link, info, name_off;
	uint64_t flags, align, entsize, offset;
	unsigned char *data;
	size_t size;
};

static struct new_section *new_sections;
static unsigned int nr_new_sections, new_sections_size;

/* New contents of an existing section (the symbol table and its strings). */
struct override {
	unsigned int shndx;
	unsigned char *data;
	size_t size;
	uint64_t offset;
};

static struct override overrides[3];
static unsigned int nr_overrides;

static struct new_section *add_section(const char *prefix, const char *name)
{
	struct new_section *ns;

	if (nr_new_sections == new_sections_size) {
		new_sections_size = new_sections_size ? 2 * new_sections_size : 16;
		new_sections = xrealloc(new_sections,
					new_sections_size * sizeof(*ns));
	}
	ns = &new_sections[nr_new_sections++];
	memset(ns, 0, sizeof(*ns));
	ns->name = xmalloc(strlen(prefix) + strlen(name) + 1);
	strcpy(ns->name, prefix);
	strcat(ns->name, name);
	return ns;
}

/* The exit sections of EXIT_TEXT and EXIT_DATA in vmlinux.lds.h. */
static bool exit_section(const char *name)
{
	return !strcmp(name, ".exit.text") || !strcmp(name, ".text.exit") ||
	       !strcmp(name, ".exit.data") ||
	       string_starts_with(name, ".exit.data.");
}

/* Sections whose symbols never make it into vmlinux, by name. */
static bool section_dropped(const char *name)
{
	static const char *const names[] = {
		".exitcall.exit", ".export_symbol", ".no_trim_symbol",
		"__tracepoint_check", ".modinfo",
	};
	size_t i;

	if (string_starts_with(name, ".discard") ||
	    string_starts_with(name, ".gnu.version"))
		return true;
	for (i = 0; i < ARRAY_SIZE(names); i++)
		if (!strcmp(name, names[i]))
			return true;
	return false;
}

/* Whether the symbols of a section can be described by link order. */
/*
 * Whether the linker may merge the contents of a section: ld.bfd and ld.lld
 * only merge those of SHF_MERGE sections with a fixed entry size. A relocatable
 * link may give SHF_MERGE to an output section that is mostly not mergeable,
 * without one, as for .init.rodata on arm64.
 */
static bool section_merged(Elf_Shdr *shdr)
{
	return (shdr_flags(shdr) & SHF_MERGE) && shdr_entsize(shdr);
}

static bool section_describable(const struct elf_file *elf, unsigned int shndx)
{
	Elf_Shdr *shdr = elf_section(elf, shndx);
	uint64_t flags = shdr_flags(shdr);

	if (!(flags & SHF_ALLOC))
		return false;
	/*
	 * The linker splits and merges SHF_MERGE sections, and drops the
	 * sections of a group together, which would need the new sections to
	 * join the group.
	 */
	if (section_merged(shdr) || (flags & (SHF_GROUP | SHF_LINK_ORDER)))
		return false;

	switch (shdr_type(shdr)) {
	case SHT_PROGBITS:
	case SHT_NOBITS:
	case SHT_NOTE:
	case SHT_INIT_ARRAY:
	case SHT_FINI_ARRAY:
	case SHT_PREINIT_ARRAY:
		break;
	default:
		return false;
	}

	return !section_dropped(elf_section_name(elf, shdr));
}

static bool symbol_wanted(const struct elf_file *elf,
			  const struct sysmap_symbol *s, bool all_symbols)
{
	Elf_Shdr *shdr = elf_section(elf, s->shndx);

	if (s->type == 'u' || s->type == 'n')
		return false;
	if (strlen(s->name) >= KSYM_NAME_LEN) {
		fprintf(stderr, "kallsyms: symbol %s too long, skipped\n",
			s->name);
		return false;
	}
	/*
	 * Without --all-symbols, keep the symbols that end up between _stext
	 * and _etext, or _sinittext and _einittext: those of executable
	 * sections other than the exit sections.
	 */
	if (!all_symbols && (!(shdr_flags(shdr) & SHF_EXECINSTR) ||
			     exit_section(elf_section_name(elf, shdr))))
		return false;

	return section_describable(elf, s->shndx);
}

/* Like the "linker script provide" guess of the link-time kallsyms. */
static bool maybe_provide_symbol(const char *name)
{
	size_t len = strlen(name);

	if (len < 8 || name[0] != '_' || name[1] != '_')
		return false;
	return !memcmp(name + 2, "start_", 6) || !memcmp(name + 2, "stop_", 5) ||
	       !memcmp(name + 2, "end_", 4) ||
	       !memcmp(name + len - 6, "_start", 6) ||
	       !memcmp(name + len - 4, "_end", 4);
}

/* A symbol that the object describes, or is to describe. */
struct entry {
	size_t sym;		/* symbol table index */
	unsigned int shndx;	/* the section it is in */
	uint64_t value;
	const char *name;
	char type;
	unsigned int seq;
	unsigned char *rec;	/* type and name, possibly compressed */
	unsigned int rec_len;
};

/* The order of the link-time kallsyms: by address, then as it breaks ties. */
static int compare_entries(const void *a, const void *b)
{
	const struct entry *ea = a, *eb = b;
	int wa, wb;

	if (ea->shndx != eb->shndx)
		return ea->shndx < eb->shndx ? -1 : 1;
	if (ea->value != eb->value)
		return ea->value < eb->value ? -1 : 1;

	wa = ea->type == 'w' || ea->type == 'W';
	wb = eb->type == 'w' || eb->type == 'W';
	if (wa != wb)
		return wa - wb;

	wa = maybe_provide_symbol(ea->name);
	wb = maybe_provide_symbol(eb->name);
	if (wa != wb)
		return wa - wb;

	wa = strspn(ea->name, "_");
	wb = strspn(eb->name, "_");
	if (wa != wb)
		return wa - wb;

	return ea->seq < eb->seq ? -1 : ea->seq > eb->seq;
}

/* The entries of one section, by the name of the section. */
struct group {
	const char *name;
	size_t first, count;
};

static int compare_groups(const void *a, const void *b)
{
	const struct group *ga = a, *gb = b;
	int ret = strcmp(ga->name, gb->name);

	if (ret)
		return ret;
	return ga->first < gb->first ? -1 : ga->first > gb->first;
}

/* Append a ULEB128 length of up to two bytes. */
static size_t put_length(unsigned char *p, size_t len)
{
	if (len <= 0x7f) {
		p[0] = len;
		return 1;
	}
	p[0] = (len & 0x7f) | 0x80;
	p[1] = len >> 7;
	return 2;
}

static size_t record_length(const unsigned char *p, size_t *hdr)
{
	size_t len = p[0];

	*hdr = 1;
	if (len & 0x80) {
		len = (len & 0x7f) | (p[1] << 7);
		*hdr = 2;
	}
	return len;
}

static size_t reloc_size(bool rela)
{
	if (is64)
		return rela ? sizeof(Elf64_Rela) : sizeof(Elf64_Rel);
	return rela ? sizeof(Elf32_Rela) : sizeof(Elf32_Rel);
}

static void put_reloc(unsigned char *p, bool rela, uint64_t offset,
		      uint64_t sym, uint32_t type)
{
	if (is64) {
		put64(p, offset);
		put64(p + 8, sym << 32 | type);
		if (rela)
			put64(p + 16, 0);
	} else {
		put32(p, offset);
		put32(p + 4, sym << 8 | type);
		if (rela)
			put32(p + 8, 0);
	}
}

/* Describe the symbols @e[0..n) of section @shndx in new sections. */
static void describe_section(const struct elf_file *elf, unsigned int shndx,
			     unsigned int symtab_shndx,
			     const struct reloc_types *rt, bool pc_relative,
			     const struct entry *e, size_t n)
{
	const char *secname = elf_section_name(elf, elf_section(elf, shndx));
	struct new_section *offsets, *relocs, *names;
	unsigned int offsets_idx = elf->shnum + nr_new_sections;
	size_t i, rsz = reloc_size(rt->rela), names_size = 0;
	bool exit = exit_section(secname);

	offsets = add_section(exit ? EXIT_OFFSETS_PREFIX : OFFSETS_PREFIX,
			      secname);
	offsets->type = SHT_PROGBITS;
	offsets->flags = SHF_ALLOC | SHF_LINK_ORDER;
	offsets->link = shndx;
	offsets->align = 4;
	offsets->entsize = 4;
	offsets->size = 4 * n;
	offsets->data = xcalloc(1, offsets->size);

	relocs = add_section(rt->rela ? ".rela" : ".rel", offsets->name);
	relocs->type = rt->rela ? SHT_RELA : SHT_REL;
	relocs->flags = SHF_INFO_LINK;
	relocs->link = symtab_shndx;
	relocs->info = offsets_idx;
	relocs->align = is64 ? 8 : 4;
	relocs->entsize = rsz;
	relocs->size = rsz * n;
	relocs->data = xmalloc(relocs->size);
	for (i = 0; i < n; i++)
		put_reloc(relocs->data + i * rsz, rt->rela, 4 * i, e[i].sym,
			  pc_relative ? rt->rel32 : rt->abs32);

	for (i = 0; i < n; i++)
		names_size += e[i].rec_len + 2;

	names = add_section(exit ? EXIT_NAMES_PREFIX : NAMES_PREFIX, secname);
	names->type = SHT_PROGBITS;
	names->flags = SHF_ALLOC | SHF_LINK_ORDER;
	names->link = shndx;
	names->align = 1;
	/* Records of different sizes: no entsize */
	names->data = xmalloc(names_size);
	for (i = 0; i < n; i++) {
		names->size += put_length(names->data + names->size,
					  e[i].rec_len);
		memcpy(names->data + names->size, e[i].rec, e[i].rec_len);
		names->size += e[i].rec_len;
	}
}

static void put_shdr(unsigned char *p, const struct new_section *ns)
{
	if (is64) {
		put32(p + 0, ns->name_off);
		put32(p + 4, ns->type);
		put64(p + 8, ns->flags);
		put64(p + 16, 0);
		put64(p + 24, ns->offset);
		put64(p + 32, ns->size);
		put32(p + 40, ns->link);
		put32(p + 44, ns->info);
		put64(p + 48, ns->align);
		put64(p + 56, ns->entsize);
	} else {
		put32(p + 0, ns->name_off);
		put32(p + 4, ns->type);
		put32(p + 8, ns->flags);
		put32(p + 12, 0);
		put32(p + 16, ns->offset);
		put32(p + 20, ns->size);
		put32(p + 24, ns->link);
		put32(p + 28, ns->info);
		put32(p + 32, ns->align);
		put32(p + 36, ns->entsize);
	}
}

static void write_at(int fd, const void *buf, size_t len, uint64_t *pos,
		     const char *path)
{
	if (pwrite(fd, buf, len, *pos) != (ssize_t)len) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	*pos += len;
}

static void pad_to(int fd, uint64_t *pos, uint64_t align, const char *path)
{
	static const unsigned char zeros[16];
	uint64_t pad = (align - *pos % align) % align;

	write_at(fd, zeros, pad, pos, path);
}

/*
 * Add the new sections to the object in place: after its contents (without
 * the section headers if they come last), the new sections, a new section
 * name table, and the section headers, old and new. Old sections in
 * overrides[] get new contents. Large objects (vmlinux.o) are not copied.
 */
static void write_object(const char *path, const struct elf_file *elf)
{
	Elf_Ehdr *ehdr = elf->base;
	unsigned int shstrndx = ehdr_shstrndx(ehdr), nr, i;
	uint64_t shoff = ehdr_shoff(ehdr), pos, shstr_size, shstr_off;
	size_t shdrs_size = (size_t)elf->shnum * elf->shentsize;
	size_t ehdr_size = is64 ? sizeof(Elf64_Ehdr) : sizeof(Elf32_Ehdr);
	unsigned char *ehdr_copy, *shdrs;
	char *shstr;
	bool extended;
	int fd;

	if (shstrndx == SHN_XINDEX)
		shstrndx = shdr_link(elf_section(elf, 0));
	shstr_size = shdr_size(elf_section(elf, shstrndx));

	/*
	 * A count that does not fit in the ELF header goes in section 0. The
	 * new sections have no symbols, so their indices fit where they go.
	 */
	nr = elf->shnum + nr_new_sections;
	extended = nr >= SHN_LORESERVE;

	/* Everything needed from the mapping, before the file changes. */
	ehdr_copy = xmalloc(ehdr_size);
	memcpy(ehdr_copy, elf->base, ehdr_size);
	shdrs = xmalloc((size_t)nr * elf->shentsize);
	memcpy(shdrs, elf->shdrs, shdrs_size);
	shstr = xmalloc(shstr_size);
	memcpy(shstr, elf->shstrtab, shstr_size);

	fd = open(path, O_RDWR);
	if (fd < 0) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	pos = shoff + shdrs_size == elf->size ? shoff : elf->size;
	if (ftruncate(fd, pos)) {
		perror(path);
		exit(EXIT_FAILURE);
	}

	for (i = 0; i < nr_new_sections; i++) {
		struct new_section *ns = &new_sections[i];

		pad_to(fd, &pos, ns->align, path);
		ns->offset = pos;
		write_at(fd, ns->data, ns->size, &pos, path);
	}
	for (i = 0; i < nr_overrides; i++) {
		pad_to(fd, &pos, 8, path);
		overrides[i].offset = pos;
		write_at(fd, overrides[i].data, overrides[i].size, &pos, path);
	}

	/* The old section names, followed by the new ones. */
	shstr_off = pos;
	write_at(fd, shstr, shstr_size, &pos, path);
	for (i = 0; i < nr_new_sections; i++) {
		struct new_section *ns = &new_sections[i];

		ns->name_off = pos - shstr_off;
		write_at(fd, ns->name, strlen(ns->name) + 1, &pos, path);
	}
	shstr_size = pos - shstr_off;

	for (i = 0; i < nr_overrides; i++) {
		unsigned char *shdr = shdrs + (size_t)overrides[i].shndx *
					      elf->shentsize;

		put_word(shdr + (is64 ? 24 : 16), overrides[i].offset);
		put_word(shdr + (is64 ? 32 : 20), overrides[i].size);
	}
	put_word(shdrs + (size_t)shstrndx * elf->shentsize + (is64 ? 24 : 16),
		 shstr_off);
	put_word(shdrs + (size_t)shstrndx * elf->shentsize + (is64 ? 32 : 20),
		 shstr_size);
	for (i = 0; i < nr_new_sections; i++)
		put_shdr(shdrs + (size_t)(elf->shnum + i) * elf->shentsize,
			 &new_sections[i]);
	if (extended)
		put_word(shdrs + (is64 ? 32 : 20), nr);

	pad_to(fd, &pos, 8, path);
	put_word(ehdr_copy + (is64 ? 0x28 : 0x20), pos);
	put16(ehdr_copy + (is64 ? 0x3c : 0x30), extended ? 0 : nr);
	write_at(fd, shdrs, (size_t)nr * elf->shentsize, &pos, path);
	pos = 0;
	write_at(fd, ehdr_copy, ehdr_size, &pos, path);

	if (close(fd)) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	free(shstr);
	free(shdrs);
	free(ehdr_copy);
}

/* The token table: 256 NUL-terminated strings, one per byte value. */
struct tokens {
	char *table;
	size_t size;
	const char *str[256];
	size_t len[256];
};

static void index_tokens(struct tokens *t)
{
	size_t off = 0;
	int i;

	for (i = 0; i < 256; i++) {
		if (off >= t->size) {
			fprintf(stderr, "kallsyms: truncated token table\n");
			exit(EXIT_FAILURE);
		}
		t->str[i] = t->table + off;
		t->len[i] = strlen(t->str[i]);
		off += t->len[i] + 1;
	}
}

static void read_tokens_file(const char *path, struct tokens *t)
{
	FILE *f = fopen(path, "rb");
	long size = -1;

	if (f && !fseek(f, 0, SEEK_END))
		size = ftell(f);
	if (size < 0 || fseek(f, 0, SEEK_SET)) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	t->size = size;
	t->table = xmalloc(t->size + 1);
	if (fread(t->table, 1, t->size, f) != t->size) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	t->table[t->size] = '\0';
	fclose(f);
}

static void read_tokens(const char *path, struct tokens *t)
{
	read_tokens_file(path, t);
	index_tokens(t);
}

/* Write the token table for the objects that the final link adds. */
static void write_tokens(const char *path, const struct tokens *t)
{
	struct tokens old;
	FILE *f;

	/* Leave the file alone if it is the same, not to rebuild them. */
	f = fopen(path, "rb");
	if (f) {
		fclose(f);
		read_tokens(path, &old);
		if (old.size == t->size && !memcmp(old.table, t->table, t->size))
			return;
	}

	f = fopen(path, "wb");
	if (!f || fwrite(t->table, 1, t->size, f) != t->size || fclose(f)) {
		perror(path);
		exit(EXIT_FAILURE);
	}
}

/*
 * Encode a type and name with an existing token table, in as few tokens as
 * it allows.
 */
static unsigned int encode(const unsigned char *raw, unsigned int len,
			   unsigned char *out, const struct tokens *t)
{
	unsigned int cost[KSYM_NAME_LEN + 2], next[KSYM_NAME_LEN + 2];
	unsigned char code[KSYM_NAME_LEN + 2];
	unsigned int i, n = 0;
	int c;

	cost[len] = 0;
	for (i = len; i-- > 0;) {
		cost[i] = UINT32_MAX;
		for (c = 0; c < 256; c++) {
			size_t l = t->len[c];

			if (!l || l > len - i || memcmp(raw + i, t->str[c], l) ||
			    cost[i + l] == UINT32_MAX ||
			    cost[i + l] + 1 >= cost[i])
				continue;
			cost[i] = cost[i + l] + 1;
			next[i] = i + l;
			code[i] = c;
		}
	}
	if (cost[0] == UINT32_MAX) {
		fprintf(stderr, "kallsyms: no tokens for %.*s\n",
			(int)len - 1, raw + 1);
		exit(EXIT_FAILURE);
	}
	for (i = 0; i < len; i = next[i])
		out[n++] = code[i];
	return n;
}

static bool weak_type(char type)
{
	return type == 'w' || type == 'W' || type == 'v' || type == 'V';
}

/* A symbol that the linker script, or the linker, defines. */
struct lds_sym {
	char *name;
	size_t sym;		/* symbol table index, existing or new */
	bool provide;		/* only defined if referenced */
	bool resolved;		/* sym is known already */
};

static bool ident_start(int c)
{
	return isalpha(c) || c == '_';
}

static bool ident_char(int c)
{
	return isalnum(c) || c == '_' || c == '.' || c == '$';
}

static bool lds_sym_listed(const struct lds_sym *ls, size_t n,
			   const char *name, size_t len)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (!strncmp(ls[i].name, name, len) && !ls[i].name[len])
			return true;
	return false;
}

/*
 * The bounds of the FG-KASLR randomized region: __fgkaslr_start has the address
 * of the first chunk in the canonical layout, but doesn't move with it.
 */
static bool fgkaslr_bound(const char *name, size_t len)
{
	return (len == 15 && !strncmp(name, "__fgkaslr_start", len)) ||
	       (len == 13 && !strncmp(name, "__fgkaslr_end", len));
}

static void add_lds_sym(struct lds_sym **ls, size_t *n, const char *name,
			size_t len, bool provide)
{
	if (lds_sym_listed(*ls, *n, name, len) || fgkaslr_bound(name, len))
		return;
	*ls = xrealloc(*ls, (*n + 1) * sizeof(**ls));
	(*ls)[*n].name = xmalloc(len + 1);
	memcpy((*ls)[*n].name, name, len);
	(*ls)[*n].name[len] = '\0';
	(*ls)[*n].provide = provide;
	(*ls)[*n].resolved = false;
	(*n)++;
}

/* Whether the assignment at @t + @i is in PROVIDE() or PROVIDE_HIDDEN(). */
static bool in_provide(const char *t, size_t i)
{
	while (i && isspace(t[i - 1]))
		i--;
	if (!i || t[--i] != '(')
		return false;
	while (i && isspace(t[i - 1]))
		i--;
	return (i >= 7 && !strncmp(t + i - 7, "PROVIDE", 7)) ||
	       (i >= 14 && !strncmp(t + i - 14, "PROVIDE_HIDDEN", 14));
}

/*
 * The symbols that the preprocessed linker script assigns an address to:
 * "sym = .;" or "sym = other;", also in PROVIDE() and the like, but not
 * sizes or other absolute values, which kallsyms leaves out, and which a
 * place-relative reference may not reach.
 */
static void parse_lds(const char *path, struct lds_sym **ls, size_t *n)
{
	struct tokens file;
	const char *t;
	size_t i, j, k, r;

	read_tokens_file(path, &file);
	t = file.table;
	for (i = 0; i < file.size;) {
		if (t[i] == '/' && t[i + 1] == '*') {
			const char *end = strstr(t + i + 2, "*/");

			i = end ? (size_t)(end - t) + 2 : file.size;
			continue;
		}
		if (t[i] == '"') {
			const char *end = strchr(t + i + 1, '"');

			i = end ? (size_t)(end - t) + 1 : file.size;
			continue;
		}
		if (!ident_start(t[i]) || (i && ident_char(t[i - 1]))) {
			i++;
			continue;
		}
		for (j = i; ident_char(t[j]); j++)
			;
		for (k = j; isspace(t[k]); k++)
			;
		r = 0;
		if (t[k] == '=' && t[k + 1] != '=') {
			for (k++; isspace(t[k]); k++)
				;
			if (t[k] == '.' && !ident_char(t[k + 1]))
				r = k + 1;
			else if (ident_start(t[k]))
				for (r = k; ident_char(t[r]); r++)
					;
			for (; r && isspace(t[r]); r++)
				;
			if (r && (t[r] == ';' || t[r] == ')'))
				add_lds_sym(ls, n, t + i, j - i,
					    in_provide(t, i));
		}
		i = j;
	}
	free(file.table);
}

static bool c_identifier(const char *s)
{
	if (!ident_start(*s))
		return false;
	for (; *s; s++)
		if (!isalnum(*s) && *s != '_')
			return false;
	return true;
}

/*
 * The symbols to describe that link order cannot place: those that the
 * final link defines rather than the objects (that the linker script assigns
 * addresses to, and the __start_ and __stop_ symbols of sections with C
 * identifier names), and those of SHF_MERGE sections, whose contents the
 * linker may merge. Gives the former the index of the undefined symbol of
 * vmlinux.o that refers to them, or a new one, past the existing symbols,
 * counted in @nr_new.
 */
static struct lds_sym *linker_symbols(const struct elf_file *elf,
				      const struct sysmap *map,
				      bool all_symbols, const char *lds,
				      size_t *count, size_t *nr_new)
{
	struct lds_sym *ls = NULL;
	size_t i, j, n = 0, size, *slots, *found;
	bool *defined;

	for (i = 0; i < map->nr_syms; i++) {
		const struct sysmap_symbol *s = &map->syms[i];
		Elf_Shdr *shdr = elf_section(elf, s->shndx);
		const char *secname = elf_section_name(elf, shdr);
		uint64_t flags = shdr_flags(shdr);

		if (!(flags & SHF_ALLOC) ||
		    !section_merged(shdr) || (flags & SHF_GROUP) ||
		    section_dropped(secname) || s->type == 'u' ||
		    s->type == 'n' || strlen(s->name) >= KSYM_NAME_LEN)
			continue;
		if (!all_symbols && (!(flags & SHF_EXECINSTR) ||
				     exit_section(secname)))
			continue;
		ls = xrealloc(ls, (n + 1) * sizeof(*ls));
		ls[n].name = xstrdup(s->name);
		ls[n].sym = s->index;
		ls[n].provide = false;
		ls[n].resolved = true;
		n++;
	}

	parse_lds(lds, &ls, &n);

	for (i = 1; i < elf->nr_syms; i++) {
		Elf_Sym *sym = elf_symbol(elf, i);
		const char *name = elf->strtab + sym_name(sym), *sec = NULL;

		if (sym_shndx(sym) != SHN_UNDEF)
			continue;
		if (string_starts_with(name, "__start_"))
			sec = name + strlen("__start_");
		else if (string_starts_with(name, "__stop_"))
			sec = name + strlen("__stop_");
		if (!sec || !c_identifier(sec))
			continue;
		for (j = 1; j < elf->shnum; j++)
			if (!strcmp(elf_section_name(elf, elf_section(elf, j)),
				    sec))
				break;
		if (j < elf->shnum)
			add_lds_sym(&ls, &n, name, strlen(name), true);
	}

	/*
	 * Look the names up in one pass over the symbol table, in a hash table
	 * of the indices (plus one) of those that are not resolved yet.
	 */
	for (size = 16; size < 2 * n; size *= 2)
		;
	slots = xcalloc(size, sizeof(*slots));
	defined = xcalloc(n + 1, sizeof(*defined));
	found = xcalloc(n + 1, sizeof(*found));
	for (i = 0; i < n; i++) {
		if (ls[i].resolved)
			continue;
		for (j = hash_str(ls[i].name) & (size - 1); slots[j];
		     j = (j + 1) & (size - 1))
			;
		slots[j] = i + 1;
	}
	for (i = 1; i < elf->nr_syms; i++) {
		Elf_Sym *sym = elf_symbol(elf, i);
		const char *name = elf->strtab + sym_name(sym);

		for (j = hash_str(name) & (size - 1); slots[j];
		     j = (j + 1) & (size - 1)) {
			size_t k = slots[j] - 1;

			if (strcmp(ls[k].name, name))
				continue;
			if (sym_shndx(sym) != SHN_UNDEF)
				defined[k] = true;
			else if (sym_bind(sym) != STB_LOCAL)
				found[k] = i;
			break;
		}
	}

	*nr_new = 0;
	for (i = 0, j = 0; i < n; i++) {
		if (ls[i].resolved) {
			ls[j++] = ls[i];
			continue;
		}
		if (sysmap_omits(ls[i].name, 'T')) {
			free(ls[i].name);
			continue;
		}
		/*
		 * Defined by an object after all, or by PROVIDE() only if
		 * something refers to it, which nothing does.
		 */
		if (defined[i] || (ls[i].provide && !found[i])) {
			free(ls[i].name);
			continue;
		}
		ls[j].name = ls[i].name;
		ls[j].sym = found[i] ? found[i] : elf->nr_syms + (*nr_new)++;
		j++;
	}

	free(found);
	free(defined);
	free(slots);
	*count = j;
	return ls;
}

static void put_sym(unsigned char *p, uint32_t name)
{
	memset(p, 0, is64 ? sizeof(Elf64_Sym) : sizeof(Elf32_Sym));
	put32(p, name);
	p[is64 ? 4 : 12] = ELF64_ST_INFO(STB_GLOBAL, STT_NOTYPE);
}

/*
 * Describe the symbols of the linker script in sections of their own, which
 * the linker script places after the others in the tables, with undefined
 * symbols for those that vmlinux.o does not refer to yet. The post-link pass
 * types them, sorts them in, and drops those that kallsyms leaves out. The
 * names leave room for names to take another byte to encode when the
 * post-link pass gives them the type that they have in vmlinux.
 */
static void describe_lds(const struct elf_file *elf, unsigned int symtab_shndx,
			 const struct reloc_types *rt, bool pc_relative,
			 const struct lds_sym *ls, size_t n, size_t nr_new,
			 unsigned char **recs, const unsigned int *lens)
{
	struct new_section *offsets, *relocs, *names;
	unsigned int offsets_idx = elf->shnum + nr_new_sections;
	unsigned int strtab_shndx = shdr_link(elf->symtab);
	Elf_Shdr *strtab = elf_section(elf, strtab_shndx);
	size_t i, rsz = reloc_size(rt->rela), names_size = 0, entsize;
	size_t symtab_size = shdr_size(elf->symtab);
	size_t strtab_size = shdr_size(strtab), str_pos;
	struct override *o;

	offsets = add_section(LDS_OFFSETS_SECTION, "");
	offsets->type = SHT_PROGBITS;
	offsets->flags = SHF_ALLOC;
	offsets->align = 4;
	offsets->entsize = 4;
	offsets->size = 4 * n;
	offsets->data = xcalloc(1, offsets->size + 1);

	relocs = add_section(rt->rela ? ".rela" : ".rel", offsets->name);
	relocs->type = rt->rela ? SHT_RELA : SHT_REL;
	relocs->flags = SHF_INFO_LINK;
	relocs->link = symtab_shndx;
	relocs->info = offsets_idx;
	relocs->align = is64 ? 8 : 4;
	relocs->entsize = rsz;
	relocs->size = rsz * n;
	relocs->data = xmalloc(relocs->size + 1);
	for (i = 0; i < n; i++)
		put_reloc(relocs->data + i * rsz, rt->rela, 4 * i, ls[i].sym,
			  pc_relative ? rt->rel32 : rt->abs32);

#define NAMES_SLACK	4096
	for (i = 0; i < n; i++)
		names_size += lens[i] + 2 + 1;
	names_size += NAMES_SLACK;
	names = add_section(LDS_NAMES_SECTION, "");
	names->type = SHT_PROGBITS;
	names->flags = SHF_ALLOC;
	names->align = 1;
	names->data = xcalloc(1, names_size + 1);
	for (i = 0; i < n; i++) {
		names->size += put_length(names->data + names->size, lens[i]);
		memcpy(names->data + names->size, recs[i], lens[i]);
		names->size += lens[i];
	}
	names->size += n + NAMES_SLACK;

	if (!nr_new)
		return;
	if (strtab_shndx == ehdr_shstrndx((Elf_Ehdr *)elf->base)) {
		fprintf(stderr, "kallsyms: shared string tables\n");
		exit(EXIT_FAILURE);
	}

	/* The new undefined symbols, and their names. */
	entsize = shdr_entsize(elf->symtab);
	o = &overrides[nr_overrides++];
	o->shndx = symtab_shndx;
	o->size = symtab_size + nr_new * entsize;
	o->data = xmalloc(o->size);
	memcpy(o->data, (const char *)elf->base + shdr_offset(elf->symtab),
	       symtab_size);

	str_pos = strtab_size;
	for (i = 0; i < n; i++)
		if (ls[i].sym >= elf->nr_syms)
			str_pos += strlen(ls[i].name) + 1;
	overrides[nr_overrides].shndx = strtab_shndx;
	overrides[nr_overrides].size = str_pos;
	overrides[nr_overrides].data = xmalloc(str_pos);
	memcpy(overrides[nr_overrides].data,
	       (const char *)elf->base + shdr_offset(strtab), strtab_size);
	str_pos = strtab_size;
	for (i = 0; i < n; i++) {
		if (ls[i].sym < elf->nr_syms)
			continue;
		put_sym(o->data + ls[i].sym * entsize, str_pos);
		strcpy((char *)overrides[nr_overrides].data + str_pos,
		       ls[i].name);
		str_pos += strlen(ls[i].name) + 1;
	}
	nr_overrides++;

	/* Section indices that do not fit in the symbols, if any */
	for (i = 1; i < elf->shnum; i++) {
		Elf_Shdr *shdr = elf_section(elf, i);

		if (shdr_type(shdr) != SHT_SYMTAB_SHNDX ||
		    shdr_link(shdr) != symtab_shndx)
			continue;
		o = &overrides[nr_overrides++];
		o->shndx = i;
		o->size = shdr_size(shdr) + 4 * nr_new;
		o->data = xcalloc(1, o->size);
		memcpy(o->data, (const char *)elf->base + shdr_offset(shdr),
		       shdr_size(shdr));
	}
}

/*
 * The names of the symbols that .vmlinux.export.o defines for every exported
 * symbol (see include/linux/export-internal.h), with the type that kallsyms
 * gives them with --all-symbols. That object is linked after vmlinux.o, and
 * its names are compressed with the token table of vmlinux.o, but it adds two
 * for every symbol that vmlinux.o exports: count them in when choosing the
 * token table. Returns their number, and their records at @recs if not NULL.
 */
static size_t export_records(const struct elf_file *elf, unsigned char **recs,
			     unsigned int *lens)
{
	static const char *const prefixes[] = { "__ksymtab_", "__flags_" };
	static const char marker[] = "__export_symbol_";
	size_t i, j, n = 0;

	for (i = 1; i < elf->nr_syms; i++) {
		Elf_Sym *sym = elf_symbol(elf, i);
		const char *name = elf->strtab + sym_name(sym);
		unsigned int shndx = elf_symbol_section(elf, i);

		if (!string_starts_with(name, marker) || shndx == SHN_UNDEF ||
		    shndx >= elf->shnum ||
		    strcmp(elf_section_name(elf, elf_section(elf, shndx)),
			   ".export_symbol"))
			continue;
		name += strlen(marker);
		for (j = 0; j < ARRAY_SIZE(prefixes); j++, n++) {
			size_t len = strlen(prefixes[j]) + strlen(name);

			if (!recs)
				continue;
			lens[n] = len + 1;
			recs[n] = xmalloc(len + 1);
			recs[n][0] = 'r';
			memcpy(recs[n] + 1, prefixes[j], strlen(prefixes[j]));
			memcpy(recs[n] + 1 + strlen(prefixes[j]), name,
			       strlen(name));
		}
	}
	return n;
}

int kallsyms_object(const char *path, bool all_symbols, bool pc_relative,
		    const char *tokens_in, const char *tokens_out,
		    const char *lds)
{
	const struct reloc_types *rt = NULL;
	struct sysmap *map = sysmap_read_rel(path);
	const struct elf_file *elf = &map->elf;
	unsigned int symtab_shndx = 0;
	struct lds_sym *ls = NULL;
	struct tokens tokens;
	struct entry *e;
	size_t i, j, n = 0, nl = 0, nr_new = 0, nr_groups;
	struct group *groups;
	int machine;

	set_byte_order(elf->base);
	machine = elf_map_machine(elf->base);
	for (i = 0; i < ARRAY_SIZE(reloc_types); i++)
		if (reloc_types[i].machine == machine)
			rt = &reloc_types[i];
	if (!rt) {
		fprintf(stderr, "kallsyms: %s: unsupported machine %d\n", path,
			machine);
		exit(EXIT_FAILURE);
	}

	for (i = 0; i < elf->shnum; i++) {
		Elf_Shdr *shdr = elf_section(elf, i);

		/* Compressed already: this is done once per vmlinux.o. */
		if (!strcmp(elf_section_name(elf, shdr), TOKEN_TABLE_SECTION))
			goto out;
		if (shdr == elf->symtab)
			symtab_shndx = i;
	}

	e = xmalloc((map->nr_syms + 1) * sizeof(*e));
	for (i = 0; i < map->nr_syms; i++) {
		const struct sysmap_symbol *s = &map->syms[i];
		size_t len = strlen(s->name) + 1;

		if (!symbol_wanted(elf, s, all_symbols))
			continue;
		e[n].sym = s->index;
		e[n].rec = xmalloc(len);
		e[n].rec[0] = s->type;
		memcpy(e[n].rec + 1, s->name, len - 1);
		e[n].rec_len = len;
		n++;
	}

	for (i = 0, j = 0; i < n; i++) {
		Elf_Sym *sym = elf_symbol(elf, e[i].sym);

		e[i].shndx = elf_symbol_section(elf, e[i].sym);
		if (e[i].shndx == SHN_UNDEF || e[i].shndx >= elf->shnum) {
			fprintf(stderr, "kallsyms: %s: %s not described\n",
				path, elf->strtab + sym_name(sym));
			continue;
		}
		e[j] = e[i];
		e[j].value = sym_value(sym);
		e[j].name = elf->strtab + sym_name(sym);
		e[j].type = e[j].rec[0];
		e[j].seq = j;
		j++;
	}
	n = j;
	qsort(e, n, sizeof(*e), compare_entries);

	if (lds)
		ls = linker_symbols(elf, map, all_symbols, lds, &nl, &nr_new);

	if (tokens_out) {
		size_t nx = all_symbols ? export_records(elf, NULL, NULL) : 0;
		unsigned char **recs = xmalloc((n + nl + nx + 1) * sizeof(*recs));
		unsigned int *lens = xmalloc((n + nl + nx + 1) * sizeof(*lens));
		struct new_section *index, *table;
		uint16_t idx[256];

		/* The records are rewritten, so they have to be copies. */
		for (i = 0; i < n; i++) {
			recs[i] = xmalloc(e[i].rec_len);
			memcpy(recs[i], e[i].rec, e[i].rec_len);
			lens[i] = e[i].rec_len;
		}
		/* With a type until the post-link pass knows */
		for (i = 0; i < nl; i++) {
			lens[n + i] = strlen(ls[i].name) + 1;
			recs[n + i] = xmalloc(lens[n + i]);
			recs[n + i][0] = 'T';
			memcpy(recs[n + i] + 1, ls[i].name, lens[n + i] - 1);
		}
		if (nx)
			export_records(elf, recs + n + nl, lens + n + nl);
		tokens.table = xmalloc(65536);
		tokens.size = compress_names(recs, lens, n + nl + nx,
					     tokens.table, 65536, idx);
		for (i = 0; i < nx; i++)
			free(recs[n + nl + i]);
		if (!tokens.size) {
			fprintf(stderr, "kallsyms: token table too large\n");
			exit(EXIT_FAILURE);
		}
		for (i = 0; i < n; i++) {
			e[i].rec = recs[i];
			e[i].rec_len = lens[i];
		}
		index_tokens(&tokens);
		write_tokens(tokens_out, &tokens);

		index = add_section(TOKEN_INDEX_SECTION, "");
		index->type = SHT_PROGBITS;
		index->flags = SHF_ALLOC;
		index->align = 2;
		index->size = sizeof(idx);
		index->data = xmalloc(index->size);
		for (i = 0; i < 256; i++)
			put16(index->data + 2 * i, idx[i]);

		table = add_section(TOKEN_TABLE_SECTION, "");
		table->type = SHT_PROGBITS;
		table->flags = SHF_ALLOC;
		table->align = 1;
		table->size = tokens.size;
		table->data = (unsigned char *)tokens.table;

		if (lds)
			describe_lds(elf, symtab_shndx, rt, pc_relative, ls, nl,
				     nr_new, recs + n, lens + n);
		free(lens);
		free(recs);
	} else if (tokens_in) {
		read_tokens(tokens_in, &tokens);
		for (i = 0; i < n; i++) {
			unsigned char *out = xmalloc(e[i].rec_len);

			e[i].rec_len = encode(e[i].rec, e[i].rec_len, out,
					      &tokens);
			e[i].rec = out;
		}
	}

	/*
	 * Describe the sections in the order of their names, which is where
	 * SORT() in the linker script puts them, and so where the linker puts
	 * their descriptions. ld.bfd sorts the relocations it emits with
	 * --emit-relocs by insertion, which takes very long if those of the
	 * many ___ksymtab+<sym> sections of .vmlinux.export.o are out of
	 * order.
	 */
	groups = xmalloc((n + 1) * sizeof(*groups));
	for (i = 0, nr_groups = 0; i < n; i = j) {
		for (j = i + 1; j < n && e[j].shndx == e[i].shndx; j++)
			;
		groups[nr_groups].first = i;
		groups[nr_groups].count = j - i;
		groups[nr_groups].name =
			elf_section_name(elf, elf_section(elf, e[i].shndx));
		nr_groups++;
	}
	qsort(groups, nr_groups, sizeof(*groups), compare_groups);
	for (i = 0; i < nr_groups; i++)
		describe_section(elf, e[groups[i].first].shndx, symtab_shndx,
				 rt, pc_relative, e + groups[i].first,
				 groups[i].count);
	free(groups);

	if (nr_new_sections)
		write_object(path, elf);
	free(e);
out:
	sysmap_free(map);
	return 0;
}

/* A symbol of vmlinux as the kallsyms tables have it. */
struct table_sym {
	unsigned long long addr;
	const unsigned char *rec;	/* its compressed type and name */
	size_t rec_len;
	char *name;
	unsigned int idx;
	char type;
	char obj_type;		/* in the object, if weak */
	bool drop;
};

/*
 * The order of the link-time kallsyms: by address, then the weak symbols,
 * the "linker script provide" ones and those with more leading underscores
 * last, then by name.
 */
static int compare_addr(const void *a, const void *b)
{
	const struct table_sym *sa = a, *sb = b;
	int wa, wb;

	if (sa->addr != sb->addr)
		return sa->addr < sb->addr ? -1 : 1;

	wa = sa->type == 'w' || sa->type == 'W';
	wb = sb->type == 'w' || sb->type == 'W';
	if (wa != wb)
		return wa - wb;

	wa = maybe_provide_symbol(sa->name);
	wb = maybe_provide_symbol(sb->name);
	if (wa != wb)
		return wa - wb;

	wa = strspn(sa->name, "_");
	wb = strspn(sb->name, "_");
	if (wa != wb)
		return wa - wb;

	return strcmp(sa->name, sb->name);
}

/* By name, then by address, then in table order, for the name index. */
static int compare_name(const void *a, const void *b)
{
	const struct table_sym *sa = *(struct table_sym * const *)a;
	const struct table_sym *sb = *(struct table_sym * const *)b;
	int ret = strcmp(sa->name, sb->name);

	if (ret)
		return ret;
	if (sa->addr != sb->addr)
		return sa->addr < sb->addr ? -1 : 1;
	return sa->idx < sb->idx ? -1 : sa->idx > sb->idx;
}

/* Likewise, but with the weak definitions in the objects last. */
static int compare_name_weak(const void *a, const void *b)
{
	const struct table_sym *sa = *(struct table_sym * const *)a;
	const struct table_sym *sb = *(struct table_sym * const *)b;
	int ret = strcmp(sa->name, sb->name);

	if (ret)
		return ret;
	if (sa->addr != sb->addr)
		return sa->addr < sb->addr ? -1 : 1;
	if (weak_type(sa->obj_type) != weak_type(sb->obj_type))
		return weak_type(sa->obj_type) ? 1 : -1;
	return sa->idx < sb->idx ? -1 : sa->idx > sb->idx;
}

static Elf_Shdr *find_section(void *base, const char *name)
{
	Elf_Ehdr *ehdr = base;
	const char *shdrs = (const char *)base + ehdr_shoff(ehdr);
	unsigned int shentsize = ehdr_shentsize(ehdr);
	unsigned int shnum = ehdr_shnum(ehdr), shstrndx = ehdr_shstrndx(ehdr);
	const char *shstrtab;
	unsigned int i;

	if (shnum == SHN_UNDEF)
		shnum = shdr_size((Elf_Shdr *)shdrs);
	if (shstrndx == SHN_XINDEX)
		shstrndx = shdr_link((Elf_Shdr *)shdrs);
	shstrtab = (const char *)base +
		   shdr_offset((Elf_Shdr *)(shdrs + shstrndx * shentsize));

	for (i = 0; i < shnum; i++) {
		Elf_Shdr *shdr = (Elf_Shdr *)(shdrs + (size_t)i * shentsize);

		if (!strcmp(shstrtab + shdr_name(shdr), name))
			return shdr;
	}
	fprintf(stderr, "kallsyms: no %s section\n", name);
	exit(EXIT_FAILURE);
}

/*
 * Weak definitions that the objects of the final link override, whose
 * entries refer to the definition that won: entries of a weak symbol that
 * repeat both the name and the address of another. Others may do so, e.g.
 * constants that the linker merged.
 */
static size_t drop_duplicates(struct table_sym *syms, size_t n,
			      struct table_sym **by_name)
{
	size_t i, dropped = 0;
	struct table_sym *prev = NULL;

	for (i = 0; i < n; i++)
		by_name[i] = &syms[i];
	qsort(by_name, n, sizeof(*by_name), compare_name_weak);
	for (i = 0; i < n; i++) {
		if (by_name[i]->drop)
			continue;
		if (prev && by_name[i]->addr == prev->addr &&
		    weak_type(by_name[i]->obj_type) &&
		    !strcmp(by_name[i]->name, prev->name)) {
			by_name[i]->drop = true;
			dropped++;
			continue;
		}
		prev = by_name[i];
	}
	return dropped;
}

/* The value of symbol @name in the symbol table of @base. */
static uint64_t symbol_value(void *base, const char *name, const char *path)
{
	Elf_Ehdr *ehdr = base;
	const char *shdrs = (const char *)base + ehdr_shoff(ehdr);
	Elf_Shdr *symtab = find_section(base, ".symtab");
	Elf_Shdr *strtab = (Elf_Shdr *)(shdrs + (size_t)shdr_link(symtab) *
					ehdr_shentsize(ehdr));
	const char *strs = (const char *)base + shdr_offset(strtab);
	size_t i, entsize = shdr_entsize(symtab);

	for (i = 1; i < shdr_size(symtab) / entsize; i++) {
		Elf_Sym *sym = (Elf_Sym *)((char *)base + shdr_offset(symtab) +
					   i * entsize);

		if (!strcmp(strs + sym_name(sym), name))
			return sym_value(sym);
	}
	fprintf(stderr, "kallsyms: %s: no %s\n", path, name);
	exit(EXIT_FAILURE);
}

/* A table in an output section of its own. */
struct region {
	unsigned char *data;
	size_t size;
};

static void region_init(struct region *r, void *base, Elf_Shdr *shdr)
{
	r->data = (unsigned char *)base + shdr_offset(shdr);
	r->size = shdr_size(shdr);
}

static unsigned char *region_read(const struct region *r)
{
	unsigned char *buf = xmalloc(r->size + 1);

	memcpy(buf, r->data, r->size);
	return buf;
}

static void region_write(const struct region *r, const unsigned char *buf)
{
	memcpy(r->data, buf, r->size);
}

static int compare_sysmap_names(const void *a, const void *b)
{
	const struct sysmap_symbol *sa = a, *sb = b;

	return strcmp(sa->name, sb->name);
}

/* The type that nm gives the symbol in vmlinux, or 0 if it lists none. */
static char vmlinux_type(const struct table_sym *s, const struct sysmap *map)
{
	struct sysmap_symbol key = { .name = s->name }, *found;

	found = bsearch(&key, map->syms, map->nr_syms, sizeof(key),
			compare_sysmap_names);
	if (!found)
		return 0;
	/* Several symbols of the name, if local: find the one at the address */
	while (found > map->syms && !strcmp(found[-1].name, s->name))
		found--;
	for (; found < map->syms + map->nr_syms &&
	       !strcmp(found->name, s->name); found++)
		if (found->addr == s->addr)
			return found->type;
	return 0;
}

/*
 * Type the symbols of the linker script as nm does in vmlinux, and decide
 * whether kallsyms keeps them, as the link-time kallsyms would.
 */
static bool type_lds_sym(struct table_sym *s, const struct sysmap *map,
			 bool all_symbols, const unsigned long long ranges[4])
{
	char type = vmlinux_type(s, map);

	if (!type || type == 'u' || type == 'n' || toupper(type) == 'A')
		return false;
	s->type = type;

	if (all_symbols || string_starts_with(s->name, "__start_") ||
	    string_starts_with(s->name, "__stop_"))
		return true;
	/* Between _stext and _etext, or _sinittext and _einittext */
	if ((s->addr == ranges[1] && strcmp(s->name, "_etext")) ||
	    (s->addr == ranges[3] && strcmp(s->name, "_einittext")))
		return false;
	return (s->addr >= ranges[0] && s->addr <= ranges[1]) ||
	       (s->addr >= ranges[2] && s->addr <= ranges[3]);
}

static void text_ranges(const struct sysmap *map, unsigned long long r[4])
{
	static const char *const names[4] = {
		"_stext", "_etext", "_sinittext", "_einittext"
	};
	size_t i, j;

	for (i = 0; i < 4; i++) {
		r[i] = 0;
		for (j = 0; j < map->nr_syms; j++)
			if (!strcmp(map->syms[j].name, names[i]))
				r[i] = map->syms[j].addr;
	}
}

/*
 * The tables have room for every symbol that the objects and the linker script
 * describe, so the symbols that were dropped leave entries over at the end.
 * The kernel only looks at the first kallsyms_num_syms of them, but tools that
 * re-sort the tables with their names, such as FG-KASLR loaders, expect sorted
 * tables with one name record per entry. Make the entries left over entries
 * for the last symbol, at @last, with name records of zeros that use up the
 * rest of the names, @size - @pos bytes of @names.
 */
static void fill_tail(unsigned char *offsets, size_t total, size_t n,
		      uint64_t offsets_addr, bool pc_relative, uint64_t last,
		      unsigned char *names, size_t pos, size_t size,
		      const char *path)
{
	size_t i, rest = size - pos, len;

	if (n == total)
		return;
	for (i = n; i < total; i++) {
		uint64_t val = last;

		if (pc_relative)
			val -= offsets_addr + 4 * i;
		elf_parser.w(val, (uint32_t *)(offsets + 4 * i));
	}
	/*
	 * A record takes 1 to 0x80 bytes with a one-byte length, or 0x82 to
	 * 0x4001 with a two-byte one (as the kernel decodes a record length
	 * with the top bit set): never 0x81.
	 */
	if (rest < total - n || rest > (total - n) * 0x4001) {
		fprintf(stderr, "kallsyms: %s: %zu bytes of names left for %zu entries\n",
			path, rest, total - n);
		return;
	}
	for (i = n; i < total; i++) {
		size_t left = total - i, rec = rest - (left - 1);

		if (rec > 0x4001)
			rec = 0x4001;
		if (rec == 0x81)
			rec = 0x80;
		/* Leave the last record something that can be encoded. */
		if (left == 2 && rest - rec == 0x81)
			rec--;
		len = rec <= 0x80 ? rec - 1 : rec - 2;
		pos += put_length(names + pos, len);
		memset(names + pos, 0, len);
		pos += len;
		rest -= rec;
	}
}

int kallsyms_post_link(const char *path, bool all_symbols, bool pc_relative)
{
	Elf_Shdr *offsets_shdr, *names_shdr, *markers_shdr, *tokens_shdr;
	unsigned char *offsets, *names, *markers, *seqs, *buf;
	size_t size, pos, i, j, n, nr_obj, nr_markers, dropped, unsorted = 0;
	size_t names_size, markers_size, offsets_size;
	struct table_sym *syms, **by_name;
	unsigned long long ranges[4];
	struct region off_r, names_r;
	struct tokens tokens;
	uint64_t offsets_addr;
	struct sysmap *map;
	void *base;

	base = elf_map(path, &size, (1 << ET_EXEC) | (1 << ET_DYN));
	if (!base)
		exit(EXIT_FAILURE);
	set_byte_order(base);

	offsets_shdr = find_section(base, ".kallsyms_offsets");
	names_shdr = find_section(base, ".kallsyms_names");
	markers_shdr = find_section(base, ".kallsyms_markers");
	tokens_shdr = find_section(base, ".kallsyms_tokens");
	region_init(&off_r, base, offsets_shdr);
	region_init(&names_r, base, names_shdr);
	offsets = region_read(&off_r);
	names = region_read(&names_r);
	markers = (unsigned char *)base + shdr_offset(markers_shdr);
	offsets_addr = shdr_addr(offsets_shdr);
	offsets_size = off_r.size;
	names_size = names_r.size;
	markers_size = shdr_size(markers_shdr);

	/* The token index, then the table. */
	tokens.table = (char *)base + shdr_offset(tokens_shdr) + 512;
	tokens.size = shdr_size(tokens_shdr) - 512;
	index_tokens(&tokens);

	/* The count, then the markers and the name index of that many. */
	n = elf_parser.r((uint32_t *)markers);
	nr_markers = (n + 255) / 256;
	if (offsets_size != 4 * n ||
	    markers_size != 4 + 4 * nr_markers + 3 * n) {
		fprintf(stderr, "kallsyms: %s: %zu symbols do not fit %zu+%zu bytes\n",
			path, n, offsets_size, markers_size);
		exit(EXIT_FAILURE);
	}
	seqs = markers + 4 + 4 * nr_markers;

	syms = xcalloc(n, sizeof(*syms));
	for (i = 0, pos = 0; i < n && pos < names_size; i++) {
		int32_t val = elf_parser.r((uint32_t *)(offsets + 4 * i));
		size_t hdr, len = record_length(names + pos, &hdr), k, l = 0;
		char str[KSYM_NAME_LEN + 1];

		syms[i].addr = pc_relative ? offsets_addr + 4 * i + (int64_t)val :
					     (uint32_t)val;
		syms[i].idx = i;
		syms[i].rec = names + pos + hdr;
		syms[i].rec_len = len;
		for (k = 0; k < len; k++) {
			unsigned char c = names[pos + hdr + k];

			if (l + tokens.len[c] > KSYM_NAME_LEN)
				break;
			memcpy(str + l, tokens.str[c], tokens.len[c]);
			l += tokens.len[c];
		}
		str[l] = '\0';
		syms[i].type = str[0];
		syms[i].obj_type = str[0];
		syms[i].name = xstrdup(str + 1);
		pos += hdr + len;
	}
	/* What follows the names is room for those of the linker script. */
	for (j = pos; j < names_size && !names[j]; j++)
		;
	if (i != n || j != names_size) {
		fprintf(stderr, "kallsyms: %s: names do not match offsets\n",
			path);
		exit(EXIT_FAILURE);
	}

	/* The symbols of the linker script, as vmlinux has them. */
	map = sysmap_read(path);
	qsort(map->syms, map->nr_syms, sizeof(*map->syms),
	      compare_sysmap_names);
	text_ranges(map, ranges);
	nr_obj = symbol_value(base, "kallsyms_lds_offset", path) / 4;
	for (i = 0; i < n; i++) {
		char old = syms[i].type;

		if (i < nr_obj) {
			/*
			 * The binding in vmlinux, which differs from that in
			 * the objects for e.g. hidden symbols, which the final
			 * link makes local, and weak ones that it makes strong.
			 * The rest of the type stays that of the input section,
			 * not the output section.
			 */
			char type = vmlinux_type(&syms[i], map);

			if (type && (toupper(type) == toupper(syms[i].type) ||
				     (weak_type(syms[i].type) && !weak_type(type))))
				syms[i].type = type;
		} else if (!type_lds_sym(&syms[i], map, all_symbols, ranges)) {
			syms[i].drop = true;
			continue;
		}
		if (syms[i].type != old)
			syms[i].rec = NULL;	/* to encode again */
	}

	by_name = xmalloc(n * sizeof(*by_name));
	dropped = drop_duplicates(syms, n, by_name);
	for (i = 0, j = 0; i < n; i++) {
		if (syms[i].drop) {
			free(syms[i].name);
			continue;
		}
		if (j && syms[i].addr < syms[j - 1].addr)
			unsorted++;
		syms[j++] = syms[i];
	}

	/*
	 * Link order puts the symbols of the objects in address order, as long
	 * as the output sections are in address order, but those of the linker
	 * script come last: sort them in, breaking ties as the link-time
	 * kallsyms did.
	 */
	qsort(syms, j, sizeof(*syms), compare_addr);
	n = j;

	memset(offsets, 0, offsets_size);
	buf = xcalloc(1, names_size + 1);
	for (i = 0, pos = 0; i < n; i++) {
		unsigned char rec[KSYM_NAME_LEN + 2], raw[KSYM_NAME_LEN + 2];
		uint64_t val = syms[i].addr;
		size_t len = syms[i].rec_len;

		if (pc_relative)
			val -= offsets_addr + 4 * i;
		elf_parser.w(val, (uint32_t *)(offsets + 4 * i));

		if (syms[i].rec) {
			memcpy(rec, syms[i].rec, len);
		} else {
			raw[0] = syms[i].type;
			strcpy((char *)raw + 1, syms[i].name);
			len = encode(raw, strlen(syms[i].name) + 1, rec,
				     &tokens);
		}
		if (pos + len + 2 > names_size) {
			fprintf(stderr, "kallsyms: %s: names do not fit\n",
				path);
			exit(EXIT_FAILURE);
		}
		if (!(i & 0xff))
			elf_parser.w(pos, (uint32_t *)(markers + 4 + 4 * (i >> 8)));
		pos += put_length(buf + pos, len);
		memcpy(buf + pos, rec, len);
		pos += len;
		syms[i].idx = i;
	}
	fill_tail(offsets, offsets_size / 4, n, offsets_addr, pc_relative,
		  syms[n - 1].addr, buf, pos, names_size, path);
	region_write(&off_r, offsets);
	region_write(&names_r, buf);
	elf_parser.w(n, (uint32_t *)markers);

	for (i = 0; i < n; i++)
		by_name[i] = &syms[i];
	qsort(by_name, n, sizeof(*by_name), compare_name);
	for (i = 0; i < n; i++) {
		unsigned int seq = by_name[i]->idx;

		seqs[3 * i + 0] = seq >> 16;
		seqs[3 * i + 1] = seq >> 8;
		seqs[3 * i + 2] = seq;
	}

	if (getenv("KALLSYMS_DEBUG"))
		fprintf(stderr, "kallsyms: %s: %zu symbols, %zu dropped, %zu sorted\n",
			path, n, dropped, unsorted);

	for (i = 0; i < n; i++)
		free(syms[i].name);
	free(buf);
	free(names);
	free(offsets);
	free(by_name);
	free(syms);
	sysmap_free(map);
	elf_unmap(base, size);
	return 0;
}
