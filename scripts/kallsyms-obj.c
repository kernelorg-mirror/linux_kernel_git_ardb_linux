// SPDX-License-Identifier: GPL-2.0-only
/*
 * kallsyms tables built from vmlinux.o and the objects that the final link
 * adds to it, instead of from preliminary links of vmlinux.
 *
 * kallsyms --object [--all-symbols] [--pc-relative] foo.o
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
 *	same order and in the format of kallsyms_names[], uncompressed.
 *
 *	The linker emits these in the order of the sections they describe, so
 *	that they make up kallsyms_offsets[] and kallsyms_names[], and drops
 *	them together with their sections, e.g. with --gc-sections.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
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
 * name table, and the section headers, old and new. Large objects are not
 * copied.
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

	/* The old section names, followed by the new ones. */
	shstr_off = pos;
	write_at(fd, shstr, shstr_size, &pos, path);
	for (i = 0; i < nr_new_sections; i++) {
		struct new_section *ns = &new_sections[i];

		ns->name_off = pos - shstr_off;
		write_at(fd, ns->name, strlen(ns->name) + 1, &pos, path);
	}
	shstr_size = pos - shstr_off;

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

int kallsyms_object(const char *path, bool all_symbols, bool pc_relative)
{
	const struct reloc_types *rt = NULL;
	struct sysmap *map = sysmap_read_rel(path);
	const struct elf_file *elf = &map->elf;
	unsigned int symtab_shndx = 0;
	struct entry *e;
	size_t i, j, n = 0, nr_groups;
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

	for (i = 0; i < elf->shnum; i++)
		if (elf_section(elf, i) == elf->symtab)
			symtab_shndx = i;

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
	sysmap_free(map);
	return 0;
}
