/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KALLSYMS_H
#define KALLSYMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <array_size.h>
#include "elf-parse.h"

#define KSYM_NAME_LEN		512

static inline bool string_starts_with(const char *s, const char *prefix)
{
	return strncmp(s, prefix, strlen(prefix)) == 0;
}

static inline bool string_ends_with(const char *s, const char *suffix)
{
	size_t len = strlen(s), suffix_len = strlen(suffix);

	return len >= suffix_len && strcmp(s + len - suffix_len, suffix) == 0;
}

/* A symbol as nm lists it. */
struct sysmap_symbol {
	unsigned long long addr;
	const char *name;
	size_t index;		/* sysmap_read_rel() only: symbol table index */
	unsigned int shndx;	/* sysmap_read_rel() only: section index */
	char type;
};

/* The symbols of an ELF file that System.map lists, in its order. */
struct sysmap {
	struct sysmap_symbol *syms;
	size_t nr_syms;
	int addr_width;		/* hex digits of an address */
	struct elf_file elf;	/* the mapping the names point into */
};

bool sysmap_omits(const char *name, char type);
struct sysmap *sysmap_read(const char *path);
struct sysmap *sysmap_read_rel(const char *path);
void sysmap_write(const struct sysmap *map, FILE *out);
void sysmap_free(struct sysmap *map);

/* kallsyms.c */
size_t compress_names(unsigned char **names, unsigned int *lens,
		      unsigned int n, char *tokens, size_t size,
		      uint16_t *index);

/* kallsyms-obj.c */
int kallsyms_object(const char *path, bool all_symbols, bool pc_relative);
int kallsyms_lds_source(char **paths, int nr_paths, bool all_symbols,
			bool pc_relative, const char *lds, const char *out);
int kallsyms_post_link(const char *path, bool all_symbols, bool pc_relative);

#endif /* KALLSYMS_H */
