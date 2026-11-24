/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_FGKASLR_H
#define _LINUX_FGKASLR_H

#include <linux/types.h>

#define FGKASLR_SEED_SIZE	32

/*
 * Seed of the FG-KASLR text permutation, populated by the pre-kernel loader
 * before the kernel executes. All zeros denote the canonical layout. Defined
 * in kernel/fgkaslr.c when CONFIG_FGKASLR_RETAIN_SEED is enabled.
 */
extern const u8 __fgkaslr_seed[FGKASLR_SEED_SIZE];

#ifdef CONFIG_FGKASLR
#include <linux/compiler_attributes.h>
#include <linux/fgkaslr_elf.h>

/*
 * Emit a link-time table descriptor into .init.rodata.fgkaslr (bracketed by
 * [__fgkaslr_tables_start, __fgkaslr_tables_end) in INIT_DATA for ld.lld
 * -z fgkaslr, and freed after init), for tables that the linker cannot infer
 * from their sections (see <linux/fgkaslr_table.h>): tables with companion
 * arrays, or tables generated after the link. struct fgk_field[nfields] is
 * padded to an 8-byte multiple via ((_nfields) + 1) & ~1.
 */
#define DEFINE_FGKASLR_TABLE_COMPANIONS(name, _start, _end, _base,	\
					_entsize, _nfields,		\
					_ncompanions, ...)		\
	static const struct {						\
		struct fgk_in_table	hdr;				\
		struct fgk_field	fields[((_nfields) + 1) & ~1];	\
		struct fgk_in_companion	companions[_ncompanions];	\
	} name __used __section(".init.rodata.fgkaslr") __aligned(8) = { \
		.hdr = {						\
			.magic		= FGK_IN_TABLE_MAGIC,		\
			.version	= FGK_IN_TABLE_VER,		\
			.start		= (uintptr_t)(_start),		\
			.end		= (uintptr_t)(_end),		\
			.base		= (uintptr_t)(_base),		\
			.entsize	= (_entsize),			\
			.nfields	= (_nfields),			\
			.ncompanions	= (_ncompanions),		\
		},							\
		__VA_ARGS__						\
	}

#else
#define DEFINE_FGKASLR_TABLE_COMPANIONS(name, _start, _end, _base,	\
					_entsize, _nfields,		\
					_ncompanions, ...)
#endif

#endif /* _LINUX_FGKASLR_H */
