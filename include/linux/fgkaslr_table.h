/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_FGKASLR_TABLE_H
#define _LINUX_FGKASLR_TABLE_H

/*
 * Tables of fixed-size records that refer to kernel text carry their record
 * size in sh_entsize, through the "M" section flag (no linker merges sections
 * that have relocations). ld.lld -z fgkaslr infers the FG-KASLR descriptor of
 * such a table from sh_entsize and the relocations in its records, so that the
 * table is fixed up when the text is permuted.
 *
 * A table that is sorted by the code address in its first field is emitted
 * with FGKASLR_PUSHSECTION_SORTED(): each record goes into a SHF_LINK_ORDER
 * section linked to the code section it refers to, so that the linker sorts
 * the records by address (provided that the records referring to the same
 * section are emitted in address order), and ld.lld -z fgkaslr re-sorts the
 * table when the text is permuted. Such sections carry sh_entsize without the
 * "M" flag ("ao", @progbits, entsize, sym), which needs an assembler that
 * accepts an entry size for SHF_LINK_ORDER sections. The macro must be used in
 * the code section that the first field refers to, where it defines a local
 * label for the record to be linked to, as the assemblers require a named
 * symbol.
 *
 * Modules are not randomized, and the module loader expects each table in a
 * single section, so they get plain sections.
 */

#ifdef __ASSEMBLER__

#define FGKASLR_PUSHSECTION(name, entsize)				\
	.pushsection name, "aM", @progbits, entsize

#if defined(CONFIG_FGKASLR) && !defined(MODULE)
	.macro __fgkaslr_pushsection_linked name:req, entsize:req, n:req
.L__fgkaslr_link_\n:
	.pushsection \name, "ao", @progbits, \entsize, .L__fgkaslr_link_\n
	.endm

	.macro __fgkaslr_pushsection_sorted name:req, entsize:req
	.ifndef .L__fgkaslr_link_n
	.set .L__fgkaslr_link_n, 0
	.endif
	.set .L__fgkaslr_link_n, .L__fgkaslr_link_n + 1
	.altmacro
	__fgkaslr_pushsection_linked \name, \entsize, %(.L__fgkaslr_link_n)
	.noaltmacro
	.endm

#define FGKASLR_PUSHSECTION_SORTED(name, entsize)			\
	__fgkaslr_pushsection_sorted name, entsize
#else
#define FGKASLR_PUSHSECTION_SORTED(name, entsize)			\
	FGKASLR_PUSHSECTION(name, entsize)
#endif

#else /* !__ASSEMBLER__ */

#include <linux/stringify.h>

#define FGKASLR_PUSHSECTION(name, entsize)				\
	".pushsection " #name ", \"aM\", @progbits, "			\
		__stringify(entsize) "\n"

#if defined(CONFIG_FGKASLR) && !defined(MODULE)
/*
 * Defined once per translation unit, as the counter is expanded with "%",
 * which can't be used in basic asm statements.
 */
asm(".macro __fgkaslr_pushsection_linked name:req, entsize:req, n:req\n"
	".L__fgkaslr_link_\\n:\n"
	".pushsection \\name, \"ao\", @progbits, \\entsize, .L__fgkaslr_link_\\n\n"
	".endm\n"
	".macro __fgkaslr_pushsection_sorted name:req, entsize:req\n"
	".ifndef .L__fgkaslr_link_n\n"
	".set .L__fgkaslr_link_n, 0\n"
	".endif\n"
	".set .L__fgkaslr_link_n, .L__fgkaslr_link_n + 1\n"
	".altmacro\n"
	"__fgkaslr_pushsection_linked \\name, \\entsize, %(.L__fgkaslr_link_n)\n"
	".noaltmacro\n"
	".endm\n");

#define FGKASLR_PUSHSECTION_SORTED(name, entsize)			\
	"__fgkaslr_pushsection_sorted " #name ", "			\
		__stringify(entsize) "\n"
#else
#define FGKASLR_PUSHSECTION_SORTED(name, entsize)			\
	FGKASLR_PUSHSECTION(name, entsize)
#endif

#endif /* __ASSEMBLER__ */

#endif /* _LINUX_FGKASLR_TABLE_H */
