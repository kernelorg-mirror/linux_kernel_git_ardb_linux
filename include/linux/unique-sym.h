/* SPDX-License-Identifier: GPL-2.0-only */

#ifdef __ASSEMBLY__

/*
 * Generate a unique, sized STB_LOCAL symbol across an entire translation unit,
 * working identically in .S files, basic asm(), extended asm(), and inlined
 * functions under both GCC and Clang.
 */
	.macro		unique_sym_with_size, pfx:req, size:req
	uniq_sym_w_size	\pfx\@, \size
	.endm

	.macro		uniq_sym_w_size, id:req, size:req
	\id:		.size \id, \size
	.endm

#else

/*
 * Clang's integrated assembler tracks the macro counter (\@) per-macro and
 * resets it across separate inline asm() statements, while %= is unsupported
 * in basic asm() (no operands) and resets per function in Clang. __COUNTER__
 * is problematic as well, as uses in e.g., static inline functions will
 * resolve to the same value.
 *
 * Instead, maintain a persistent assembler symbol (.Lsym_cnt) in the
 * translation unit's symbol table, which survives across separate inline asm()
 * blocks, function inlining, and loop unrolling. Because Clang's integrated
 * assembler does not support .altmacro's '%expr' decimal expansion, uniq_sym
 * recursively peels off base-4 digits from .Lsym_tmp and accumulates them as
 * literal tokens (\acc).
 */
#define ASM_UNIQUE_SYM_WITH_SIZE(pfx, size)				      \
	".ifndef	.Lsym_cnt					\n\t" \
	".set		.Lsym_cnt, 0					\n\t" \
	".macro		uniq_sym pfx:req, size:req, acc=		\n\t" \
	".if		.Lsym_tmp > 0					\n\t" \
	".set		.Lsym_d, .Lsym_tmp & 3				\n\t" \
	".set		.Lsym_tmp, .Lsym_tmp >> 2			\n\t" \
	".if		.Lsym_d == 0					\n\t" \
	"uniq_sym	\\pfx, \\size, 0\\acc				\n\t" \
	".elseif	.Lsym_d == 1					\n\t" \
	"uniq_sym	\\pfx, \\size, 1\\acc				\n\t" \
	".elseif	.Lsym_d == 2					\n\t" \
	"uniq_sym	\\pfx, \\size, 2\\acc				\n\t" \
	".else								\n\t" \
	"uniq_sym	\\pfx, \\size, 3\\acc				\n\t" \
	".endif								\n\t" \
	".else								\n\t" \
	"\\pfx\\acc:	.size \\pfx\\acc, \\size			\n\t" \
	".endif								\n\t" \
	".endm								\n\t" \
	".macro		unique_sym_with_size, pfx:req, size:req		\n\t" \
	".set		.Lsym_tmp, .Lsym_cnt + 1			\n\t" \
	"uniq_sym	\\pfx, \\size					\n\t" \
	".set		.Lsym_cnt, .Lsym_cnt + 1			\n\t" \
	".endm								\n\t" \
	".endif								\n\t" \
	\
	"unique_sym_with_size " __stringify(pfx) ", " __stringify(size) "\n\t"

#endif /* __ASSEMBLY__ */
