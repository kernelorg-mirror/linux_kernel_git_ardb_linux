/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_CPUFEATURE_H
#define _ASM_X86_CPUFEATURE_H

#include <asm/processor.h>

#if defined(__KERNEL__) && !defined(__ASSEMBLER__)

#include <asm/asm.h>
#include <linux/bitops.h>
#include <asm/alternative.h>
#include <asm/cpufeaturemasks.h>

enum cpuid_leafs
{
	CPUID_1_EDX		= 0,
	CPUID_8000_0001_EDX,
	CPUID_8086_0001_EDX,
	CPUID_LNX_1,
	CPUID_1_ECX,
	CPUID_C000_0001_EDX,
	CPUID_8000_0001_ECX,
	CPUID_LNX_2,
	CPUID_LNX_3,
	CPUID_7_0_EBX,
	CPUID_D_1_EAX,
	CPUID_LNX_4,
	CPUID_7_1_EAX,
	CPUID_8000_0008_EBX,
	CPUID_6_EAX,
	CPUID_8000_000A_EDX,
	CPUID_7_ECX,
	CPUID_LNX_6,
	CPUID_7_EDX,
	CPUID_8000_001F_EAX,
	CPUID_8000_0021_EAX,
	CPUID_LNX_5,
	NR_CPUID_WORDS,
};

extern const char * const x86_cap_flags[NCAPINTS*32];
extern const char * const x86_power_flags[32];

/*
 * In order to save room, we index into this array by doing
 * X86_BUG_<name> - NCAPINTS*32.
 */
extern const char * const x86_bug_flags[NBUGINTS*32];
#define x86_bug_flag(flag) x86_bug_flags[flag]

#define test_cpu_cap(c, bit)						\
	 arch_test_bit(bit, (unsigned long *)((c)->x86_capability))

#define cpu_has(c, bit)							\
	(__builtin_constant_p(bit) && REQUIRED_MASK_BIT_SET(bit) ? 1 :	\
	 test_cpu_cap(c, bit))

#define this_cpu_has(bit)						\
	(__builtin_constant_p(bit) && REQUIRED_MASK_BIT_SET(bit) ? 1 :	\
	 x86_this_cpu_test_bit(bit, cpu_info.x86_capability))

/*
 * This is the default CPU features testing macro to use in code.
 *
 * It is for detection of features which need kernel infrastructure to be
 * used.  It may *not* directly test the CPU itself.  Use the cpu_has() family
 * if you want true runtime testing of CPU features, like in hypervisor code
 * where you are supporting a possible guest feature where host support for it
 * is not relevant.
 */
#define cpu_feature_enabled(bit)	\
	(__builtin_constant_p(bit) && DISABLED_MASK_BIT_SET(bit) ? 0 : _static_cpu_has(bit))

#define boot_cpu_has(bit)	cpu_has(&boot_cpu_data, bit)

#define set_cpu_cap(c, bit)	set_bit(bit, (unsigned long *)((c)->x86_capability))

extern void setup_clear_cpu_cap(unsigned int bit);
extern void clear_cpu_cap(struct cpuinfo_x86 *c, unsigned int bit);
void check_cpufeature_deps(struct cpuinfo_x86 *c);

#define setup_force_cpu_cap(bit) do {			\
							\
	if (!boot_cpu_has(bit))				\
		WARN_ON(alternatives_patched);		\
							\
	set_cpu_cap(&boot_cpu_data, bit);		\
	set_bit(bit, (unsigned long *)cpu_caps_set);	\
} while (0)

#define setup_force_cpu_bug(bit) setup_force_cpu_cap(bit)

/*
 * Do not use an "m" constraint for [cap_byte] here: gcc doesn't know
 * that this is only used on a fallback path and will sometimes cause
 * it to manifest the address of boot_cpu_data in a register, fouling
 * the mainline (post-initialization) code.
 */
static __always_inline bool __static_cpu_has(u16 bit)
{
	asm goto(ALTERNATIVE_TERNARY("jmp 6f", %c[feature], "", "jmp %l[t_no]")
		".pushsection .altinstr_aux,\"ax\"\n"
		"6:\n"
		ANNOTATE_DATA_SPECIAL "\n"
		" testb %[bitnum], %a[cap_byte]\n"
		" jnz %l[t_yes]\n"
		" jmp %l[t_no]\n"
		".popsection\n"
		 : : [feature]  "i" (bit),
		     [bitnum]   "i" (1 << (bit & 7)),
		     [cap_byte] "i" (&((const char *)boot_cpu_data.x86_capability)[bit >> 3])
		 : : t_yes, t_no);
t_yes:
	return true;
t_no:
	return false;
}

#define _static_cpu_has(bit)					\
(								\
	__builtin_constant_p(boot_cpu_has(bit)) ?		\
		boot_cpu_has(bit) :				\
		__static_cpu_has(bit)				\
)

/*
 * cpu_features_enabled_N(f1, ..., fN) - test a conjunction of N CPU features
 *
 * Each feature is either a plain X86_FEATURE_* constant, which must be present,
 * or ALT_NOT(X86_FEATURE_*), which must be absent.  The result is true if all
 * of these conditions hold.  Unlike a sequence of cpu_feature_enabled() checks
 * combined with &&, this emits a single patch site, which ends up as either a
 * NOP or a JMP to the false path.
 *
 * The patch site starts out as a JMP to a slow path in .altinstr_aux, which
 * tests each condition at runtime, so that the result is correct even before
 * alternatives have been applied.  It carries one alternatives entry that
 * unconditionally replaces it with a NOP (X86_FEATURE_ALWAYS), followed by one
 * entry per condition that replaces it with a JMP to the false path if the
 * condition does not hold.  As the last applicable entry for a site wins, the
 * site ends up as a NOP if all conditions hold, and as a JMP otherwise.
 *
 * Conditions that are known at build time never to hold make the whole result
 * false at build time, and if all conditions are known to hold, the result is
 * true at build time.
 */
#define __cfe_feat(f)		((f) & 0xffff)
#define __cfe_neg(f)		(((f) >> ALT_FLAGS_SHIFT) & ALT_FLAG_NOT)

/* Condition known at build time never to hold */
#define __cfe_never(f)							\
	(__cfe_neg(f) ? REQUIRED_MASK_BIT_SET(__cfe_feat(f))		\
		      : DISABLED_MASK_BIT_SET(__cfe_feat(f)))

/* Condition known at build time to always hold */
#define __cfe_always(f)							\
	(__cfe_neg(f) ? DISABLED_MASK_BIT_SET(__cfe_feat(f))		\
		      : REQUIRED_MASK_BIT_SET(__cfe_feat(f)))

/*
 * Operands shared by all cpu_features_enabled_N() variants: the address of the
 * CPU capability bitmap, and the pseudo-condition that always holds, which is
 * used to emit the alternatives entry that replaces the patch site with a NOP.
 */
#define __CFE_OPS							\
	[caps] "i" (boot_cpu_data.x86_capability),			\
	[always] "i" (ALT_NOT(X86_FEATURE_ALWAYS))

/* The byte in boot_cpu_data.x86_capability that holds feature \f */
#ifdef CONFIG_X86_64
#define __CFE_CAP_BYTE	"%c[caps] + ((\\f & 0xffff) >> 3)(%%rip)"
#else
#define __CFE_CAP_BYTE	"%c[caps] + ((\\f & 0xffff) >> 3)"
#endif

/*
 * @feats is a string containing a comma-separated list of the asm operands
 * holding the conditions, which are iterated over using .irp.
 *
 * The first alternatives entry is emitted for %[always], i.e., the condition
 * that always holds, and replaces the patch site with a NOP.  Each subsequent
 * entry replaces it with a JMP to the false path if its condition does not
 * hold.  As the last applicable entry wins, the patch site ends up as a NOP
 * only if all conditions hold.
 */
#define __CFE_ASM(feats)						\
	"771:\n\tjmp 6f\n772:\n"					\
	".irp f, %c[always], " feats "\n"				\
	" .pushsection .altinstructions, \"aM\", @progbits, "		\
		__stringify(ALT_INSTR_SIZE) "\n"			\
	" .long 771b - .\n"						\
	" .long 1f - .\n"						\
	" .4byte \\f ^ " __stringify(ALT_NOT(0)) "\n"			\
	" .byte 772b - 771b\n"						\
	" .byte 2f - 1f\n"						\
	" .popsection\n"						\
	" .pushsection .altinstr_replacement, \"ax\"\n"		\
	ANNOTATE_DATA_SPECIAL "\n"					\
	"1:\n"								\
	" .if \\f != %c[always]\n"					\
	"\tjmp %l[t_no]\n"						\
	" .endif\n"							\
	"2:\n"								\
	" .popsection\n"						\
	".endr\n"							\
	/* Slow path, used until alternatives have been applied */	\
	".pushsection .altinstr_aux, \"ax\"\n"				\
	"6:\n"								\
	ANNOTATE_DATA_SPECIAL "\n"					\
	".irp f, " feats "\n"						\
	" testb $(1 << (\\f & 7)), " __CFE_CAP_BYTE "\n"		\
	" .if (\\f >> " __stringify(ALT_FLAGS_SHIFT) ") & "		\
		__stringify(ALT_FLAG_NOT) "\n"				\
	"  jnz %l[t_no]\n"						\
	" .else\n"							\
	"  jz %l[t_no]\n"						\
	" .endif\n"							\
	".endr\n"							\
	" jmp 772b\n"							\
	".popsection\n"

static __always_inline bool cpu_features_enabled_2(u32 f1, u32 f2)
{
	if (__cfe_never(f1) || __cfe_never(f2))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool cpu_features_enabled_3(u32 f1, u32 f2, u32 f3)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_4(u32 f1, u32 f2, u32 f3, u32 f4)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_5(u32 f1, u32 f2, u32 f3, u32 f4, u32 f5)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4) || __cfe_never(f5))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4) && __cfe_always(f5))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4], %c[f5]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4), [f5] "i" (f5)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_6(u32 f1, u32 f2, u32 f3, u32 f4, u32 f5, u32 f6)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4) || __cfe_never(f5) || __cfe_never(f6))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4) && __cfe_always(f5) && __cfe_always(f6))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4], %c[f5], %c[f6]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4), [f5] "i" (f5), [f6] "i" (f6)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_7(u32 f1, u32 f2, u32 f3, u32 f4, u32 f5, u32 f6, u32 f7)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4) || __cfe_never(f5) || __cfe_never(f6) ||
	    __cfe_never(f7))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4) && __cfe_always(f5) && __cfe_always(f6) &&
	    __cfe_always(f7))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4], %c[f5], %c[f6],"
			   "%c[f7]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4), [f5] "i" (f5), [f6] "i" (f6), [f7] "i" (f7)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_8(u32 f1, u32 f2, u32 f3, u32 f4, u32 f5, u32 f6, u32 f7,
			u32 f8)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4) || __cfe_never(f5) || __cfe_never(f6) ||
	    __cfe_never(f7) || __cfe_never(f8))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4) && __cfe_always(f5) && __cfe_always(f6) &&
	    __cfe_always(f7) && __cfe_always(f8))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4], %c[f5], %c[f6],"
			   "%c[f7], %c[f8]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4), [f5] "i" (f5), [f6] "i" (f6), [f7] "i" (f7),
		     [f8] "i" (f8)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_9(u32 f1, u32 f2, u32 f3, u32 f4, u32 f5, u32 f6, u32 f7,
			u32 f8, u32 f9)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4) || __cfe_never(f5) || __cfe_never(f6) ||
	    __cfe_never(f7) || __cfe_never(f8) || __cfe_never(f9))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4) && __cfe_always(f5) && __cfe_always(f6) &&
	    __cfe_always(f7) && __cfe_always(f8) && __cfe_always(f9))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4], %c[f5], %c[f6],"
			   "%c[f7], %c[f8], %c[f9]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4), [f5] "i" (f5), [f6] "i" (f6), [f7] "i" (f7),
		     [f8] "i" (f8), [f9] "i" (f9)
		 : : t_no);
	return true;
t_no:
	return false;
}

static __always_inline bool
cpu_features_enabled_10(u32 f1, u32 f2, u32 f3, u32 f4, u32 f5, u32 f6, u32 f7,
			u32 f8, u32 f9, u32 f10)
{
	if (__cfe_never(f1) || __cfe_never(f2) || __cfe_never(f3) ||
	    __cfe_never(f4) || __cfe_never(f5) || __cfe_never(f6) ||
	    __cfe_never(f7) || __cfe_never(f8) || __cfe_never(f9) ||
	    __cfe_never(f10))
		return false;
	if (__cfe_always(f1) && __cfe_always(f2) && __cfe_always(f3) &&
	    __cfe_always(f4) && __cfe_always(f5) && __cfe_always(f6) &&
	    __cfe_always(f7) && __cfe_always(f8) && __cfe_always(f9) &&
	    __cfe_always(f10))
		return true;
	asm goto(__CFE_ASM("%c[f1], %c[f2], %c[f3], %c[f4], %c[f5], %c[f6],"
			   "%c[f7], %c[f8], %c[f9], %c[f10]")
		 : : __CFE_OPS, [f1] "i" (f1), [f2] "i" (f2), [f3] "i" (f3),
		     [f4] "i" (f4), [f5] "i" (f5), [f6] "i" (f6), [f7] "i" (f7),
		     [f8] "i" (f8), [f9] "i" (f9), [f10] "i" (f10)
		 : : t_no);
	return true;
t_no:
	return false;
}

#define cpu_has_bug(c, bit)		cpu_has(c, (bit))
#define set_cpu_bug(c, bit)		set_cpu_cap(c, (bit))

#define static_cpu_has_bug(bit)		_static_cpu_has((bit))
#define boot_cpu_has_bug(bit)		cpu_has_bug(&boot_cpu_data, (bit))
#define boot_cpu_set_bug(bit)		set_cpu_cap(&boot_cpu_data, (bit))

#define MAX_CPU_FEATURES		(NCAPINTS * 32)
#define cpu_have_feature		boot_cpu_has

#define CPU_FEATURE_TYPEFMT		"x86,ven%04Xfam%04Xmod%04X"
#define CPU_FEATURE_TYPEVAL		boot_cpu_data.x86_vendor, boot_cpu_data.x86, \
					boot_cpu_data.x86_model

#endif /* defined(__KERNEL__) && !defined(__ASSEMBLER__) */
#endif /* _ASM_X86_CPUFEATURE_H */
