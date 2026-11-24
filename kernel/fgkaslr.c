// SPDX-License-Identifier: GPL-2.0
/*
 * FG-KASLR seed slot.
 *
 * When CONFIG_FGKASLR_RETAIN_SEED is enabled, the linker records the canonical
 * address of __fgkaslr_seed in .gnu.fgkaslr, and the pre-kernel loader writes
 * the 256-bit permutation seed into this slot before jumping to the kernel.
 * Because the slot resides in .rodata outside the randomized text region, a
 * hardware debugger can read it at its canonical address plus the base KASLR
 * offset, and VMCOREINFO exports it as FGKASLR_SEED= (kernel/vmcore_info.c)
 * for /proc/vmcore and /proc/kcore. All zeros indicate that the canonical
 * layout is running.
 */
#include <linux/build_bug.h>
#include <linux/fgkaslr.h>

/*
 * Defined in assembly so the compiler cannot constant-fold reads from the
 * const array, and placed in PROGBITS .rodata so the pre-kernel loader can
 * populate it in the image before write-protection is applied.
 */
asm(".pushsection .rodata, \"a\"\n"
	".balign 32\n"
	".globl __fgkaslr_seed\n"
	".type __fgkaslr_seed, %object\n"
	".size __fgkaslr_seed, 32\n"
	"__fgkaslr_seed:\n"
	".zero 32\n"
	".popsection");

static_assert(FGKASLR_SEED_SIZE == 32);
