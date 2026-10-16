/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Entry, exit and resume helpers for booting EFI images via kexec on x86_64.
 *
 * At load time, efi_kexec_call() records the kernel's callee-saved register
 * state and calls into Rust, which loads and starts the EFI image. When the
 * image calls ExitBootServices(), efi_kexec_exit_boot_services() captures the
 * image's register state (Microsoft x64 calling convention) in a struct
 * efi_kexec_resume, and returns from efi_kexec_call() on its behalf, i.e.,
 * restores the recorded register state and returns to its caller.
 *
 * At kexec time, relocate_kernel() jumps to the position independent code
 * between efi_kexec_resume_start and efi_kexec_resume_end, from a copy that
 * lives in memory that is preserved across the kexec. It installs its own
 * GDT, IDT and page tables, restores the image's register state and returns
 * EFI_SUCCESS from the image's call to ExitBootServices().
 */

#include <linux/linkage.h>
#include <asm/frame.h>
#include <asm/kexec_efi.h>
#include <asm/nospec-branch.h>
#include <asm/unwind_hints.h>

	.text
	.code64

/*
 * long efi_kexec_call(void *params, struct efi_kexec_jmpbuf *jb)
 *
 * Call efi_kexec_run(params) and return its return value, unless the EFI image
 * successfully calls ExitBootServices(), in which case EFI_KEXEC_SUSPENDED is
 * returned.
 */
SYM_FUNC_START(efi_kexec_call)
	pushq	%rbp
	movq	%rsp, %rbp
	pushq	%rbx
	pushq	%r12
	pushq	%r13
	pushq	%r14
	pushq	%r15
	/* efi_kexec_exit_boot_services() relies on the layout of this frame */
	movq	%rsp, EFI_KEXEC_JB_RSP(%rsi)
	movq	%rsi, efi_kexec_jb(%rip)

	call	efi_kexec_run

	movq	$0, efi_kexec_jb(%rip)
	popq	%r15
	popq	%r14
	popq	%r13
	popq	%r12
	popq	%rbx
	popq	%rbp
	RET
SYM_FUNC_END(efi_kexec_call)

/*
 * EFI_STATUS efi_kexec_exit_boot_services(EFI_HANDLE handle, UINTN map_key)
 *
 * The ExitBootServices() implementation exposed to the EFI image, using the
 * Microsoft x64 calling convention (arguments in %rcx and %rdx).
 */
SYM_FUNC_START(efi_kexec_exit_boot_services)
	ENDBR
	FRAME_BEGIN
	/* %rdi and %rsi are callee-saved in the MS ABI, but not in the SysV ABI */
	pushq	%rdi
	pushq	%rsi
	movq	%rcx, %rdi
	movq	%rdx, %rsi
	call	efi_kexec_ebs_check		/* returns struct efi_kexec_resume * */
	popq	%rsi
	popq	%rdi
	FRAME_END
	testq	%rax, %rax
	jnz	0f
	movabsq	$EFI_KEXEC_EFI_INVALID_PARAMETER, %rax
	RET

0:	movq	%rbx, EFI_KEXEC_RES_RBX(%rax)
	movq	%rbp, EFI_KEXEC_RES_RBP(%rax)
	movq	%rdi, EFI_KEXEC_RES_RDI(%rax)
	movq	%rsi, EFI_KEXEC_RES_RSI(%rax)
	movq	%r12, EFI_KEXEC_RES_R12(%rax)
	movq	%r13, EFI_KEXEC_RES_R13(%rax)
	movq	%r14, EFI_KEXEC_RES_R14(%rax)
	movq	%r15, EFI_KEXEC_RES_R15(%rax)
	movq	%rsp, EFI_KEXEC_RES_RSP(%rax)	/* points to the return address */
	stmxcsr	EFI_KEXEC_RES_MXCSR(%rax)
	fnstcw	EFI_KEXEC_RES_FCW(%rax)
	movups	%xmm6, EFI_KEXEC_RES_XMM6 + 0x00(%rax)
	movups	%xmm7, EFI_KEXEC_RES_XMM6 + 0x10(%rax)
	movups	%xmm8, EFI_KEXEC_RES_XMM6 + 0x20(%rax)
	movups	%xmm9, EFI_KEXEC_RES_XMM6 + 0x30(%rax)
	movups	%xmm10, EFI_KEXEC_RES_XMM6 + 0x40(%rax)
	movups	%xmm11, EFI_KEXEC_RES_XMM6 + 0x50(%rax)
	movups	%xmm12, EFI_KEXEC_RES_XMM6 + 0x60(%rax)
	movups	%xmm13, EFI_KEXEC_RES_XMM6 + 0x70(%rax)
	movups	%xmm14, EFI_KEXEC_RES_XMM6 + 0x80(%rax)
	movups	%xmm15, EFI_KEXEC_RES_XMM6 + 0x90(%rax)

	/*
	 * Return EFI_KEXEC_SUSPENDED from efi_kexec_call() on its behalf:
	 * restore the callee-saved registers that it pushed, and return to its
	 * caller on its stack. Note that UEFI and the Microsoft x64 calling
	 * convention require the direction flag to be clear here.
	 */
	movq	efi_kexec_jb(%rip), %rcx
	movq	$0, efi_kexec_jb(%rip)
	movq	EFI_KEXEC_JB_RSP(%rcx), %rcx
	movq	0x00(%rcx), %r15
	movq	0x08(%rcx), %r14
	movq	0x10(%rcx), %r13
	movq	0x18(%rcx), %r12
	movq	0x20(%rcx), %rbx
	movq	0x28(%rcx), %rbp
	leaq	0x30(%rcx), %rsp		/* points to the return address */
	UNWIND_HINT_FUNC
	movl	$EFI_KEXEC_SUSPENDED, %eax
	RET
SYM_FUNC_END(efi_kexec_exit_boot_services)

	.pushsection ".data", "aw"
	.balign	8
SYM_DATA_LOCAL(efi_kexec_jb, .quad 0)
	.popsection

	.pushsection ".rodata", "a"

/*
 * Runtime services stub: every runtime service of the table exposed to the
 * incoming kernel points here, so that they all fail cleanly, including
 * SetVirtualAddressMap(). Copied into a runtime services code region.
 */
	.balign	16
SYM_DATA_START(efi_kexec_rt_stub_start)
	.byte	0xf3, 0x0f, 0x1e, 0xfa		/* endbr64 */
	movabsq	$0x8000000000000003, %rax	/* EFI_UNSUPPORTED */
	.byte	0xc3				/* ret */
SYM_DATA_END_LABEL(efi_kexec_rt_stub_start, SYM_L_GLOBAL, efi_kexec_rt_stub_end)

/*
 * Resume trampoline. Copied into memory that is preserved across the kexec,
 * directly after the struct efi_kexec_resume, and entered at its start from
 * relocate_kernel() with interrupts disabled, and with paging enabled using
 * kexec's identity map of all RAM. The stack lives in the kexec control page,
 * and is only used until the image's own page tables are installed.
 */
	.balign	16
SYM_DATA_START(efi_kexec_resume_start)
	leaq	efi_kexec_resume_start(%rip), %rbx
	leaq	-EFI_KEXEC_RES_SIZE(%rbx), %rax

	/* Install a GDT with the same layout as the kernel's boot GDT */
	leaq	.Lgdt(%rip), %rcx
	subq	$16, %rsp
	movw	$(.Lgdt_end - .Lgdt - 1), (%rsp)
	movq	%rcx, 2(%rsp)
	lgdt	(%rsp)

	/* An empty IDT: any exception will reset the system */
	movw	$0, (%rsp)
	movq	$0, 2(%rsp)
	lidt	(%rsp)
	addq	$16, %rsp

	/* Reload CS with __KERNEL_CS (0x10), and the data segments */
	leaq	.Lnew_cs(%rip), %rcx
	pushq	$0x10
	pushq	%rcx
	lretq
.Lnew_cs:
	movl	$0x18, %ecx
	movl	%ecx, %ds
	movl	%ecx, %es
	movl	%ecx, %ss
	movl	%ecx, %fs
	movl	%ecx, %gs

	/* Enable SSE etc, and switch to the image's page tables */
	movq	EFI_KEXEC_RES_CR4(%rax), %rcx
	movq	%rcx, %cr4
	movq	EFI_KEXEC_RES_CR3(%rax), %rcx
	movq	%rcx, %cr3

	/* Restore the image's state and return EFI_SUCCESS from ExitBootServices() */
	ldmxcsr	EFI_KEXEC_RES_MXCSR(%rax)
	fninit
	fldcw	EFI_KEXEC_RES_FCW(%rax)
	movups	EFI_KEXEC_RES_XMM6 + 0x00(%rax), %xmm6
	movups	EFI_KEXEC_RES_XMM6 + 0x10(%rax), %xmm7
	movups	EFI_KEXEC_RES_XMM6 + 0x20(%rax), %xmm8
	movups	EFI_KEXEC_RES_XMM6 + 0x30(%rax), %xmm9
	movups	EFI_KEXEC_RES_XMM6 + 0x40(%rax), %xmm10
	movups	EFI_KEXEC_RES_XMM6 + 0x50(%rax), %xmm11
	movups	EFI_KEXEC_RES_XMM6 + 0x60(%rax), %xmm12
	movups	EFI_KEXEC_RES_XMM6 + 0x70(%rax), %xmm13
	movups	EFI_KEXEC_RES_XMM6 + 0x80(%rax), %xmm14
	movups	EFI_KEXEC_RES_XMM6 + 0x90(%rax), %xmm15
	movq	EFI_KEXEC_RES_RBX(%rax), %rbx
	movq	EFI_KEXEC_RES_RBP(%rax), %rbp
	movq	EFI_KEXEC_RES_RDI(%rax), %rdi
	movq	EFI_KEXEC_RES_RSI(%rax), %rsi
	movq	EFI_KEXEC_RES_R12(%rax), %r12
	movq	EFI_KEXEC_RES_R13(%rax), %r13
	movq	EFI_KEXEC_RES_R14(%rax), %r14
	movq	EFI_KEXEC_RES_R15(%rax), %r15
	movq	EFI_KEXEC_RES_RSP(%rax), %rsp
	xorl	%eax, %eax
	.byte	0xc3				/* ret */

	.balign	8
.Lgdt:
	.quad	0				/* NULL descriptor */
	.quad	0x00cf9a000000ffff		/* 0x08: 32-bit code */
	.quad	0x00af9a000000ffff		/* 0x10: 64-bit code */
	.quad	0x00cf92000000ffff		/* 0x18: data */
.Lgdt_end:
SYM_DATA_END_LABEL(efi_kexec_resume_start, SYM_L_GLOBAL, efi_kexec_resume_end)

	.popsection
