/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Definitions shared between the C and assembler parts of the x86_64 kexec
 * loader for EFI images.
 */
#ifndef _ASM_X86_KEXEC_EFI_H
#define _ASM_X86_KEXEC_EFI_H

/* Returned by efi_kexec_call() when the image called ExitBootServices() */
#define EFI_KEXEC_SUSPENDED		1

/* EFI_INVALID_PARAMETER for 64-bit EFI */
#define EFI_KEXEC_EFI_INVALID_PARAMETER	0x8000000000000002

/* Layout of struct efi_kexec_jmpbuf */
#define EFI_KEXEC_JB_RSP		0

/*
 * Layout of struct efi_kexec_resume: the image's callee-saved register state
 * as defined by the Microsoft x64 calling convention, and the CPU state to
 * install at resume time.
 */
#define EFI_KEXEC_RES_RBX		0
#define EFI_KEXEC_RES_RBP		8
#define EFI_KEXEC_RES_RDI		16
#define EFI_KEXEC_RES_RSI		24
#define EFI_KEXEC_RES_R12		32
#define EFI_KEXEC_RES_R13		40
#define EFI_KEXEC_RES_R14		48
#define EFI_KEXEC_RES_R15		56
#define EFI_KEXEC_RES_RSP		64
#define EFI_KEXEC_RES_MXCSR		72
#define EFI_KEXEC_RES_FCW		76
#define EFI_KEXEC_RES_CR3		80
#define EFI_KEXEC_RES_CR4		88
#define EFI_KEXEC_RES_XMM6		96	/* xmm6 .. xmm15 */
#define EFI_KEXEC_RES_SIZE		256

#ifndef __ASSEMBLER__

#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>

struct efi_kexec_jmpbuf {
	u64	rsp;
};

struct efi_kexec_resume {
	u64	rbx;
	u64	rbp;
	u64	rdi;
	u64	rsi;
	u64	r12;
	u64	r13;
	u64	r14;
	u64	r15;
	u64	rsp;
	u32	mxcsr;
	u16	fcw;
	u16	pad;
	u64	cr3;
	u64	cr4;
	u64	xmm6_15[20] __aligned(16);
};

static_assert(offsetof(struct efi_kexec_resume, rsp) == EFI_KEXEC_RES_RSP);
static_assert(offsetof(struct efi_kexec_resume, mxcsr) == EFI_KEXEC_RES_MXCSR);
static_assert(offsetof(struct efi_kexec_resume, fcw) == EFI_KEXEC_RES_FCW);
static_assert(offsetof(struct efi_kexec_resume, cr3) == EFI_KEXEC_RES_CR3);
static_assert(offsetof(struct efi_kexec_resume, cr4) == EFI_KEXEC_RES_CR4);
static_assert(offsetof(struct efi_kexec_resume, xmm6_15) == EFI_KEXEC_RES_XMM6);
static_assert(sizeof(struct efi_kexec_resume) == EFI_KEXEC_RES_SIZE);

struct kimage;

long efi_kexec_call(void *params, struct efi_kexec_jmpbuf *jb);
unsigned long efi_kexec_exit_boot_services(void *handle, unsigned long map_key);
void kexec_efi_free_image(struct kimage *image);

/* Position independent code that is copied into the image's memory */
extern const char efi_kexec_resume_start[], efi_kexec_resume_end[];
extern const char efi_kexec_rt_stub_start[], efi_kexec_rt_stub_end[];

extern const struct kexec_file_ops kexec_efi_ops;

#endif /* __ASSEMBLER__ */
#endif /* _ASM_X86_KEXEC_EFI_H */
