/* SPDX-License-Identifier: GPL-2.0 */
/*
 * x86_64 accelerated implementation of NH
 *
 * Copyright 2018 Google LLC
 */

#include <asm/fpu/api.h>
#include <linux/cpufeature.h>

asmlinkage void nh_sse2(const u32 *key, const u8 *message, size_t message_len,
			__le64 hash[NH_NUM_PASSES]);
asmlinkage void nh_avx2(const u32 *key, const u8 *message, size_t message_len,
			__le64 hash[NH_NUM_PASSES]);

static bool nh_arch(const u32 *key, const u8 *message, size_t message_len,
		    __le64 hash[NH_NUM_PASSES])
{
	if (message_len >= 64 && irq_fpu_usable()) {
		kernel_fpu_begin_mask(0);
		if (cpu_feature_enabled(X86_FEATURE_AVX2))
			nh_avx2(key, message, message_len, hash);
		else
			nh_sse2(key, message, message_len, hash);
		kernel_fpu_end();
		return true;
	}
	return false;
}
