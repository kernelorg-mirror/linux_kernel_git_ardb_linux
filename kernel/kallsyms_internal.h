/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LINUX_KALLSYMS_INTERNAL_H_
#define LINUX_KALLSYMS_INTERNAL_H_

#include <linux/types.h>

extern const int kallsyms_offsets[];
extern const int kallsyms_offsets_end[];
extern const u8 kallsyms_names[];
extern const u8 kallsyms_names_end[];

extern const unsigned int kallsyms_num_syms;

extern const char kallsyms_token_table[];
extern const u16 kallsyms_token_index[];

extern const unsigned int kallsyms_markers[];
extern const unsigned int kallsyms_markers_end[];
extern const u8 kallsyms_seqs_of_names[];
extern const u8 kallsyms_seqs_of_names_end[];

#endif // LINUX_KALLSYMS_INTERNAL_H_
