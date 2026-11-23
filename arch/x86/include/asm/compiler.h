/* SPDX-License-Identifier: GPL-2.0 */

/* Suppress all GOT indirections when using position independent codegen. */
#ifdef __pie__
#include <linux/hidden.h>
#endif
