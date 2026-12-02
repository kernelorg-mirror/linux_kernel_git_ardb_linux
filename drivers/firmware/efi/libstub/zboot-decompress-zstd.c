// SPDX-License-Identifier: GPL-2.0

#include <linux/efi.h>
#include <linux/zstd.h>

#include <asm/efi.h>

#include "decompress_sources.h"
#include "efistub.h"

efi_status_t efi_zboot_decompress_size(const u8 *src, unsigned long src_len,
				       unsigned long *size)
{
	zstd_frame_header header;
	size_t ret;

	ret = zstd_get_frame_header(&header, src, src_len);
	if (ret != 0 ||
	    header.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN ||
	    header.frameContentSize != (unsigned long)header.frameContentSize) {
		efi_err("ZSTD-compressed data has an invalid frame header\n");
		return EFI_LOAD_ERROR;
	}

	*size = header.frameContentSize;
	return EFI_SUCCESS;
}

efi_status_t efi_zboot_decompress(const u8 *src, unsigned long src_len,
				  u8 *out, unsigned long outlen)
{
	size_t wksp_size = zstd_dctx_workspace_bound();
	efi_status_t status;
	zstd_dctx *dctx;
	void *wksp;
	size_t ret;
	int retval;

	status = efi_allocate_pages(wksp_size, (unsigned long *)&wksp,
				    ULONG_MAX);
	if (status != EFI_SUCCESS)
		return status;

	dctx = zstd_init_dctx(wksp, wksp_size);
	ret = zstd_decompress_dctx(dctx, out, outlen, src, src_len);
	efi_free(wksp_size, (unsigned long)wksp);

	retval = zstd_get_error_code(ret);
	if (retval || ret != outlen) {
		efi_err("ZSTD-decompression failed with status %d\n", retval);
		return EFI_LOAD_ERROR;
	}

	return EFI_SUCCESS;
}
