// SPDX-License-Identifier: GPL-2.0

#include <linux/efi.h>
#include <linux/unaligned.h>
#include <linux/zlib.h>

#include <asm/efi.h>

#include "efistub.h"

#include "inftrees.c"
#include "inffast.c"
#include "inflate.c"

efi_status_t efi_zboot_decompress_size(const u8 *src, unsigned long src_len,
				       unsigned long *size)
{
	if (src_len < 20)
		return EFI_LOAD_ERROR;

	/* the last 4 bytes of a GZIP stream carry the uncompressed size */
	*size = get_unaligned_le32(src + src_len - 4);
	return EFI_SUCCESS;
}

efi_status_t efi_zboot_decompress(const u8 *src, unsigned long src_len,
				  u8 *out, unsigned long outlen)
{
	struct z_stream_s stream = {};
	efi_status_t status;
	int rc;

	if (src_len < 20)
		return EFI_LOAD_ERROR;

	/* skip the 10 byte header, assume no recorded filename */
	stream.next_in = (Byte *)src + 10;
	stream.avail_in = src_len - 10;
	stream.next_out = out;
	stream.avail_out = outlen;

	status = efi_allocate_pages(zlib_inflate_workspacesize(),
				    (unsigned long *)&stream.workspace,
				    ULONG_MAX);
	if (status != EFI_SUCCESS)
		return status;

	rc = zlib_inflateInit2(&stream, -MAX_WBITS);
	if (rc == Z_OK) {
		for (;;) {
			rc = zlib_inflate(&stream, 0);
			if (rc != Z_STREAM_END || stream.avail_in <= 8)
				break;

			if (stream.avail_in < 28) {
				rc = Z_DATA_ERROR;
				break;
			}

			/* skip 8-byte trailer + next 10-byte GZIP header */
			stream.next_in += 18;
			stream.avail_in -= 18;
			rc = zlib_inflateReset(&stream);
			if (rc != Z_OK)
				break;
		}
		zlib_inflateEnd(&stream);
	}

	efi_free(zlib_inflate_workspacesize(), (unsigned long)stream.workspace);

	if (rc != Z_STREAM_END || stream.avail_in != 8 || stream.avail_out != 0) {
		efi_err("GZIP decompression failed with status %d\n", rc);
		return EFI_LOAD_ERROR;
	}

	return EFI_SUCCESS;
}
