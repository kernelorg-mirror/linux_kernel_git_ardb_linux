// SPDX-License-Identifier: GPL-2.0

#include <linux/efi.h>
#include <linux/elf.h>
#include <linux/log2.h>
#include <linux/overflow.h>
#include <linux/pe.h>
#include <linux/unaligned.h>
#include <asm/efi.h>

#include "efistub.h"

static efi_status_t zboot_prepare_elf(unsigned long body_size,
				      unsigned long image_size,
				      unsigned long *head_buf,
				      unsigned long *head_size,
				      unsigned long *tail_size,
				      unsigned long *elf_align)
{
	unsigned long head_clen = _gzdata_start - _elfdata_start;
	unsigned long tail_clen = _elfdata_end - _gzdata_end;
	const Elf64_Phdr *phdr, *load = NULL;
	const Elf64_Ehdr *ehdr;
	unsigned long total;
	efi_status_t status;

	if (!IS_ENABLED(CONFIG_EFI_ZBOOT_ELF)) {
		*head_buf = *head_size = *tail_size = *elf_align = 0;
		return EFI_SUCCESS;
	}

	status = efi_zboot_decompress_size(_elfdata_start, head_clen,
					   head_size);
	if (status != EFI_SUCCESS)
		return status;

	if (*head_size < sizeof(Elf64_Ehdr))
		return EFI_LOAD_ERROR;

	status = efi_zboot_decompress_size(_gzdata_end, tail_clen,
					   tail_size);
	if (status != EFI_SUCCESS)
		return status;

	if (check_add_overflow(*head_size, body_size, &total) ||
	    check_add_overflow(total, *tail_size, &total))
		return EFI_LOAD_ERROR;

	status = efi_allocate_pages(*head_size, head_buf, ULONG_MAX);
	if (status != EFI_SUCCESS)
		return status;

	status = efi_zboot_decompress(_elfdata_start, head_clen,
				      (u8 *)*head_buf, *head_size);
	if (status != EFI_SUCCESS)
		goto err;

	ehdr = (const Elf64_Ehdr *)*head_buf;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr->e_ident[EI_CLASS] != ELF_CLASS ||
	    ehdr->e_ident[EI_DATA] != ELF_DATA ||
	    ehdr->e_machine != ELF_ARCH) {
		efi_err("Payload is not an ELF image for this architecture\n");
		status = EFI_LOAD_ERROR;
		goto err;
	}

	if (ehdr->e_phentsize != sizeof(Elf64_Phdr) ||
	    ehdr->e_phnum == 0 ||
	    ehdr->e_phoff > *head_size ||
	    ehdr->e_phnum > (*head_size - ehdr->e_phoff) / sizeof(Elf64_Phdr)) {
		efi_err("Unexpected ELF header layout\n");
		status = EFI_LOAD_ERROR;
		goto err;
	}

	phdr = (void *)*head_buf + ehdr->e_phoff;
	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type != PT_LOAD)
			continue;
		if (load) {
			efi_err("Multiple ELF PT_LOAD segments not supported\n");
			status = EFI_LOAD_ERROR;
			goto err;
		}
		load = &phdr[i];
	}

	if (!load || load->p_offset != *head_size ||
	    load->p_filesz != body_size ||
	    load->p_memsz != image_size ||
	    (load->p_align > 1 && !is_power_of_2(load->p_align))) {
		efi_err("Invalid ELF PT_LOAD header\n");
		status = EFI_LOAD_ERROR;
		goto err;
	}

	efi_info("ELF zboot payload detected\n");

	*elf_align = load->p_align;
	return EFI_SUCCESS;
err:
	efi_free(*head_size, *head_buf);
	return status;
}

static unsigned long alloc_preferred_address(unsigned long alloc_size,
					     unsigned long image_offset)
{
#ifdef EFI_KIMG_PREFERRED_ADDRESS
	efi_physical_addr_t efi_addr = EFI_KIMG_PREFERRED_ADDRESS;

	if (efi_addr < image_offset)
		return ULONG_MAX;

	efi_addr -= image_offset;
	if (efi_bs_call(allocate_pages, EFI_ALLOCATE_ADDRESS, EFI_LOADER_DATA,
			alloc_size / EFI_PAGE_SIZE, &efi_addr) == EFI_SUCCESS)
		return efi_addr;
#endif
	return ULONG_MAX;
}

void __weak efi_cache_sync_image(unsigned long image_base,
				 unsigned long alloc_size)
{
	// Provided by the arch to perform the cache maintenance necessary for
	// executable code loaded into memory to be safe for execution.
}

static
const struct efi_image_info *zboot_get_image_info(unsigned long image_base)
{
	extern const u32 efistub_image_info_offset;

	return (void *)image_base + efistub_image_info_offset;
}

static efi_status_t efi_zboot_remap_image(const struct efi_image_info *image_info,
					  unsigned long image_base,
					  unsigned long image_size)
{
	unsigned long code_size = efistub_kernel_codesize(image_info);

	efi_cache_sync_image(image_base, code_size);

	return efi_remap_image(image_base, image_size, code_size);
}

asmlinkage efi_status_t __efiapi
efi_zboot_entry(efi_handle_t handle, efi_system_table_t *systab)
{
	extern const u64 zboot_load_size;
	static efi_guid_t loaded_image_guid = LOADED_IMAGE_PROTOCOL_GUID;
	unsigned long head_buf, head_size, body_size, tail_size;
	unsigned long image_size, elf_align, align, image_offset;
	unsigned long alloc_size, alloc_base, image_base, image_end, alloc_end;
	char *cmdline_ptr __free(efi_pool) = NULL;
	efi_loaded_image_t *image;
	efi_status_t status;

	WRITE_ONCE(efi_system_table, systab);

	status = efi_bs_call(handle_protocol, handle,
			     &loaded_image_guid, (void **)&image);
	if (status != EFI_SUCCESS) {
		efi_err("Failed to locate parent's loaded image protocol\n");
		return status;
	}

	status = efi_handle_cmdline(image, &cmdline_ptr);
	if (status != EFI_SUCCESS)
		return status;

	if (IS_ENABLED(CONFIG_FGKASLR) && IS_ENABLED(CONFIG_EFI_ZBOOT_ELF))
		efi_fgkaslr_parse_cmdline(cmdline_ptr);

	efi_info("Decompressing Linux Kernel...\n");

	if (zboot_load_size != (unsigned long)zboot_load_size)
		return EFI_LOAD_ERROR;
	image_size = zboot_load_size;

	status = efi_zboot_decompress_size(_gzdata_start,
					   _gzdata_end - _gzdata_start,
					   &body_size);
	if (status != EFI_SUCCESS)
		return status;
	if (!body_size || body_size > image_size)
		return EFI_LOAD_ERROR;

	status = zboot_prepare_elf(body_size, image_size, &head_buf,
				   &head_size, &tail_size, &elf_align);
	if (status != EFI_SUCCESS)
		return status;

	align = max_t(unsigned long, efi_get_kimg_min_align(),
		      max_t(unsigned long, elf_align, EFI_ALLOC_ALIGN));
	image_offset = round_up(head_size, align);
	alloc_size = round_up(image_offset + max(body_size + tail_size, image_size),
			      EFI_ALLOC_ALIGN);

	// If the architecture has a preferred address for the image,
	// try that first.
	alloc_base = alloc_preferred_address(alloc_size, image_offset);
	if (alloc_base == ULONG_MAX) {
		u32 seed = U32_MAX;

		if (!IS_ENABLED(CONFIG_RANDOMIZE_BASE)) {
			// Setting the random seed to 0x0 is the same as
			// allocating as low as possible
			seed = 0;
		} else if (efi_nokaslr) {
			efi_info("KASLR disabled on kernel command line\n");
		} else {
			status = efi_get_random_bytes(sizeof(seed), (u8 *)&seed);
			if (status == EFI_NOT_FOUND) {
				efi_info("EFI_RNG_PROTOCOL unavailable\n");
				efi_nokaslr = true;
			} else if (status != EFI_SUCCESS) {
				efi_err("efi_get_random_bytes() failed (0x%lx)\n",
					status);
				efi_nokaslr = true;
			}
		}

		align = max_t(unsigned long, efi_get_kimg_min_align(),
			      max_t(unsigned long, elf_align, EFI_ALLOC_ALIGN));
		image_offset = round_up(head_size, align);
		alloc_size = round_up(image_offset + max(body_size + tail_size, image_size),
				      EFI_ALLOC_ALIGN);

		status = efi_random_alloc(alloc_size, align, &alloc_base,
					  seed, EFI_LOADER_CODE, 0, EFI_ALLOC_LIMIT);
		if (status != EFI_SUCCESS) {
			efi_err("Failed to allocate memory\n");
			efi_free(head_size, head_buf);
			return status;
		}
	}

	image_base = alloc_base + image_offset;
	if (head_size) {
		memcpy((void *)(image_base - head_size), (void *)head_buf,
		       head_size);
		efi_free(head_size, head_buf);
	}

	status = efi_zboot_decompress(_gzdata_start,
				      _elfdata_end - _gzdata_start,
				      (u8 *)image_base, body_size + tail_size);
	if (status != EFI_SUCCESS) {
		efi_free(alloc_size, alloc_base);
		return status;
	}

	if (IS_ENABLED(CONFIG_FGKASLR) && head_size) {
		status = efi_zboot_fgkaslr_apply((void *)(image_base - head_size),
						 head_size + body_size + tail_size);
		if (status != EFI_SUCCESS) {
			efi_free(alloc_size, alloc_base);
			return status;
		}
	}

	if (image_size > body_size)
		memset((void *)(image_base + body_size), 0,
		       image_size - body_size);

	efi_free(image_offset, alloc_base);

	alloc_end = alloc_base + alloc_size;
	image_end = round_up(image_base + image_size, EFI_ALLOC_ALIGN);
	if (alloc_end > image_end)
		efi_free(alloc_end - image_end, image_end);

	auto image_info = zboot_get_image_info(image_base);
	status = efi_zboot_remap_image(image_info, image_base, image_size) ?:
		 efi_stub_common(handle, image, image_info, cmdline_ptr);

	efi_free(image_size, image_base);
	return status;
}
