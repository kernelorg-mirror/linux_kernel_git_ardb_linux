.. SPDX-License-Identifier: GPL-2.0

======================
EFI zboot Image Format
======================

Overview
========

``CONFIG_EFI_ZBOOT`` builds the bootable Linux kernel image (``vmlinuz.efi``)
as a self-decompressing PE/COFF UEFI application that carries the compressed
kernel payload inside its read-only data and decompresses it into memory at
boot time. It is supported on architectures that use the generic EFI boot stub
(currently arm64, RISC-V, and LoongArch).

An EFI zboot image supports two ways of booting:

1. **Execution as a UEFI application**: UEFI firmware or a UEFI boot loader
   loads and starts ``vmlinuz.efi`` via the standard ``LoadImage()`` and
   ``StartImage()`` boot services. The embedded zboot stub allocates memory
   for the uncompressed kernel, decompresses the payload into place, updates
   memory permissions, and enters the kernel's common EFI stub boot path
   directly without invoking ``LoadImage()`` a second time on the inner
   payload. Consequently, a single PE/COFF Authenticode signature on the outer
   ``vmlinuz.efi`` binary covers both the decompressor stub and the embedded
   kernel payload under UEFI Secure Boot.

2. **Direct payload extraction by non-EFI loaders**: Boot loaders, hypervisors,
   virtual machine monitors (such as QEMU), and ``kexec`` implementations that
   do not execute UEFI applications can parse the fixed zboot header at the
   start of the file to locate the embedded compressed stream, determine the
   compression algorithm and payload type, and decompress and load the inner
   kernel image directly.


Header Layout
=============

The first 64 bytes (``0x00``--``0x3f``) of an EFI zboot image serve as both the
MS-DOS stub header required by PE/COFF and the zboot metadata header
(implemented in ``drivers/firmware/efi/libstub/zboot-header.S``). All integer
fields are little-endian::

	struct efi_zboot_header {
		__le16	mz_magic;		/* 0x00: "MZ" (0x5a4d) */
		__le16	zero;			/* 0x02: 0x0000 */
		char	image_type[4];		/* 0x04: "zimg" */
		__le32	payload_offset;		/* 0x08: offset to compressed payload */
		__le32	payload_size;		/* 0x0c: size of compressed payload */
		__le64	load_size;		/* 0x10: in-memory size of kernel payload */
		char	comp_type[8];		/* 0x18: NUL-terminated compression type */
		__le32	elf_offset;		/* 0x20: offset to compressed ELF image (or 0) */
		__le32	elf_size;		/* 0x24: size of compressed ELF image (or 0) */
		u8	reserved[16];		/* 0x28: reserved (0) */
		__le32	linux_pe_magic;		/* 0x38: LINUX_PE_MAGIC (0x818223cd) */
		__le32	pe_header_offset;	/* 0x3c: offset to PE/COFF header */
	};

Field descriptions:

========  ======  =============================================================
Offset    Size    Description
========  ======  =============================================================
``0x00``  2       ``IMAGE_DOS_SIGNATURE`` (``0x5a4d``, ASCII ``"MZ"``).
``0x02``  2       Zero (``0x0000``). Together with offset ``0x00``, emitted as
                  a 32-bit little-endian ``0x00005a4d`` word.
``0x04``  4       ``"zimg"`` (ASCII, not NUL-terminated), identifying an EFI
                  zboot compressed image.
``0x08``  4       ``payload_offset``: unsigned 32-bit byte offset from the
                  beginning of the file to the start of the compressed flat
                  binary kernel payload.
``0x0c``  4       ``payload_size``: unsigned 32-bit length in bytes of the
                  compressed flat binary payload at ``payload_offset``.
``0x10``  8       ``load_size``: unsigned 64-bit in-memory size in bytes of the
                  uncompressed flat binary / ``PT_LOAD`` kernel payload
                  (including ``.bss`` and any other trailing uninitialized
                  memory regions, i.e., ``_end - _text`` / ``p_memsz``). ``0``
                  in older images, which instead carry the uncompressed size as
                  a ``__le32`` at the end of the payload (see below).
``0x18``  8       ``comp_type``: NUL-terminated ``char[8]`` ASCII string naming
                  the compression algorithm (zero-padded). Currently defined
                  values are ``"gzip"`` and ``"zstd"``.
``0x20``  4       ``elf_offset``: unsigned 32-bit byte offset from the
                  beginning of the file to the start of the compressed ELF
                  kernel image when ``CONFIG_EFI_ZBOOT_ELF=y``; ``0`` when no
                  ELF image is present.
``0x24``  4       ``elf_size``: unsigned 32-bit length in bytes of the
                  compressed ELF kernel image at ``elf_offset`` when
                  ``CONFIG_EFI_ZBOOT_ELF=y``; ``0`` when no ELF image is
                  present.
``0x28``  16      Reserved for future use; zero-filled.
``0x38``  4       ``LINUX_PE_MAGIC`` (``0x818223cd``), identifying a Linux
                  EFI bootable PE/COFF image for the architecture given in the
                  PE/COFF machine type field.
``0x3c``  4       ``pe_header_offset`` (``e_lfanew``): unsigned 32-bit byte
                  offset from the beginning of the file to the PE/COFF
                  ``IMAGE_NT_HEADERS`` structure (``"PE\0\0"``).
========  ======  =============================================================


Compression Formats
===================

The byte range ``[payload_offset, payload_offset + payload_size)`` (and, when
present, ``[elf_offset, elf_offset + elf_size)``) contains a self-contained
compressed stream; standard tools (``gzip -t``, ``zstd -t``) can validate or
decompress either slice directly.

Supported compression types (``comp_type``):

``"gzip"`` (``CONFIG_KERNEL_GZIP``)
    RFC 1952 GZIP stream generated with ``gzip -n -f -9`` (10-byte header with
    no recorded filename, raw DEFLATE body, CRC-32, and trailing 32-bit
    little-endian ``ISIZE``). Loaders and the built-in GZIP zboot decompressor
    obtain the uncompressed size of a single-member GZIP stream from its final
    4 bytes (``ISIZE``).

``"zstd"`` (``CONFIG_KERNEL_ZSTD``)
    RFC 8878 Zstandard stream generated with ``zstd -22 --ultra`` and (when
    ``load_size != 0``) ``--stream-size`` (window size up to 128 MiB,
    decompressed in a single pass with a frame content checksum). Because
    ``--stream-size`` supplies the exact uncompressed input length,
    ``frameContentSize`` is recorded in the Zstandard frame header of each frame
    and retrieved via the Zstandard frame inspection API (e.g.,
    ``ZSTD_getFrameHeader()`` or ``ZSTD_getFrameContentSize()``).


Payload Layouts
===============

Flat Binary Payloads (``CONFIG_EFI_ZBOOT_ELF=n``)
-------------------------------------------------

When ``CONFIG_EFI_ZBOOT_ELF`` is disabled, ``elf_offset`` and ``elf_size`` are
``0``, and ``[payload_offset, payload_offset + payload_size)`` holds the
architecture's flat binary boot image (such as ``Image`` on arm64 and RISC-V,
or the binary ``vmlinux.efi`` payload on LoongArch).

When ``load_size`` is non-zero, the compressed stream covers only the
initialized image contents (``_edata - _text``); trailing uninitialized regions
such as ``.bss`` are not padded into the stream at build time. ``load_size``
records the full in-memory image size (``_end - _text``, matching the image size
in the architecture boot header), so loaders allocate a suitably aligned buffer
of ``load_size`` bytes, decompress ``[payload_offset, payload_offset +
payload_size)`` into the start of that buffer, and zero-fill the trailing
``[uncompressed_size, load_size)`` region before booting according to the target
architecture's boot protocol.

In older images where ``load_size == 0x0``, the flat binary image was
zero-padded at build time to include ``.bss`` (``_end - _text``), and its
uncompressed size is stored as a 32-bit little-endian integer (``__le32``) at
the end of the payload:

- For ``"gzip"``, this is the standard RFC 1952 ``ISIZE`` trailer in the final
  4 bytes of the stream (at file offset ``payload_offset + payload_size - 4``).
- For other compression types (such as ``"zstd"``, where older builds did not
  record ``frameContentSize`` in the frame header), the ``__le32`` uncompressed
  size is appended immediately after the compressed stream at file offset
  ``payload_offset + payload_size`` (excluded from ``payload_size`` so
  ``[payload_offset, payload_offset + payload_size)`` remains a valid compressed
  stream).

ELF Payloads (``CONFIG_EFI_ZBOOT_ELF=y``)
-----------------------------------------

When ``CONFIG_EFI_ZBOOT_ELF=y`` (64-bit only), ``elf_offset`` and ``elf_size``
are non-zero and locate a compressed 64-bit ELF ``vmlinux`` image stripped of
debug symbols, ``.comment``, ``.note``, and ``.note.gnu.build-id`` sections,
while ``image_type`` remains ``"zimg"``, ``[payload_offset, payload_offset +
payload_size)`` continues to describe the compressed flat binary kernel image
(of uncompressed length ``p_filesz``), and ``load_size`` records the segment's
full in-memory size (``p_memsz``).

From the perspective of the image format, ``[elf_offset, elf_offset +
elf_size)`` and ``[payload_offset, payload_offset + payload_size)`` are
independent compressed streams and **do not necessarily overlap** in the file:

- **Flat-binary ``"zimg"`` loaders** read ``[payload_offset, payload_offset +
  payload_size)``, allocate a suitably aligned buffer of ``load_size`` bytes,
  zero-fill any trailing ``[uncompressed_size, load_size)`` ``.bss`` tail, and
  ignore ``elf_offset`` and ``elf_size``.
- **ELF-aware loaders** check ``elf_offset != 0 && elf_size != 0`` and extract
  ``[elf_offset, elf_offset + elf_size)`` without assuming any positional
  relationship or overlap with ``[payload_offset, payload_offset +
  payload_size)``.

Embedded ELF images adhere to the following rules:

- The ELF header (``Elf64_Ehdr``) matches the target architecture's class,
  endianness, and ``e_machine`` type.
- Only a single ``PT_LOAD`` segment is permitted (with
  ``0 < p_filesz <= p_memsz == load_size``), whose
  ``[p_offset, p_offset + p_filesz)`` file contents form the complete
  initialized flat binary kernel image (including any architecture ``PT_NOTE``
  sections). Beyond ``p_offset`` locating the segment data within the ELF file,
  only the size (``p_filesz``, ``p_memsz``) and alignment (``p_align``) fields
  are relevant; ``p_vaddr``, ``p_paddr``, and ``p_flags`` are disregarded.
- Decompressing the ELF image as a whole into memory at ``elf_base`` such that
  ``elf_base + p_offset`` satisfies ``p_align``, and zero-filling
  ``[p_filesz, p_memsz)`` past ``elf_base + p_offset``, produces the
  ready-to-run binary kernel image in memory at ``elf_base + p_offset``.

To avoid duplicating the compressed kernel image when the single ``PT_LOAD``
segment matches the flat binary image, the Linux build splits the stripped ELF
file around ``[p_offset, p_offset + p_filesz)`` into three independently
compressed chunks (``.gzdata.head``, ``.gzdata``, and ``.gzdata.tail``) placed
contiguously in the linker script so that ``[payload_offset, payload_offset +
payload_size)`` points to the middle ``PT_LOAD`` chunk while ``[elf_offset,
elf_offset + elf_size)`` spans all three chunks. The built-in EFI zboot stub
inspects the ELF header chunk for ``p_align``, copies it ahead
of ``image_base``, and decompresses the remaining payload in a single pass so
``image_base = elf_base + p_offset`` satisfies the required alignment, before
zeroing ``[p_filesz, p_memsz)`` and freeing the surrounding ELF prefix and
trailer pages.


Outer PE/COFF Image Structure
=============================

For UEFI firmware and Secure Boot tooling, the outer ``vmlinuz.efi`` binary is
a standard PE32/PE32+ ``IMAGE_SUBSYSTEM_EFI_APPLICATION`` image with:

- **Machine type**: ``IMAGE_FILE_MACHINE_ARM64``,
  ``IMAGE_FILE_MACHINE_RISCV32``, ``IMAGE_FILE_MACHINE_RISCV64``,
  ``IMAGE_FILE_MACHINE_LOONGARCH32``, or ``IMAGE_FILE_MACHINE_LOONGARCH64``.
- **Image version**: ``LINUX_EFISTUB_MAJOR_VERSION`` /
  ``LINUX_EFISTUB_MINOR_VERSION`` in the PE optional header, advertising Linux
  EFI stub capabilities (such as ``LINUX_EFI_INITRD_MEDIA_GUID`` initrd
  loading).
- **Memory protection flags**: ``IMAGE_DLLCHARACTERISTICS_NX_COMPAT`` is set,
  and when architecture forward-edge CFI (such as arm64 BTI) is enabled, the PE
  debug directory carries an ``IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`` entry
  with ``IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT``.
- **Sections**:

  - ``.text`` (4 KiB aligned, read/execute): decompressor stub code and
    read-only data, including the embedded compressed payload.
  - ``.sbat`` (optional, 4 KiB aligned, read-only/discardable): embedded SBAT
    Secure Boot revocation metadata when ``CONFIG_EFI_SBAT_FILE`` is set.
  - ``.data`` (4 KiB virtual alignment, 512-byte file alignment, read/write):
    initialized data and ``.bss`` workspace for the zboot stub.
