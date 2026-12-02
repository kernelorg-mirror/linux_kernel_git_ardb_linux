.. SPDX-License-Identifier: GPL-2.0

======================
EFI zboot Image Format
======================

Overview
========

An EFI zboot image (``vmlinuz.efi``) is a self-decompressing PE/COFF UEFI
application that carries a compressed kernel payload inside its read-only data
and decompresses it into memory at boot time.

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

The sections up to and including `Outer PE/COFF Image Structure`_ describe the
image format itself, i.e., what a conforming image may contain and how loaders
must interpret it. The `Linux Implementation`_ section describes which of the
permitted options the Linux build actually uses, and how this depends on the
kernel configuration.


Header Layout
=============

The first 64 bytes (``0x00``--``0x3f``) of an EFI zboot image serve as both the
MS-DOS stub header required by PE/COFF and the zboot metadata header. All
integer fields are little-endian::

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
``0x02``  2       Zero (``0x0000``). Together with offset ``0x00``, this forms
                  a 32-bit little-endian ``0x00005a4d`` word.
``0x04``  4       ``"zimg"`` (ASCII, not NUL-terminated), identifying an EFI
                  zboot compressed image.
``0x08``  4       ``payload_offset``: unsigned 32-bit byte offset from the
                  beginning of the file to the start of the compressed flat
                  binary kernel payload.
``0x0c``  4       ``payload_size``: unsigned 32-bit length in bytes of the
                  compressed flat binary payload at ``payload_offset``.
``0x10``  8       ``load_size``: unsigned 64-bit in-memory size in bytes of the
                  uncompressed kernel image, including ``.bss`` and any other
                  trailing uninitialized memory regions, or ``0`` if the load
                  size must be derived from the payload instead (see
                  `Load Size Derived From The Payload`_).
``0x18``  8       ``comp_type``: NUL-terminated ``char[8]`` ASCII string naming
                  the compression algorithm (zero-padded). Defined values are
                  ``"gzip"`` and ``"zstd"``.
``0x20``  4       ``elf_offset``: unsigned 32-bit byte offset from the
                  beginning of the file to the start of the compressed ELF
                  kernel image, or ``0`` if the image does not carry one.
``0x24``  4       ``elf_size``: unsigned 32-bit length in bytes of the
                  compressed ELF kernel image at ``elf_offset``, or ``0`` if
                  the image does not carry one.
``0x28``  16      Reserved for future use; must be zero.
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
present, ``[elf_offset, elf_offset + elf_size)``) contains self-contained
compressed data of the type given by ``comp_type``, which standard tools
(``gzip -t``, ``zstd -t``) can validate or decompress directly:

- The flat binary payload at ``payload_offset`` must consist of a single
  stream, i.e., a single GZIP member or a single Zstandard frame, so that its
  uncompressed size can be obtained as described below.
- The ELF image at ``elf_offset`` may consist of multiple concatenated streams
  (GZIP members or Zstandard frames), which decompress to the concatenation of
  their contents.

``"gzip"``
    RFC 1952 GZIP. The final 4 bytes of each member (``ISIZE``) carry its
    uncompressed size as a 32-bit little-endian integer, and so the
    uncompressed size of the flat binary payload can be obtained from the final
    4 bytes of ``[payload_offset, payload_offset + payload_size)``.

``"zstd"``
    RFC 8878 Zstandard. In images with a non-zero ``load_size``, each frame
    records its uncompressed size (``frameContentSize``) in the frame header,
    where it can be retrieved via the Zstandard frame inspection API (e.g.,
    ``ZSTD_getFrameHeader()`` or ``ZSTD_getFrameContentSize()``).


Payload
=======

``[payload_offset, payload_offset + payload_size)`` holds the compressed flat
binary kernel image for the target architecture, i.e., an image that can be
booted according to the architecture's native boot protocol (such as ``Image``
on arm64 and RISC-V).

When ``load_size`` is non-zero, the payload decompresses to the initialized part
of the image only, which may be shorter than ``load_size``. Loaders allocate a
suitably aligned buffer of ``load_size`` bytes, decompress the payload into the
start of that buffer, and zero-fill the trailing ``[uncompressed_size,
load_size)`` region before booting according to the target architecture's boot
protocol.

Load Size Derived From The Payload
----------------------------------

When ``load_size`` is ``0x0``, the payload decompresses to the full in-memory
image including its zero-initialized tail (such as ``.bss``), and so the load
size equals the uncompressed size of the payload. It is stored as a 32-bit
little-endian integer (``__le32``) at the end of the payload, and can be
obtained as follows:

- For ``"gzip"``, it is the standard RFC 1952 ``ISIZE`` trailer in the final
  4 bytes of the stream, i.e., at file offset
  ``payload_offset + payload_size - 4``.
- For other compression types (such as ``"zstd"``, where ``frameContentSize``
  is not necessarily recorded in the frame header in this case), it is
  appended immediately after the compressed stream, i.e., at file offset
  ``payload_offset + payload_size``. These 4 bytes are not included in
  ``payload_size``, so that ``[payload_offset, payload_offset + payload_size)``
  remains a valid compressed stream.

The loader then proceeds as described above, using the size thus obtained as
the load size.


ELF Image
=========

An image may optionally carry a compressed ELF image of the kernel in addition
to the flat binary payload, in which case ``elf_offset`` and ``elf_size`` are
non-zero, while ``image_type`` remains ``"zimg"`` and ``[payload_offset,
payload_offset + payload_size)`` continues to describe the compressed flat
binary kernel image.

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

The two may overlap, however, i.e., ``[payload_offset, payload_offset +
payload_size)`` may lie within ``[elf_offset, elf_offset + elf_size)`` as one of
the concatenated streams that make up the ELF image, so that the compressed
flat binary kernel image is not duplicated in the file. Only in that case, the
embedded ELF image adheres to the following rules, so that the flat binary
payload decompresses to its *payload section* and ``load_size`` records the
full in-memory extent of its ``PT_LOAD`` segments:

- The ELF header matches the target architecture's class, endianness, and
  ``e_machine`` type.
- One or more ``PT_LOAD`` segments are present, with ``0 < p_filesz <=
  p_memsz`` for each. Ordering them by ``p_offset`` as ``first`` through
  ``last``, the *payload section* is the file range ``[first.p_offset,
  last.p_offset + last.p_filesz)``, which contains the file contents of all
  ``PT_LOAD`` segments and forms the complete initialized flat binary kernel
  image (including any architecture ``PT_NOTE`` sections).
- Any number of ``PT_LOAD`` segments is permitted within the payload section,
  provided that their file and memory representations are mutually
  consistent, i.e., copying the payload section verbatim to ``image_base`` and
  zero-filling the remainder up to ``load_size`` places every segment at its
  correct relative address with its correct contents. Specifically:

  - ``p_vaddr - p_offset`` is identical for all ``PT_LOAD`` segments, so that
    each segment resides at ``image_base + (p_vaddr - first.p_vaddr)`` in
    memory;
  - the in-memory ranges ``[p_vaddr, p_vaddr + p_memsz)`` of the segments do
    not overlap;
  - for all segments other than ``last``, any bytes of the payload section
    that correspond to the zero-initialized ``[p_filesz, p_memsz)`` part of a
    segment are zero;
  - ``load_size == last.p_vaddr + last.p_memsz - first.p_vaddr``.

  Beyond these relative constraints and ``p_offset`` locating the segment
  data within the ELF file, only the size (``p_filesz``, ``p_memsz``) and
  alignment (``p_align``) fields are relevant; the absolute values of
  ``p_vaddr``, as well as ``p_paddr`` and ``p_flags``, are disregarded.
- Decompressing the ELF image as a whole into memory at ``elf_base`` such that
  ``image_base = elf_base + first.p_offset`` satisfies the largest ``p_align``
  of all ``PT_LOAD`` segments, and zero-filling ``[last.p_offset +
  last.p_filesz - first.p_offset, load_size)`` past ``image_base``, produces
  the ready-to-run binary kernel image in memory at ``image_base``.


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
  and when the image supports architecture forward-edge CFI (such as arm64
  BTI), the PE debug directory carries an
  ``IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`` entry with
  ``IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT``.
- **Sections**:

  - ``.text`` (4 KiB aligned, read/execute): decompressor stub code and
    read-only data, including the embedded compressed payload.
  - ``.sbat`` (optional, 4 KiB aligned, read-only/discardable): embedded SBAT
    Secure Boot revocation metadata.
  - ``.data`` (4 KiB virtual alignment, 512-byte file alignment, read/write):
    initialized data and ``.bss`` workspace for the zboot stub.


Linux Implementation
====================

This section describes how the Linux build produces EFI zboot images, and which
of the options permitted by the image format it uses. Loaders should not rely on
any of the behavior described here.

General
-------

``CONFIG_EFI_ZBOOT`` builds ``vmlinuz.efi`` as an EFI zboot image on
architectures that use the generic EFI boot stub (currently arm64, RISC-V, and
LoongArch). The header is emitted by
``drivers/firmware/efi/libstub/zboot-header.S``, and the image is linked using
``drivers/firmware/efi/libstub/zboot.lds``. ``CONFIG_EFI_SBAT_FILE`` embeds
the given file as the ``.sbat`` section, and on arm64,
``CONFIG_ARM64_BTI_KERNEL`` sets
``IMAGE_DLLCHARACTERISTICS_EX_FORWARD_CFI_COMPAT``.

Compression
-----------

``CONFIG_KERNEL_GZIP`` selects ``"gzip"``, using ``gzip -n -f -9`` (i.e., a
10-byte header with no recorded filename). ``CONFIG_KERNEL_ZSTD`` selects
``"zstd"``, using ``zstd -22 --ultra`` with a window size of up to 128 MiB and
a frame content checksum. ``--stream-size`` supplies the exact uncompressed
input length, so that ``frameContentSize`` is recorded in the frame header.

Flat Binary Payload
-------------------

The payload is the architecture's flat binary boot image (``Image`` on arm64
and RISC-V, or the binary ``vmlinux.efi`` on LoongArch). It covers the
initialized image contents only (``_edata - _text``), and ``load_size`` is set
to the full in-memory image size (``_end - _text``, matching the image size in
the architecture boot header). Kernels predating the ``load_size`` field
leave it ``0x0`` instead, and zero-pad the payload at build time to ``_end -
_text``, appending its size after the compressed stream for ``"zstd"``.

ELF Image Support
-----------------

``CONFIG_EFI_ZBOOT_ELF`` (currently arm64 only) embeds the ELF ``vmlinux``
image, stripped of debug symbols and of the ``.comment``, ``.note``, and
``.note.gnu.build-id`` sections. When it is disabled, ``elf_offset`` and
``elf_size`` are ``0``.

Although the image format permits multiple ``PT_LOAD`` segments, the Linux
build currently only supports a single ``PT_LOAD`` segment, and fails if
``vmlinux`` contains more than one. Likewise, the built-in EFI zboot stub only
accepts that layout.

To avoid duplicating the compressed kernel image, the Linux build splits the
stripped ELF file around the payload section into three independently
compressed chunks (``.gzdata.head``, ``.gzdata``, and ``.gzdata.tail``) placed
contiguously in the linker script, so that ``[payload_offset, payload_offset +
payload_size)`` points to the middle (payload section) chunk while
``[elf_offset, elf_offset + elf_size)`` spans all three chunks as three
concatenated compressed streams. The built-in EFI zboot stub
inspects the ELF header chunk for the ``PT_LOAD`` alignment, copies it ahead of
``image_base``, and decompresses the remaining payload in a single pass so that
``image_base = elf_base + p_offset`` satisfies the required alignment, before
zeroing the trailing uninitialized region up to ``load_size`` and freeing the
surrounding ELF prefix and trailer pages.
