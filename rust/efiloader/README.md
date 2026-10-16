# `efiloader`

These source files come from the Rust `efiloader` crate, version 0.2.0
(released 2026-12-07), hosted in the
<https://github.com/ardbiesheuvel/efiloader> repository, licensed under
"GPL-2.0" and only modified to remove its dependencies on other crates:

- `crc32.rs` replaces the `crc` crate with a bitwise implementation of
  the CRC32 that UEFI uses for its table headers and for the
  `CalculateCrc32()` boot service, i.e., the one used by zlib
  (CRC-32/ISO-HDLC).
- `heap.rs` replaces the `linked_list_allocator` crate with a minimal
  first fit heap, which implements the subset of its `Heap` API that the
  EFI pool allocator uses.

Apart from adding these files, this only involves changing the `use`
declarations and the CRC32 calls in `bootservices.rs`, `tableheader.rs`
and `poolalloc.rs`, and adding the module declarations to `lib.rs`. To
update the crate, copy the files from the `src` directory of the new
version, and reapply these changes, unless the new version includes
them already.

The crate implements the EFI boot services under which the kexec loader
for EFI images (`CONFIG_KEXEC_EFI_STUB`, see
`drivers/firmware/efi/kexec_efi_loader.c` and `rust/kexec_efi_glue.rs`)
runs the incoming kernel's EFI stub. Like upstream, it is built as Rust
2024 edition code, and it is linked into the `kexec_efi` loader
(`CONFIG_KEXEC_EFI_LOADER`) along with the glue code, the `alloc`
crate, and the global allocator shim that `alloc` expects, which is
provided by `rust/alloc_shim.rs`.

For copyright details, please see:

    https://github.com/ardbiesheuvel/efiloader/blob/0.2.0/README.md#license
    https://github.com/ardbiesheuvel/efiloader/blob/0.2.0/LICENSE
