#!/usr/bin/env python3
"""Show the asm_syscall_hook dynamic relocation in a resident-page ELF image."""
import argparse
from pathlib import Path
import struct

R_X86_64_GLOB_DAT = 6
DT_RELA, DT_RELASZ, DT_RELAENT = 7, 8, 9
DT_SYMTAB, DT_STRTAB, DT_STRSZ = 6, 5, 10
DEFAULT_ELF = next(
    (
        path
        for path in (
            Path(__file__).resolve().parent / "sys.so",
            *(parent / "evidence" / "sys.so" for parent in Path(__file__).resolve().parents),
        )
        if path.exists()
    ),
    Path(__file__).resolve().parent / "sys.so",
)


def parse(path, base):
    image = path.read_bytes()
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", image)
    if image[:4] != b"\x7fELF" or image[4:6] != b"\x02\x01":
        raise ValueError("expected little-endian ELF64")
    phoff, phentsize, phnum = header[5], header[9], header[10]
    phdrs = [
        struct.unpack_from("<IIQQQQQQ", image, phoff + i * phentsize)
        for i in range(phnum)
    ]

    def runtime_va_to_file_offset(address):
        va = address - base
        for p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ in phdrs:
            if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + va - p_vaddr
        raise ValueError(f"runtime address {hex(address)} is not backed by a PT_LOAD segment")

    dynamic = next(p for p in phdrs if p[0] == 2)
    tags = {}
    for off in range(dynamic[2], dynamic[2] + dynamic[5], 16):
        tag, value = struct.unpack_from("<qQ", image, off)
        if tag == 0:
            break
        tags[tag] = value

    rela_off = runtime_va_to_file_offset(tags[DT_RELA])
    symtab_off = runtime_va_to_file_offset(tags[DT_SYMTAB])
    strtab_off = runtime_va_to_file_offset(tags[DT_STRTAB])
    strings = image[strtab_off:strtab_off + tags[DT_STRSZ]]
    relaent = tags[DT_RELAENT]
    hits = []
    for off in range(rela_off, rela_off + tags[DT_RELASZ], relaent):
        r_offset, r_info, addend = struct.unpack_from("<QQq", image, off)
        symbol_index, relocation_type = r_info >> 32, r_info & 0xFFFFFFFF
        name_offset = struct.unpack_from("<I", image, symtab_off + symbol_index * 24)[0]
        end = strings.find(b"\0", name_offset)
        name = strings[name_offset:end].decode("utf-8", "replace")
        if r_offset == 0x4FC8 and name == "asm_syscall_hook":
            hits.append((r_offset, relocation_type, name, addend))
    assert hits == [(0x4FC8, R_X86_64_GLOB_DAT, "asm_syscall_hook", 0)]
    print(f"runtime_base={hex(base)}")
    print(f"rela_file_offset={hex(rela_off)} rela_size={hex(tags[DT_RELASZ])}")
    print("r_offset=0x4fc8 relocation=R_X86_64_GLOB_DAT symbol=asm_syscall_hook addend=0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, nargs="?", default=DEFAULT_ELF)
    parser.add_argument("--base", type=lambda x: int(x, 0), default=0x77afffdc1000)
    args = parser.parse_args()
    parse(args.elf, args.base)

