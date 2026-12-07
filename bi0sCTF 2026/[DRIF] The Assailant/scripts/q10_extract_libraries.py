from pathlib import Path
import hashlib
import struct
import q9_map_addresses as q9

PAGE = 4096
OUT = Path(__file__).resolve().parent

def virt_to_phys(va):
    pgd_va = q9.qword(q9.read_phys((q9.mm - q9.BASE) + 120, 8))
    table = pgd_va - q9.BASE
    indexes = ((va >> 39) & 0x1FF, (va >> 30) & 0x1FF, (va >> 21) & 0x1FF, (va >> 12) & 0x1FF)
    for level, index in enumerate(indexes):
        entry = q9.qword(q9.read_phys(table + index * 8, 8))
        if not entry & 1:
            return None
        if level == 1 and entry & 0x80:
            return (entry & 0x000FFFFFC0000000) + (va & 0x3FFFFFFF)
        if level == 2 and entry & 0x80:
            return (entry & 0x000FFFFFFFE00000) + (va & 0x1FFFFF)
        table = entry & 0x000FFFFFFFFFF000
    return table + (va & 0xFFF)

for name in (".mod", ".sys"):
    maps = [(start, end, page_off) for start, end, page_off, fname in q9.vmas.values() if fname == name]
    pages = {}
    for start, end, page_off in maps:
        for i in range((end - start) // PAGE):
            file_page = page_off + i
            pa = virt_to_phys(start + i * PAGE)
            if pa is not None:
                data = q9.read_phys(pa, PAGE)
                if len(data) == PAGE:
                    pages[file_page] = data
    if not pages:
        raise RuntimeError(f"No resident pages found for {name}")
    blob = bytearray((max(pages) + 1) * PAGE)
    for file_page, data in pages.items():
        blob[file_page * PAGE : (file_page + 1) * PAGE] = data
    path = OUT / f"{name[1:]}.so"
    path.write_bytes(blob)
    print(name, "maps", [(hex(a), hex(b), hex(o)) for a, b, o in maps],
          "pages", sorted(pages), "bytes", len(blob), "sha256", hashlib.sha256(blob).hexdigest(),
          "elf", blob[:4] == b"\x7fELF", "saved", path)
