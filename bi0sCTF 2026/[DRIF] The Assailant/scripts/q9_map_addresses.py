from pathlib import Path
import mmap
import os
import struct

# shortcut: this parser uses the BTF layout and direct-map base validated for this dump.
BASE = 0xFFFF8EE000000000
PID = 3521
TASK_PID_OFF, TASK_COMM_OFF, TASK_MM_OFF = 2800, 3344, 2680
MM_TREE_ROOT_OFF = 72
VMA_START, VMA_END, VMA_PGOFF, VMA_FILE = 0, 8, 80, 88
FILE_PATH, PATH_DENTRY, DENTRY_NAME_PTR = 64, 8, 40
DEFAULT_MEMORY = next(
    (
        parent / "assailant_handout" / "memory_extract" / "memorydump.raw"
        for parent in Path(__file__).resolve().parents
        if (parent / "assailant_handout" / "memory_extract" / "memorydump.raw").exists()
    ),
    Path(__file__).resolve().parents[1] / "assailant_handout" / "memory_extract" / "memorydump.raw",
)
MEMORY = Path(os.environ.get("ASSAILANT_MEMORY", DEFAULT_MEMORY))

with MEMORY.open("rb") as f:
    image = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

segments = []
off = 0
while off + 32 <= len(image):
    magic, version, start, end, _ = struct.unpack_from("<IIQQQ", image, off)
    if magic != 0x4C694D45 or version != 1:
        break
    data_off = off + 32
    segments.append((data_off, start, end))
    off = data_off + end - start + 1

def read_phys(physical, length):
    for data_off, start, end in segments:
        if start <= physical <= end and physical + length - 1 <= end:
            pos = data_off + physical - start
            return image[pos : pos + length]
    return b""

def read_va(address, length):
    return read_phys(address - BASE, length)

def qword(data, offset=0):
    return struct.unpack_from("<Q", data, offset)[0]


def find_sleep_task():
    candidates = []
    needle = b"sleep\0"
    for data_off, start, end in segments:
        stop = data_off + end - start + 1
        pos = image.find(needle, data_off, stop)
        while pos >= 0:
            physical_name = start + pos - data_off
            physical_task = physical_name - TASK_COMM_OFF
            task_data = read_phys(physical_task, TASK_COMM_OFF + 16)
            if len(task_data) == TASK_COMM_OFF + 16:
                pid = struct.unpack_from("<I", task_data, TASK_PID_OFF)[0]
                comm = task_data[TASK_COMM_OFF : TASK_COMM_OFF + 16].split(b"\0", 1)[0]
                mm_ptr = qword(task_data, TASK_MM_OFF)
                if pid == PID and comm == b"sleep" and mm_ptr >= BASE:
                    root = qword(read_phys(mm_ptr - BASE + MM_TREE_ROOT_OFF, 8))
                    if root >= BASE:
                        candidates.append((physical_task, task_data, mm_ptr))
            pos = image.find(needle, pos + 1, stop)
    if len(candidates) != 1:
        raise RuntimeError(f"expected one PID {PID} sleep task, found {len(candidates)}")
    return candidates[0]


TASK_PHYS, task, mm = find_sleep_task()
print(f"task_struct candidate: physical={hex(TASK_PHYS)} pid={PID} comm=sleep")
assert struct.unpack_from("<I", task, TASK_PID_OFF)[0] == PID
assert task[TASK_COMM_OFF : TASK_COMM_OFF + 6].split(b"\0", 1)[0] == b"sleep"
mm = qword(task, TASK_MM_OFF)
root = qword(read_phys(mm - BASE + MM_TREE_ROOT_OFF, 8))
vmas, seen = {}, set()

def vma_info(address):
    data = read_va(address, 104)
    if len(data) < 104:
        return None
    start, end = qword(data, VMA_START), qword(data, VMA_END)
    if not (0x10000 <= start < end < 0x800000000000 and start % 4096 == 0 and end % 4096 == 0):
        return None
    file_ptr, page_off = qword(data, VMA_FILE), qword(data, VMA_PGOFF)
    name = ""
    if file_ptr >= BASE:
        dentry = qword(read_va(file_ptr + FILE_PATH, 16), PATH_DENTRY)
        qstr = read_va(dentry + 32, 16) if dentry >= BASE else b""
        name_ptr = qword(qstr, 8) if len(qstr) == 16 else 0
        if name_ptr >= BASE:
            name = read_va(name_ptr, 128).split(b"\0", 1)[0].decode("utf-8", "replace")
    return start, end, page_off, name

def walk(node, layout, parent=None, depth=0):
    node &= ~0xFF
    key = (node, layout)
    if key in seen or depth > 8 or len(seen) > 5000:
        return
    data = read_va(node, 256)
    if len(data) < 256 or (parent is not None and (qword(data) & ~0xFF) != (parent & ~0xFF)):
        return
    seen.add(key)
    slot_off, count = (80, 10) if layout == "arange" else (128, 16)
    for i in range(count):
        entry = qword(data, slot_off + 8 * i)
        if not entry:
            continue
        info = vma_info(entry)
        if info:
            vmas[entry] = info
            continue
        child = entry & ~0xFF
        backlink = read_va(child, 8)
        if len(backlink) == 8 and (qword(backlink) & ~0xFF) == node:
            walk(child, "range", node, depth + 1)
            walk(child, "arange", node, depth + 1)

walk(root, "arange")
answers = {}
for start, end, page_off, name in vmas.values():
    if name in (".mod", ".sys") and page_off == 0:
        answers[name] = min(start, answers.get(name, start))
if set(answers) != {".mod", ".sys"}:
    raise RuntimeError(f"Expected both base mappings, got {answers}")
print(f"mod={hex(answers['.mod'])} sys={hex(answers['.sys'])}")
print(f"answer={hex(answers['.mod'])}_{hex(answers['.sys'])}")

