#!/usr/bin/env python3
"""Read-only VMDK/ext4/JBD2 evidence extraction for The Assailant."""
import argparse
from pathlib import Path
import struct

SECTOR = 512
JBD2_MAGIC = 0xC03B3998
JBD2_DESCRIPTOR = 1
SAME_UUID = 2
LAST_TAG = 8
DEFAULT_IMAGE = next(
    (
        parent / "assailant_handout" / "disk_extract" / "evidence1.vmdk"
        for parent in Path(__file__).resolve().parents
        if (parent / "assailant_handout" / "disk_extract" / "evidence1.vmdk").exists()
    ),
    Path(__file__).resolve().parents[1] / "assailant_handout" / "disk_extract" / "evidence1.vmdk",
)
ACCEPTED_Q6_ORDER = (54994, 55079, 52560)


def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


class SparseVMDK:
    def __init__(self, path):
        self.file = path.open("rb")
        header = self.file.read(SECTOR)
        assert header[:4] == b"KDMV"
        self.capacity = u64(header, 12)
        self.grain_sectors = u64(header, 20)
        self.gtes_per_table = u32(header, 44)
        self.gd_sector = u64(header, 56)
        self.grain_bytes = self.grain_sectors * SECTOR
        self.gt_cache = {}
        self.grain_cache = {}

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset + size > self.capacity * SECTOR:
            raise ValueError("virtual-disk read is outside the VMDK capacity")
        out = bytearray()
        while size:
            grain = offset // self.grain_bytes
            within = offset % self.grain_bytes
            table_index, entry_index = divmod(grain, self.gtes_per_table)
            count = min(size, self.grain_bytes - within)
            if table_index not in self.gt_cache:
                self.file.seek(self.gd_sector * SECTOR + table_index * 4)
                self.gt_cache[table_index] = u32(self.file.read(4), 0)
            table_sector = self.gt_cache[table_index]
            if not table_sector:
                out.extend(bytes(count))
            else:
                key = (table_sector, entry_index)
                if key not in self.grain_cache:
                    self.file.seek(table_sector * SECTOR + entry_index * 4)
                    self.grain_cache[key] = u32(self.file.read(4), 0)
                grain_sector = self.grain_cache[key]
                if not grain_sector:
                    out.extend(bytes(count))
                else:
                    self.file.seek(grain_sector * SECTOR + within)
                    data = self.file.read(count)
                    if len(data) != count:
                        raise EOFError("short VMDK grain read")
                    out.extend(data)
            offset += count
            size -= count
        return bytes(out)


def find_ext4_partition(image):
    gpt = image.read(SECTOR, 92)
    assert gpt[:8] == b"EFI PART"
    entries_lba = u64(gpt, 72)
    entry_count = u32(gpt, 80)
    entry_size = u32(gpt, 84)
    entries = image.read(entries_lba * SECTOR, entry_count * entry_size)
    for i in range(entry_count):
        entry = entries[i * entry_size:(i + 1) * entry_size]
        if entry[:16] == bytes(16):
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        fs_offset = first_lba * SECTOR
        superblock = image.read(fs_offset + 1024, 1024)
        if u16(superblock, 56) == 0xEF53:
            return first_lba, last_lba, fs_offset, superblock
    raise RuntimeError("GPT contains no ext4 partition")


class Ext4:
    def __init__(self, image, fs_offset, superblock):
        self.image = image
        self.fs_offset = fs_offset
        self.block_size = 1024 << u32(superblock, 24)
        self.blocks_per_group = u32(superblock, 32)
        self.inodes_per_group = u32(superblock, 40)
        self.inode_size = u16(superblock, 88)
        self.desc_size = u16(superblock, 254) or 32
        assert self.block_size == 4096
        assert self.inodes_per_group == 8192
        assert self.inode_size == 256
        assert self.desc_size == 64

    def read_fs(self, offset, size):
        return self.image.read(self.fs_offset + offset, size)

    def read_block(self, block):
        return self.read_fs(block * self.block_size, self.block_size)

    def group_desc(self, group):
        return self.read_fs(self.block_size + group * self.desc_size, self.desc_size)

    def inode_info(self, number):
        group, index = divmod(number - 1, self.inodes_per_group)
        desc = self.group_desc(group)
        table = u32(desc, 8) | (u32(desc, 40) << 32)
        per_block = self.block_size // self.inode_size
        table_block = table + index // per_block
        record_offset = (index % per_block) * self.inode_size
        raw = self.read_fs(table_block * self.block_size + record_offset, self.inode_size)
        mode = u16(raw, 0)
        size = u32(raw, 4)
        if mode & 0xF000 == 0x8000:
            size |= u32(raw, 108) << 32
        return {
            "number": number, "group": group, "index": index, "table": table,
            "table_block": table_block, "record_offset": record_offset,
            "raw": raw, "mode": mode, "size": size, "flags": u32(raw, 32),
        }

    def extents(self, inode_raw):
        # shortcut: handles inline extent leaves only; add index-node traversal for other images.
        node = inode_raw[40:100]
        magic, count, _, depth = struct.unpack_from("<HHHH", node, 0)
        if magic != 0xF30A:
            return []
        if depth:
            raise ValueError("this evidence helper expects inline leaf extents")
        result = []
        for i in range(count):
            off = 12 + i * 12
            logical, raw_len, high, low = struct.unpack_from("<IHHI", node, off)
            length = raw_len if raw_len <= 0x8000 else raw_len - 0x8000
            result.append((logical, (high << 32) | low, length))
        return result

    def map_file_block(self, inode_raw, logical_block):
        for logical, physical, length in self.extents(inode_raw):
            if logical <= logical_block < logical + length:
                return physical + logical_block - logical
        return None

    def read_inode_data(self, info):
        size = info["size"]
        if size > 16 * 1024 * 1024:
            raise ValueError("refusing to materialize an unexpectedly large file")
        out = bytearray()
        for logical in range((size + self.block_size - 1) // self.block_size):
            physical = self.map_file_block(info["raw"], logical)
            out.extend(self.read_block(physical) if physical is not None else bytes(self.block_size))
        return bytes(out[:size])

    def directory_entries(self, inode_number):
        data = self.read_inode_data(self.inode_info(inode_number))
        entries = []
        pos = 0
        while pos + 8 <= len(data):
            child, record_len, name_len, file_type = struct.unpack_from("<IHBB", data, pos)
            if record_len < 8 or pos + record_len > len(data):
                break
            name = data[pos + 8:pos + 8 + name_len].decode("utf-8", "replace")
            if child:
                entries.append((name, child, file_type))
            pos += record_len
        return entries

    def lookup(self, directory_inode, name):
        for entry_name, child, _ in self.directory_entries(directory_inode):
            if entry_name == name:
                return child
        raise FileNotFoundError(name)

    def resolve(self, path):
        current = 2
        for component in path.strip("/").split("/"):
            current = self.lookup(current, component)
        return current


def jbd2_copies(fs, journal_inode, maxlen, target_block):
    extents = fs.extents(journal_inode["raw"])
    def journal_block(index):
        for logical, physical, length in extents:
            if logical <= index < logical + length:
                return fs.read_block(physical + index - logical)
        raise ValueError(f"journal block {index} is unmapped")

    copies = []
    for log_index in range(maxlen):
        head = journal_block(log_index)[:12]
        magic, block_type, sequence = struct.unpack(">III", head)
        if magic != JBD2_MAGIC or block_type != JBD2_DESCRIPTOR:
            continue
        descriptor = journal_block(log_index)
        off = 12
        data_index = 0
        while off + 16 <= fs.block_size - 4:
            low, flags, high, _ = struct.unpack_from(">IIII", descriptor, off)
            target = low | (high << 32)
            if target == target_block:
                data_log_index = (log_index + 1 + data_index) % maxlen
                copies.append((sequence, log_index, data_log_index, journal_block(data_log_index)))
            data_index += 1
            off += 16
            if not flags & SAME_UUID:
                off += 16
            if flags & LAST_TAG:
                break
    return copies


def entries_from_block(data):
    entries = []
    pos = 0
    while pos + 8 <= len(data):
        child, record_len, name_len, file_type = struct.unpack_from("<IHBB", data, pos)
        if record_len < 8 or pos + record_len > len(data):
            break
        name = data[pos + 8:pos + 8 + name_len].decode("utf-8", "replace")
        if child:
            entries.append((name, child, file_type))
        pos += record_len
    return entries


def main(image_path):
    image = SparseVMDK(image_path)
    first_lba, last_lba, fs_offset, superblock = find_ext4_partition(image)
    fs = Ext4(image, fs_offset, superblock)
    print(f"VMDK: sectors={image.capacity} grain={image.grain_bytes} bytes")
    print(f"ext4: partition_lba={first_lba}..{last_lba} block_size={fs.block_size} inodes_per_group={fs.inodes_per_group}")

    tmp_inode = fs.resolve("/tmp")
    tmp_info = fs.inode_info(tmp_inode)
    tmp_extents = fs.extents(tmp_info["raw"])
    assert tmp_inode == 1179650 and tmp_extents[0][1] == 4726817
    print(f"Q4: /tmp inode={tmp_inode} logical_block=0 filesystem_block={tmp_extents[0][1]}")

    ssh_inode = fs.resolve("/etc/default/ssh")
    ssh_info = fs.inode_info(ssh_inode)
    ssh_block = fs.map_file_block(ssh_info["raw"], 0)
    assert ssh_inode == 1182430 and ssh_info["size"] == 133
    print(f"current inode 1182430: /etc/default/ssh size={ssh_info['size']} block={ssh_block}")

    journal_info = fs.inode_info(8)
    jbd_super = fs.read_block(fs.map_file_block(journal_info["raw"], 0))
    assert struct.unpack_from(">III", jbd_super, 0)[:2] == (JBD2_MAGIC, 4)
    maxlen = struct.unpack_from(">I", jbd_super, 16)[0]
    incompat = struct.unpack_from(">I", jbd_super, 40)[0]
    assert incompat & 0x10, "this image uses JBD2 checksum-v3 tags"

    tmp_copies = jbd2_copies(fs, journal_info, maxlen, tmp_extents[0][1])
    x_hits = []
    reuse_hits = []
    for sequence, descriptor, data_index, payload in tmp_copies:
        for name, child, _ in entries_from_block(payload):
            if name == "x":
                x_hits.append((sequence, descriptor, data_index, child))
            if child == 1182430:
                reuse_hits.append((sequence, descriptor, data_index, name))
    assert x_hits == [(55079, 17923, 17928, 1182430)]
    print(f"Q6 directory hit: sequence={x_hits[0][0]} descriptor={x_hits[0][1]} data={x_hits[0][2]} x->inode {x_hits[0][3]}")
    print("other /tmp references to inode 1182430:")
    for hit in reuse_hits:
        print(f"  sequence={hit[0]} descriptor={hit[1]} data={hit[2]} name={hit[3]}")

    inode_number = x_hits[0][3]
    # Verify the accepted Q6 sequence order against on-disk descriptor positions.
    q6_records = []
    for sequence in ACCEPTED_Q6_ORDER:
        matches = [copy for copy in tmp_copies if copy[0] == sequence]
        assert len(matches) == 1
        q6_records.append(matches[0])
    descriptor_positions = [copy[1] for copy in q6_records]
    assert descriptor_positions == sorted(descriptor_positions)
    print("Q6 accepted sequence order:")
    for sequence, descriptor, data_index, payload in q6_records:
        refs = [(name, child) for name, child, _ in entries_from_block(payload) if child == inode_number]
        print(f"  sequence={sequence} descriptor={descriptor} data={data_index} inode_refs={refs}")

    inode_info = fs.inode_info(inode_number)
    assert inode_info["group"] == 144 and inode_info["index"] == 2781
    table_block = inode_info["table_block"]
    inode_copies = jbd2_copies(fs, journal_info, maxlen, table_block)
    script_hits = []
    for sequence, descriptor, data_index, payload in inode_copies:
        old = payload[inode_info["record_offset"]:inode_info["record_offset"] + fs.inode_size]
        if u16(old, 0) & 0xF000 != 0x8000:
            continue
        size = u32(old, 4)
        extents = fs.extents(old)
        data_block = next((p for l, p, n in extents if l == 0 and n), None)
        if data_block is not None and fs.read_block(data_block).startswith(b"#!/bin/bash"):
            script_hits.append((sequence, descriptor, data_index, size, data_block))
    assert script_hits == [(55079, 17923, 17926, 319, 6133905)]
    seq, descriptor, data_index, size, script_block = script_hits[0]
    script = fs.read_block(script_block)[:size]
    print(f"Q7/Q8: sequence={seq} descriptor={descriptor} journal_block={data_index} inode_size={size} filesystem_block={script_block}")
    print(script.decode("utf-8", "replace"))

    secret_inode = fs.resolve("/home/akashic-records/Documents/secret.pdf")
    secret_info = fs.inode_info(secret_inode)
    group_desc_offset = fs.block_size + secret_info["group"] * fs.desc_size
    inode_offset = secret_info["table"] * fs.block_size + secret_info["index"] * fs.inode_size
    i_block_offset = inode_offset + 0x28
    corrupt = secret_info["raw"][0x28:0x28 + 16]
    assert secret_inode == 1585530 and secret_info["flags"] & 0x80000
    assert corrupt[:2] != b"\x0a\xf3"
    print(f"Q13: inode={secret_inode} group={secret_info['group']} index={secret_info['index']}")
    print(f"descriptor_offset={hex(group_desc_offset)} table_block={secret_info['table']}")
    print(f"inode_offset={hex(inode_offset)} i_block_offset={hex(i_block_offset)} bytes={corrupt.hex(' ')}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image",
        nargs="?",
        type=Path,
        default=DEFAULT_IMAGE,
        help="input sparse VMDK (default: neighboring assailant_handout artifact)",
    )
    main(parser.parse_args().image)

