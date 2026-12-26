#!/usr/bin/env python3
# OffsetFinder2 - ane_offset_finder.py
# Constantin Clerc (c22dev) - 0.1.0
"""find the PlanarMap offsets inside an ANE (HWX) model

usage: ane_offset_finder.py MODEL.hwx [--soc H16] [--plane 237,238]

prints, per map: file offset, type (+0x34), plane (+0x64), assign (+0x9c),
add (+0xb8), prefix (+0x58) and group (+0xd8) symbol name

same accept/reject as Terminus' KRWHWXParseImage, so a file that passes here
is one Terminus loads

--soc only checks the cpusubtype at file offset 0x8 (mismatch is not fatal).
H18 matches 10 and 11 since Terminus calls its subtype 11 model H18

writeLowPlane/writeHighPlane are not planar map planes: krw.m patches them at
fixed file offsets 0x6600 and 0x6734 of write_max_template.hwx (maps c10/c11
at 0x659c/0x66d0), so --plane 91,92 on write_max_template.hwx printing no maps
is expected
"""
from __future__ import annotations

import argparse
import struct

HWX_MAGIC = 0xBEEFFACE
HWX_CPU_TYPE = 0x80
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
PLANAR_MAP_SIZE = 0xDC

# hwx cpusubtype -> ane generation: 4-7 and 9-11 read off stock models, 3 from
# Terminus' h12 template, 1 from ANECompiler's subtype table. h18 covers 10
# (apple H18 / A19) and 11 (apple H18G / H19, Terminus' zero_h18_template)
SOC_SUBTYPES = {
    "H11": {1},
    "H12": {3},
    "H13": {4},
    "H14": {5},
    "H15": {6},
    "H15G": {6},
    "H16": {7},
    "H17": {9},
    "H18": {10, 11},
    "H18A": {10},
    "H18P": {10},
    "H18G": {11},
    "H19": {11},
}
# chip names from the coreml_to_ane_hwx table
CHIP_SUBTYPES = {
    "A12": {1},
    "A13": {3},
    "A14": {4},
    "M1": {4},
    "A15": {5},
    "M2": {5},
    "A16": {6},
    "M3": {6},
    "A17PRO": {7},
    "M4": {7},
    "A18": {9},
    "A18PRO": {9},
    "M5": {9},
    "A19": {10},
    "A19PRO": {10},
    "A20PRO": {11},
    "M6": {11},
}

SUBTYPE_LABELS = {
    1: "H11", 3: "H12", 4: "H13", 5: "H14", 6: "H15/H15G", 7: "H16",
    9: "H17", 10: "H18", 11: "H18G/H19 (Terminus: H18)",
}


def r32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def r64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def resolve_soc(text: str) -> frozenset[int] | None:
    key = text.strip().upper().replace(" ", "")
    if key in SOC_SUBTYPES:
        return frozenset(SOC_SUBTYPES[key])
    if key in CHIP_SUBTYPES:
        return frozenset(CHIP_SUBTYPES[key])
    if key.isdigit():
        return frozenset({int(key)})
    return None


def subtype_label(subtype: int) -> str:
    return SUBTYPE_LABELS.get(subtype, "unknown")


MAX_LOAD_COMMANDS = 128
MAX_SECTIONS = 256
MAX_SYMBOLS = 4096
MAX_RELOCATIONS = 16384
MAX_MAPS = 512


def fixed_name_equals(data: bytes, offset: int, name: bytes) -> bool:
    return data[offset:offset + 16] == name.ljust(16, b"\0")


def parse_model(data: bytes) -> tuple[int, tuple, tuple]:
    if len(data) < 0x20:
        raise ValueError("invalid HWX 64-bit header")
    magic, cputype, subtype, _filetype, ncmds, sizeofcmds = struct.unpack_from(
        "<IIIIII", data, 0
    )
    if magic != HWX_MAGIC or cputype != HWX_CPU_TYPE:
        raise ValueError("invalid HWX 64-bit header")
    if ncmds == 0 or ncmds > MAX_LOAD_COMMANDS:
        raise ValueError("invalid HWX load-command bounds")
    if sizeofcmds > len(data) - min(len(data), 0x20):
        raise ValueError("invalid HWX load-command bounds")
    commands_end = 0x20 + sizeofcmds

    runtime = None
    symtab = None
    runtime_matches = 0
    symtab_matches = 0
    cursor = 0x20
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmdsize < 8 or cmdsize & 7 or cmdsize > commands_end - cursor:
            raise ValueError("invalid HWX load command")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 0x48:
                raise ValueError("invalid HWX load command")
            nsects = r32(data, cursor + 64)
            if nsects > MAX_SECTIONS or nsects > (cmdsize - 0x48) // 0x50:
                raise ValueError("invalid HWX segment section table")
            is_runtime = fixed_name_equals(data, cursor + 8, b"__RUNTIME")
            for index in range(nsects):
                section = cursor + 0x48 + index * 0x50
                if not (is_runtime
                        and fixed_name_equals(data, section, b"__runtime")
                        and fixed_name_equals(data, section + 16, b"__RUNTIME")):
                    continue
                address, size = struct.unpack_from("<QQ", data, section + 32)
                fileoff, _align, reloff, nreloc = struct.unpack_from(
                    "<IIII", data, section + 48
                )
                runtime = (address, size, fileoff, reloff, nreloc)
                runtime_matches += 1
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise ValueError("truncated HWX symbol command")
            symtab = struct.unpack_from("<IIII", data, cursor + 8)
            symtab_matches += 1
        cursor += cmdsize

    if cursor != commands_end:
        raise ValueError("HWX load-command size mismatch")
    if runtime_matches != 1 or symtab_matches != 1:
        raise ValueError("HWX requires one runtime section and symtab")
    if runtime is None or runtime[1] < PLANAR_MAP_SIZE:
        raise ValueError("HWX runtime section exceeds file")
    _address, size, fileoff, reloff, nreloc = runtime
    if size > len(data) - min(len(data), fileoff):
        raise ValueError("HWX runtime section exceeds file")
    symoff, nsyms, stroff, strsize = symtab
    if (nsyms == 0 or nsyms > MAX_SYMBOLS
            or nsyms > (len(data) - min(len(data), symoff)) // 16):
        raise ValueError("invalid HWX symbol or string table")
    if strsize == 0 or strsize > len(data) - min(len(data), stroff):
        raise ValueError("invalid HWX symbol or string table")
    if (nreloc == 0 or nreloc > MAX_RELOCATIONS
            or nreloc * 8 > len(data) - min(len(data), reloff)):
        raise ValueError("invalid HWX runtime relocation table")
    return subtype, runtime, symtab


def find_maps(data: bytes, runtime: tuple, symtab: tuple) -> list[dict]:
    address, size, fileoff, reloff, nreloc = runtime
    symoff, nsyms, stroff, strsize = symtab

    names: list[str] = []
    values: list[int] = []
    for index in range(nsyms):
        entry = symoff + index * 16
        strx = r32(data, entry)
        end = data.find(b"\0", stroff + strx, stroff + strsize) if strx < strsize else -1
        if end < 0:
            raise ValueError("invalid HWX symbol record")
        names.append(data[stroff + strx:end].decode("latin1"))
        values.append(r64(data, entry + 8))

    # r_address is relative to __runtime, r_info = 0x0d000000 | symbol
    relocs: dict[int, int] = {}
    previous = -1
    for index in range(nreloc):
        r_address, r_info = struct.unpack_from("<II", data, reloff + index * 8)
        if r_address >= size or r_address <= previous:
            raise ValueError("invalid or unsorted HWX relocation")
        previous = r_address
        relocs[r_address] = r_info

    def symbol_ref(offset: int, symbol: int) -> bool:
        info = relocs.get(offset)
        return info is not None and info >> 24 == 0x0D and (info & 0xFFFFFF) == symbol

    maps: list[dict] = []
    for rt_offset in range(0, size - PLANAR_MAP_SIZE + 1, 4):
        fo = fileoff + rt_offset
        size_words = r32(data, fo + 4)
        if size_words < PLANAR_MAP_SIZE // 4 or size_words * 4 > size - rt_offset:
            continue
        if r32(data, fo + 0x24) != 4:  # map opcode
            continue
        map_type = r32(data, fo + 0x34)
        if map_type >> 16 not in (6, 7, 8):
            continue
        self_sym = r32(data, fo + 0x1C)
        prefix_sym = r32(data, fo + 0x58)
        group_sym = r32(data, fo + 0xD8)
        if max(self_sym, prefix_sym, group_sym) >= nsyms:
            continue
        if values[self_sym] != address + rt_offset:
            continue
        if not (
            symbol_ref(rt_offset + 0x1C, self_sym)
            and symbol_ref(rt_offset + 0x58, prefix_sym)
            and symbol_ref(rt_offset + 0xD8, group_sym)
        ):
            continue
        if len(maps) >= MAX_MAPS:
            raise ValueError("too many HWX PlanarMaps")
        if any(m["self"] == self_sym for m in maps):
            raise ValueError("duplicate HWX PlanarMap symbol")
        maps.append(
            {
                "file": fo,
                "rt": rt_offset,
                "type": map_type,
                "plane": r32(data, fo + 0x64),
                "assign": r32(data, fo + 0x9C),
                "add": r32(data, fo + 0xB8),
                "self": self_sym,
                "prefix": names[prefix_sym],
                "group": names[group_sym],
            }
        )
    if not maps:
        raise ValueError("HWX contains no verified PlanarMaps")
    return maps


def report(path: str, want: frozenset[int] | None, planes: set[int] | None) -> int:
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        print(f"== {path}\n   error: {exc}")
        return 1
    try:
        subtype, runtime, symtab = parse_model(data)
    except (ValueError, struct.error) as exc:
        print(f"== {path}\n   error: {exc}")
        return 1

    label = subtype_label(subtype)
    print(f"== {path} ({len(data)} bytes, cpusubtype {subtype} = {label})")
    if want is not None and subtype not in want:
        wanted = "/".join(str(s) for s in sorted(want))
        print(
            f"   soc: requested cpusubtype {wanted}, model has {subtype} ({label}); "
            f"the cpusubtype u32 lives at file offset 0x8"
        )

    address, size, fileoff, reloff, nreloc = runtime
    symoff, nsyms, stroff, _strsize = symtab
    print(
        f"   runtime: file 0x{fileoff:x}, size 0x{size:x}, vm 0x{address:x}; "
        f"relocs 0x{reloff:x} x{nreloc}"
    )
    print(f"   symtab:  file 0x{symoff:x}, {nsyms} symbols; strings 0x{stroff:x}")

    try:
        maps = find_maps(data, runtime, symtab)
    except (ValueError, struct.error) as exc:
        print(f"   error: {exc}")
        return 1
    print(f"   maps:    {len(maps)}")
    shown = maps if planes is None else [m for m in maps if m["plane"] in planes]
    if not shown:
        if planes is not None:
            present = sorted({m["plane"] for m in maps})
            print(f"   no maps for planes {sorted(planes)}; planes present: {present}")
        return 0

    pw = max(len(m["prefix"]) for m in shown)
    gw = max(len(m["group"]) for m in shown)
    print(f"   {'file':<10} {'rt':<8} {'type':<10} {'plane':>5} {'assign':<10} {'add':<10}  "
          f"{'prefix':<{pw}}  group")
    for m in shown:
        print(
            f"   0x{m['file']:06x}   0x{m['rt']:05x}  0x{m['type']:08x} {m['plane']:>5} "
            f"0x{m['assign']:08x} 0x{m['add']:08x}  {m['prefix']:<{pw}}  {m['group']}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("model", nargs="+", help="HWX model file(s)")
    parser.add_argument("--soc", help="SoC (H16, A17 Pro, M4, ...) or raw cpusubtype")
    parser.add_argument("--plane", help="comma-separated plane IDs to show (e.g. 105,106)")
    args = parser.parse_args(argv)

    want = None
    if args.soc is not None:
        want = resolve_soc(args.soc)
        if want is None:
            names = sorted(SOC_SUBTYPES) + sorted(CHIP_SUBTYPES)
            parser.error(f"unknown SoC {args.soc!r}; try one of: {', '.join(names)}")

    planes = None
    if args.plane is not None:
        try:
            planes = {int(part, 0) for part in args.plane.split(",") if part.strip()}
        except ValueError:
            parser.error("--plane wants comma-separated numbers, e.g. --plane 105,106")

    status = 0
    for path in args.model:
        status |= report(path, want, planes)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
