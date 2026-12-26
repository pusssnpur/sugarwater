#!/usr/bin/env python3
# OffsetFinder2 - terminus_profile.py
# Constantin Clerc (c22dev) - 0.1.0
"""build a Terminus KRWTargetProfile row for one exact device/build

usage: terminus_profile.py --kernelcache KC.raw --machine iPhone19,2 --build 24A446 \
           --templates terminus/resources [--evidence ...json]

prints the C initializer for kProfiles[] in sources/krw/target_profile.m on stdout and where
every field came from on stderr

kernelcache/templates: staticKernelBase, imageSize, textExecBase, traceRing*,
scratch*, hostVMInfo64*, bulkRead*, template hashes, hwxCPUSubtype, zeroMapCount
ane kext (ane_kext.py): readSink/writeSink planes, readPostObjectLinkOffset
evidence/flags: exactBindVectorOffset (0x160), capabilities (validated subtype
baseline, else the generated-plan direct-exact baseline)

macho parsing adapted from Terminus tools/target_profile.py
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import struct
import sys

import ane_offset_finder as hwx
try:
    import ane_kext
except ImportError:          # capstone missing; evidence / flags still work
    ane_kext = None

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
HOST_STATS_LEGACY_SIGNATURE = bytes.fromhex("08058052e97ea89b")
HOST_STATS_X1_HEAD = 0x2A1703E8    # mov w8, w23
HOST_STATS_X1_STRIDE = 0x5280050A  # mov w10, #0x28
HOST_STATS_X1_MADDPT = 0x9B6A2508  # maddpt x8, x8, x10, x9

CAPABILITY_NAMES = [
    "BootKCRead", "BootKCWrite", "UnalignedBufferIO", "ExactRelayRestore",
    "TransientZeroWrite", "ArbitraryMappedRead", "ArbitraryMappedWrite",
    "CrossQwordIO", "CrossPageIO", "NeighborPreserving", "NoTargetZero",
    "PersistentLifecycle",
]
FULL_MASK = (1 << len(CAPABILITY_NAMES)) - 1


class Segment:
    def __init__(self, name, vmaddr, vmsize, fileoff, filesize):
        self.name, self.vmaddr, self.vmsize = name, vmaddr, vmsize
        self.fileoff, self.filesize = fileoff, filesize


class Image:
    def __init__(self, name, fileoff, vmaddr):
        self.name, self.fileoff, self.vmaddr = name, fileoff, vmaddr
        self.segments = []

    def segment(self, name):
        found = [s for s in self.segments if s.name == name]
        if len(found) != 1:
            raise ValueError(f"{self.name}: expected one {name}, got {len(found)}")
        return found[0]


def u32(blob, offset):
    return struct.unpack_from("<I", blob, offset)[0]


def load_commands(blob, fileoff):
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from(
        "<IiiIIIII", blob, fileoff)
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a 64-bit Mach-O at 0x{fileoff:x}")
    cursor = fileoff + 32
    end = cursor + sizeofcmds
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, cursor)
        if cmdsize < 8 or cursor + cmdsize > end:
            raise ValueError("invalid Mach-O load command")
        yield cursor, cmd, cmdsize
        cursor += cmdsize


def segments(blob, fileoff):
    out = []
    for cursor, cmd, _ in load_commands(blob, fileoff):
        if cmd != LC_SEGMENT_64:
            continue
        name = blob[cursor + 8:cursor + 24].split(b"\0", 1)[0].decode("ascii")
        vmaddr, vmsize, foff, fsize = struct.unpack_from("<QQQQ", blob, cursor + 24)
        out.append(Segment(name, vmaddr, vmsize, foff, fsize))
    return out


def images(blob):
    out = {}
    for cursor, cmd, cmdsize in load_commands(blob, 0):
        if cmd != LC_FILESET_ENTRY:
            continue
        vmaddr, fileoff, name_off, _ = struct.unpack_from("<QQII", blob, cursor + 8)
        name = blob[cursor + name_off:cursor + cmdsize].split(b"\0", 1)[0].decode()
        img = Image(name, fileoff, vmaddr)
        img.segments = segments(blob, fileoff)
        out[name] = img
    return out


def sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def adrp_add_address(pc, adrp, add):
    if adrp & 0x9F000000 != 0x90000000:
        raise ValueError(f"expected ADRP, got 0x{adrp:08x}")
    if add & 0xFF000000 != 0x91000000:
        raise ValueError(f"expected ADD immediate, got 0x{add:08x}")
    rd = adrp & 0x1F
    if (add & 0x1F) != rd or ((add >> 5) & 0x1F) != rd:
        raise ValueError("ADRP/ADD register mismatch")
    imm21 = ((adrp >> 29) & 0x3) | (((adrp >> 5) & 0x7FFFF) << 2)
    page = (pc & ~0xFFF) + (sign_extend(imm21, 21) << 12)
    immediate = (add >> 10) & 0xFFF
    if add & (1 << 22):
        immediate <<= 12
    return (page + immediate) & 0xFFFFFFFFFFFFFFFF


def find_host_stats(blob, text):
    code = blob[text.fileoff:text.fileoff + text.filesize]
    hits = []
    cursor = 0
    while True:
        cursor = code.find(HOST_STATS_LEGACY_SIGNATURE, cursor)
        if cursor < 0:
            break
        if cursor >= 20 and cursor + 16 <= len(code):
            pc = text.vmaddr + cursor
            cache = adrp_add_address(pc + 8, u32(code, cursor + 8), u32(code, cursor + 12))
            lock = adrp_add_address(pc - 20, u32(code, cursor - 20), u32(code, cursor - 16))
            hits.append((pc, cache + 0x28, lock + 8, "umull"))
        cursor += 4
    for offset in range(20, len(code) - 20, 4):
        if (u32(code, offset) != HOST_STATS_X1_HEAD
                or u32(code, offset + 12) != HOST_STATS_X1_STRIDE
                or u32(code, offset + 16) != HOST_STATS_X1_MADDPT):
            continue
        pc = text.vmaddr + offset
        cache = adrp_add_address(pc + 4, u32(code, offset + 4), u32(code, offset + 8))
        lock = adrp_add_address(pc - 20, u32(code, offset - 20), u32(code, offset - 16))
        hits.append((pc, cache + 0x28, lock + 8, "maddpt"))
    if len(hits) != 1:
        raise ValueError(f"HOST_VM_INFO64 signature count is {len(hits)}, expected 1")
    return hits[0]


def _read_vaddr(members, blob, addr, size):
    for img in members.values():
        for seg in img.segments:
            if seg.vmaddr <= addr and addr + size <= seg.vmaddr + seg.filesize:
                off = seg.fileoff + addr - seg.vmaddr
                return blob[off:off + size]
    return None


def check_host_cache(members, blob, kbase, control, data):
    """the host_statistics cache slots behind the bulk/ack fields"""
    base = kbase - 0x8000
    slots = ((0x0, data, 0x1A0 // 4), (0x28, data + 0x1A0, 12), (0xF0, data + 0x29C, 4))
    for delta, ptr, count in slots:
        raw = _read_vaddr(members, blob, control + delta, 0x28)
        if raw is None:
            return False
        if (struct.unpack_from("<Q", raw, 0x18)[0] & 0xFFFFFFFF) + base != ptr:
            return False
        if struct.unpack_from("<I", raw, 0x20)[0] != count:
            return False
    return True


def scan_scratch_refs(blob, members, start, size):
    """count static refs into the scratch window: ADRP+ADD, ADRP page, literal qword"""
    end = start + size
    exact = page_only = ptrs = 0
    for img in members.values():
        for seg in img.segments:
            data = blob[seg.fileoff:seg.fileoff + seg.filesize]
            if not data:
                continue
            if seg.name.startswith("__TEXT"):
                for i in range(0, len(data) - 8, 4):
                    w = struct.unpack_from("<I", data, i)[0]
                    if w & 0x9F000000 != 0x90000000:
                        continue
                    imm = ((w >> 29) & 3) | (((w >> 5) & 0x7FFFF) << 2)
                    if imm & 0x100000:
                        imm -= 0x200000
                    page = ((seg.vmaddr + i) & ~0xFFF) + (imm << 12)
                    if not start <= page < end:
                        continue
                    w2 = struct.unpack_from("<I", data, i + 4)[0]
                    rd = w & 0x1F
                    if (w2 & 0xFF800000) == 0x91000000 and (w2 & 0x1F) == rd \
                            and ((w2 >> 5) & 0x1F) == rd:
                        add = (w2 >> 10) & 0xFFF
                        if w2 & (1 << 22):
                            add <<= 12
                        if start <= page + add < end:
                            exact += 1
                            continue
                    page_only += 1
            for i in range(0, len(data) - 8, 8):
                v = struct.unpack_from("<Q", data, i)[0]
                if start <= v < end:
                    ptrs += 1
    return exact, page_only, ptrs


def derive_kernel(blob):
    members = images(blob)
    kernel = members["com.apple.kernel"]
    graphics = members.get("com.apple.iokit.IOMobileGraphicsFamily")
    if graphics is None:
        raise ValueError("kernelcache has no IOMobileGraphicsFamily")
    ktext = kernel.segment("__TEXT")
    kexec = kernel.segment("__TEXT_EXEC")
    linkinfo = kernel.segment("__LINKINFO")
    kdata = kernel.segment("__DATA")
    gdata = graphics.segment("__DATA")
    signature, host_control, host_data, variant = find_host_stats(blob, kexec)
    if not check_host_cache(members, blob, ktext.vmaddr, host_control, host_data):
        raise ValueError("host_statistics cache table does not match the bulk/ack slots")

    if gdata.vmsize < 0x1CA30:
        raise ValueError("IOMobileGraphicsFamily.__DATA is too small for the ring")
    ring = gdata.vmaddr + 0x4A28
    counter = gdata.vmaddr + 0x1CA28
    return {
        "staticKernelBase": ktext.vmaddr,
        "imageSize": linkinfo.vmaddr - ktext.vmaddr,
        "textExecBase": kexec.vmaddr,
        "textExecProbeSize": min(kexec.vmsize, 0x100000),
        "traceRingBase": ring,
        "traceRingCounter": counter,
        "hostVMInfo64ControlBase": host_control,
        "hostVMInfo64DataBase": host_data,
        "hostVMInfo64Size": 0x1A0,
        # host_statistics64 flavor 3/count 4 and the flavor 5/count 12 ack
        # slot sit at fixed deltas from the HOST_VM_INFO64 control/data pair.
        "bulkReadControlBase": host_control + 0xF0,
        "bulkReadDataBase": host_data + 0x29C,
        "bulkReadFlavor": 3,
        "bulkReadCount": 4,
        "bulkReadAckControlBase": host_control + 0x28,
        "bulkReadAckDataBase": host_data + 0x1A0,
        "bulkReadAckFlavor": 5,
        "bulkReadAckCount": 12,
        # not emitted; used for scratch/trace decisions
        "_textBase": ktext.vmaddr,
        "_linkinfo": linkinfo.vmaddr - 0x3000,
        "_dataPad": kdata.vmaddr + kdata.vmsize - 0x3000,
        "_ringTail": counter - 0x3000,
        "_signature": signature,
        "_variant": variant,
        "_ane": sorted(n for n in members
                       if re.fullmatch(r"com\.apple\.driver\.AppleH\d+ANEInterface", n)),
    }


def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def zero_pair_count(path):
    """same topology KRWHWXResolveZeroMapLayout checks (1 or 2 pairs)"""
    data = path.read_bytes()
    subtype, runtime, symtab = hwx.parse_model(data)
    maps = hwx.find_maps(data, runtime, symtab)
    lows = sorted((m for m in maps if m["type"] == 0x00080002 and m["plane"] == 105
                   and m["add"] == 0), key=lambda m: m["rt"])
    highs = sorted((m for m in maps if m["type"] == 0x00080001 and m["plane"] == 106
                    and m["add"] == 0), key=lambda m: m["rt"])
    if not lows or len(lows) != len(highs) or len(lows) > 2:
        raise ValueError(f"{path.name}: zero-map topology mismatch "
                         f"(low={len(lows)} high={len(highs)})")
    group = lows[0]["group"]
    for index, (low, high) in enumerate(zip(lows, highs)):
        if (not low["rt"] < high["rt"] or low["group"] != group
                or high["group"] != group):
            raise ValueError(f"{path.name}: zero-map pairs are not one ordered group")
        if index + 1 < len(lows) and not high["rt"] < lows[index + 1]["rt"]:
            raise ValueError(f"{path.name}: zero-map pairs are not one ordered group")
    return len(lows), subtype


READ_TEMPLATES = {3: "read_h12_template",
                  4: "read_s4_template", 5: "read_s5_template", 6: "read_s6_template",
                  9: "read_s9_template", 10: "read_s10_template"}
ZERO_TEMPLATES = {3: "zero_h12_template", 11: "zero_h18_template",
                  4: "zero_s4_template", 5: "zero_s5_template", 6: "zero_s6_template",
                  9: "zero_s9_template", 10: "zero_s10_template"}
COMPILER_ARCH = {3: "h12", 4: "h13", 5: "h14", 6: "h15", 7: "h16",
                 9: "h17", 10: "h18", 11: "h18g"}


def clone_mlir_token(arch):
    return arch if arch.endswith("g") else arch + "g"


def template_plan(tdir, subtype, read_name=None, zero_name=None):
    if read_name is None:
        read_name = READ_TEMPLATES.get(subtype, "read_template")
        if subtype != 3 and not (tdir / f"{read_name}.hwx").is_file():
            read_name = "read_template"
    if zero_name is None:
        zero_name = ZERO_TEMPLATES.get(subtype, "zero_template")
        if not (tdir / f"{zero_name}.hwx").is_file():
            zero_name = "zero_template"
    plan = {
        "read": read_name, "write": "write_max_template",
        "exact": "write_exact6_template", "zero": zero_name,
    }
    info = {}
    for slot, name in plan.items():
        path = tdir / f"{name}.hwx"
        if not path.is_file():
            raise ValueError(f"missing template {path}")
        data = path.read_bytes()
        magic, cputype, tsub = struct.unpack_from("<III", data, 0)
        if magic != 0xBEEFFACE or cputype != 0x80:
            raise ValueError(f"{path.name}: not an HWX model")
        # Terminus accepts template subtype 7 (H16) or the target subtype and
        # retargets the u32 at offset 0x8; anything else is rejected.
        if tsub not in (7, subtype):
            raise ValueError(f"{path.name}: subtype {tsub} is neither 7 nor {subtype}")
        info[slot] = {"name": name, "size": len(data),
                      "sha256": sha256_file(path), "subtype": tsub}
    pairs, zsub = zero_pair_count(tdir / f"{plan['zero']}.hwx")
    info["zeroMapCount"] = pairs
    return info


def parse_int(text):
    return int(str(text), 0)


def check_pair(pair, allow_zero=False):
    low, high = pair
    if allow_zero and low == 0 and high == 0:
        return low, high  # unpinned carrier, e.g. writeLowPlane/writeHighPlane = 0
    if low == 0 or high != low + 1:
        raise ValueError("plane pair must be consecutive (or 0,0 for an unpinned carrier)")
    return low, high


def parse_pair(text, allow_zero=False):
    return check_pair(tuple(parse_int(x) for x in text.split(",")), allow_zero)


def load_evidence(path):
    doc = json.loads(path.read_text())
    ev = doc.get("evidence", {})
    out = {}
    if "hwx_cpu_subtype" in ev:
        out["subtype"] = int(ev["hwx_cpu_subtype"])
    for key, name in (("read_sink_planes", "readSink"),
                      ("ane_planar_result_planes", "readSink")):
        if key in ev:
            out[name] = check_pair(ev[key])
    for key, name in (("write_sink_planes", "writeSink"),
                      ("write_max_sink_planes", "writeSink")):
        if key in ev:
            out[name] = check_pair(ev[key], allow_zero=True)
    if "ane_read_post_object_link_offset" in ev:
        out["postObjectLink"] = parse_int(ev["ane_read_post_object_link_offset"])
    if "scratch_base" in ev:
        out["scratch"] = parse_int(ev["scratch_base"])
    addrs = doc.get("addresses", {})
    for key, name in (("trace_ring_base", "traceRing"),
                      ("trace_ring_counter", "traceCounter")):
        if key in addrs:
            out[name] = parse_int(addrs[key])
    rv = doc.get("runtime_validation", {})
    if "capabilities" in rv:
        out["capabilities"] = parse_int(rv["capabilities"])
    return out


def capability_mask(text):
    text = text.strip()
    if text.lower().startswith("0x") or text.isdigit():
        mask = parse_int(text)
        if mask & ~FULL_MASK:
            raise ValueError("capability mask has unknown bits")
        return mask
    mask = 0
    for name in text.split(","):
        name = name.strip()
        if name not in CAPABILITY_NAMES:
            raise ValueError(f"unknown capability {name!r}")
        mask |= 1 << CAPABILITY_NAMES.index(name)
    return mask


def capability_expr(mask):
    names = ["KRWCapability" + n for i, n in enumerate(CAPABILITY_NAMES) if mask >> i & 1]
    if not names:
        return "0"
    lines = []
    line = names[0]
    for name in names[1:]:
        piece = " | " + name
        if len("            " + line) + len(piece) > 88:
            lines.append(line + " |")
            line = name
        else:
            line += piece
    lines.append(line)
    return "\n            ".join(lines)


def emit(profile):
    p = profile
    out = []
    a = out.append
    a("    {")
    a(f'        .identifier = "{p["identifier"]}",')
    a(f'        .machine = "{p["machine"]}",')
    a(f'        .build = "{p["build"]}",')
    a(f"        .capabilities = {capability_expr(p['capabilities']) if p['capabilities'] else '0'},")
    for field in ("staticKernelBase", "imageSize", "traceRingBase", "traceRingCounter",
                  "scratchBase", "scratchSize", "textExecBase", "textExecProbeSize",
                  "hostVMInfo64ControlBase", "hostVMInfo64DataBase"):
        a(f"        .{field} = 0x{p[field]:x}ULL,")
    a(f"        .hostVMInfo64Size = 0x{p['hostVMInfo64Size']:x},")
    if "bulkReadControlBase" in p:  # omitted for candidates without the bulk backend
        for field in ("bulkReadControlBase", "bulkReadDataBase"):
            a(f"        .{field} = 0x{p[field]:x}ULL,")
        a(f"        .bulkReadFlavor = {p['bulkReadFlavor']},")
        a(f"        .bulkReadCount = {p['bulkReadCount']},")
        for field in ("bulkReadAckControlBase", "bulkReadAckDataBase"):
            a(f"        .{field} = 0x{p[field]:x}ULL,")
        a(f"        .bulkReadAckFlavor = {p['bulkReadAckFlavor']},")
        a(f"        .bulkReadAckCount = {p['bulkReadAckCount']},")
    a(f"        .readPostObjectLinkOffset = 0x{p['readPostObjectLinkOffset']:x},")
    a(f"        .readSinkLowPlane = {p['readSinkLowPlane']},")
    a(f"        .readSinkHighPlane = {p['readSinkHighPlane']},")
    a(f"        .hwxCPUSubtype = {p['hwxCPUSubtype']},")
    for slot, key in (("read", "readTemplate"), ("write", "writeTemplate")):
        a(f'        .{key} = "{p[slot]["name"]}",')
        a(f"        .{key}Size = {p[slot]['size']},")
        a(f'        .{key}SHA256 = "{p[slot]["sha256"]}",')
    a(f"        .writeLowPlane = {p['writeLowPlane']},")
    a(f"        .writeHighPlane = {p['writeHighPlane']},")
    a(f"        .exactBindVectorOffset = 0x{p['exactBindVectorOffset']:x},")
    slot = "exact"
    a(f'        .exactWriteTemplate = "{p[slot]["name"]}",')
    a(f"        .exactWriteTemplateSize = {p[slot]['size']},")
    a(f'        .exactWriteTemplateSHA256 = "{p[slot]["sha256"]}",')
    slot = "zero"
    a(f'        .zeroTemplate = "{p[slot]["name"]}",')
    a(f"        .zeroTemplateSize = {p[slot]['size']},")
    a(f'        .zeroTemplateSHA256 = "{p[slot]["sha256"]}",')
    a(f"        .zeroMapCount = {p['zeroMapCount']},")
    a("    },")
    return "\n".join(out)


def analyze_ane_kext(blob):
    members = images(blob)
    names = sorted(n for n in members
                   if re.fullmatch(r"com\.apple\.driver\.AppleH\d+ANEInterface", n))
    if len(names) != 1:
        raise ValueError(f"expected one AppleH*ANEInterface kext, got {names or 'none'}")
    seg = members[names[0]].segment("__TEXT_EXEC")
    return ane_kext.analyze(blob[seg.fileoff:seg.fileoff + seg.filesize], seg.vmaddr)


# product type -> soc (appledb); subtype comes from CHIP_SUBTYPES
MACHINE_CHIPS = {
    "iPad11,1": "A12", "iPad11,2": "A12", "iPad11,3": "A12", "iPad11,4": "A12",
    "iPad11,6": "A12", "iPad11,7": "A12", "iPhone11,2": "A12", "iPhone11,4": "A12",
    "iPhone11,6": "A12", "iPhone11,8": "A12",
    "iPad12,1": "A13", "iPad12,2": "A13", "iPhone12,1": "A13", "iPhone12,3": "A13",
    "iPhone12,5": "A13", "iPhone12,8": "A13",
    "iPad13,1": "A14", "iPad13,2": "A14", "iPad13,18": "A14", "iPad13,19": "A14",
    "iPad13,20": "A14", "iPad13,21": "A14", "iPhone13,1": "A14", "iPhone13,2": "A14",
    "iPhone13,3": "A14", "iPhone13,4": "A14",
    "iPad13,4": "M1", "iPad13,5": "M1", "iPad13,6": "M1", "iPad13,7": "M1",
    "iPad13,8": "M1", "iPad13,9": "M1", "iPad13,10": "M1", "iPad13,11": "M1",
    "iPad13,16": "M1", "iPad13,17": "M1",
    "iPad14,1": "A15", "iPad14,2": "A15", "iPhone14,2": "A15", "iPhone14,3": "A15",
    "iPhone14,4": "A15", "iPhone14,5": "A15", "iPhone14,6": "A15", "iPhone14,7": "A15",
    "iPhone14,8": "A15",
    "iPad14,3": "M2", "iPad14,4": "M2", "iPad14,5": "M2", "iPad14,6": "M2",
    "iPad14,8": "M2", "iPad14,9": "M2", "iPad14,10": "M2", "iPad14,11": "M2",
    "iPad15,3": "M3", "iPad15,4": "M3", "iPad15,5": "M3", "iPad15,6": "M3",
    "iPad15,7": "A16", "iPad15,8": "A16", "iPhone15,2": "A16", "iPhone15,3": "A16",
    "iPhone15,4": "A16", "iPhone15,5": "A16",
    "iPad16,1": "A17PRO", "iPad16,2": "A17PRO", "iPhone16,1": "A17PRO", "iPhone16,2": "A17PRO",
    "iPad16,3": "M4", "iPad16,4": "M4", "iPad16,5": "M4", "iPad16,6": "M4",
    "iPad16,8": "M4", "iPad16,9": "M4", "iPad16,10": "M4", "iPad16,11": "M4",
    "iPad17,1": "M5", "iPad17,2": "M5", "iPad17,3": "M5", "iPad17,4": "M5",
    "iPhone17,1": "A18PRO", "iPhone17,2": "A18PRO",
    "iPhone17,3": "A18", "iPhone17,4": "A18", "iPhone17,5": "A18",
    "iPhone18,1": "A19PRO", "iPhone18,2": "A19PRO", "iPhone18,4": "A19PRO",
    "iPhone18,3": "A19", "iPhone18,5": "A19",
    "iPad19,1": "A20PRO", "iPad19,2": "A20PRO", "iPhone19,2": "A20PRO", "iPhone19,3": "A20PRO",
    "iPhone19,4": "A20PRO", "iPhone19,7": "A20PRO",
}

# krw.m socket-route targets whose trace ring/counter sit in the two bss
# padding words below scratchBase (shipped iphone12,8 24B156 row; the ring is
# never dereferenced on H12)
BSS_PAD_RING = {("iPhone12,8", "24B156")}


def inferred_subtype(machine):
    """hwx cpusubtype from the machine's soc (none if unknown)"""
    chip = MACHINE_CHIPS.get(machine)
    resolved = hwx.resolve_soc(chip) if chip else None
    if not resolved or len(resolved) != 1:
        return None
    return next(iter(resolved))


CAPS_BASELINE = {
    3: "BootKCRead,BootKCWrite,UnalignedBufferIO,ExactRelayRestore,"
       "TransientZeroWrite,ArbitraryMappedRead,ArbitraryMappedWrite,"
       "CrossQwordIO,CrossPageIO,NeighborPreserving,PersistentLifecycle",
    7: "BootKCRead,BootKCWrite,UnalignedBufferIO,ExactRelayRestore,"
       "NoTargetZero,ArbitraryMappedRead,ArbitraryMappedWrite,"
       "CrossQwordIO,CrossPageIO,NeighborPreserving,PersistentLifecycle",
    11: "BootKCRead,BootKCWrite,UnalignedBufferIO,ExactRelayRestore,"
        "TransientZeroWrite,ArbitraryMappedRead,ArbitraryMappedWrite,"
        "CrossQwordIO,CrossPageIO,NeighborPreserving,PersistentLifecycle",
}


def default_capabilities(subtype, tpl=None):
    """(mask, source): validated subtype baseline, else the plan-derived one

    Terminus template admission (krw.m templateNamed) accepts only template
    subtype 7 or the profile subtype. A subtype without a validated baseline
    runs the per-subtype read_sN/zero_sN carriers (zeroMapCount 1) with the
    subtype-7 write/exact templates retargeted at offset 8: the direct exact
    write route. Its mask is the subtype-7 baseline: NoTargetZero, no
    TransientZeroWrite. The mask has to match the plan because krw.m
    UsesComposedExactWrite branches on TransientZeroWrite to pick the route.
    """
    names = CAPS_BASELINE.get(subtype)
    if names:
        return capability_mask(names), "validated"
    if tpl and tpl["zero"]["name"] in ("zero_template", f"zero_s{subtype}_template"):
        return capability_mask(CAPS_BASELINE[7]), "derived"
    return None, None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernelcache", required=True, help="raw decompressed fileset kernelcache")
    ap.add_argument("--machine", required=True)
    ap.add_argument("--build", required=True)
    ap.add_argument("--templates", required=True, type=pathlib.Path)
    ap.add_argument("--evidence", type=pathlib.Path)
    ap.add_argument("--soc", help="H16 / H18G / raw cpusubtype when the evidence has none")
    ap.add_argument("--read-sink", help="LOW,HIGH read sink planes")
    ap.add_argument("--write-sink", help="LOW,HIGH write sink planes, or 0,0 for an unpinned carrier")
    ap.add_argument("--read-post-object-link-offset", help="e.g. 0x2710")
    ap.add_argument("--exact-bind-vector-offset", default="0x160")
    ap.add_argument("--read-template")
    ap.add_argument("--zero-template")
    ap.add_argument("--scratch", default="auto",
                    help="auto | linkinfo | data-pad | ring-tail | 0xADDR")
    ap.add_argument("--trace-ring", choices=("auto", "bss-pad"), default="auto",
                    help="auto = graphics __DATA ring; bss-pad = ring/counter at "
                         "scratchBase-0x200 / scratchBase-0x100 (H12 socket targets)")
    ap.add_argument("--trace-ring-base")
    ap.add_argument("--trace-ring-counter")
    ap.add_argument("--no-bulk", action="store_true",
                    help="omit the bulkRead*/bulkReadAck* fields (candidate rows)")
    ap.add_argument("--capabilities", help="capability names or hex mask")
    args = ap.parse_args(argv)

    notes = []

    def fail(message):
        # keep the derivation notes visible when a required fact is missing
        for line in notes:
            print("note:", line, file=sys.stderr)
        ap.error(message)

    ev = load_evidence(args.evidence) if args.evidence else {}
    if args.evidence:
        notes.append(f"evidence: {args.evidence}")

    blob = pathlib.Path(args.kernelcache).read_bytes()
    k = derive_kernel(blob)
    notes.append(f"host_stats: {k['_variant']} signature 0x{k['_signature']:x} "
                 f"(ANE kext: {', '.join(k['_ane']) or 'none'})")
    notes.append("host_statistics cache table confirms the bulk/ack slots (+0x0/+0x28/+0xf0)")

    geom = None
    if ane_kext is None:
        notes.append("ANE kext analysis skipped: python capstone is not installed "
                     "(pip3 install capstone)")
    else:
        try:
            geom = analyze_ane_kext(blob)
        except Exception as exc:
            notes.append(f"ANE kext analysis unavailable: {exc}")
    if geom is not None and "error" in geom:
        notes.append(f"ANE kext: {geom['error']}")
        geom = None
    if geom is not None:
        notes.append(
            f"ANE kext: helper 0x{geom['helper']:x}, immediate caller 0x{geom['imm_caller']:x} "
            f"(frame 0x{geom['imm_caller_frame']:x}), consumer 0x{geom['consumer']:x}")
        if "readSink" not in geom:
            notes.append("ANE kext: read result is not kept in a callee-saved register "
                         "(no readSink geometry; fixed 27.3+ kext or new layout)")

    subtype = ev.get("subtype")
    if args.soc is not None:
        resolved = hwx.resolve_soc(args.soc)
        if resolved is None:
            ap.error(f"unknown --soc {args.soc!r}")
        if len(resolved) == 1:
            subtype = next(iter(resolved))
        elif subtype not in resolved:
            ap.error(f"--soc {args.soc!r} is ambiguous ({sorted(resolved)}); "
                     f"pass a single subtype, e.g. H18G / H19 or the number")
    if subtype is None:
        subtype = inferred_subtype(args.machine)
        if subtype is not None:
            notes.append(f"hwxCPUSubtype {subtype} inferred from {args.machine} "
                         f"({MACHINE_CHIPS[args.machine]}) (--soc overrides)")
    if subtype is None:
        fail("no HWX cpusubtype: pass --soc or an --evidence with hwx_cpu_subtype")

    # flag > evidence > kext analysis
    read_sink = parse_pair(args.read_sink) if args.read_sink else ev.get("readSink")
    write_sink = (parse_pair(args.write_sink, allow_zero=True) if args.write_sink
                  else ev.get("writeSink"))
    post_link = (parse_int(args.read_post_object_link_offset)
                 if args.read_post_object_link_offset is not None
                 else ev.get("postObjectLink"))
    bind_off = parse_int(args.exact_bind_vector_offset)

    if geom is not None:
        if read_sink is None and "readSink" in geom:
            read_sink = geom["readSink"]
            notes.append(f"readSink {read_sink} from ANE kext (result "
                         f"{geom['read_result_register']} -> consumer slot "
                         f"0x{geom['read_result_slot']:x})")
        if write_sink is None and "writeSink" in geom:
            write_sink = geom["writeSink"]
            notes.append(f"writeSink {write_sink} from ANE kext ({geom['write_register']} "
                         f"-> caller slot 0x{geom['write_slot']:x})")
        if post_link is None and "readPostObjectLinkOffset" in geom:
            post_link = geom["readPostObjectLinkOffset"]
            notes.append(f"readPostObjectLinkOffset 0x{post_link:x} from ANE kext "
                         f"(context link offset 0x{geom['post_link_offset']:x})")
    if post_link is None:
        post_link = 0
    if read_sink is None or write_sink is None:
        fail("missing sink planes: the ANE kext analysis did not find them; pass "
             "--read-sink/--write-sink (or --evidence with the sink planes)")

    try:
        tpl = template_plan(args.templates, subtype, args.read_template, args.zero_template)
    except ValueError as exc:
        fail(str(exc))

    if tpl["read"]["name"] == "read_h12_template":
        data = (args.templates / f"{tpl['read']['name']}.hwx").read_bytes()
        _, rt, sy = hwx.parse_model(data)
        planes = {m["plane"] for m in hwx.find_maps(data, rt, sy)
                  if m["type"] >> 16 in (6, 8)}
        if read_sink[0] not in planes or read_sink[1] not in planes:
            notes.append(f"warning: read_h12_template has no maps at planes "
                         f"{read_sink[0]}/{read_sink[1]}; the H12 native read layout "
                         f"needs the template planes to match, Terminus will reject it")
    elif read_sink[0] not in (235, 237):
        notes.append(f"warning: krw.m generic read only accepts readSinkLowPlane 235 or 237, "
                     f"got {read_sink[0]} (the read proof will fail)")

    cap = ev.get("capabilities")
    if args.capabilities:
        cap = capability_mask(args.capabilities)
    if cap is None:
        cap, cap_source = default_capabilities(subtype, tpl)
        if cap_source == "validated":
            notes.append(f"capabilities 0x{cap:x} defaulted to the validated baseline for "
                         f"subtype {subtype} (--capabilities overrides)")
        elif cap_source == "derived":
            notes.append(f"capabilities 0x{cap:x} derived from the template plan "
                         f"(NoTargetZero, direct exact write); statically inferred, "
                         f"hardware untested for subtype {subtype} "
                         f"(--capabilities overrides)")
    if cap is None:
        fail("missing capabilities: --capabilities or an evidence JSON with "
             "runtime_validation.capabilities")
    notes.append(f"ANE facts: subtype {subtype}, readSink {read_sink}, writeSink {write_sink}, "
                 f"readPostObjectLinkOffset 0x{post_link:x}, exactBindVectorOffset 0x{bind_off:x}, "
                 f"capabilities 0x{cap:x}")

    scratch_arg = args.scratch
    if scratch_arg == "auto" and "scratch" in ev:
        scratch_arg = ev["scratch"]
    scratch_scan = None
    if scratch_arg == "auto":
        # x1 kernels try the tail before __LINKINFO first, subtype 7 the ring
        # tail, the rest the end of the kernel __DATA segment; a window with
        # static refs into it falls through to the next candidate
        if (k["_textBase"] >> 32) & 0xFFFF == 0xFE00:
            order = ("linkinfo", "ring-tail", "data-pad")
        elif subtype == 7:
            order = ("ring-tail", "data-pad", "linkinfo")
        else:
            order = ("data-pad", "ring-tail", "linkinfo")
        cand = {"linkinfo": k["_linkinfo"], "data-pad": k["_dataPad"],
                "ring-tail": k["_ringTail"]}
        members = images(blob)
        for name in order:
            e, _pg, ptr = scan_scratch_refs(blob, members, cand[name], 0x3000)
            if e == 0 and ptr == 0:
                scratch_arg, scratch_scan = name, (e, ptr)
                break
        if scratch_scan is None:
            e, _pg, ptr = scan_scratch_refs(blob, members, cand[order[0]], 0x3000)
            scratch_arg, scratch_scan = order[0], (e, ptr)
    if isinstance(scratch_arg, str):
        scratch = {"linkinfo": k["_linkinfo"], "data-pad": k["_dataPad"],
                   "ring-tail": k["_ringTail"]}.get(scratch_arg)
        if scratch is None:
            scratch = parse_int(scratch_arg)
        scratch_rule = scratch_arg
    else:
        scratch, scratch_rule = scratch_arg, "evidence"
    if scratch_scan is None:
        e, _pg, ptr = scan_scratch_refs(blob, images(blob), scratch, 0x3000)
        scratch_scan = (e, ptr)
    exact, ptrs = scratch_scan
    if exact or ptrs:
        notes.append(f"scratchBase 0x{scratch:x} ({scratch_rule}; {exact} code refs, "
                     f"{ptrs} pointer refs into it - check it is free)")
    else:
        notes.append(f"scratchBase 0x{scratch:x} ({scratch_rule}; no static references)")

    ring_source = None
    if args.trace_ring == "bss-pad":
        ring, counter = scratch - 0x200, scratch - 0x100
        ring_source = "bss-pad"
    elif ev.get("traceRing") is not None and ev.get("traceCounter") is not None:
        ring, counter = ev["traceRing"], ev["traceCounter"]
        ring_source = "evidence"
    elif (args.machine, args.build) in BSS_PAD_RING:
        ring, counter = scratch - 0x200, scratch - 0x100
        ring_source = "bss-pad"
    else:
        ring, counter = k["traceRingBase"], k["traceRingCounter"]
    if args.trace_ring_base:
        ring = parse_int(args.trace_ring_base)
        ring_source = "flag"
    if args.trace_ring_counter:
        counter = parse_int(args.trace_ring_counter)
        ring_source = "flag"
    if ring != k["traceRingBase"] or counter != k["traceRingCounter"]:
        notes.append(f"trace ring {ring_source or 'override'}: 0x{ring:x}/0x{counter:x} "
                     f"(derived ring was 0x{k['traceRingBase']:x}/0x{k['traceRingCounter']:x})")

    for slot in ("read", "write", "exact", "zero"):
        notes.append(f"template {slot:5s} {tpl[slot]['name']}.hwx size {tpl[slot]['size']} "
                     f"subtype {tpl[slot]['subtype']} sha256 {tpl[slot]['sha256'][:16]}...")
    notes.append(f"zeroMapCount {tpl['zeroMapCount']}")
    arch = COMPILER_ARCH.get(subtype)
    if arch:
        notes.append(f"compiler arch {arch}, clone MLIR token {clone_mlir_token(arch)}")
        notes.append(f"clone transport: if the direct loader gives error 59 bad program image, "
                     f"the target needs the compiler-clone transport with {arch} / "
                     f"{clone_mlir_token(arch)} (seen on A13 and iphone15,2-24a437 so far, "
                     f"any other target may need it too)")
    if subtype not in (3, 7, 11):
        notes.append(f"subtype {subtype}: no validated carrier, read_s{subtype}/zero_s{subtype} "
                     f"are generated compiles, write/exact stay subtype-7 templates "
                     f"retargeted to {subtype} (hardware untested; complete row for "
                     f"that route if the device admits it and the proof passes)")

    profile = dict(k)
    profile.update({
        "identifier": f"{args.machine.lower()}-{args.build}",
        "machine": args.machine, "build": args.build, "capabilities": cap,
        "traceRingBase": ring, "traceRingCounter": counter,
        "scratchBase": scratch, "scratchSize": 0x3000,
        "readPostObjectLinkOffset": post_link,
        "readSinkLowPlane": read_sink[0], "readSinkHighPlane": read_sink[1],
        "writeLowPlane": write_sink[0], "writeHighPlane": write_sink[1],
        "exactBindVectorOffset": bind_off,
        "hwxCPUSubtype": subtype,
        "read": tpl["read"], "write": tpl["write"], "exact": tpl["exact"], "zero": tpl["zero"],
        "zeroMapCount": tpl["zeroMapCount"],
    })
    if args.no_bulk:
        for field in ("bulkReadControlBase", "bulkReadDataBase", "bulkReadFlavor",
                      "bulkReadCount", "bulkReadAckControlBase", "bulkReadAckDataBase",
                      "bulkReadAckFlavor", "bulkReadAckCount"):
            profile.pop(field, None)
        notes.append("bulkRead*/bulkReadAck* fields omitted (--no-bulk)")

    print(emit(profile))

    for line in notes:
        print("note:", line, file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
