#!/usr/bin/env python3
"""Locate Cyanide's allproc anchor in an iOS 27 kernelcache.

The Terminus target-profile generator only emits the fields Terminus needs.
Cyanide also has to find its own process in the kernel, and on Terminus it does
that through the allproc list head.  This is the same lookup XPF does for
``kernelSymbol.allproc``: locate the "shutdownwait" string, find its text
reference, then resolve the global address loaded near that reference.
"""
from __future__ import annotations

import argparse
import re
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _r32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _r64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _load_commands(blob: bytes, fileoff: int):
    if fileoff < 0 or fileoff + 32 > len(blob):
        raise ValueError("Mach-O header is outside the image")
    magic, _cputype, _cpusub, _filetype, ncmds, sizeofcmds, _flags, _res = (
        struct.unpack_from("<IiiIIIII", blob, fileoff)
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"not a 64-bit Mach-O at 0x{fileoff:x}")
    cursor = fileoff + 32
    end = cursor + sizeofcmds
    if end > len(blob):
        raise ValueError("Mach-O load commands exceed the image")
    for _ in range(ncmds):
        if cursor + 8 > end:
            raise ValueError("invalid Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", blob, cursor)
        if cmdsize < 8 or cursor + cmdsize > end:
            raise ValueError("invalid Mach-O load command size")
        yield cursor, cmd, cmdsize
        cursor += cmdsize
    if cursor != end:
        raise ValueError("Mach-O load-command size mismatch")


def _image_segments(blob: bytes, fileoff: int):
    for cursor, cmd, _ in _load_commands(blob, fileoff):
        if cmd != LC_SEGMENT_64 or cursor + 72 > len(blob):
            continue
        name = blob[cursor + 8:cursor + 24].split(b"\0", 1)[0].decode(
            "ascii", "replace"
        )
        vmaddr, vmsize, foff, fsize = struct.unpack_from("<QQQQ", blob, cursor + 24)
        yield name, vmaddr, vmsize, foff, fsize


def fileset_images(blob: bytes):
    images = {}
    for cursor, cmd, cmdsize in _load_commands(blob, 0):
        if cmd != LC_FILESET_ENTRY:
            continue
        vmaddr, fileoff, name_off, _reserved = struct.unpack_from(
            "<QQII", blob, cursor + 8
        )
        if name_off >= cmdsize:
            continue
        raw_name = blob[cursor + name_off:cursor + cmdsize]
        name = raw_name.split(b"\0", 1)[0].decode("utf-8", "replace")
        segments = list(_image_segments(blob, fileoff))
        images[name] = {
            "vmaddr": vmaddr,
            "fileoff": fileoff,
            "segments": segments,
        }
    return images


# ---- small ARM64 decoder -------------------------------------------------

def is_adrp(word: int) -> bool:
    return (word & 0x9F000000) == 0x90000000


def adrp_target(pc: int, word: int) -> int:
    rd = word & 31
    imm21 = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
    return ((pc & ~0xFFF) + (_sign_extend(imm21, 21) << 12)) & ~0xFFF, rd


def is_add_imm(word: int) -> bool:
    return (word & 0xFF800000) == 0x91000000


def add_imm_fields(word: int):
    rd = word & 31
    rn = (word >> 5) & 31
    imm = (word >> 10) & 0xFFF
    if word & (1 << 22):
        imm <<= 12
    return rd, rn, imm


def is_ldr_uimm(word: int):
    mask = 0xFFC00000
    kind = word & mask
    if kind == 0xF9400000:       # ldr x, [xn, #imm]
        return 8, (word & 31), ((word >> 5) & 31), ((word >> 10) & 0xFFF) * 8
    if kind == 0xB9400000:       # ldr w, [xn, #imm]
        return 4, (word & 31), ((word >> 5) & 31), ((word >> 10) & 0xFFF) * 4
    return None


def is_mov_x3_from(word: int, source: int) -> bool:
    # mov x3, xN == orr x3, xzr, xN; also accept add x3, xN, #0.
    if (word & 0xFFE0FFE0) == 0xAA0003E0 and (word & 31) == 3:
        return ((word >> 16) & 31) == source
    if (word & 0xFFFFFC1F) == 0x91000003:
        return ((word >> 5) & 31) == source
    return False


def _read_word(code: bytes, offset: int):
    if offset < 0 or offset + 4 > len(code):
        return None
    return _r32(code, offset)


def _resolve_global_for_ldr(code: bytes, vmaddr: int, ldr_offset: int):
    """Return the ADRP+ADD global address used as the base of an LDR."""
    word = _read_word(code, ldr_offset)
    if word is None:
        return None
    loaded = is_ldr_uimm(word)
    if not loaded:
        return None
    _size, _rt, base_reg, _imm = loaded
    # The ADRP that defines the base register is normally right before the
    # load.  Some callers outline a helper, so allow a little room and stop at
    # the first write to the same register.
    for back in range(1, 65):
        pos = ldr_offset - back * 4
        w = _read_word(code, pos)
        if w is None:
            break
        if is_adrp(w):
            page, rd = adrp_target(vmaddr + pos, w)
            if rd != base_reg:
                continue
            base = page
            for between in range(pos + 4, ldr_offset, 4):
                b = _read_word(code, between)
                if b is None:
                    break
                if is_add_imm(b):
                    ard, arn, aimm = add_imm_fields(b)
                    if ard == base_reg and arn == base_reg:
                        base = (page + aimm) & 0xFFFFFFFFFFFFFFFF
                        break
            return base
    return None


def _string_addresses(blob: bytes, members, needle: bytes):
    target = needle + b"\0"
    out = []
    for name, image in members.items():
        for (segname, vmaddr, _vmsize, fileoff, filesize) in image["segments"]:
            if filesize == 0 or fileoff + filesize > len(blob):
                continue
            data = blob[fileoff:fileoff + filesize]
            start = 0
            while True:
                hit = data.find(target, start)
                if hit < 0:
                    break
                out.append((name, segname, vmaddr + hit))
                start = hit + 1
    return out


def _adrp_add_xrefs(blob: bytes, members, targets):
    target_set = set(targets)
    xrefs = []
    for name, image in members.items():
        for (segname, vmaddr, _vmsize, fileoff, filesize) in image["segments"]:
            if not segname.startswith("__TEXT") or filesize < 8:
                continue
            if fileoff + filesize > len(blob):
                continue
            code = blob[fileoff:fileoff + filesize]
            for off in range(0, len(code) - 8, 4):
                w = _r32(code, off)
                if not is_adrp(w):
                    continue
                rd = w & 31
                w2 = _r32(code, off + 4)
                if not is_add_imm(w2):
                    continue
                ard, arn, aimm = add_imm_fields(w2)
                if ard != rd or arn != rd:
                    continue
                page, _ = adrp_target(vmaddr + off, w)
                if ((page + aimm) & 0xFFFFFFFFFFFFFFFF) in target_set:
                    xrefs.append((name, segname, vmaddr + off + 4, rd))
    return xrefs


def _segment_code_for_vmaddr(members, vmaddr, segname=None):
    for name, image in members.items():
        for (sname, s_vm, _vmsize, fileoff, filesize) in image["segments"]:
            if s_vm <= vmaddr < s_vm + filesize and (segname is None or sname == segname):
                return name, sname, s_vm, fileoff, filesize
    return None


def _is_data_address(members, address):
    for image in members.values():
        for (segname, vmaddr, vmsize, _fileoff, _filesize) in image["segments"]:
            if segname.startswith("__DATA") and vmaddr <= address < vmaddr + vmsize:
                return True
    return False


def find_allproc(blob: bytes, verbose: bool = False):
    members = fileset_images(blob)
    # The anchor and the "shutdownwait" diagnostic both live in the main
    # kernel image. Restricting the search avoids duplicate strings/globals in
    # bundled kexts looking like candidates.
    scope = {name: image for name, image in members.items()
             if name == "com.apple.kernel"} or members
    strings = _string_addresses(blob, scope, b"shutdownwait")
    if not strings:
        return None
    targets = [addr for _name, _seg, addr in strings]
    xrefs = _adrp_add_xrefs(blob, scope, targets)
    if not xrefs:
        return None

    def collect(broad: bool):
        candidates = {}
        for name, segname, xref_addr, dest_reg in xrefs:
            loc = _segment_code_for_vmaddr(scope, xref_addr, segname)
            if loc is None:
                continue
            _iname, _sname, s_vm, fileoff, filesize = loc
            code = blob[fileoff:fileoff + filesize]
            start_off = xref_addr - s_vm
            before_off = start_off

            # XPF follows an outlined value move until x3 holds the value, then
            # reads the first LDR that uses it. Most builds already use x3.
            if dest_reg != 3:
                cur = start_off + 4
                for _step in range(200):
                    w = _read_word(code, cur)
                    if w is None:
                        break
                    if is_mov_x3_from(w, dest_reg):
                        before_off = cur
                        break
                    if (w & 0xFC000000) == 0x14000000:      # b <target>
                        imm26 = w & 0x03FFFFFF
                        if imm26 & (1 << 25):
                            imm26 -= 1 << 26
                        cur = cur + (imm26 << 2)
                        continue
                    cur += 4

            if broad:
                offsets = [
                    off for off in range(start_off + 4,
                                         min(start_off + 4 + 40 * 4, len(code)), 4)
                    if is_ldr_uimm(_r32(code, off))
                ]
            else:
                offsets = []
                for off in range(before_off + 4,
                                 min(before_off + 4 + 20 * 4, len(code)), 4):
                    if is_ldr_uimm(_r32(code, off)):
                        offsets.append(off)
                        break

            for off in offsets:
                base = _resolve_global_for_ldr(code, s_vm, off)
                if base is None or base == 0:
                    continue
                if not _is_data_address(scope, base):
                    continue
                if not (base & 7) == 0:
                    continue
                candidates[base] = candidates.get(base, 0) + 1
                if verbose:
                    print(f"note: allproc candidate 0x{base:x} "
                          f"from {name}:{segname} @0x{s_vm + off:x}",
                          file=sys.stderr)
        return candidates

    candidates = collect(broad=False)
    if not candidates:
        if verbose:
            print("note: allproc primary load did not resolve; "
                  "trying nearby loads", file=sys.stderr)
        candidates = collect(broad=True)
    if not candidates:
        return None
    ranked = sorted(candidates.items(), key=lambda item: (-item[1], item[0]))
    if len(ranked) > 1 and ranked[0][1] == ranked[1][1] and verbose:
        print("note: allproc candidate tie: " +
              ", ".join(f"0x{a:x} x{n}" for a, n in ranked[:6]), file=sys.stderr)
    return ranked[0][0]


def parse_int(text: str) -> int:
    return int(str(text), 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernelcache", required=True)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    with open(args.kernelcache, "rb") as handle:
        blob = handle.read()
    address = find_allproc(blob, verbose=args.verbose)
    if address is None:
        print("allproc anchor not found", file=sys.stderr)
        return 1
    print(f"0x{address:x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
