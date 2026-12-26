#!/usr/bin/env python3
# OffsetFinder2 - ane_kext.py
# Constantin Clerc (c22dev) - 0.1.0
"""derive Terminus' ANE geometry from the AppleH*ANEInterface kext

all read out of the kext __TEXT_EXEC code:
  readSink planes   plane pair that hits the read handler's result register
                    in the planar consumer frame
  writeSink planes  plane pair that hits the write-max pointer's saved slot
                    in the planar immediate caller frame
  readPostObjectLinkOffset  context offset of the {post object, envelope}
                    pair the read path loads (0 = legacy 0x2748 pair)

planar helper (found by its +0x84 plane indexing) -> its single caller
(frame 0x2b0) -> consumer. the helper is called with x2 = sp + OUT and writes
at x2 + ASSIGN + plane*4, so a plane P hits 4*P - (0x2b0 - OUT - ASSIGN) in
the consumer frame and 4*P + OUT + ASSIGN in the immediate caller frame
"""
from __future__ import annotations

import re
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

# ldr w16,[x1,#0x84]; lsl; cmp; add x3,x13,w16,sxtw; add; movk #0x2bad; csel; str w2,[x3]
HELPER_SIG = bytes.fromhex(
    "308440b910f67ed31fc230eba3c1308bb001108bb075e5f26300909a620000b9")
LEGACY_LINK_OFFSET = 0x2748    # krw.m kReadAuxLinkOffset (readPostObjectLinkOffset == 0)
UMAX_BASE = 0x9AC00000         # umax xRd, xRn, xRm (capstone does not decode it)
UMAX_MASK = 0xFFE00000

BTI_C = b"\x5f\x24\x03\xd5"


def _disasm(code: bytes, vm: int):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    return [(i.address, i.mnemonic, i.op_str, i.bytes.hex())
            for i in md.disasm(code, vm)]


def _func_start(code: bytes, vm: int, addr: int) -> int:
    off = addr - vm
    while off >= 0 and code[off:off + 4] != BTI_C:
        off -= 4
    return vm + off


def _bl_callers(ins, target: int):
    t = "#0x%x" % target
    return [a for (a, m, o, _hx) in ins if m == "bl" and o == t]


def _prologue(ins, start: int):
    """frame size + {reg: slot} relative to the post-prologue sp"""
    idx = next(i for i, x in enumerate(ins) if x[0] == start)
    adj = 0        # bytes subtracted from the entry SP so far
    stores = []    # (reg, offset relative to SP at that point, adj at that point)
    for _a, m, o, hx in ins[idx:idx + 24]:
        if m in ("bti", "pacibsp") or hx == "fea7c1da":
            continue
        mo = re.match(r"(x\d+), (x\d+), \[sp, #-0x([0-9a-f]+)\]!$", o)
        if m == "stp" and mo:
            adj += int(mo.group(3), 16)
            stores.append((mo.group(1), 0, adj))
            stores.append((mo.group(2), 8, adj))
            continue
        mo = re.match(r"(x\d+), (x\d+), \[sp, #0x([0-9a-f]+)\]$", o)
        if m == "stp" and mo:
            off = int(mo.group(3), 16)
            stores.append((mo.group(1), off, adj))
            stores.append((mo.group(2), off + 8, adj))
            continue
        if m == "sub" and o.startswith("sp, sp, #"):
            adj += int(o.split("#")[1], 16)
            continue
        if m == "add" and o.startswith("x29, sp"):
            continue
        if m in ("str", "stur") and "[sp" in o:
            continue
        if stores:
            break
    slots = {reg: adj - at + off for reg, off, at in stores}
    return adj, slots


def _is_max(a: str, b: str, m: str, o: str, hx: str) -> bool:
    """max(a, b) -> a as umax (raw word) or csel hi"""
    w = int.from_bytes(bytes.fromhex(hx), "little")
    if w & UMAX_MASK == UMAX_BASE:
        return (w & 31, (w >> 5) & 31, (w >> 16) & 31) == (
            int(a[1:]), int(a[1:]), int(b[1:]))
    return m == "csel" and re.match(r"%s, %s, %s, hi$" % (a, a, b), o) is not None


def _find_read_handler(ins):
    """ldr xO,[ctx,#imm]; ldr w,[xO,#0x48]; str w,[xR,#0x94]; cmp w,#0x101
    + envelope stores -> (result reg, ctx, link offset)"""
    for i, (a, m, o, _hx) in enumerate(ins):
        if m != "cmp" or not re.match(r"w\d+, #0x101$", o):
            continue
        str_r = ldr_o = ldr_ctx = None
        for j in range(i - 1, max(i - 6, 0), -1):
            m2, o2 = ins[j][1], ins[j][2]
            if str_r is None and m2 == "str" and o2.endswith(", #0x94]"):
                str_r = o2
            elif ldr_o is None and str_r and m2 == "ldr" and o2.startswith("w") \
                    and o2.endswith(", #0x48]"):
                ldr_o = o2
            elif ldr_o and m2 == "ldr" and o2.startswith("x") and ", [x" in o2:
                ldr_ctx = o2
                break
        if not (str_r and ldr_o and ldr_ctx):
            continue
        r = re.search(r"\[(x\d+), #0x94\]", str_r).group(1)
        mo = re.search(r"\[(x\d+), #0x([0-9a-f]+)\]", ldr_ctx)
        ctx, link = mo.group(1), int(mo.group(2), 16)
        # the envelope pointer is link+8; its fields land in the same result reg
        for j in range(i + 1, min(i + 25, len(ins))):
            m2, o2 = ins[j][1], ins[j][2]
            if m2 == "ldr" and ("[%s, #0x%x]" % (ctx, link + 8)) in o2 \
                    and o2.startswith("x"):
                if any(ins[k][1] == "str" and ("[%s, #0x90]" % r) in ins[k][2]
                       for k in range(j, min(j + 12, len(ins)))):
                    return r, ctx, link
    return None


def _find_write_max(ins):
    """ldr xA,[xP]; ldr xB,[xQ,#imm]; max(xA,xB) -> xA; str xA,[xP]; returns xP"""
    for i in range(len(ins) - 3):
        _a, m, o, hx = ins[i]
        mo = re.match(r"(x\d+), \[(x\d+)\]$", o)
        if m != "ldr" or not mo:
            continue
        a, p = mo.group(1), mo.group(2)
        m2, o2 = ins[i + 1][1], ins[i + 1][2]
        mo2 = re.match(r"(x\d+), \[(x\d+), #0x[0-9a-f]+\]$", o2)
        if m2 != "ldr" or not mo2:
            continue
        j = i + 2
        if ins[j][1] == "cmp":
            j += 1
        if j + 1 >= len(ins):
            continue
        if not _is_max(a, mo2.group(1), ins[j][1], ins[j][2], ins[j][3]):
            continue
        if ins[j + 1][1] == "str" and re.match(r"%s, \[%s\]$" % (a, p), ins[j + 1][2]):
            return ins[j][0], p
    return None


def analyze(code: bytes, vm: int) -> dict:
    ins = _disasm(code, vm)
    out = {}

    off = code.find(HELPER_SIG)
    if off < 0:
        out["error"] = "planar helper signature not found (unknown ANE kext layout)"
        return out
    helper_site = vm + off
    helper = _func_start(code, vm, helper_site)
    callers = _bl_callers(ins, helper)
    if not callers:
        out["error"] = "planar helper has no caller"
        return out
    imm_caller = _func_start(code, vm, callers[0])
    consumer_sites = _bl_callers(ins, imm_caller)
    if not consumer_sites:
        out["error"] = "planar immediate caller has no caller"
        return out
    consumer = _func_start(code, vm, consumer_sites[0])
    ic_frame, ic_slots = _prologue(ins, imm_caller)
    _c_frame, c_slots = _prologue(ins, consumer)
    out.update(helper=helper, imm_caller=imm_caller, consumer=consumer,
               imm_caller_frame=ic_frame)

    # out pointer passed as x2 to the helper, and the array offset inside it
    idx = next(i for i, x in enumerate(ins) if x[0] == callers[0])
    out_off = None
    for _a, m, o, _hx in ins[idx - 6:idx]:
        mo = re.match(r"x2, sp, #0x([0-9a-f]+)$", o)
        if m == "add" and mo:
            out_off = int(mo.group(1), 16)
    assign_off = 0x2C          # helper: x12 = out+0x1c, x13 = x12+0x10
    if out_off is None or not ic_slots:
        out["error"] = "unexpected planar caller layout"
        return out

    read = _find_read_handler(ins)
    if read:
        reg, ctx, link = read
        slot = c_slots.get(reg)
        if slot is not None:
            low = (slot + ic_frame - out_off - assign_off) // 4
            out["readSink"] = (low, low + 1)
            out["read_result_register"] = reg
            out["read_result_slot"] = slot
        out["post_link_offset"] = link
        out["readPostObjectLinkOffset"] = 0 if link == LEGACY_LINK_OFFSET else link
    wm = _find_write_max(ins)
    if wm:
        addr, reg = wm
        slot = ic_slots.get(reg)
        if slot is not None:
            low = (slot - out_off - assign_off) // 4
            out["writeSink"] = (low, low + 1)
            out["write_register"] = reg
            out["write_slot"] = slot
    out["out_offset"] = out_off
    out["assign_offset"] = assign_off
    return out


if __name__ == "__main__":
    import pathlib
    import time
    blob = pathlib.Path(sys.argv[1]).read_bytes()
    name = sys.argv[2] if len(sys.argv) > 2 else None
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    cur, ents = 0x20, {}
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", blob, cur)
        if cmd == 0x80000035:
            vm, fo, strx, _ = struct.unpack_from("<QQII", blob, cur + 8)
            ents[blob[cur + strx:].split(b"\0", 1)[0].decode()] = fo
        cur += sz
    if name is None:
        name = next(n for n in ents if "ANEInterface" in n)
    fo = ents[name]
    n = struct.unpack_from("<I", blob, fo + 16)[0]
    cur = fo + 0x20
    for _ in range(n):
        cmd, sz = struct.unpack_from("<II", blob, cur)
        if cmd == 0x19:
            seg = blob[cur + 8:cur + 24].split(b"\0", 1)[0].decode()
            vm, vs, foff, fs = struct.unpack_from("<QQQQ", blob, cur + 24)
            if seg == "__TEXT_EXEC":
                t = time.time()
                r = analyze(blob[foff:foff + fs], vm)
                print("%s: %.2fs" % (name, time.time() - t))
                for k, v in r.items():
                    print("   %-24s %s" % (k, hex(v) if isinstance(v, int) else v))
                break
        cur += sz
