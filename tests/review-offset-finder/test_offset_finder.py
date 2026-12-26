#!/usr/bin/env python3
"""Offset Finder regression tests; no kernelcache or device is required."""
from pathlib import Path
import py_compile
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/offset_finder"
RESOURCES = ROOT / "Cyanide/terminus/resources"
sys.path.insert(0, str(TOOL))

import apply_profile  # noqa: E402
import kernel_symbols  # noqa: E402
import terminus_profile  # noqa: E402


def encode_adrp(rd: int, pc: int, target: int) -> int:
    delta = (target & ~0xFFF) - (pc & ~0xFFF)
    imm21 = (delta >> 12) & 0x1FFFFF
    immlo = imm21 & 3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | rd


def encode_add(rd: int, rn: int, imm: int) -> int:
    return 0x91000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd


def encode_ldr_x(rt: int, rn: int, imm: int) -> int:
    return 0xF9400000 | (((imm // 8) & 0xFFF) << 10) | (rn << 5) | rt


class KernelSymbolTests(unittest.TestCase):
    def test_arm64_helpers_decode_expected_fields(self):
        pc = 0xFFFFFFF007800100
        page = 0xFFFFFFF007812000
        adrp = encode_adrp(8, pc, page)
        self.assertTrue(kernel_symbols.is_adrp(adrp))
        self.assertEqual(kernel_symbols.adrp_target(pc, adrp), (page, 8))

        add = encode_add(8, 8, 0x238)
        self.assertTrue(kernel_symbols.is_add_imm(add))
        self.assertEqual(kernel_symbols.add_imm_fields(add), (8, 8, 0x238))

        ldr = encode_ldr_x(0, 8, 0x20)
        self.assertEqual(kernel_symbols.is_ldr_uimm(ldr), (8, 0, 8, 0x20))

    def test_ldr_global_resolution_follows_adrp_add(self):
        vm = 0xFFFFFFF008000000
        page = 0xFFFFFFF008100000
        code = (
            encode_adrp(8, vm, page).to_bytes(4, "little")
            + encode_add(8, 8, 0x40).to_bytes(4, "little")
            + encode_ldr_x(0, 8, 0x20).to_bytes(4, "little")
        )
        self.assertEqual(
            kernel_symbols._resolve_global_for_ldr(code, vm, 8),
            page + 0x40,
        )

    def test_mov_x3_helper(self):
        mov = 0xAA0003E0 | (20 << 16) | 3   # orr x3, xzr, x20
        self.assertTrue(kernel_symbols.is_mov_x3_from(mov, 20))
        self.assertFalse(kernel_symbols.is_mov_x3_from(mov, 19))
        add_zero = 0x91000003 | (20 << 5)   # add x3, x20, #0
        self.assertTrue(kernel_symbols.is_mov_x3_from(add_zero, 20))
        self.assertFalse(kernel_symbols.is_mov_x3_from(add_zero, 21))


class ApplyProfileTests(unittest.TestCase):
    def row(self, identifier="iphone20,1-27a999", machine="iPhone20,1", build="27A999"):
        return (
            "    {\n"
            f'        .identifier = "{identifier}",\n'
            f'        .machine = "{machine}",\n'
            f'        .build = "{build}",\n'
            "        .capabilities = KRWCapabilityBootKCRead |\n"
            "            KRWCapabilityBootKCWrite,\n"
            "    },"
        )

    def test_insert_then_replace_is_idempotent(self):
        source = (ROOT / "Cyanide/terminus/sources/krw/target_profile.m").read_text()
        row = self.row()
        once, replaced = apply_profile.upsert_profile_row(source, row, "note")
        self.assertFalse(replaced)
        self.assertEqual(once.count('"iphone20,1-27a999"'), 1)
        self.assertIn("note", once)

        twice, replaced = apply_profile.upsert_profile_row(once, row, "note")
        self.assertTrue(replaced)
        self.assertEqual(twice.count('"iphone20,1-27a999"'), 1)
        self.assertEqual(twice.count("static const KRWTargetProfile kProfiles[]"), 1)

    def test_replaces_old_row_for_same_machine_and_build(self):
        source = (ROOT / "Cyanide/terminus/sources/krw/target_profile.m").read_text()
        old = self.row("iphone20,1-27A999-old")
        source = source.replace(
            "static const KRWTargetProfile kProfiles[] = {",
            "static const KRWTargetProfile kProfiles[] = {\n" + old,
            1,
        )
        new = self.row()
        text, replaced = apply_profile.upsert_profile_row(source, new, "fresh note")
        self.assertTrue(replaced)
        self.assertNotIn("iphone20,1-27A999-old", text)
        self.assertEqual(text.count('"iphone20,1-27a999"'), 1)

    def test_generated_header_preserves_other_entries(self):
        text = apply_profile.GENERATED_HEADER
        text = apply_profile.upsert_generated_symbol(
            text, "iphone19,2-24a446", 0xFFFFFE000B7C8840, None
        )
        text = apply_profile.upsert_generated_symbol(
            text, "iphone18,2-24a446", 0xFFFFFE000B79C840, 0xFFFFFE000B79C000
        )
        text = apply_profile.upsert_generated_symbol(
            text, "iphone19,2-24a446", 0xFFFFFE000B7C8850, None
        )
        entries = apply_profile._parse_marker_entries(
            text, apply_profile.BEGIN_ALLPROC, apply_profile.END_ALLPROC
        )
        self.assertEqual(entries["iphone19,2-24a446"], 0xFFFFFE000B7C8850)
        self.assertEqual(entries["iphone18,2-24a446"], 0xFFFFFE000B79C840)
        kern = apply_profile._parse_marker_entries(
            text, apply_profile.BEGIN_KERNPROC, apply_profile.END_KERNPROC
        )
        self.assertEqual(kern["iphone18,2-24a446"], 0xFFFFFE000B79C000)

    def test_apply_writes_both_files(self):
        with tempfile.TemporaryDirectory(prefix="cyanide-offset-test-") as temp:
            base = Path(temp)
            target = base / "target_profile.m"
            header = base / "terminus_generated.h"
            target.write_text(
                "static const KRWTargetProfile kProfiles[] = {\n};\n"
                "const KRWTargetProfile *KRWTargetProfileFind(void);\n"
            )
            result = apply_profile.apply_profile(
                base, self.row(), 0xFFFFFE000B7C8840, None,
                target_path=target, generated_header=header,
            )
            self.assertEqual(result["identifier"], "iphone19,2-24a446")
            self.assertIn("iphone19,2-24a446", target.read_text())
            self.assertIn("0xfffffe000b7c8840",
                          header.read_text().lower())


class GeneratorTests(unittest.TestCase):
    def test_scripts_compile(self):
        with tempfile.TemporaryDirectory(prefix="cyanide-offset-pyc-") as temp:
            for name in ("offset_finder.py", "apply_profile.py", "kernel_symbols.py",
                         "terminus_profile.py", "ane_kext.py", "ane_offset_finder.py"):
                with self.subTest(name=name):
                    py_compile.compile(
                        str(TOOL / name),
                        cfile=str(Path(temp) / (name + "c")),
                        doraise=True,
                    )

    def test_capabilities_and_pairs(self):
        self.assertEqual(terminus_profile.parse_pair("237,238"), (237, 238))
        self.assertEqual(terminus_profile.parse_pair("0,0", allow_zero=True), (0, 0))
        self.assertEqual(terminus_profile.capability_mask("BootKCRead,NoTargetZero"),
                         (1 << 0) | (1 << 10))

    def test_template_plan_uses_per_subtype_carriers(self):
        plan5 = terminus_profile.template_plan(RESOURCES, 5)
        self.assertEqual(plan5["read"]["name"], "read_s5_template")
        self.assertEqual(plan5["zero"]["name"], "zero_s5_template")
        plan11 = terminus_profile.template_plan(RESOURCES, 11)
        self.assertEqual(plan11["zero"]["name"], "zero_h18_template")
        self.assertEqual(plan11["zeroMapCount"], 2)

    def test_emit_includes_generated_plan_fields(self):
        profile = {
            "identifier": "iphone19,2-24a446", "machine": "iPhone19,2",
            "build": "24A446", "capabilities": 1,
            "staticKernelBase": 1, "imageSize": 2, "traceRingBase": 3,
            "traceRingCounter": 4, "scratchBase": 5, "scratchSize": 0x3000,
            "textExecBase": 6, "textExecProbeSize": 0x100000,
            "hostVMInfo64ControlBase": 7, "hostVMInfo64DataBase": 8,
            "hostVMInfo64Size": 0x1A0,
            "bulkReadControlBase": 9, "bulkReadDataBase": 10,
            "bulkReadFlavor": 3, "bulkReadCount": 4,
            "bulkReadAckControlBase": 11, "bulkReadAckDataBase": 12,
            "bulkReadAckFlavor": 5, "bulkReadAckCount": 12,
            "readPostObjectLinkOffset": 0x2710, "readSinkLowPlane": 237,
            "readSinkHighPlane": 238, "hwxCPUSubtype": 11,
            "read": {"name": "read_template", "size": 1, "sha256": "a"},
            "write": {"name": "write_max_template", "size": 1, "sha256": "b"},
            "exact": {"name": "write_exact6_template", "size": 1, "sha256": "c"},
            "zero": {"name": "zero_h18_template", "size": 1, "sha256": "d"},
            "writeLowPlane": 93, "writeHighPlane": 94,
            "exactBindVectorOffset": 0x160, "zeroMapCount": 2,
        }
        emitted = terminus_profile.emit(profile)
        self.assertIn('.identifier = "iphone19,2-24a446"', emitted)
        self.assertIn(".hwxCPUSubtype = 11", emitted)
        self.assertIn(".zeroMapCount = 2", emitted)

    def test_repo_admits_generated_profiles_and_uses_anchor(self):
        backend = (ROOT / "Cyanide/kexploit/terminus_backend.m").read_text()
        self.assertIn("terminus_generated_allproc(identifier)", backend)
        self.assertIn("KRWTargetProfileFind(machine, build) != NULL", backend)
        self.assertIn("KRWGeneratedProfileCanBuild(machine, build)", backend)
        self.assertIn("KRWGeneratedProfileAllproc(identifier)", backend)
        self.assertNotIn("TerminusIsA13Machine", backend)

    def test_on_device_finder_is_wired_into_terminus(self):
        target_profile = (ROOT / "Cyanide/terminus/sources/krw/target_profile.m").read_text()
        krw = (ROOT / "Cyanide/terminus/sources/krw/krw.m").read_text()
        backend = (ROOT / "Cyanide/kexploit/terminus_backend.m").read_text()
        finder_header = (ROOT / "Cyanide/kexploit/offset_finder.h").read_text()
        finder = (ROOT / "Cyanide/kexploit/offset_finder.m").read_text()
        self.assertIn("KRWGeneratedProfileFind(machine, build)", target_profile)
        self.assertIn("KRWGeneratedProfileBuild(machine, build, &finderError)", krw)
        self.assertIn("KRWGeneratedProfileBuild(machine, build, &finderError)", backend)
        for symbol in ("KRWGeneratedProfileFind", "KRWGeneratedProfileCanBuild",
                       "KRWGeneratedProfileBuild", "KRWGeneratedProfileAllproc"):
            self.assertIn(symbol, finder_header)
            self.assertIn(symbol, finder)
        self.assertIn("NSCachesDirectory", finder)
        self.assertIn("grab_kernelcache_for", finder)
        self.assertIn("Application Support", finder)
        self.assertIn("compression_decode_buffer", finder)
        self.assertIn("KRWExtractSystemKernelcache", finder_header)
        self.assertIn("KRWGeneratedProfileExtractSystemKernelcache", finder_header)
        self.assertIn("get_bootManifestHash", finder)
        self.assertIn("get_vnode_for_path_by_namecache", finder)
        self.assertIn("/private/preboot", finder)
        self.assertIn("KRWGeneratedProfileExtractSystemKernelcache(machine, build, &extractError)",
                      backend)


if __name__ == "__main__":
    unittest.main()
