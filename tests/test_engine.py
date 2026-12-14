from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adb_discovery import _abi_from_lib_path, format_arch_badge, normalize_abi, parse_apk_info
from deobfuscate_dump import detect_obfuscation, generate_outputs
from dump_il2cpp import select_libil2cpp_clusters
from elf_reconstructor import (
    DT_HASH,
    DT_NULL,
    DT_STRSZ,
    DT_STRTAB,
    DT_SYMENT,
    DT_SYMTAB,
    ELFCLASS32,
    ELFCLASS64,
    EM_AARCH64,
    EM_ARM,
    PF_R,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_LOAD,
    inspect_elf,
    reconstruct_elf_from_memory,
)
from il2cpp_artifacts import (
    find_and_extract_metadata_in_bytes,
    generate_dummy_dlls,
    generate_il2cpp_header,
    generate_script_json,
    parse_static_il2cpp_metadata,
)


def _build_synthetic_mem_elf64(runtime_base: int) -> bytes:
    """Build a synthetic 64-bit ARM64 memory-mapped ELF image with relocated DT_* pointers."""
    buf = bytearray(0x4000)
    # 3 program headers: RX PT_LOAD, RW PT_LOAD, PT_DYNAMIC
    e_phoff = 64
    e_phnum = 3
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        3,  # ET_DYN
        EM_AARCH64,
        1,
        0x1000,
        e_phoff,
        0xDEAD0000,  # intentionally stale e_shoff from memory
        0,
        64,
        56,
        e_phnum,
        64,
        99,  # intentionally stale e_shnum
        0,
    )

    # PT_LOAD RX (0x0000..0x2000)
    struct.pack_into("<IIQQQQQQ", buf, e_phoff + 0 * 56, PT_LOAD, PF_R | PF_X, 0, 0, 0, 0x1500, 0x2000, 0x1000)
    # PT_LOAD RW (0x2000..0x4000)
    struct.pack_into("<IIQQQQQQ", buf, e_phoff + 1 * 56, PT_LOAD, PF_R | PF_W, 0x1500, 0x2000, 0x2000, 0x1000, 0x2000, 0x1000)
    # PT_DYNAMIC at 0x2800 (size 0x100)
    struct.pack_into("<IIQQQQQQ", buf, e_phoff + 2 * 56, PT_DYNAMIC, PF_R | PF_W, 0x1800, 0x2800, 0x2800, 0x100, 0x100, 8)

    # .dynstr at 0x1000
    dynstr = b"\x00il2cpp_init\x00il2cpp_domain_get\x00"
    buf[0x1000 : 0x1000 + len(dynstr)] = dynstr
    # .hash at 0x1100 (nbucket=1, nchain=3)
    struct.pack_into("<IIIII", buf, 0x1100, 1, 3, 1, 0, 2)
    # .dynsym at 0x1200 (3 symbols * 24 bytes)
    # PT_DYNAMIC entries relocated at runtime (+ runtime_base)
    dyn_entries = [
        (DT_STRTAB, runtime_base + 0x1000),
        (DT_STRSZ, len(dynstr)),
        (DT_HASH, runtime_base + 0x1100),
        (DT_SYMTAB, runtime_base + 0x1200),
        (DT_SYMENT, 24),
        (DT_NULL, 0),
    ]
    for i, (tag, val) in enumerate(dyn_entries):
        struct.pack_into("<qQ", buf, 0x2800 + i * 16, tag, val)

    return bytes(buf)


def _build_synthetic_mem_elf32(runtime_base: int) -> bytes:
    """Build a synthetic 32-bit ARMv7 memory-mapped ELF image."""
    buf = bytearray(0x3000)
    e_phoff = 52
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        buf,
        0,
        e_ident,
        3,
        EM_ARM,
        1,
        0x800,
        e_phoff,
        0,
        0,
        52,
        32,
        3,
        40,
        0,
        0,
    )
    struct.pack_into("<IIIIIIII", buf, e_phoff + 0 * 32, PT_LOAD, 0, 0, 0, 0x1000, 0x1800, PF_R | PF_X, 0x1000)
    struct.pack_into("<IIIIIIII", buf, e_phoff + 1 * 32, PT_LOAD, 0x1000, 0x1800, 0x1800, 0x800, 0x1800, PF_R | PF_W, 0x1000)
    struct.pack_into("<IIIIIIII", buf, e_phoff + 2 * 32, PT_DYNAMIC, 0x1200, 0x2000, 0x2000, 0x80, 0x80, PF_R | PF_W, 4)

    dynstr = b"\x00il2cpp_init\x00"
    buf[0x900 : 0x900 + len(dynstr)] = dynstr
    struct.pack_into("<IIII", buf, 0xA00, 1, 2, 1, 0)
    dyn_entries = [
        (DT_STRTAB, runtime_base + 0x900),
        (DT_STRSZ, len(dynstr)),
        (DT_HASH, runtime_base + 0xA00),
        (DT_SYMTAB, runtime_base + 0xB00),
        (DT_SYMENT, 16),
        (DT_NULL, 0),
    ]
    for i, (tag, val) in enumerate(dyn_entries):
        struct.pack_into("<iI", buf, 0x2000 + i * 8, tag, val)

    return bytes(buf)


class UniversalDumperTests(unittest.TestCase):
    def test_elf64_and_elf32_reconstruction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            raw64 = tmp_dir / "mem64.so"
            out64 = tmp_dir / "fixed64.so"
            raw64.write_bytes(_build_synthetic_mem_elf64(0x7A00000000))
            info64 = reconstruct_elf_from_memory(raw64, out64, runtime_base=0x7A00000000)
            self.assertTrue(info64.is_valid, f"ELF64 issues: {info64.issues}")
            self.assertEqual(info64.elf_class, ELFCLASS64)
            self.assertEqual(info64.bitness, 64)
            self.assertEqual(info64.dynamic_symbols, 3)
            self.assertGreaterEqual(info64.shnum, 6)

            recheck64 = inspect_elf(out64)
            self.assertTrue(recheck64.is_valid)

            raw32 = tmp_dir / "mem32.so"
            out32 = tmp_dir / "fixed32.so"
            raw32.write_bytes(_build_synthetic_mem_elf32(0xC0000000))
            info32 = reconstruct_elf_from_memory(raw32, out32, runtime_base=0xC0000000)
            self.assertTrue(info32.is_valid, f"ELF32 issues: {info32.issues}")
            self.assertEqual(info32.elf_class, ELFCLASS32)
            self.assertEqual(info32.bitness, 32)
            self.assertEqual(info32.dynamic_symbols, 2)

    def test_artifacts_bundle_generation(self) -> None:
        sample_bundle = {
            "unityVersion": "2022.3.20f1",
            "arch": "arm64",
            "pointerSize": 8,
            "assemblies": ["Assembly-CSharp", "UnityEngine.CoreModule"],
            "classes": [
                {
                    "assembly": "Assembly-CSharp",
                    "namespace": "Game.Core",
                    "name": "PlayerController",
                    "fullName": "Game.Core.PlayerController",
                    "isEnum": False,
                    "isValueType": False,
                    "isInterface": False,
                    "fields": [
                        {"name": "health", "type": "System.Single", "offset": "0x18", "isStatic": False},
                        {"name": "playerName", "type": "System.String", "offset": "0x20", "isStatic": False},
                    ],
                    "methods": [
                        {
                            "name": "TakeDamage",
                            "rva": "0x123450",
                            "va": "0x7a00123450",
                            "returnType": "System.Void",
                            "parameters": [{"name": "amount", "type": "System.Single"}],
                            "isStatic": False,
                        }
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            script_stats = generate_script_json(sample_bundle, tmp_dir / "script.json")
            self.assertEqual(script_stats["methods"], 1)
            parsed_script = json.loads((tmp_dir / "script.json").read_text(encoding="utf-8"))
            self.assertEqual(parsed_script["ScriptMethod"][0]["Address"], 0x123450)

            structs = generate_il2cpp_header(sample_bundle, tmp_dir / "il2cpp.h")
            self.assertEqual(structs, 1)
            header_text = (tmp_dir / "il2cpp.h").read_text(encoding="utf-8")
            self.assertIn("Game_Core_PlayerController_Fields", header_text)

            dlls = generate_dummy_dlls(sample_bundle, tmp_dir / "DummyDll")
            self.assertEqual(sorted(dlls), ["Assembly-CSharp.dll", "UnityEngine.CoreModule.dll"])
            for dll_name in dlls:
                data = (tmp_dir / "DummyDll" / dll_name).read_bytes()
                self.assertEqual(data[:2], b"MZ")
                self.assertIn(b"PE\x00\x00", data)
                self.assertIn(b"BSJB", data)

    def test_deobfuscation_detection_and_recovery(self) -> None:
        sample_dump = "\n".join(
            [
                "class Game.Player",
                "{",
                "    System.Int32 ABCDEFGHIJK; // 0x10",
                "    System.Single LMNOPQRSTUV; // 0x14",
                "    System.Boolean WXYZABCDEFG; // 0x18",
                "    System.String HIJKLMNOPQR; // 0x20",
                "    System.Int64 STUVWXYZABC; // 0x28",
                "    System.Int32 get_Health(); // 0x1000",
                "    System.Single get_Speed(); // 0x1010",
                "    System.Boolean get_IsAlive(); // 0x1020",
                "}",
            ]
        )
        detection = detect_obfuscation(sample_dump)
        self.assertTrue(detection["detected"])
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dump_path = tmp_dir / "dump.cs"
            dump_path.write_text(sample_dump, encoding="utf-8")
            res = generate_outputs(dump_path, tmp_dir)
            self.assertEqual(res["fieldAliasCount"], 3)
            deobf_text = (tmp_dir / "dump.deobfuscated.cs").read_text(encoding="utf-8")
            self.assertIn("Health;", deobf_text)
            self.assertIn("Speed;", deobf_text)

    def test_abi_and_localization_cleanliness(self) -> None:
        self.assertEqual(normalize_abi("arm64"), "arm64-v8a")
        self.assertEqual(normalize_abi("armeabi-v7a"), "armeabi-v7a")
        self.assertEqual(format_arch_badge("arm64-v8a"), "ARM64-V8A (64-BIT)")
        self.assertEqual(format_arch_badge("armeabi-v7a"), "ARMEABI-V7A (32-BIT)")
        self.assertEqual(
            _abi_from_lib_path("7a00000000-7a01000000 r-xp 00000000 /data/app/com.test/lib/arm64/libil2cpp.so"),
            "arm64-v8a",
        )
        self.assertEqual(
            _abi_from_lib_path("c0000000-c0100000 r-xp 00000000 /data/app/com.test/lib/arm/libil2cpp.so"),
            "armeabi-v7a",
        )

    def test_apk_axml_package_parsing(self) -> None:
        import zipfile

        # Minimal UTF-8 AXML string pool + <manifest package="com.unity.demo"> start element
        strs = [b"manifest", b"package", b"com.unity.demo"]
        pool_bytes = bytearray()
        offsets = []
        for s in strs:
            offsets.append(len(pool_bytes))
            pool_bytes.extend(bytes([len(s), len(s)]) + s + b"\x00")
        while len(pool_bytes) % 4 != 0:
            pool_bytes.append(0)
        strings_start = 28 + len(offsets) * 4
        sp_size = strings_start + len(pool_bytes)
        sp_chunk = (
            struct.pack("<HHIIIIII", 0x0001, 28, sp_size, len(strs), 0, 1 << 8, strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets)
            + bytes(pool_bytes)
        )
        # Start element chunk: header(16) + ns/name(8) + attrStart/Size/Count(6) + id/class/style(6) + attr(20)
        attr_bytes = struct.pack("<IIIHBBI", 0xFFFFFFFF, 1, 2, 8, 0, 3, 2)
        se_hdr = struct.pack("<HHI", 0x0102, 16, 36 + len(attr_bytes))
        se_body = struct.pack("<II", 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, 1, 0, 0, 0)
        axml = struct.pack("<HHI", 0x0003, 8, 8 + len(sp_chunk) + len(se_hdr) + len(se_body) + len(attr_bytes)) + sp_chunk + se_hdr + se_body + attr_bytes

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "test.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml)
                zf.writestr("lib/arm64-v8a/libil2cpp.so", b"\x7fELF")
            info = parse_apk_info(apk)
            self.assertEqual(info.package, "com.unity.demo")
            self.assertEqual(info.available_abis, ("arm64-v8a",))
            self.assertTrue(info.has_il2cpp)

    def test_static_metadata_parser(self) -> None:
        # Synthetic v29 global-metadata.dat with 1 image, 1 type, 1 field, 1 method
        header_bytes = 8 + 31 * 8
        strings = b"Assembly-CSharp.dll\x00Game\x00Hero\x00hp\x00Jump\x00"
        str_off = header_bytes
        methods_off = str_off + len(strings)
        method_rec = struct.pack("<iiiiiiii", strings.index(b"Jump"), 0, 0, 0, 0, 0, 0, 0)
        fields_off = methods_off + len(method_rec)
        field_rec = struct.pack("<iii", strings.index(b"hp"), 0, 0)
        types_off = fields_off + len(field_rec)
        # type record v29: 2 strings(8) + flags(4) + 4 types(16) + gc(4) = 32 -> starts at +32: 8 int32(32) -> counts at +64: 8 uint16(16) + bitfield(4) + token(4) = 88 bytes
        type_rec = bytearray(88)
        struct.pack_into("<ii", type_rec, 0, strings.index(b"Hero"), strings.index(b"Game"))
        struct.pack_into("<ii", type_rec, 32, 0, 0)  # field_start=0, method_start=0
        struct.pack_into("<HHHH", type_rec, 64, 1, 0, 1, 0)  # method_count=1, prop=0, field_count=1
        images_off = types_off + len(type_rec)
        # image record: 40 bytes (name, asm, type_start, type_count, ...)
        image_rec = bytearray(40)
        struct.pack_into("<iiii", image_rec, 0, 0, 0, 0, 1)

        buf = bytearray(images_off + len(image_rec))
        struct.pack_into("<II", buf, 0, 0xFAB11BAF, 29)
        struct.pack_into("<II", buf, 8 + 2 * 8, str_off, len(strings))
        struct.pack_into("<II", buf, 8 + 5 * 8, methods_off, len(method_rec))
        struct.pack_into("<II", buf, 8 + 11 * 8, fields_off, len(field_rec))
        struct.pack_into("<II", buf, 8 + 19 * 8, types_off, len(type_rec))
        struct.pack_into("<II", buf, 8 + 20 * 8, images_off, len(image_rec))
        buf[str_off : str_off + len(strings)] = strings
        buf[methods_off : methods_off + len(method_rec)] = method_rec
        buf[fields_off : fields_off + len(field_rec)] = field_rec
        buf[types_off : types_off + len(type_rec)] = type_rec
        buf[images_off : images_off + len(image_rec)] = image_rec

        with tempfile.TemporaryDirectory() as tmp:
            meta_path = Path(tmp) / "global-metadata.dat"
            meta_path.write_bytes(buf)
            parsed = parse_static_il2cpp_metadata(meta_path)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed["assemblies"], ["Assembly-CSharp"])
            self.assertEqual(parsed["classes"][0]["fullName"], "Game.Hero")
            self.assertEqual(parsed["classes"][0]["fields"][0]["name"], "hp")
            self.assertEqual(parsed["classes"][0]["methods"][0]["name"], "Jump")

            # Verify raw memory buffer extraction + trimming and false-positive rejection
            blob = b"\x00" * 137 + bytes(buf) + b"\xff" * 200
            self.assertIsNone(find_and_extract_metadata_in_bytes(blob))
            extracted = find_and_extract_metadata_in_bytes(blob, min_bytes=256, min_pairs=4)
            self.assertIsNotNone(extracted)
            assert extracted is not None
            trimmed, ver = extracted
            self.assertEqual(ver, 29)
            self.assertEqual(len(trimmed), len(buf))

    def test_dummydll_filename_sanitization(self) -> None:
        bundle = {
            "assemblies": ["\n\x01\r<>:\"|?*", "Valid.Assembly"],
            "classes": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            dlls = generate_dummy_dlls(bundle, Path(tmp) / "DummyDll")
            self.assertEqual(len(dlls), 2)
            self.assertTrue((Path(tmp) / "DummyDll" / dlls[0]).is_file())
            self.assertIn("Valid.Assembly.dll", dlls)

    def test_proc_maps_houdini_split_clustering(self) -> None:
        # Simulate BlueStacks Houdini mapping libil2cpp.so at two addresses 58 TB apart
        maps = "\n".join(
            [
                "4000000000-4003000000 r-xp 00000000 00:00 0 /data/app/com.dts.freefiremax/lib/arm64/libil2cpp.so",
                "4003000000-4003200000 r--p 03000000 00:00 0 /data/app/com.dts.freefiremax/lib/arm64/libil2cpp.so",
                "4003200000-4003400000 rw-p 03200000 00:00 0 /data/app/com.dts.freefiremax/lib/arm64/libil2cpp.so",
                "4003400000-4003600000 rw-p 00000000 00:00 0 [anon:.bss]",
                "782300000000-782303000000 r--p 00000000 00:00 0 /data/app/com.dts.freefiremax/lib/arm64/libil2cpp.so",
            ]
        )
        clusters = select_libil2cpp_clusters(maps)
        self.assertEqual(len(clusters), 2)
        chosen = clusters[0]
        self.assertEqual(chosen["base"], 0x4000000000)
        self.assertEqual(chosen["size"], 0x3600000)
        self.assertLess(chosen["size"], 64 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
