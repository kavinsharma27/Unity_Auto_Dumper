from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
import uuid
from pathlib import Path


VALID_C_IDENT = re.compile(r"[^A-Za-z0-9_]")

CTYPE_MAP: dict[str, str] = {
    "System.Void": "void",
    "System.Boolean": "bool",
    "System.Byte": "uint8_t",
    "System.SByte": "int8_t",
    "System.Int16": "int16_t",
    "System.UInt16": "uint16_t",
    "System.Int32": "int32_t",
    "System.UInt32": "uint32_t",
    "System.Int64": "int64_t",
    "System.UInt64": "uint64_t",
    "System.Single": "float",
    "System.Double": "double",
    "System.Char": "uint16_t",
    "System.IntPtr": "intptr_t",
    "System.UIntPtr": "uintptr_t",
    "System.String": "Il2CppString*",
    "System.Object": "Il2CppObject*",
    "void": "void",
    "bool": "bool",
    "byte": "uint8_t",
    "sbyte": "int8_t",
    "short": "int16_t",
    "ushort": "uint16_t",
    "int": "int32_t",
    "uint": "uint32_t",
    "long": "int64_t",
    "ulong": "uint64_t",
    "float": "float",
    "double": "double",
    "char": "uint16_t",
    "string": "Il2CppString*",
    "object": "Il2CppObject*",
}


def _c_ident(name: str) -> str:
    cleaned = VALID_C_IDENT.sub("_", name or "Unnamed")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned


def _c_type(type_name: str) -> str:
    if type_name in CTYPE_MAP:
        return CTYPE_MAP[type_name]
    if type_name.endswith("[]"):
        return "Il2CppArray*"
    if type_name.endswith("*"):
        return "void*"
    return "void*"


def _parse_int(val: str | int, default: int = 0) -> int:
    if isinstance(val, int):
        return val
    text = str(val or "").strip()
    if not text:
        return default
    try:
        return int(text, 16) if text.startswith(("0x", "0X")) else int(text)
    except ValueError:
        return default


def _align(value: int, alignment: int) -> int:
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def extract_metadata_strings(metadata_path: Path, limit: int = 25000) -> list[dict[str, object]]:
    """Extract UTF-8 string literals from an unencrypted global-metadata.dat file."""
    if not metadata_path.is_file():
        return []
    data = metadata_path.read_bytes()
    if len(data) < 256 or data[:4] != b"\xaf\x1b\xb1\xfa":
        return []

    version = struct.unpack_from("<I", data, 4)[0]
    entry_bytes = 12 if version == 39 else 8
    lit_off, lit_size = struct.unpack_from("<II", data, 8)
    data_off, data_size = struct.unpack_from("<II", data, 8 + entry_bytes)
    if lit_off + lit_size > len(data) or data_off + data_size > len(data):
        return []

    results: list[dict[str, object]] = []
    entry_count = min(lit_size // 8, limit)
    for idx in range(entry_count):
        length, offset = struct.unpack_from("<II", data, lit_off + idx * 8)
        start = data_off + offset
        end = start + length
        if end <= data_off + data_size and length <= 4096:
            text = data[start:end].decode("utf-8", errors="replace")
            results.append({"Address": idx, "Value": text})
    return results


MIN_METADATA_BYTES = 131072
MAX_METADATA_BYTES = 200 * 1024 * 1024


def find_and_extract_metadata_in_bytes(
    blob: bytes,
    *,
    min_bytes: int = MIN_METADATA_BYTES,
    min_pairs: int = 10,
) -> tuple[bytes, int] | None:
    """Scan a raw memory buffer for a valid IL2CPP global-metadata.dat (standard or wiped-magic) and return trimmed bytes + version."""
    def check_header(idx: int, wiped: bool) -> tuple[bytes, int] | None:
        if idx + 256 > len(blob):
            return None
        version = struct.unpack_from("<i", blob, idx + 4)[0]
        if version not in (24, 27, 29, 31, 39):
            if not wiped:
                return None
            first_off = struct.unpack_from("<I", blob, idx + 8)[0]
            version = 24 if first_off == 264 else (29 if first_off == 256 else (39 if first_off == 380 else 0))
            if not version:
                return None
        pair_count = 32 if version == 24 else 31
        entry_bytes = 12 if version == 39 else 8
        header_bytes = 8 + pair_count * entry_bytes
        if idx + header_bytes > len(blob):
            return None
        if wiped and struct.unpack_from("<I", blob, idx + 8)[0] != header_bytes:
            return None
        max_end = header_bytes
        valid_pairs = 0
        for i in range(pair_count):
            off, sz = struct.unpack_from("<II", blob, idx + 8 + i * entry_bytes)
            if sz > 0:
                if off < header_bytes or off > MAX_METADATA_BYTES or sz > MAX_METADATA_BYTES:
                    return None
                end = off + sz
                if end > max_end:
                    max_end = end
                valid_pairs += 1
        if valid_pairs >= min_pairs and max_end >= min_bytes and idx + max_end <= len(blob):
            out = bytearray(blob[idx : idx + max_end])
            if wiped:
                struct.pack_into("<II", out, 0, 0xFAB11BAF, version)
            return bytes(out), version
        return None

    # Pass 1: standard magic 0xFAB11BAF
    magic = b"\xaf\x1b\xb1\xfa"
    pos = 0
    while True:
        idx = blob.find(magic, pos)
        if idx == -1 or idx + 256 > len(blob):
            break
        hit = check_header(idx, False)
        if hit:
            return hit
        pos = idx + 1

    # Pass 2: wiped-magic metadata header (+8 == 256 / 264 / 380)
    for pat in (b"\x00\x01\x00\x00", b"\x08\x01\x00\x00", b"\x7c\x01\x00\x00"):
        pos = 8
        while True:
            idx = blob.find(pat, pos)
            if idx == -1 or idx + 248 > len(blob):
                break
            hit = check_header(idx - 8, True)
            if hit:
                return hit
            pos = idx + 4
    return None


def parse_static_il2cpp_metadata(metadata_path: Path) -> dict[str, object] | None:
    """Parse unencrypted global-metadata.dat (v24/v27/v29/v31/v39) into a runtime-compatible bundle."""
    if not metadata_path.is_file():
        return None
    data = metadata_path.read_bytes()
    if len(data) < 256 or data[:4] != b"\xaf\x1b\xb1\xfa":
        return None

    version = struct.unpack_from("<i", data, 4)[0]
    if version not in (24, 27, 29, 31, 39):
        return None

    pair_count = 32 if version == 24 else 31
    entry_bytes = 12 if version == 39 else 8
    header_bytes = 8 + pair_count * entry_bytes
    if len(data) < header_bytes:
        return None

    def section(idx: int) -> tuple[int, int, int | None]:
        off, sz = struct.unpack_from("<II", data, 8 + idx * entry_bytes)
        cnt = struct.unpack_from("<I", data, 8 + idx * entry_bytes + 8)[0] if entry_bytes == 12 else None
        return off, sz, cnt

    strings_off, strings_sz, _ = section(2)
    methods_off, methods_sz, methods_hdr_cnt = section(5)
    fields_off, fields_sz, fields_hdr_cnt = section(11)
    types_off, types_sz, types_hdr_cnt = section(19)
    images_off, images_sz, images_hdr_cnt = section(20)
    string_pool = data[strings_off : strings_off + strings_sz]

    def read_cstr(idx: int) -> str:
        if idx < 0 or idx >= len(string_pool):
            return ""
        end = string_pool.find(0, idx)
        if end == -1:
            return ""
        return string_pool[idx:end].decode("utf-8", errors="replace")

    if version == 39:
        # Counted widths in v39: derive exact strides from header counts.
        if not images_hdr_cnt or not types_hdr_cnt:
            return None
        img_stride = images_sz // images_hdr_cnt
        type_stride = types_sz // types_hdr_cnt
        mtd_stride = (methods_sz // methods_hdr_cnt) if methods_hdr_cnt else 0
        fld_stride = (fields_sz // fields_hdr_cnt) if fields_hdr_cnt else 0
        type_idx_w = (img_stride - 32) // 2
        type_type_indices = 3
        # Estimate generic_container width from genericContainers (idx 14) or default 4
        gc_off, gc_sz, gc_cnt = section(14)
        gc_w = 4
        type_w = (type_stride - 68 - gc_w) // type_type_indices if type_stride >= 72 else 4
        mtd_count = methods_hdr_cnt or 0
        fld_count = fields_hdr_cnt or 0
        img_count = images_hdr_cnt
        type_count = types_hdr_cnt
    else:
        type_idx_w = 4
        type_w = 4
        gc_w = 4
        type_type_indices = 5 if version == 24 else 4
        img_stride = 32 + 2 * type_idx_w
        type_stride = 68 + type_type_indices * type_w + gc_w
        mtd_stride = 16 + (4 if version == 31 else 0) + 4 * 4
        fld_stride = 12
        img_count = images_sz // img_stride
        type_count = types_sz // type_stride
        mtd_count = methods_sz // mtd_stride if mtd_stride else 0
        fld_count = fields_sz // fld_stride if fld_stride else 0

    def read_idx(pos: int, width: int) -> int:
        if width == 1:
            v = data[pos]
            return -1 if v == 0xFF else v
        if width == 2:
            v = struct.unpack_from("<H", data, pos)[0]
            return -1 if v == 0xFFFF else v
        return struct.unpack_from("<i", data, pos)[0]

    images: list[tuple[str, int, int]] = []
    assemblies: list[str] = []
    for i in range(img_count):
        at = images_off + i * img_stride
        name = read_cstr(struct.unpack_from("<i", data, at)[0])
        t_start = read_idx(at + 8, type_idx_w)
        t_cnt = struct.unpack_from("<I", data, at + 8 + type_idx_w)[0]
        images.append((name, t_start, t_cnt))
        assemblies.append(name[:-4] if name.lower().endswith(".dll") else name)

    # Map TypeDefinitionIndex -> Assembly name
    asm_by_type: dict[int, str] = {}
    for img_name, t_start, t_cnt in images:
        asm_label = img_name[:-4] if img_name.lower().endswith(".dll") else img_name
        if t_start >= 0:
            for ti in range(t_start, min(t_start + t_cnt, type_count)):
                asm_by_type[ti] = asm_label

    classes_out: list[dict[str, object]] = []
    starts_offset = 12 + type_type_indices * type_w + gc_w
    for ti in range(type_count):
        at = types_off + ti * type_stride
        name = read_cstr(struct.unpack_from("<i", data, at)[0])
        ns = read_cstr(struct.unpack_from("<i", data, at + 4)[0])
        starts = at + starts_offset
        counts_at = starts + 32
        if counts_at + 10 > len(data):
            break
        fld_start = struct.unpack_from("<i", data, starts)[0]
        mtd_start = struct.unpack_from("<i", data, starts + 4)[0]
        mtd_cnt = struct.unpack_from("<H", data, counts_at)[0]
        fld_cnt = struct.unpack_from("<H", data, counts_at + 4)[0]

        fields_out: list[dict[str, object]] = []
        if fld_start >= 0 and fld_stride >= 4:
            for fi in range(fld_start, min(fld_start + fld_cnt, fld_count)):
                f_name = read_cstr(struct.unpack_from("<i", data, fields_off + fi * fld_stride)[0])
                fields_out.append({"name": f_name, "type": "System.Object", "offset": "0x0", "isStatic": False})

        methods_out: list[dict[str, object]] = []
        if mtd_start >= 0 and mtd_stride >= 4:
            for mi in range(mtd_start, min(mtd_start + mtd_cnt, mtd_count)):
                m_name = read_cstr(struct.unpack_from("<i", data, methods_off + mi * mtd_stride)[0])
                methods_out.append(
                    {
                        "name": m_name,
                        "rva": "0x0",
                        "va": "0x0",
                        "returnType": "System.Void",
                        "parameters": [],
                        "isStatic": False,
                    }
                )

        full_name = f"{ns}.{name}" if ns else name
        classes_out.append(
            {
                "assembly": asm_by_type.get(ti, "Assembly-CSharp"),
                "namespace": ns,
                "name": name,
                "fullName": full_name,
                "isEnum": False,
                "isValueType": False,
                "isInterface": False,
                "fields": fields_out,
                "methods": methods_out,
            }
        )

    return {
        "unityVersion": f"metadata-v{version}",
        "arch": "static",
        "pointerSize": 8,
        "assemblies": assemblies,
        "classes": classes_out,
    }


def write_static_dump_cs(runtime_bundle: dict[str, object], output_path: Path) -> int:
    """Write a clean C# dump.cs from a static metadata bundle."""
    lines: list[str] = []
    classes = runtime_bundle.get("classes") or []
    for cls in classes:
        ns = str(cls.get("namespace") or "")
        asm = str(cls.get("assembly") or "")
        name = str(cls.get("name") or "")
        lines.append(f"// Image: {asm}.dll")
        if ns:
            lines.append(f"// Namespace: {ns}")
        lines.append(f"class {cls.get('fullName') or name}")
        lines.append("{")
        for fld in cls.get("fields") or []:
            lines.append(f"    {fld.get('type', 'object')} {fld.get('name', 'field')}; // {fld.get('offset', '0x0')}")
        for mtd in cls.get("methods") or []:
            lines.append(f"    {mtd.get('returnType', 'void')} {mtd.get('name', 'Method')}(); // RVA: {mtd.get('rva', '0x0')}")
        lines.append("}")
        lines.append("")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return len(classes)


def generate_script_json(
    runtime_bundle: dict[str, object],
    output_path: Path,
    metadata_path: Path | None = None,
) -> dict[str, int]:
    """Generate Il2CppDumper-compatible script.json from runtime introspection data."""
    classes = runtime_bundle.get("classes") or []
    script_methods: list[dict[str, object]] = []
    addresses: list[int] = []

    for cls in classes:
        full_name = str(cls.get("fullName") or cls.get("name") or "")
        for method in cls.get("methods") or []:
            rva = _parse_int(method.get("rva", "0x0"))
            if rva <= 0:
                continue
            m_name = str(method.get("name") or "")
            ret_type = str(method.get("returnType") or "void")
            params = ", ".join(
                f"{p.get('type', 'object')} {p.get('name', 'arg')}"
                for p in (method.get("parameters") or [])
            )
            script_methods.append(
                {
                    "Address": rva,
                    "Name": f"{full_name}$${m_name}",
                    "Signature": f"{ret_type} {full_name.replace('.', '_')}::{m_name}({params})",
                    "TypeSignature": f"{ret_type}({params})",
                }
            )
            addresses.append(rva)

    script_strings = extract_metadata_strings(metadata_path) if metadata_path else []

    payload = {
        "ScriptMethod": script_methods,
        "ScriptString": script_strings,
        "ScriptMetadata": [],
        "ScriptMetadataMethod": [],
        "Addresses": sorted(set(addresses)),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "methods": len(script_methods),
        "strings": len(script_strings),
        "addresses": len(payload["Addresses"]),
    }


def generate_il2cpp_header(runtime_bundle: dict[str, object], output_path: Path) -> int:
    """Generate C/C++ il2cpp.h struct definitions for IDA Pro and Ghidra import."""
    ptr_size = int(runtime_bundle.get("pointerSize") or 8)
    unity_ver = str(runtime_bundle.get("unityVersion") or "unknown")
    classes = runtime_bundle.get("classes") or []

    lines: list[str] = [
        "/* Auto-generated by Unity Auto Dumper */",
        f"/* Unity Version: {unity_ver} | Pointer Size: {ptr_size * 8}-bit */",
        "",
        "#pragma once",
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "",
        "typedef struct Il2CppObject {",
        "    void* klass;",
        "    void* monitor;",
        "} Il2CppObject;",
        "",
        "typedef struct Il2CppString {",
        "    Il2CppObject object;",
        "    int32_t length;",
        "    uint16_t chars[1];",
        "} Il2CppString;",
        "",
        "typedef struct Il2CppArrayBounds {",
        "    uintptr_t length;",
        "    int32_t lower_bound;",
        "} Il2CppArrayBounds;",
        "",
        "typedef struct Il2CppArray {",
        "    Il2CppObject obj;",
        "    Il2CppArrayBounds* bounds;",
        "    uintptr_t max_length;",
        "} Il2CppArray;",
        "",
        "typedef struct MethodInfo {",
        "    void* methodPointer;",
        "    void* invoker_method;",
        "    const char* name;",
        "    void* klass;",
        "    const void* return_type;",
        "    const void* parameters;",
        "} MethodInfo;",
        "",
    ]

    emitted_names: set[str] = set()
    struct_count = 0
    for cls in classes:
        raw_name = str(cls.get("fullName") or cls.get("name") or "")
        if not raw_name or "`" in raw_name or "<" in raw_name:
            continue
        c_name = _c_ident(raw_name)
        if c_name in emitted_names:
            continue
        emitted_names.add(c_name)

        instance_fields = [
            f for f in (cls.get("fields") or [])
            if not f.get("isStatic") and _parse_int(f.get("offset", "0x0")) >= 0
        ]
        instance_fields.sort(key=lambda f: _parse_int(f.get("offset", "0x0")))

        lines.append(f"typedef struct {c_name}_Fields {{")
        if not cls.get("isValueType"):
            lines.append("    Il2CppObject _base;")
        seen_field_names: set[str] = set()
        for field in instance_fields:
            fname = _c_ident(str(field.get("name") or "field"))
            if fname in seen_field_names:
                fname = f"{fname}_{_parse_int(field.get('offset', '0x0')):x}"
            seen_field_names.add(fname)
            ftype = _c_type(str(field.get("type") or "void*"))
            foff = str(field.get("offset") or "0x0")
            lines.append(f"    {ftype} {fname}; // {foff}")
        if not instance_fields and cls.get("isValueType"):
            lines.append("    uint8_t _empty;")
        lines.append(f"}} {c_name}_Fields;")
        lines.append("")

        lines.append(f"typedef struct {c_name}_o {{")
        lines.append("    void* klass;")
        lines.append("    void* monitor;")
        lines.append(f"    {c_name}_Fields fields;")
        lines.append(f"}} {c_name}_o;")
        lines.append("")
        struct_count += 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return struct_count


def _build_minimal_dotnet_dll(assembly_name: str, classes: list[dict[str, object]]) -> bytes:
    """Build a spec-compliant ECMA-335 PE32/CLR dummy .NET assembly (.dll) in pure Python."""
    strings = bytearray(b"\x00")
    string_cache: dict[str, int] = {"": 0}

    def add_str(text: str) -> int:
        clean = (text or "").replace("\x00", "")
        if clean in string_cache:
            return string_cache[clean]
        off = len(strings)
        strings.extend(clean.encode("utf-8", errors="replace") + b"\x00")
        string_cache[clean] = off
        return off

    blobs = bytearray(b"\x00")
    # Default signature for void() method: 0x00 (DEFAULT), 0x00 (0 params), 0x01 (ELEMENT_TYPE_VOID)
    void_sig_idx = len(blobs)
    blobs.extend(b"\x03\x00\x00\x01")
    # Default signature for field: 0x06 (FIELD), 0x0E (ELEMENT_TYPE_STRING) or 0x1C (OBJECT)
    field_sig_idx = len(blobs)
    blobs.extend(b"\x02\x06\x1c")

    guid_bytes = uuid.uuid5(uuid.NAMESPACE_DNS, f"il2cpp.dummy.{assembly_name}").bytes

    # Prepare rows
    module_name_idx = add_str(f"{assembly_name}.dll")
    asm_name_idx = add_str(assembly_name)
    mod_type_idx = add_str("<Module>")

    typedef_rows: list[tuple[int, int, int, int, int, int]] = []
    field_rows: list[tuple[int, int, int]] = []
    method_rows: list[tuple[int, int, int, int, int, int]] = []

    # Row 1: <Module>
    typedef_rows.append((0, mod_type_idx, 0, 0, 1, 1))

    for cls in classes:
        cls_name = str(cls.get("name") or "UnnamedType")
        cls_ns = str(cls.get("namespace") or "")
        flags = 0x00100001  # Public | BeforeFieldInit
        if cls.get("isInterface"):
            flags = 0x00000021  # Public | Interface | Abstract
        elif cls.get("isEnum") or cls.get("isValueType"):
            flags = 0x00100101  # Public | Sealed

        name_idx = add_str(cls_name)
        ns_idx = add_str(cls_ns)
        first_field = len(field_rows) + 1
        first_method = len(method_rows) + 1

        for fld in cls.get("fields") or []:
            f_flags = 0x0001  # Private
            if fld.get("isStatic"):
                f_flags |= 0x0010  # Static
            f_name_idx = add_str(str(fld.get("name") or "field"))
            field_rows.append((f_flags, f_name_idx, field_sig_idx))

        for mtd in cls.get("methods") or []:
            m_flags = 0x0006  # Public
            if mtd.get("isStatic"):
                m_flags |= 0x0010  # Static
            m_name_idx = add_str(str(mtd.get("name") or "Method"))
            method_rows.append((0, 0, m_flags, m_name_idx, void_sig_idx, 1))

        typedef_rows.append((flags, name_idx, ns_idx, 0, first_field, first_method))

    while len(strings) % 4 != 0:
        strings.append(0)
    while len(blobs) % 4 != 0:
        blobs.append(0)

    str_wide = len(strings) >= 65536
    blob_wide = len(blobs) >= 65536
    heap_sizes = (0x01 if str_wide else 0x00) | (0x04 if blob_wide else 0x00)
    str_fmt = "<I" if str_wide else "<H"
    blob_fmt = "<I" if blob_wide else "<H"
    field_idx_wide = len(field_rows) >= 65536
    method_idx_wide = len(method_rows) >= 65536
    ext_wide = len(typedef_rows) >= 16384
    field_idx_fmt = "<I" if field_idx_wide else "<H"
    method_idx_fmt = "<I" if method_idx_wide else "<H"
    ext_fmt = "<I" if ext_wide else "<H"

    # Tables present: Module(0), TypeDef(2), Field(4), MethodDef(6), Assembly(32)
    valid_mask = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 6) | (1 << 32)
    sorted_mask = 0

    tilde = bytearray()
    tilde.extend(struct.pack("<IBBBBQ", 0, 2, 0, heap_sizes, 1, valid_mask))
    tilde.extend(struct.pack("<Q", sorted_mask))
    counts = [1, len(typedef_rows)]
    if field_rows:
        counts.append(len(field_rows))
    else:
        valid_mask &= ~(1 << 4)
    if method_rows:
        counts.append(len(method_rows))
    else:
        valid_mask &= ~(1 << 6)
    counts.append(1)

    # Rebuild header with exact valid_mask
    tilde = bytearray()
    tilde.extend(struct.pack("<IBBBBQQ", 0, 2, 0, heap_sizes, 1, valid_mask, sorted_mask))
    for c in counts:
        tilde.extend(struct.pack("<I", c))

    # Module row (Generation=0, Name, Mvid=1, EncId=0, EncBaseId=0)
    tilde.extend(struct.pack("<H", 0))
    tilde.extend(struct.pack(str_fmt, module_name_idx))
    tilde.extend(struct.pack("<HHH", 1, 0, 0))

    # TypeDef rows (Flags, TypeName, TypeNamespace, Extends(TypeDefOrRef coded), FieldList, MethodList)
    for flags, name_idx, ns_idx, extends, f_list, m_list in typedef_rows:
        tilde.extend(struct.pack("<I", flags))
        tilde.extend(struct.pack(str_fmt, name_idx))
        tilde.extend(struct.pack(str_fmt, ns_idx))
        tilde.extend(struct.pack(ext_fmt, extends))
        tilde.extend(struct.pack(field_idx_fmt, f_list))
        tilde.extend(struct.pack(method_idx_fmt, m_list))

    # Field rows (Flags, Name, Signature)
    for f_flags, f_name_idx, f_sig in field_rows:
        tilde.extend(struct.pack("<H", f_flags))
        tilde.extend(struct.pack(str_fmt, f_name_idx))
        tilde.extend(struct.pack(blob_fmt, f_sig))

    # MethodDef rows (RVA=4B, ImplFlags=2B, Flags=2B, Name, Signature, ParamList=2B)
    for rva, impl_flags, m_flags, m_name_idx, m_sig, p_list in method_rows:
        tilde.extend(struct.pack("<IHH", rva, impl_flags, m_flags))
        tilde.extend(struct.pack(str_fmt, m_name_idx))
        tilde.extend(struct.pack(blob_fmt, m_sig))
        tilde.extend(struct.pack("<H", p_list))

    # Assembly row (HashAlgId=0x8004, Ver=1.0.0.0, Flags=0, PublicKey=0, Name, Culture=0)
    tilde.extend(struct.pack("<IHHHH", 0x8004, 1, 0, 0, 0))
    tilde.extend(struct.pack("<I", 0))
    tilde.extend(struct.pack(blob_fmt, 0))
    tilde.extend(struct.pack(str_fmt, asm_name_idx))
    tilde.extend(struct.pack(str_fmt, 0))

    while len(tilde) % 4 != 0:
        tilde.append(0)

    # Assemble BSJB Metadata Root + 4 Stream Headers
    version_bytes = b"v4.0.30319\x00\x00"  # 12 bytes
    stream_names = [b"#~\x00\x00", b"#Strings\x00\x00\x00\x00", b"#GUID\x00\x00\x00", b"#Blob\x00\x00\x00"]
    stream_blobs = [bytes(tilde), bytes(strings), guid_bytes, bytes(blobs)]

    # Header size before streams: 16 (BSJB+verlen) + 12 (ver) + 4 (flags+numStreams) + sum(8 + len(name))
    header_size = 16 + len(version_bytes) + 4 + sum(8 + len(n) for n in stream_names)
    meta = bytearray()
    meta.extend(struct.pack("<IHHI", 0x424A5342, 1, 1, 0))
    meta.extend(struct.pack("<I", len(version_bytes)))
    meta.extend(version_bytes)
    meta.extend(struct.pack("<HH", 0, len(stream_names)))

    cursor = header_size
    for s_name, s_data in zip(stream_names, stream_blobs):
        meta.extend(struct.pack("<II", cursor, len(s_data)))
        meta.extend(s_name)
        cursor += len(s_data)
    for s_data in stream_blobs:
        meta.extend(s_data)

    # Assemble PE32 file (.text section starts at file offset 0x200, RVA 0x2000)
    cor20 = struct.pack(
        "<IHHII I I I I I I",
        72,          # cb
        2, 5,        # Major/MinorRuntimeVersion
        0x2048,      # MetaData RVA
        len(meta),   # MetaData Size
        0x00000001,  # Flags (ILONLY)
        0,           # EntryPointToken
        0, 0,        # Resources
        0, 0,        # StrongNameSignature
    )
    # Remaining 28 bytes of IMAGE_COR20_HEADER (CodeManagerTable..ExportAddressTableJumps)
    cor20 += b"\x00" * (72 - len(cor20))

    text_raw = cor20 + bytes(meta)
    text_vsize = len(text_raw)
    text_rsize = _align(text_vsize, 0x200)
    text_padded = text_raw + b"\x00" * (text_rsize - text_vsize)

    size_of_image = _align(0x2000 + text_vsize, 0x2000)

    # DOS header + stub (0x80 bytes)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # PE signature + COFF header (24 bytes)
    coff = struct.pack(
        "<4sHHIIIHH",
        b"PE\x00\x00",
        0x014C,  # IMAGE_FILE_MACHINE_I386
        1,       # NumberOfSections
        0, 0, 0,
        0x00E0,  # SizeOfOptionalHeader
        0x2102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL
    )

    # PE32 Optional Header (224 bytes)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x010B,       # PE32 Magic
        11, 0,        # Linker version
        text_rsize,   # SizeOfCode
        0, 0,         # Initialized/UninitializedData
        0,            # AddressOfEntryPoint
        0x2000,       # BaseOfCode
        0x4000,       # BaseOfData
        0x10000000,   # ImageBase
        0x2000,       # SectionAlignment
        0x0200,       # FileAlignment
        4, 0,         # OS version
        0, 0,         # Image version
        4, 0,         # Subsystem version
        0,            # Win32VersionValue
        size_of_image,
        0x0200,       # SizeOfHeaders
        0,            # CheckSum
        3,            # Subsystem (WINDOWS_CUI)
        0x8540,       # DllCharacteristics
        0x100000, 0x1000,  # Stack Reserve/Commit
        0x100000, 0x1000,  # Heap Reserve/Commit
        0,            # LoaderFlags
        16,           # NumberOfRvaAndSizes
    )
    data_dirs = bytearray(16 * 8)
    # DataDirectory[14] = CLR Runtime Header
    struct.pack_into("<II", data_dirs, 14 * 8, 0x2000, 72)

    # Section Header (.text)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        text_vsize,
        0x2000,
        text_rsize,
        0x0200,
        0, 0, 0, 0,
        0x60000020,
    )

    headers = bytes(dos) + coff + opt + bytes(data_dirs) + sec_hdr
    headers_padded = headers + b"\x00" * (0x0200 - len(headers))
    return headers_padded + text_padded


def generate_dummy_dlls(runtime_bundle: dict[str, object], dummy_dir: Path) -> list[str]:
    """Generate managed DummyDll/*.dll files grouped by assembly from the runtime bundle."""
    dummy_dir.mkdir(parents=True, exist_ok=True)
    by_assembly: dict[str, list[dict[str, object]]] = {}
    for asm_name in runtime_bundle.get("assemblies") or []:
        by_assembly.setdefault(str(asm_name), [])
    for cls in runtime_bundle.get("classes") or []:
        asm = str(cls.get("assembly") or "Assembly-CSharp")
        by_assembly.setdefault(asm, []).append(cls)

    created: list[str] = []
    seen_files: set[str] = set()
    for idx, (asm_name, classes) in enumerate(by_assembly.items()):
        # Strip ASCII control characters and illegal Windows filename characters
        safe_asm = re.sub(r'[\x00-\x1f\x7f<>:"/\\|?*]', "_", asm_name).strip(" .")
        if not safe_asm or not any(ch.isalnum() for ch in safe_asm):
            safe_asm = f"Assembly_{idx}"
        if not safe_asm.lower().endswith(".dll"):
            file_name = f"{safe_asm}.dll"
            clean_asm_name = safe_asm
        else:
            file_name = safe_asm
            clean_asm_name = safe_asm[:-4]
        if file_name.lower() in seen_files:
            file_name = f"{clean_asm_name}_{idx}.dll"
        seen_files.add(file_name.lower())
        dll_path = dummy_dir / file_name
        dll_path.write_bytes(_build_minimal_dotnet_dll(clean_asm_name, classes))
        created.append(file_name)
    return created


def try_external_il2cppdumper(
    tools_dir: Path,
    lib_path: Path,
    metadata_path: Path,
    output_dir: Path,
) -> bool:
    """Invoke external Il2CppDumper.exe if installed in tools/Il2CppDumper or on PATH."""
    candidates = [
        tools_dir / "Il2CppDumper" / "Il2CppDumper.exe",
        shutil.which("Il2CppDumper.exe") or "",
    ]
    exe = next((Path(c) for c in candidates if c and Path(c).is_file()), None)
    if not exe or not lib_path.is_file() or not metadata_path.is_file():
        return False

    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            [str(exe), str(lib_path), str(metadata_path), str(output_dir)],
            input="\n",
            text=True,
            capture_output=True,
            timeout=180,
            creationflags=creationflags,
        )
        return res.returncode == 0 and (output_dir / "script.json").is_file()
    except Exception:
        return False
