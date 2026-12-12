from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path


OBFUSCATED_NAME = re.compile(r"^(?:[A-Z]{9,16}|[a-f0-9]{10,16}|_[A-Za-z0-9]{9,16})$")
NON_ASCII_SYMBOL = re.compile(r"[^\x20-\x7E]")
CLASS_LINE = re.compile(r"^(?:class|struct|interface|enum)\s+(?P<name>[^ :]+)")
FIELD_LINE = re.compile(
    r"^(?P<indent>\s+)(?P<type>.+?)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\;\s+//\s+(?P<offset>0x[0-9a-fA-F]+)\s*$"
)
GETTER_LINE = re.compile(
    r"^\s+(?P<type>.+?)\s+get_(?P<name>[A-Za-z_][A-Za-z0-9_]*)\(\);\s+//\s+0x[0-9a-fA-F]+\s*$"
)
TYPE_TOKEN = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Z]{9,16}")


@dataclass(frozen=True)
class Alias:
    owner: str
    kind: str
    original: str
    alias: str
    type: str
    offset: str
    confidence: float
    evidence: str


def detect_obfuscation(text: str) -> dict[str, object]:
    """Detect BeeByte uppercase tokens, mangled hex/hash identifiers, or non-ASCII symbols in dump.cs."""
    beebyte_hits = 0
    non_ascii_hits = 0
    class_hits = 0

    for line in text.splitlines()[:15000]:
        cls_match = CLASS_LINE.match(line)
        if cls_match:
            cls_name = cls_match.group("name").rsplit(".", 1)[-1]
            if OBFUSCATED_NAME.fullmatch(cls_name):
                class_hits += 1
            elif NON_ASCII_SYMBOL.search(cls_name):
                non_ascii_hits += 1
            continue

        field = FIELD_LINE.match(line)
        if field:
            fname = field.group("name")
            if OBFUSCATED_NAME.fullmatch(fname):
                beebyte_hits += 1
            elif NON_ASCII_SYMBOL.search(fname):
                non_ascii_hits += 1

    total_hits = beebyte_hits + class_hits + non_ascii_hits
    return {
        "detected": total_hits >= 5,
        "beebyteFieldCount": beebyte_hits,
        "obfuscatedClassCount": class_hits,
        "nonAsciiSymbolCount": non_ascii_hits,
        "totalIndicators": total_hits,
    }


def _singular(name: str) -> str:
    if name.endswith("Infos"):
        return name[:-1]
    if name.endswith("ies"):
        return name[:-3] + "y"
    if name.endswith("s") and not name.endswith("ss"):
        return name[:-1]
    return name


def _class_ranges(lines: list[str]) -> list[tuple[str, int, int]]:
    ranges: list[tuple[str, int, int]] = []
    index = 0
    while index < len(lines):
        match = CLASS_LINE.match(lines[index])
        if not match or index + 1 >= len(lines) or lines[index + 1].strip() != "{":
            index += 1
            continue
        end = index + 2
        while end < len(lines) and lines[end].strip() != "}":
            end += 1
        ranges.append((match.group("name"), index, min(end, len(lines) - 1)))
        index = end + 1
    return ranges


def infer_aliases(text: str) -> list[Alias]:
    lines = text.splitlines()
    aliases: list[Alias] = []
    ranges = _class_ranges(lines)

    for owner, start, end in ranges:
        fields_by_type: dict[str, list[tuple[str, str]]] = defaultdict(list)
        getters_by_type: dict[str, list[str]] = defaultdict(list)

        for line in lines[start + 2 : end]:
            field = FIELD_LINE.match(line)
            if field and OBFUSCATED_NAME.fullmatch(field.group("name")):
                fields_by_type[field.group("type")].append((field.group("name"), field.group("offset")))
                continue
            getter = GETTER_LINE.match(line)
            if getter:
                getters_by_type[getter.group("type")].append(getter.group("name"))

        for field_type, fields in fields_by_type.items():
            getters = getters_by_type.get(field_type, [])
            if not getters:
                continue

            if len(fields) == 1 and len(getters) == 1:
                pairs = [(fields[0], getters[0], 0.99, "unique field/getter return type")]
            elif len(fields) == len(getters):
                pairs = [
                    (field, getter, 0.84, "field/getter declaration order with identical type")
                    for field, getter in zip(fields, getters)
                ]
            else:
                continue

            for (original, offset), alias, confidence, evidence in pairs:
                aliases.append(
                    Alias(
                        owner=owner,
                        kind="field",
                        original=original,
                        alias=alias,
                        type=field_type,
                        offset=offset,
                        confidence=confidence,
                        evidence=evidence,
                    )
                )

    semantic_by_symbol: dict[tuple[str, str], set[str]] = defaultdict(set)
    for item in aliases:
        semantic_by_symbol[(item.original, item.type)].add(item.alias)
    existing = {(item.owner, item.original) for item in aliases}

    for owner, start, end in ranges:
        for line in lines[start + 2 : end]:
            field = FIELD_LINE.match(line)
            if not field or (owner, field.group("name")) in existing:
                continue
            key = (field.group("name"), field.group("type"))
            names = semantic_by_symbol.get(key, set())
            if len(names) != 1:
                continue
            alias = next(iter(names))
            aliases.append(
                Alias(
                    owner=owner,
                    kind="field",
                    original=field.group("name"),
                    alias=alias,
                    type=field.group("type"),
                    offset=field.group("offset"),
                    confidence=0.93,
                    evidence="same obfuscated symbol and exact type as a getter-backed alias",
                )
            )
            existing.add((owner, field.group("name")))

    return aliases


def infer_type_aliases(field_aliases: list[Alias]) -> dict[str, tuple[str, float, str]]:
    candidates: dict[str, tuple[str, float, str]] = {}
    for item in field_aliases:
        tokens = TYPE_TOKEN.findall(item.type)
        if not tokens or not item.alias.endswith(("Info", "Infos")):
            continue
        token = tokens[-1]
        owner_prefix = item.owner + "."
        if not token.startswith(owner_prefix):
            continue
        readable = owner_prefix + _singular(item.alias)
        candidates[token] = (readable, 0.9, f"generic value type used by {item.alias}")
    return candidates


def generate_outputs(source: Path, destination: Path | None = None) -> dict[str, object]:
    source = source.resolve()
    destination = (destination or source.parent).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    text = source.read_text(encoding="utf-8", errors="replace")
    detection = detect_obfuscation(text)
    aliases = infer_aliases(text)
    type_aliases = infer_type_aliases(aliases)

    by_owner_and_name = {(item.owner, item.original): item for item in aliases}
    annotated_lines: list[str] = []
    readable_lines: list[str] = []
    current_owner = ""

    for line in text.splitlines():
        class_match = CLASS_LINE.match(line)
        if class_match:
            current_owner = class_match.group("name")

        field = FIELD_LINE.match(line)
        item = by_owner_and_name.get((current_owner, field.group("name"))) if field else None
        if item:
            annotated_lines.append(f"{line} // alias: {item.alias} ({item.confidence:.2f})")
            readable_lines.append(
                f"{field.group('indent')}{field.group('type')} {item.alias}; // {field.group('offset')} | obfuscated: {item.original}"
            )
        else:
            annotated_lines.append(line)
            readable_lines.append(line)

    readable = "\n".join(readable_lines) + "\n"
    for original, (alias, _confidence, _evidence) in sorted(type_aliases.items(), key=lambda pair: -len(pair[0])):
        readable = readable.replace(original, alias)

    annotated_path = destination / "dump.annotated.cs"
    readable_path = destination / "dump.deobfuscated.cs"
    mapping_path = destination / "deobfuscation-map.json"
    annotated_path.write_text("\n".join(annotated_lines) + "\n", encoding="utf-8")
    readable_path.write_text(readable, encoding="utf-8")

    mapping = {
        "source": str(source),
        "detection": detection,
        "fieldAliases": [asdict(item) for item in aliases],
        "typeAliases": [
            {"original": original, "alias": alias, "confidence": confidence, "evidence": evidence}
            for original, (alias, confidence, evidence) in sorted(type_aliases.items())
        ],
    }
    mapping_path.write_text(json.dumps(mapping, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "detection": detection,
        "annotated": str(annotated_path),
        "deobfuscated": str(readable_path),
        "mapping": str(mapping_path),
        "fieldAliasCount": len(aliases),
        "typeAliasCount": len(type_aliases),
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Generate semantic aliases for obfuscated fields in an IL2CPP dump.cs file.")
    parser.add_argument("dump", type=Path, help="Path to dump.cs")
    parser.add_argument("--output", type=Path, help="Destination directory for deobfuscated outputs")
    arguments = parser.parse_args()
    print(json.dumps(generate_outputs(arguments.dump, arguments.output), indent=2, ensure_ascii=False))
