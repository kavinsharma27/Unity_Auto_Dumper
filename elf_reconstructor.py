from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path


ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2

EM_386 = 3
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183

MACHINE_NAMES = {
    EM_386: "x86 (32-bit)",
    EM_ARM: "ARMEABI-V7A (32-bit)",
    EM_X86_64: "x86_64 (64-bit)",
    EM_AARCH64: "ARM64-v8a (64-bit)",
}

PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_PHDR = 6
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11
SHT_INIT_ARRAY = 14
SHT_FINI_ARRAY = 15
SHT_GNU_HASH = 0x6FFFFFF6

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

DT_NULL = 0
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_INIT = 12
DT_FINI = 13
DT_REL = 17
DT_RELSZ = 18
DT_RELENT = 19
DT_PLTREL = 20
DT_JMPREL = 23
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28
DT_PREINIT_ARRAY = 32
DT_GNU_HASH = 0x6FFFFEF5
DT_VERSYM = 0x6FFFFFF0
DT_VERDEF = 0x6FFFFFFC
DT_VERNEED = 0x6FFFFFFE

POINTER_DYNAMIC_TAGS = {
    DT_PLTGOT,
    DT_HASH,
    DT_STRTAB,
    DT_SYMTAB,
    DT_RELA,
    DT_INIT,
    DT_FINI,
    DT_REL,
    DT_JMPREL,
    DT_INIT_ARRAY,
    DT_FINI_ARRAY,
    DT_PREINIT_ARRAY,
    DT_GNU_HASH,
    DT_VERSYM,
    DT_VERDEF,
    DT_VERNEED,
}


class ElfError(RuntimeError):
    pass


@dataclass(frozen=True)
class ElfInspection:
    is_valid: bool
    elf_class: int
    bitness: int
    machine: int
    architecture: str
    entry_point: int
    phnum: int
    shnum: int
    load_segments: int
    min_vaddr: int
    max_vaddr: int
    has_dynamic: bool
    dynamic_symbols: int
    file_size: int
    issues: tuple[str, ...]


def _ehdr_format(elf_class: int) -> tuple[str, int]:
    if elf_class == ELFCLASS64:
        return "<16sHHIQQQIHHHHHH", 64
    if elf_class == ELFCLASS32:
        return "<16sHHIIIIIHHHHHH", 52
    raise ElfError(f"Unsupported ELF class: {elf_class}")


def _phdr_format(elf_class: int) -> tuple[str, int]:
    if elf_class == ELFCLASS64:
        return "<IIQQQQQQ", 56
    return "<IIIIIIII", 32


def _shdr_format(elf_class: int) -> tuple[str, int]:
    if elf_class == ELFCLASS64:
        return "<IIQQQQIIQQ", 64
    return "<IIIIIIIIII", 40


def _dyn_format(elf_class: int) -> tuple[str, int]:
    if elf_class == ELFCLASS64:
        return "<qQ", 16
    return "<iI", 8


def _unpack_phdr(elf_class: int, data: bytes, offset: int) -> dict[str, int]:
    if elf_class == ELFCLASS64:
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, offset
        )
    else:
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            "<IIIIIIII", data, offset
        )
    return {
        "p_type": p_type,
        "p_flags": p_flags,
        "p_offset": p_offset,
        "p_vaddr": p_vaddr,
        "p_paddr": p_paddr,
        "p_filesz": p_filesz,
        "p_memsz": p_memsz,
        "p_align": p_align,
    }


def _pack_phdr(elf_class: int, ph: dict[str, int]) -> bytes:
    if elf_class == ELFCLASS64:
        return struct.pack(
            "<IIQQQQQQ",
            ph["p_type"],
            ph["p_flags"],
            ph["p_offset"],
            ph["p_vaddr"],
            ph["p_paddr"],
            ph["p_filesz"],
            ph["p_memsz"],
            ph["p_align"],
        )
    return struct.pack(
        "<IIIIIIII",
        ph["p_type"],
        ph["p_offset"],
        ph["p_vaddr"],
        ph["p_paddr"],
        ph["p_filesz"],
        ph["p_memsz"],
        ph["p_flags"],
        ph["p_align"],
    )


def _pack_shdr(elf_class: int, sh: dict[str, int]) -> bytes:
    fmt, _ = _shdr_format(elf_class)
    return struct.pack(
        fmt,
        sh["sh_name"],
        sh["sh_type"],
        sh["sh_flags"],
        sh["sh_addr"],
        sh["sh_offset"],
        sh["sh_size"],
        sh["sh_link"],
        sh["sh_info"],
        sh["sh_addralign"],
        sh["sh_entsize"],
    )


def _count_dynsym_from_hash(buf: bytearray, hash_off: int, max_len: int) -> int:
    if hash_off <= 0 or hash_off + 8 > max_len:
        return 0
    nbucket, nchain = struct.unpack_from("<II", buf, hash_off)
    if 0 < nchain < 2_000_000 and nbucket < 2_000_000:
        return int(nchain)
    return 0


def _count_dynsym_from_gnu_hash(buf: bytearray, gnu_off: int, max_len: int, elf_class: int) -> int:
    if gnu_off <= 0 or gnu_off + 16 > max_len:
        return 0
    nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack_from("<IIII", buf, gnu_off)
    if nbuckets == 0 or nbuckets > 1_000_000 or bloom_size > 1_000_000:
        return 0
    word_size = 8 if elf_class == ELFCLASS64 else 4
    buckets_off = gnu_off + 16 + bloom_size * word_size
    if buckets_off + nbuckets * 4 > max_len:
        return 0
    max_sym = 0
    for idx in range(nbuckets):
        val = struct.unpack_from("<I", buf, buckets_off + idx * 4)[0]
        if val > max_sym:
            max_sym = val
    if max_sym < symoffset:
        return int(symoffset)
    chains_off = buckets_off + nbuckets * 4
    chain_idx = max_sym - symoffset
    while chains_off + (chain_idx + 1) * 4 <= max_len and chain_idx < 2_000_000:
        entry = struct.unpack_from("<I", buf, chains_off + chain_idx * 4)[0]
        max_sym += 1
        if entry & 1:
            break
        chain_idx += 1
    return int(max_sym)


def inspect_elf(path: Path) -> ElfInspection:
    data = path.read_bytes()
    issues: list[str] = []
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return ElfInspection(
            is_valid=False,
            elf_class=0,
            bitness=0,
            machine=0,
            architecture="Unknown",
            entry_point=0,
            phnum=0,
            shnum=0,
            load_segments=0,
            min_vaddr=0,
            max_vaddr=0,
            has_dynamic=False,
            dynamic_symbols=0,
            file_size=len(data),
            issues=("Invalid ELF magic header",),
        )

    elf_class = data[4]
    eh_fmt, eh_size = _ehdr_format(elf_class)
    (
        _ident,
        _e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from(eh_fmt, data, 0)

    bitness = 64 if elf_class == ELFCLASS64 else 32
    arch = MACHINE_NAMES.get(e_machine, f"ELF Machine {e_machine}")

    ph_fmt, expected_ph_size = _phdr_format(elf_class)
    ph_step = e_phentsize or expected_ph_size
    if e_phoff + e_phnum * ph_step > len(data):
        issues.append("Program header table extends past EOF")
        e_phnum = max(0, (len(data) - e_phoff) // ph_step)

    phdrs = [_unpack_phdr(elf_class, data, e_phoff + i * ph_step) for i in range(e_phnum)]
    loads = [ph for ph in phdrs if ph["p_type"] == PT_LOAD]
    dynamics = [ph for ph in phdrs if ph["p_type"] == PT_DYNAMIC]
    min_vaddr = min((ph["p_vaddr"] for ph in loads), default=0)
    max_vaddr = max((ph["p_vaddr"] + ph["p_memsz"] for ph in loads), default=0)

    for idx, ph in enumerate(loads):
        if ph["p_offset"] + ph["p_filesz"] > len(data):
            issues.append(f"PT_LOAD[{idx}] extends past file size")

    if e_shoff and e_shnum:
        sh_step = e_shentsize or (64 if elf_class == ELFCLASS64 else 40)
        if e_shoff + e_shnum * sh_step > len(data):
            issues.append("Section header table extends past EOF")

    dyn_syms = 0
    if dynamics:
        dyn_ph = dynamics[0]
        dyn_off = dyn_ph["p_offset"]
        dyn_fmt, dyn_step = _dyn_format(elf_class)
        dyn_tags: dict[int, int] = {}
        if 0 <= dyn_off < len(data):
            max_entries = min(dyn_ph["p_filesz"], len(data) - dyn_off) // dyn_step
            for i in range(max_entries):
                tag, val = struct.unpack_from(dyn_fmt, data, dyn_off + i * dyn_step)
                if tag == DT_NULL:
                    break
                dyn_tags[tag] = val
        buf = bytearray(data)
        if DT_HASH in dyn_tags:
            dyn_syms = _count_dynsym_from_hash(buf, dyn_tags[DT_HASH] - min_vaddr, len(buf))
        elif DT_GNU_HASH in dyn_tags:
            dyn_syms = _count_dynsym_from_gnu_hash(buf, dyn_tags[DT_GNU_HASH] - min_vaddr, len(buf), elf_class)

    return ElfInspection(
        is_valid=not issues and len(loads) > 0,
        elf_class=elf_class,
        bitness=bitness,
        machine=e_machine,
        architecture=arch,
        entry_point=e_entry,
        phnum=e_phnum,
        shnum=e_shnum,
        load_segments=len(loads),
        min_vaddr=min_vaddr,
        max_vaddr=max_vaddr,
        has_dynamic=bool(dynamics),
        dynamic_symbols=dyn_syms,
        file_size=len(data),
        issues=tuple(issues),
    )


def reconstruct_elf_from_memory(
    raw_dump_path: Path,
    output_path: Path,
    *,
    runtime_base: int = 0,
) -> ElfInspection:
    """Reconstruct a memory-dumped ELF32/ELF64 shared library (libil2cpp.so) for IDA/Ghidra/Il2CppDumper."""
    raw = raw_dump_path.read_bytes()
    if len(raw) < 64 or raw[:4] != ELF_MAGIC:
        raise ElfError(f"Dumped memory image is not a valid ELF binary: {raw_dump_path}")

    buf = bytearray(raw)
    elf_class = buf[4]
    eh_fmt, eh_size = _ehdr_format(elf_class)
    (
        e_ident,
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        _old_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        _old_shentsize,
        _old_shnum,
        _old_shstrndx,
    ) = struct.unpack_from(eh_fmt, buf, 0)

    _ph_fmt, ph_size = _phdr_format(elf_class)
    ph_step = e_phentsize or ph_size
    if e_phoff + e_phnum * ph_step > len(buf):
        raise ElfError("Corrupted ELF program headers in runtime memory dump.")

    phdrs = [_unpack_phdr(elf_class, buf, e_phoff + i * ph_step) for i in range(e_phnum)]
    loads = [ph for ph in phdrs if ph["p_type"] == PT_LOAD]
    if not loads:
        raise ElfError("No PT_LOAD segments found in runtime memory dump.")

    min_vaddr = min(ph["p_vaddr"] for ph in loads)
    max_vaddr = max(ph["p_vaddr"] + ph["p_memsz"] for ph in loads)
    target_len = max_vaddr - min_vaddr
    if target_len <= 0 or target_len > 512 * 1024 * 1024:
        raise ElfError(f"Unreasonable ELF virtual span ({target_len} bytes); header may be corrupted in memory.")
    if len(buf) < target_len:
        buf.extend(b"\x00" * (target_len - len(buf)))

    # 1. Rebase all program headers so file offsets match virtual addresses in the contiguous memory dump.
    for idx, ph in enumerate(phdrs):
        if ph["p_type"] in (PT_LOAD, PT_DYNAMIC, PT_NOTE, PT_PHDR, PT_GNU_EH_FRAME, PT_GNU_RELRO, PT_TLS):
            if ph["p_vaddr"] >= min_vaddr:
                new_off = ph["p_vaddr"] - min_vaddr
                new_filesz = min(ph["p_memsz"], max(0, len(buf) - new_off))
                ph["p_offset"] = new_off
                ph["p_filesz"] = new_filesz
                ph["p_paddr"] = ph["p_vaddr"]
                struct.pack_into(
                    _phdr_format(elf_class)[0],
                    buf,
                    e_phoff + idx * ph_step,
                    *(
                        (
                            ph["p_type"],
                            ph["p_flags"],
                            ph["p_offset"],
                            ph["p_vaddr"],
                            ph["p_paddr"],
                            ph["p_filesz"],
                            ph["p_memsz"],
                            ph["p_align"],
                        )
                        if elf_class == ELFCLASS64
                        else (
                            ph["p_type"],
                            ph["p_offset"],
                            ph["p_vaddr"],
                            ph["p_paddr"],
                            ph["p_filesz"],
                            ph["p_memsz"],
                            ph["p_flags"],
                            ph["p_align"],
                        )
                    ),
                )

    # 2. Parse & un-relocate PT_DYNAMIC entries if the Android linker rewrote pointers in-place.
    load_bias = (runtime_base - min_vaddr) if runtime_base and runtime_base > min_vaddr else 0
    dyn_tags: dict[int, int] = {}
    dyn_ph = next((ph for ph in phdrs if ph["p_type"] == PT_DYNAMIC), None)
    if dyn_ph and dyn_ph["p_offset"] < len(buf):
        dyn_fmt, dyn_step = _dyn_format(elf_class)
        dyn_off = dyn_ph["p_offset"]
        max_entries = min(dyn_ph["p_filesz"], len(buf) - dyn_off) // dyn_step
        for i in range(max_entries):
            entry_off = dyn_off + i * dyn_step
            tag, val = struct.unpack_from(dyn_fmt, buf, entry_off)
            if tag == DT_NULL:
                break
            if tag in POINTER_DYNAMIC_TAGS and load_bias and val >= runtime_base and val < runtime_base + target_len:
                val = val - load_bias
                struct.pack_into(dyn_fmt, buf, entry_off, tag, val)
            dyn_tags[tag] = val

    # 3. Synthesize clean ELF section headers for IDA Pro, Ghidra, and Il2CppDumper.
    sections: list[tuple[str, dict[str, int]]] = [
        (
            "",
            {
                "sh_type": SHT_NULL,
                "sh_flags": 0,
                "sh_addr": 0,
                "sh_offset": 0,
                "sh_size": 0,
                "sh_link": 0,
                "sh_info": 0,
                "sh_addralign": 0,
                "sh_entsize": 0,
            },
        )
    ]

    ptr_align = 8 if elf_class == ELFCLASS64 else 4
    sym_ent = dyn_tags.get(DT_SYMENT, 24 if elf_class == ELFCLASS64 else 16)
    rel_ent = dyn_tags.get(DT_RELAENT if DT_RELA in dyn_tags else DT_RELENT, (24 if elf_class == ELFCLASS64 else 8))

    def vaddr_to_off(vaddr: int) -> int:
        if vaddr >= min_vaddr:
            return vaddr - min_vaddr
        return vaddr

    dynsym_index = 0
    dynstr_index = 0

    if DT_STRTAB in dyn_tags and DT_STRSZ in dyn_tags:
        str_vaddr = dyn_tags[DT_STRTAB]
        str_off = vaddr_to_off(str_vaddr)
        str_size = dyn_tags[DT_STRSZ]
        if 0 < str_off < len(buf) and str_size > 0:
            dynstr_index = len(sections)
            sections.append(
                (
                    ".dynstr",
                    {
                        "sh_type": SHT_STRTAB,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": str_vaddr,
                        "sh_offset": str_off,
                        "sh_size": min(str_size, len(buf) - str_off),
                        "sh_link": 0,
                        "sh_info": 0,
                        "sh_addralign": 1,
                        "sh_entsize": 0,
                    },
                )
            )

    sym_count = 0
    if DT_HASH in dyn_tags:
        sym_count = _count_dynsym_from_hash(buf, vaddr_to_off(dyn_tags[DT_HASH]), len(buf))
    if sym_count == 0 and DT_GNU_HASH in dyn_tags:
        sym_count = _count_dynsym_from_gnu_hash(buf, vaddr_to_off(dyn_tags[DT_GNU_HASH]), len(buf), elf_class)

    if DT_SYMTAB in dyn_tags and sym_count > 0:
        sym_vaddr = dyn_tags[DT_SYMTAB]
        sym_off = vaddr_to_off(sym_vaddr)
        sym_size = sym_count * sym_ent
        if 0 < sym_off < len(buf):
            dynsym_index = len(sections)
            sections.append(
                (
                    ".dynsym",
                    {
                        "sh_type": SHT_DYNSYM,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": sym_vaddr,
                        "sh_offset": sym_off,
                        "sh_size": min(sym_size, len(buf) - sym_off),
                        "sh_link": dynstr_index,
                        "sh_info": 1,
                        "sh_addralign": ptr_align,
                        "sh_entsize": sym_ent,
                    },
                )
            )

    if DT_HASH in dyn_tags:
        hash_vaddr = dyn_tags[DT_HASH]
        hash_off = vaddr_to_off(hash_vaddr)
        if 0 < hash_off + 8 < len(buf):
            nbucket, nchain = struct.unpack_from("<II", buf, hash_off)
            h_size = min(8 + (nbucket + nchain) * 4, len(buf) - hash_off)
            sections.append(
                (
                    ".hash",
                    {
                        "sh_type": SHT_HASH,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": hash_vaddr,
                        "sh_offset": hash_off,
                        "sh_size": h_size,
                        "sh_link": dynsym_index,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": 4,
                    },
                )
            )

    if DT_RELA in dyn_tags and DT_RELASZ in dyn_tags:
        rela_vaddr = dyn_tags[DT_RELA]
        rela_off = vaddr_to_off(rela_vaddr)
        if 0 < rela_off < len(buf):
            sections.append(
                (
                    ".rela.dyn",
                    {
                        "sh_type": SHT_RELA,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": rela_vaddr,
                        "sh_offset": rela_off,
                        "sh_size": min(dyn_tags[DT_RELASZ], len(buf) - rela_off),
                        "sh_link": dynsym_index,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": rel_ent,
                    },
                )
            )
    elif DT_REL in dyn_tags and DT_RELSZ in dyn_tags:
        rel_vaddr = dyn_tags[DT_REL]
        rel_off = vaddr_to_off(rel_vaddr)
        if 0 < rel_off < len(buf):
            sections.append(
                (
                    ".rel.dyn",
                    {
                        "sh_type": SHT_REL,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": rel_vaddr,
                        "sh_offset": rel_off,
                        "sh_size": min(dyn_tags[DT_RELSZ], len(buf) - rel_off),
                        "sh_link": dynsym_index,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": rel_ent,
                    },
                )
            )

    if DT_JMPREL in dyn_tags and DT_PLTRELSZ in dyn_tags:
        jmp_vaddr = dyn_tags[DT_JMPREL]
        jmp_off = vaddr_to_off(jmp_vaddr)
        is_rela = dyn_tags.get(DT_PLTREL, DT_RELA if elf_class == ELFCLASS64 else DT_REL) == DT_RELA
        if 0 < jmp_off < len(buf):
            sections.append(
                (
                    ".rela.plt" if is_rela else ".rel.plt",
                    {
                        "sh_type": SHT_RELA if is_rela else SHT_REL,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": jmp_vaddr,
                        "sh_offset": jmp_off,
                        "sh_size": min(dyn_tags[DT_PLTRELSZ], len(buf) - jmp_off),
                        "sh_link": dynsym_index,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": 24 if is_rela and elf_class == ELFCLASS64 else (12 if is_rela else (16 if elf_class == ELFCLASS64 else 8)),
                    },
                )
            )

    if DT_INIT_ARRAY in dyn_tags and DT_INIT_ARRAYSZ in dyn_tags:
        init_vaddr = dyn_tags[DT_INIT_ARRAY]
        init_off = vaddr_to_off(init_vaddr)
        if 0 < init_off < len(buf):
            sections.append(
                (
                    ".init_array",
                    {
                        "sh_type": SHT_INIT_ARRAY,
                        "sh_flags": SHF_ALLOC | SHF_WRITE,
                        "sh_addr": init_vaddr,
                        "sh_offset": init_off,
                        "sh_size": min(dyn_tags[DT_INIT_ARRAYSZ], len(buf) - init_off),
                        "sh_link": 0,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": ptr_align,
                    },
                )
            )

    # Segment-derived code/rodata/data sections
    text_added = False
    rodata_added = False
    data_added = False
    for ph in loads:
        flags = ph["p_flags"]
        off = ph["p_offset"]
        vaddr = ph["p_vaddr"]
        sz = ph["p_filesz"]
        if sz == 0:
            continue
        if (flags & PF_X) and not text_added:
            text_added = True
            sections.append(
                (
                    ".text",
                    {
                        "sh_type": SHT_PROGBITS,
                        "sh_flags": SHF_ALLOC | SHF_EXECINSTR,
                        "sh_addr": vaddr,
                        "sh_offset": off,
                        "sh_size": sz,
                        "sh_link": 0,
                        "sh_info": 0,
                        "sh_addralign": 16,
                        "sh_entsize": 0,
                    },
                )
            )
        elif (flags & PF_W) and not data_added:
            data_added = True
            sections.append(
                (
                    ".data",
                    {
                        "sh_type": SHT_PROGBITS,
                        "sh_flags": SHF_ALLOC | SHF_WRITE,
                        "sh_addr": vaddr,
                        "sh_offset": off,
                        "sh_size": sz,
                        "sh_link": 0,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": 0,
                    },
                )
            )
        elif not (flags & PF_W) and not (flags & PF_X) and not rodata_added:
            rodata_added = True
            sections.append(
                (
                    ".rodata",
                    {
                        "sh_type": SHT_PROGBITS,
                        "sh_flags": SHF_ALLOC,
                        "sh_addr": vaddr,
                        "sh_offset": off,
                        "sh_size": sz,
                        "sh_link": 0,
                        "sh_info": 0,
                        "sh_addralign": ptr_align,
                        "sh_entsize": 0,
                    },
                )
            )

    if dyn_ph and dyn_ph["p_offset"] < len(buf):
        sections.append(
            (
                ".dynamic",
                {
                    "sh_type": SHT_DYNAMIC,
                    "sh_flags": SHF_ALLOC | SHF_WRITE,
                    "sh_addr": dyn_ph["p_vaddr"],
                    "sh_offset": dyn_ph["p_offset"],
                    "sh_size": dyn_ph["p_filesz"],
                    "sh_link": dynstr_index,
                    "sh_info": 0,
                    "sh_addralign": ptr_align,
                    "sh_entsize": 16 if elf_class == ELFCLASS64 else 8,
                },
            )
        )

    # Build .shstrtab
    shstr_bytes = bytearray(b"\x00")
    shstr_index = len(sections)
    named_sections: list[dict[str, int]] = []
    for name, meta in sections:
        if not name:
            meta["sh_name"] = 0
        else:
            meta["sh_name"] = len(shstr_bytes)
            shstr_bytes.extend(name.encode("ascii") + b"\x00")
        named_sections.append(meta)

    shstr_name_off = len(shstr_bytes)
    shstr_bytes.extend(b".shstrtab\x00")
    while len(buf) % ptr_align != 0:
        buf.append(0)
    shstr_offset = len(buf)
    buf.extend(shstr_bytes)
    named_sections.append(
        {
            "sh_name": shstr_name_off,
            "sh_type": SHT_STRTAB,
            "sh_flags": 0,
            "sh_addr": 0,
            "sh_offset": shstr_offset,
            "sh_size": len(shstr_bytes),
            "sh_link": 0,
            "sh_info": 0,
            "sh_addralign": 1,
            "sh_entsize": 0,
        }
    )

    while len(buf) % ptr_align != 0:
        buf.append(0)
    new_shoff = len(buf)
    _sh_fmt, sh_size = _shdr_format(elf_class)
    for sh in named_sections:
        buf.extend(_pack_shdr(elf_class, sh))

    struct.pack_into(
        eh_fmt,
        buf,
        0,
        e_ident,
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        new_shoff,
        e_flags,
        e_ehsize or eh_size,
        ph_step,
        e_phnum,
        sh_size,
        len(named_sections),
        shstr_index,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(buf)
    return inspect_elf(output_path)


def parse_dynsym_exports(path: Path) -> dict[str, int]:
    """Parse ELF32/ELF64 .dynsym + .dynstr via PT_DYNAMIC and return {symbol_name: vaddr_rva}."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return {}

    elf_class = data[4]
    eh_fmt, _ = _ehdr_format(elf_class)
    (
        _ident,
        _e_type,
        _e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        _e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        _e_shentsize,
        _e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from(eh_fmt, data, 0)

    _ph_fmt, ph_size = _phdr_format(elf_class)
    ph_step = e_phentsize or ph_size
    phdrs = [_unpack_phdr(elf_class, data, e_phoff + i * ph_step) for i in range(e_phnum)]
    loads = [ph for ph in phdrs if ph["p_type"] == PT_LOAD]
    min_vaddr = min((ph["p_vaddr"] for ph in loads), default=0)

    dyn_ph = next((ph for ph in phdrs if ph["p_type"] == PT_DYNAMIC), None)
    if not dyn_ph or dyn_ph["p_offset"] >= len(data):
        return {}

    dyn_fmt, dyn_step = _dyn_format(elf_class)
    dyn_off = dyn_ph["p_offset"]
    dyn_tags: dict[int, int] = {}
    for i in range(min(dyn_ph["p_filesz"], len(data) - dyn_off) // dyn_step):
        tag, val = struct.unpack_from(dyn_fmt, data, dyn_off + i * dyn_step)
        if tag == DT_NULL:
            break
        dyn_tags[tag] = val

    if DT_SYMTAB not in dyn_tags or DT_STRTAB not in dyn_tags or DT_STRSZ not in dyn_tags:
        return {}

    def vaddr_to_file_off(vaddr: int) -> int:
        for ph in loads:
            if ph["p_vaddr"] <= vaddr < ph["p_vaddr"] + ph["p_filesz"]:
                return ph["p_offset"] + (vaddr - ph["p_vaddr"])
        return max(0, vaddr - min_vaddr)

    str_off = vaddr_to_file_off(dyn_tags[DT_STRTAB])
    str_size = dyn_tags[DT_STRSZ]
    sym_off = vaddr_to_file_off(dyn_tags[DT_SYMTAB])
    sym_ent = dyn_tags.get(DT_SYMENT, 24 if elf_class == ELFCLASS64 else 16)
    if str_off + str_size > len(data) or sym_off >= len(data):
        return {}

    buf = bytearray(data)
    sym_count = 0
    if DT_HASH in dyn_tags:
        sym_count = _count_dynsym_from_hash(buf, vaddr_to_file_off(dyn_tags[DT_HASH]), len(buf))
    if sym_count == 0 and DT_GNU_HASH in dyn_tags:
        sym_count = _count_dynsym_from_gnu_hash(buf, vaddr_to_file_off(dyn_tags[DT_GNU_HASH]), len(buf), elf_class)
    if sym_count <= 0:
        return {}

    str_pool = data[str_off : str_off + str_size]
    exports: dict[str, int] = {}
    for idx in range(sym_count):
        pos = sym_off + idx * sym_ent
        if pos + sym_ent > len(data):
            break
        if elf_class == ELFCLASS64:
            st_name, _st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from("<IBBHQQ", data, pos)
        else:
            st_name, st_value, _st_size, _st_info, _st_other, st_shndx = struct.unpack_from("<IIIBBH", data, pos)
        if st_shndx == 0 or st_value == 0 or st_name >= len(str_pool):
            continue
        end = str_pool.find(b"\x00", st_name)
        if end > st_name:
            name = str_pool[st_name:end].decode("utf-8", errors="replace")
            exports[name] = st_value - min_vaddr
    return exports


def _scan_arm64_adrp_targets(
    data: bytes,
    vaddr_to_off,
    func_rva: int,
    max_depth: int = 2,
    visited: set[int] | None = None,
) -> list[int]:
    """Decode ARM64 ADRP + ADD/LDR pairs and follow up to max_depth B/BL hops to collect .data/.bss RVAs."""
    if visited is None:
        visited = set()
    if func_rva in visited or max_depth < 0:
        return []
    visited.add(func_rva)

    file_off = vaddr_to_off(func_rva)
    if file_off <= 0 or file_off + 4 > len(data):
        return []

    targets: list[int] = []
    pages: dict[int, int] = {}
    branch_targets: list[int] = []

    for i in range(64):
        cur_off = file_off + i * 4
        if cur_off + 4 > len(data):
            break
        insn = struct.unpack_from("<I", data, cur_off)[0]
        pc = func_rva + i * 4

        # RET
        if insn == 0xD65F03C0:
            break

        # ADRP Xd, #imm
        if (insn & 0x9F000000) == 0x90000000:
            rd = insn & 0x1F
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm21 = (immhi << 2) | immlo
            if imm21 & (1 << 20):
                imm21 -= 1 << 21
            pages[rd] = (pc & ~0xFFF) + (imm21 << 12)
            continue

        # ADD Xd, Xn, #imm12{, LSL #12}
        if (insn & 0xFF800000) == 0x91000000:
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            if rn in pages:
                imm12 = (insn >> 10) & 0xFFF
                sh = (insn >> 22) & 1
                addr = pages[rn] + (imm12 << (12 if sh else 0))
                if addr not in targets:
                    targets.append(addr)
                pages[rd] = addr
            continue

        # LDR Xt, [Xn, #pimm] (64-bit unsigned offset)
        if (insn & 0xFFC00000) == 0xF9400000:
            rn = (insn >> 5) & 0x1F
            if rn in pages:
                imm12 = (insn >> 10) & 0xFFF
                addr = pages[rn] + (imm12 << 3)
                if addr not in targets:
                    targets.append(addr)
            continue

        # B / BL #imm26
        if (insn & 0x7C000000) == 0x14000000:
            imm26 = insn & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = pc + (imm26 << 2)
            if tgt not in branch_targets:
                branch_targets.append(tgt)
            if (insn & 0x80000000) == 0:  # unconditional tail B
                break

    for tgt in branch_targets[:6]:
        for sub_addr in _scan_arm64_adrp_targets(data, vaddr_to_off, tgt, max_depth - 1, visited):
            if sub_addr not in targets:
                targets.append(sub_addr)
    return targets


def extract_il2cpp_bss_candidates(path: Path) -> dict[str, list[int]]:
    """Extract candidate .bss/.got RVAs for Il2Cpp globals from exported ARM64 IL2CPP symbols."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return {"corlibRvas": [], "assembliesRvas": [], "typeTableRvas": [], "domainRvas": []}

    elf_class = data[4]
    eh_fmt, _ = _ehdr_format(elf_class)
    fields = struct.unpack_from(eh_fmt, data, 0)
    e_machine = fields[2]
    e_phoff = fields[5]
    e_phentsize = fields[9]
    e_phnum = fields[10]

    if e_machine != EM_AARCH64:
        return {"corlibRvas": [], "assembliesRvas": [], "typeTableRvas": [], "domainRvas": []}

    _ph_fmt, ph_size = _phdr_format(elf_class)
    ph_step = e_phentsize or ph_size
    phdrs = [_unpack_phdr(elf_class, data, e_phoff + i * ph_step) for i in range(e_phnum)]
    loads = [ph for ph in phdrs if ph["p_type"] == PT_LOAD]
    min_vaddr = min((ph["p_vaddr"] for ph in loads), default=0)

    def rva_to_off(rva: int) -> int:
        vaddr = min_vaddr + rva
        for ph in loads:
            if ph["p_vaddr"] <= vaddr < ph["p_vaddr"] + ph["p_filesz"]:
                return ph["p_offset"] + (vaddr - ph["p_vaddr"])
        return rva

    exports = parse_dynsym_exports(path)
    result = {
        "corlibRvas": [],
        "assembliesRvas": [],
        "typeTableRvas": [],
        "domainRvas": [],
    }
    mapping = {
        "il2cpp_get_corlib": "corlibRvas",
        "il2cpp_domain_get_assemblies": "assembliesRvas",
        "il2cpp_image_get_class": "typeTableRvas",
        "il2cpp_domain_get": "domainRvas",
    }
    for sym, key in mapping.items():
        if sym in exports:
            result[key] = _scan_arm64_adrp_targets(data, rva_to_off, exports[sym], max_depth=2)
    return result
