from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Callable

from adb_discovery import (
    AdbError,
    DeviceInfo,
    UnityAppInfo,
    adb,
    adb_root_shell,
    detect_process_abi,
    detect_root_method,
    detect_unity_apps,
    ensure_adb,
    format_arch_badge,
    normalize_abi,
    parse_apk_info,
    pull_installed_apk_artifacts,
    run_cmd,
    scan_devices,
)
from deobfuscate_dump import detect_obfuscation, generate_outputs
from elf_reconstructor import ElfInspection, extract_il2cpp_bss_candidates, inspect_elf, reconstruct_elf_from_memory
from il2cpp_artifacts import (
    find_and_extract_metadata_in_bytes,
    generate_dummy_dlls,
    generate_il2cpp_header,
    generate_script_json,
    parse_static_il2cpp_metadata,
    try_external_il2cppdumper,
    write_static_dump_cs,
)


ABI_PRIORITY = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
FRIDA_ABI = {
    "x86": "x86",
    "x86_64": "x86_64",
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "arm64": "arm64",
    "arm": "arm",
}
METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"


class DumpError(RuntimeError):
    pass


def app_root() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def data_root() -> Path:
    if getattr(sys, "frozen", False):
        base = Path.home() / "Documents" / "UnityAutoDumper"
    else:
        base = Path(__file__).resolve().parent
    base.mkdir(parents=True, exist_ok=True)
    return base


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".download")
    request = urllib.request.Request(url, headers={"User-Agent": "UnityAutoDumper/2.0"})
    try:
        with urllib.request.urlopen(request, timeout=60) as source, temporary.open("wb") as target:
            shutil.copyfileobj(source, target)
        temporary.replace(destination)
    except Exception as error:
        temporary.unlink(missing_ok=True)
        raise DumpError(f"Failed to download {url}: {error}") from error
    return destination


def connect_adb(adb_path: Path, serial: str) -> None:
    run_cmd([str(adb_path), "start-server"], timeout=30, check=False)
    if ":" in serial:
        run_cmd([str(adb_path), "connect", serial], timeout=15, check=False)
    state = adb(adb_path, serial, "get-state", timeout=15, check=False)
    if state.returncode or state.stdout.strip() != "device":
        details = (state.stderr or state.stdout).strip()
        raise DumpError(f"ADB failed to connect to {serial}. {details}")


def device_abi(adb_path: Path, serial: str) -> str:
    raw = adb(adb_path, serial, "shell", "getprop", "ro.product.cpu.abi", timeout=10).stdout.strip()
    value = normalize_abi(raw)
    if value not in FRIDA_ABI:
        raise DumpError(f"Unsupported Android ABI: {raw or 'empty'}")
    return value


def ensure_frida_server(tools_dir: Path, abi: str) -> Path:
    try:
        import frida
    except ImportError as error:
        raise DumpError("Missing Python 'frida' module. Run setup.ps1 to install dependencies.") from error

    version = str(frida.__version__)
    server_abi = FRIDA_ABI[normalize_abi(abi)]
    executable = tools_dir / "frida" / version / server_abi / "frida-server"
    if executable.is_file():
        return executable

    compressed = executable.with_suffix(".xz")
    url = f"https://github.com/frida/frida/releases/download/{version}/frida-server-{version}-android-{server_abi}.xz"
    download(url, compressed)
    import lzma

    executable.parent.mkdir(parents=True, exist_ok=True)
    with lzma.open(compressed, "rb") as source, executable.open("wb") as target:
        shutil.copyfileobj(source, target)
    compressed.unlink(missing_ok=True)
    return executable


def validate_name(value: str, label: str) -> str:
    if not SAFE_NAME.fullmatch(value):
        raise DumpError(f"Invalid {label}: {value!r}")
    return value


def extract_local_apk(apk_path: Path, destination: Path, requested_abi: str | None = None) -> dict[str, object]:
    """Extract libil2cpp.so and global-metadata.dat from a local .apk, .apks, or .xapk bundle."""
    static_dir = destination / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    binary_path = static_dir / "libil2cpp.so"
    metadata_path = static_dir / "global-metadata.dat"

    def extract_from_apk_zip(zf: zipfile.ZipFile, found_abis: list[str], got_meta: bool, got_lib: str) -> tuple[bool, str]:
        names = set(zf.namelist())
        meta_member = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
        if not got_meta and meta_member in names:
            with zf.open(meta_member) as src, metadata_path.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            got_meta = True

        for abi in ABI_PRIORITY:
            lib_member = f"lib/{abi}/libil2cpp.so"
            if lib_member in names:
                if abi not in found_abis:
                    found_abis.append(abi)
                if not got_lib and (not requested_abi or abi == normalize_abi(requested_abi)):
                    with zf.open(lib_member) as src, binary_path.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    got_lib = abi
        return got_meta, got_lib

    available: list[str] = []
    got_meta = False
    selected_abi = ""

    with zipfile.ZipFile(apk_path) as outer:
        outer_names = outer.namelist()
        nested_apks = [n for n in outer_names if n.lower().endswith(".apk")]
        if nested_apks and not any(n.startswith("lib/") for n in outer_names):
            tmp_dir = destination / "_nested_apks"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            try:
                for idx, member in enumerate(nested_apks):
                    inner_file = tmp_dir / f"split_{idx}.apk"
                    with outer.open(member) as src, inner_file.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    with zipfile.ZipFile(inner_file) as inner_zf:
                        got_meta, selected_abi = extract_from_apk_zip(inner_zf, available, got_meta, selected_abi)
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        else:
            got_meta, selected_abi = extract_from_apk_zip(outer, available, got_meta, selected_abi)

    if not available and not got_meta:
        raise DumpError("The selected archive does not contain Unity IL2CPP artifacts (libil2cpp.so / global-metadata.dat).")

    return {
        "abi": selected_abi or (available[0] if available else ""),
        "availableAbis": available,
        "libil2cpp": (
            {"path": str(binary_path), "size": binary_path.stat().st_size, "sha256": sha256(binary_path)}
            if binary_path.is_file()
            else None
        ),
        "metadata": (
            {
                "path": str(metadata_path),
                "size": metadata_path.stat().st_size,
                "sha256": sha256(metadata_path),
                "magic": metadata_path.read_bytes()[:4].hex(),
            }
            if metadata_path.is_file()
            else None
        ),
    }


def ensure_agent(project_root: Path) -> Path:
    agent_path = project_root / "build" / "agent.js"
    source_path = project_root / "agent.ts"
    if agent_path.exists() and (not source_path.exists() or agent_path.stat().st_mtime >= source_path.stat().st_mtime):
        return agent_path

    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if not npm:
        raise DumpError("npm was not found. Install Node.js 20+ and run setup.ps1.")
    if not (project_root / "node_modules").exists():
        run_cmd([npm, "install", "--no-audit", "--no-fund"], timeout=300)
    agent_path.parent.mkdir(parents=True, exist_ok=True)
    run_cmd([npm, "run", "build"], timeout=300)
    if not agent_path.exists():
        raise DumpError("frida-compile finished without producing build/agent.js.")
    return agent_path


def wait_for_pid(adb_path: Path, serial: str, package: str, timeout_seconds: int) -> int:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        output = adb(adb_path, serial, "shell", "pidof", package, check=False).stdout.strip()
        if output:
            return int(output.split()[0])
        time.sleep(1)
    raise DumpError(f"Process '{package}' did not appear within {timeout_seconds}s.")


def start_frida_server(adb_path: Path, serial: str, local_server: Path, port: int) -> None:
    if not local_server.is_file():
        raise DumpError(f"frida-server binary not found: {local_server}")
    root_identity = adb_root_shell(adb_path, serial, "id")
    if "uid=0" not in root_identity:
        raise DumpError(f"Root access (su -c) was not granted: {root_identity}")

    remote = "/data/local/tmp/iad-frida"
    adb_root_shell(adb_path, serial, "pid=$(pidof iad-frida); if [ -n \"$pid\" ]; then kill $pid; fi", check=False)
    adb(adb_path, serial, "push", str(local_server), remote, timeout=180)
    adb_root_shell(adb_path, serial, f"chmod 755 {remote}; nohup {remote} -l 0.0.0.0:{port} >/dev/null 2>&1 </dev/null &")
    adb(adb_path, serial, "forward", "--remove", f"tcp:{port}", check=False)
    adb(adb_path, serial, "forward", f"tcp:{port}", f"tcp:{port}")
    time.sleep(1.0)
    server_pid = adb_root_shell(adb_path, serial, "pidof iad-frida").split()
    if not server_pid:
        raise DumpError("frida-server failed to stay running on the Android device.")
    status = adb_root_shell(adb_path, serial, f"cat /proc/{server_pid[0]}/status")
    uid_line = next((line for line in status.splitlines() if line.startswith("Uid:")), "")
    if not re.search(r"^Uid:\s+0\s", uid_line):
        raise DumpError(f"frida-server started without root privileges: {uid_line or 'unknown UID'}")


def _call_with_timeout(fn: Callable[[], object], timeout_seconds: float, label: str) -> object:
    """Run a blocking Frida/RPC call with a hard deadline so UI never hangs indefinitely."""
    result_box: list[object] = []
    error_box: list[BaseException] = []

    def target() -> None:
        try:
            result_box.append(fn())
        except BaseException as exc:
            error_box.append(exc)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout=timeout_seconds)
    if worker.is_alive():
        raise DumpError(f"{label} timed out after {int(timeout_seconds)}s.")
    if error_box:
        raise error_box[0]
    return result_box[0] if result_box else None


def _pull_remote_file(adb_path: Path, serial: str, remote_path: str, local_path: Path, stage_name: str) -> None:
    validate_name(stage_name, "remote temp filename")
    remote_copy = f"/sdcard/Download/{stage_name}"
    adb_root_shell(adb_path, serial, f"cp {remote_path} {remote_copy}; chmod 664 {remote_copy}", timeout=180)
    local_path.parent.mkdir(parents=True, exist_ok=True)
    adb(adb_path, serial, "pull", remote_copy, str(local_path), timeout=300)
    adb_root_shell(adb_path, serial, f"rm -f {remote_path} {remote_copy}", check=False)


MAX_LIB_SPAN = 512 * 1024 * 1024
MAX_CLUSTER_GAP = 16 * 1024 * 1024


def select_libil2cpp_clusters(maps_raw: str) -> list[dict[str, object]]:
    """Group /proc/<pid>/maps libil2cpp.so entries into contiguous virtual address clusters."""
    raw_segs: list[tuple[int, int, str]] = []
    all_lines: list[tuple[int, int, str, str]] = []

    for line in maps_raw.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 2 or "-" not in parts[0]:
            continue
        start_s, end_s = parts[0].split("-", 1)
        perms = parts[1]
        path_col = parts[5].strip() if len(parts) >= 6 else ""
        try:
            start = int(start_s, 16)
            end = int(end_s, 16)
        except ValueError:
            continue
        if end <= start:
            continue
        all_lines.append((start, end, perms, path_col))
        if "libil2cpp.so" in path_col:
            raw_segs.append((start, end, perms))

    if not raw_segs:
        return []

    raw_segs.sort(key=lambda s: s[0])
    clusters: list[dict[str, object]] = []
    for start, end, perms in raw_segs:
        prev = clusters[-1] if clusters else None
        if (
            prev
            and start - int(prev["end"]) <= MAX_CLUSTER_GAP
            and end - int(prev["base"]) <= MAX_LIB_SPAN
        ):
            prev["end"] = max(int(prev["end"]), end)
            prev["segments"].append((start, end, perms))
            prev["hasExec"] = bool(prev["hasExec"]) or ("x" in perms)
            prev["hasWrite"] = bool(prev["hasWrite"]) or ("w" in perms)
        else:
            clusters.append(
                {
                    "base": start,
                    "end": end,
                    "segments": [(start, end, perms)],
                    "hasExec": "x" in perms,
                    "hasWrite": "w" in perms,
                }
            )

    # Append immediate trailing anonymous .bss segment to each cluster if contiguous
    for cluster in clusters:
        c_end = int(cluster["end"])
        c_base = int(cluster["base"])
        for start, end, perms, path_col in all_lines:
            if (
                start == c_end
                and (not path_col or "[anon" in path_col)
                and perms.startswith("r")
                and (end - start) <= 32 * 1024 * 1024
                and (end - c_base) <= MAX_LIB_SPAN
            ):
                cluster["segments"].append((start, end, perms))
                cluster["end"] = end
                c_end = end
        cluster["size"] = int(cluster["end"]) - int(cluster["base"])

    clusters.sort(key=lambda c: (not bool(c["hasExec"]), not bool(c["hasWrite"]), -int(c["size"])))
    return clusters


def _root_proc_mem_dump(
    *,
    adb_path: Path,
    serial: str,
    pid: int,
    run_dir: Path,
    need_metadata_from_mem: bool,
    emit: Callable[[str, str, str], None],
    progress_cb: Callable[[int, str], None],
) -> dict[str, object]:
    """Direct root /proc/<pid>/mem dumper fallback when Frida attach/ptrace is blocked or hangs."""
    maps_raw = adb_root_shell(adb_path, serial, f"cat /proc/{pid}/maps", timeout=20)
    if not maps_raw.strip():
        raise DumpError(f"Could not read /proc/{pid}/maps for direct root memory dump.")

    clusters = select_libil2cpp_clusters(maps_raw)
    if not clusters:
        raise DumpError(f"libil2cpp.so is not mapped in /proc/{pid}/maps.")

    # Verify which cluster base starts with \x7fELF ("f0VMRg==" in base64)
    chosen = clusters[0]
    if len(clusters) > 1:
        for cand in clusters:
            skip_p = int(cand["base"]) // 4096
            sig = adb_root_shell(
                adb_path,
                serial,
                f"dd if=/proc/{pid}/mem bs=4096 skip={skip_p} count=1 2>/dev/null | head -c 4 | base64",
                timeout=8,
                check=False,
            ).strip()
            if sig == "f0VMRg==":
                chosen = cand
                break

    min_base = int(chosen["base"])
    total_size = int(chosen["size"])
    lib_segments: list[tuple[int, int, str]] = list(chosen["segments"])

    anon_candidates: list[tuple[int, int, str]] = []
    if need_metadata_from_mem:
        for line in maps_raw.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 2 or "-" not in parts[0]:
                continue
            start_s, end_s = parts[0].split("-", 1)
            perms = parts[1]
            path_col = parts[5].strip() if len(parts) >= 6 else ""
            try:
                start = int(start_s, 16)
                end = int(end_s, 16)
            except ValueError:
                continue
            size = end - start
            if (
                perms.startswith("r")
                and 1 * 1024 * 1024 <= size <= 96 * 1024 * 1024
                and not any(
                    skip in path_col
                    for skip in ("/system/", "/vendor/", "/apex/", ".art", ".oat", ".vdex", ".odex", ".dex", ".ttf", ".apk", ".so")
                )
            ):
                anon_candidates.append((start, end, path_col or "[anon]"))

    progress_cb(48, "DUMPING MEMORY")
    emit("DUMP", "INFO", f"Dumping libil2cpp.so ({total_size / (1024 * 1024):.1f} MB) @ {hex(min_base)} via root /proc/{pid}/mem...")

    remote_so = f"/sdcard/Download/libil2cpp-proc-{int(time.time())}.so"
    dd_cmds = [f"rm -f {remote_so}; truncate -s {total_size} {remote_so} 2>/dev/null || true"]
    for start, end, perms in lib_segments:
        if not perms.startswith("r"):
            continue
        skip_pages = start // 4096
        seek_pages = (start - min_base) // 4096
        count_pages = (end - start) // 4096
        if count_pages > 0:
            dd_cmds.append(
                f"dd if=/proc/{pid}/mem of={remote_so} bs=4096 skip={skip_pages} seek={seek_pages} count={count_pages} conv=notrunc 2>/dev/null || true"
            )
    dd_cmds.append(f"chmod 664 {remote_so}")
    adb_root_shell(adb_path, serial, "\n".join(dd_cmds), timeout=180)

    raw_so_path = run_dir / "_libil2cpp_mem.so"
    adb(adb_path, serial, "pull", remote_so, str(raw_so_path), timeout=300)
    adb_root_shell(adb_path, serial, f"rm -f {remote_so}", check=False)

    if not raw_so_path.is_file() or raw_so_path.stat().st_size < 4096:
        raise DumpError("Root /proc/<pid>/mem dump produced an empty libil2cpp.so image.")

    progress_cb(72, "RECONSTRUCTING ELF")
    emit("DUMP", "INFO", "Reconstructing ELF program headers & dynamic sections for IDA/Ghidra...")
    reconstructed_so = run_dir / "libil2cpp.so"
    elf_info: ElfInspection | None = None
    try:
        elf_info = reconstruct_elf_from_memory(raw_so_path, reconstructed_so, runtime_base=min_base)
        emit(
            "ARCH",
            "SUCCESS" if elf_info.is_valid else "INFO",
            f"ELF reconstructed: {elf_info.architecture} | Segments: {elf_info.load_segments} | Sections: {elf_info.shnum} | Dynamic symbols: {elf_info.dynamic_symbols}",
        )
    except Exception as elf_err:
        emit("ARCH", "INFO", f"Runtime ELF header repair skipped ({elf_err}); keeping extracted APK libil2cpp.so if available.")
        if not reconstructed_so.is_file():
            raw_so_path.replace(reconstructed_so)
    finally:
        raw_so_path.unlink(missing_ok=True)

    meta_found = False
    if need_metadata_from_mem:
        # First check inside the dumped libil2cpp.so bytes (some protectors embed/decrypt metadata there)
        if reconstructed_so.is_file():
            embedded = find_and_extract_metadata_in_bytes(reconstructed_so.read_bytes())
            if embedded:
                meta_bytes, meta_ver = embedded
                (run_dir / "global-metadata.dat").write_bytes(meta_bytes)
                meta_found = True
                emit("DUMP", "SUCCESS", f"Recovered embedded global-metadata.dat (v{meta_ver}, {len(meta_bytes):,} bytes)")

    if need_metadata_from_mem and not meta_found and anon_candidates:
        anon_candidates.sort(key=lambda item: abs((item[1] - item[0]) - 16 * 1024 * 1024))
        emit("DUMP", "INFO", f"Scanning {min(len(anon_candidates), 12)} memory region(s) for decrypted global-metadata.dat...")
        for idx, (r_start, r_end, r_label) in enumerate(anon_candidates[:12]):
            skip_pages = r_start // 4096
            count_pages = (r_end - r_start) // 4096
            remote_reg = f"/sdcard/Download/memreg-{pid}-{idx}.bin"
            local_reg = run_dir / f"_memreg_{idx}.bin"
            try:
                adb_root_shell(
                    adb_path,
                    serial,
                    f"dd if=/proc/{pid}/mem of={remote_reg} bs=4096 skip={skip_pages} count={count_pages} 2>/dev/null; chmod 664 {remote_reg}",
                    timeout=90,
                    check=False,
                )
                adb(adb_path, serial, "pull", remote_reg, str(local_reg), timeout=120, check=False)
                adb_root_shell(adb_path, serial, f"rm -f {remote_reg}", check=False)
                if local_reg.is_file() and local_reg.stat().st_size >= 4096:
                    extracted = find_and_extract_metadata_in_bytes(local_reg.read_bytes())
                    if extracted:
                        meta_bytes, meta_ver = extracted
                        (run_dir / "global-metadata.dat").write_bytes(meta_bytes)
                        meta_found = True
                        emit(
                            "DUMP",
                            "SUCCESS",
                            f"Recovered decrypted global-metadata.dat from {r_label} (v{meta_ver}, {len(meta_bytes):,} bytes)",
                        )
                        break
            finally:
                local_reg.unlink(missing_ok=True)

    return {
        "pid": pid,
        "method": "root-proc-mem",
        "moduleBase": hex(min_base),
        "moduleSize": total_size,
        "metadataFromMemory": {"found": meta_found},
        "elfInspection": (
            {
                "isValid": elf_info.is_valid,
                "architecture": elf_info.architecture,
                "bitness": elf_info.bitness,
                "loadSegments": elf_info.load_segments,
                "sections": elf_info.shnum,
                "dynamicSymbols": elf_info.dynamic_symbols,
                "issues": list(elf_info.issues),
            }
            if elf_info
            else None
        ),
        "dump": {
            "path": str(run_dir / "dump.cs"),
            "runtimeJsonPath": None,
            "reconstructedLibPath": str(reconstructed_so),
        },
    }


def runtime_dump(
    *,
    adb_path: Path,
    serial: str,
    package: str,
    pid: int,
    agent_path: Path,
    run_dir: Path,
    frida_host: str,
    need_metadata_from_mem: bool,
    emit: Callable[[str, str, str], None],
    progress_cb: Callable[[int, str], None],
) -> dict[str, object]:
    try:
        import frida
    except ImportError as error:
        raise DumpError("Missing Python 'frida' module. Run setup.ps1.") from error

    host, separator, port_text = frida_host.partition(":")
    if not separator or not port_text.isdigit():
        raise DumpError("Frida host must use host:port format.")

    emit("ADB", "INFO", f"Connecting to frida-server on {host}:{int(port_text)}...")
    manager = frida.get_device_manager()
    device = manager.add_remote_device(f"{host}:{int(port_text)}")
    try:
        _call_with_timeout(lambda: device.enumerate_processes(), 15, "Frida daemon handshake")
        emit("TARGET", "INFO", f"Attaching Frida to PID {pid}...")
        session = _call_with_timeout(lambda: device.attach(pid), 25, f"Frida attach to PID {pid}")
    except Exception as attach_err:
        emit("DUMP", "INFO", f"Frida attach did not complete ({attach_err}); switching to direct root /proc/{pid}/mem dumper...")
        return _root_proc_mem_dump(
            adb_path=adb_path,
            serial=serial,
            pid=pid,
            run_dir=run_dir,
            need_metadata_from_mem=need_metadata_from_mem,
            emit=emit,
            progress_cb=progress_cb,
        )

    emit("DUMP", "INFO", "Loading Frida instrumentation agent (qjs)...")
    script = session.create_script(agent_path.read_text(encoding="utf-8"), runtime="qjs")
    errors: list[str] = []

    def on_message(message: dict[str, object], _data: object) -> None:
        if message.get("type") == "error":
            errors.append(str(message.get("stack") or message.get("description")))

    script.on("message", on_message)
    try:
        _call_with_timeout(script.load, 20, "Frida script load")
        emit("DUMP", "INFO", "Querying libil2cpp.so module mapping...")
        info = dict(_call_with_timeout(lambda: dict(script.exports_sync.info()), 15, "Frida module info"))
    except Exception as init_err:
        try:
            script.unload()
        except Exception:
            pass
        try:
            session.detach()
        except Exception:
            pass
        emit("DUMP", "INFO", f"Frida agent handshake stalled ({init_err}); switching to direct root /proc/{pid}/mem dumper...")
        return _root_proc_mem_dump(
            adb_path=adb_path,
            serial=serial,
            pid=pid,
            run_dir=run_dir,
            need_metadata_from_mem=need_metadata_from_mem,
            emit=emit,
            progress_cb=progress_cb,
        )

    emit("ARCH", "INFO", f"Runtime module: {info.get('moduleName')} @ {info.get('moduleBase')} ({info.get('arch')}, {int(info.get('pointerSize', 8)) * 8}-bit)")

    stamp_id = int(time.time())
    target_dir = f"/data/data/{package}/cache"
    dump_file = f"il2cpp-{stamp_id}.cs"
    json_file = f"il2cpp-symbols-{stamp_id}.json"
    so_file = f"libil2cpp-mem-{stamp_id}.so"
    meta_file = f"global-metadata-{stamp_id}.dat"

    started = time.monotonic()
    mod_res: dict[str, object] = {}
    meta_mem_res: dict[str, object] = {"found": False}
    bundle_res: dict[str, object] | None = None
    dump_cs_path = run_dir / "dump.cs"
    runtime_json_path: Path | None = None
    raw_so_path = run_dir / "_libil2cpp_mem.so"
    reconstructed_so = run_dir / "libil2cpp.so"
    elf_info: ElfInspection | None = None
    bss_hints: dict[str, list[int]] = {}

    try:
        progress_cb(45, "DUMPING MEMORY")
        emit("DUMP", "INFO", "Dumping libil2cpp.so directly from runtime memory...")
        mod_res = dict(_call_with_timeout(lambda: dict(script.exports_sync.dumpModule(so_file, target_dir)), 90, "libil2cpp.so memory dump"))

        # Pull & reconstruct libil2cpp.so immediately so we can decode .dynsym/.bss hints while Frida stays attached.
        _pull_remote_file(adb_path, serial, str(mod_res["path"]), raw_so_path, so_file)
        progress_cb(54, "RECONSTRUCTING ELF")
        emit("DUMP", "INFO", "Reconstructing ELF program headers & dynamic sections for IDA/Ghidra...")
        runtime_base_int = int(str(mod_res.get("base") or "0"), 16)
        try:
            elf_info = reconstruct_elf_from_memory(
                raw_so_path,
                reconstructed_so,
                runtime_base=runtime_base_int,
            )
            emit(
                "ARCH",
                "SUCCESS" if elf_info.is_valid else "INFO",
                f"ELF reconstructed: {elf_info.architecture} | Segments: {elf_info.load_segments} | Sections: {elf_info.shnum} | Dynamic symbols: {elf_info.dynamic_symbols}",
            )
            bss_hints = extract_il2cpp_bss_candidates(reconstructed_so)
        except Exception as elf_err:
            emit("ARCH", "INFO", f"Runtime ELF header repair skipped ({elf_err}); keeping extracted APK libil2cpp.so if available.")
            if not reconstructed_so.is_file():
                raw_so_path.replace(reconstructed_so)
        finally:
            raw_so_path.unlink(missing_ok=True)

        if need_metadata_from_mem:
            emit("DUMP", "INFO", "Scanning process memory for decrypted global-metadata.dat...")
            meta_mem_res = dict(
                _call_with_timeout(
                    lambda: dict(script.exports_sync.dumpMetadataFromMemory(meta_file, target_dir)),
                    90,
                    "global-metadata.dat memory scan",
                )
            )

        progress_cb(64, "GENERATING DUMP.CS")
        if info.get("isHoudini"):
            emit("INFO", "INFO", "Houdini binary translation detected (x86_64 host running ARM64/ARM); skipping direct Il2Cpp.perform.")
        else:
            emit("DUMP", "INFO", "Enumerating live IL2CPP domain classes, fields, and method RVAs...")
            try:
                bundle_res = dict(
                    _call_with_timeout(
                        lambda: dict(script.exports_sync.dumpRuntimeBundle(dump_file, json_file, target_dir)),
                        55,
                        "Il2Cpp.perform runtime dump",
                    )
                )
                emit(
                    "TARGET",
                    "INFO",
                    f"Live IL2CPP domain captured (Unity {bundle_res.get('unityVersion') or 'unknown'}, {bundle_res.get('assemblyCount', '?')} assemblies)",
                )
            except Exception as il2cpp_err:
                emit(
                    "INFO",
                    "INFO",
                    f"Live Il2Cpp.perform skipped ({il2cpp_err}); continuing with reconstructed libil2cpp.so + recovered metadata.",
                )

        if not bundle_res and ((need_metadata_from_mem and not meta_mem_res.get("found")) or info.get("isHoudini")):
            hint_count = sum(len(v) for v in bss_hints.values())
            emit("DUMP", "INFO", f"Walking live Il2CppImage/Il2CppClass structures from runtime memory ({hint_count} ELF .bss hints)...")
            try:
                walk_res = dict(
                    _call_with_timeout(
                        lambda: dict(script.exports_sync.dumpLiveClassesFromMemory(dump_file, json_file, target_dir, bss_hints)),
                        120,
                        "Live memory class walk",
                    )
                )
                if walk_res.get("found"):
                    bundle_res = walk_res
                    emit(
                        "DUMP",
                        "SUCCESS",
                        f"Recovered {walk_res.get('classCount', 0)} classes and {walk_res.get('methodCount', 0)} methods across {walk_res.get('assemblyCount', 0)} assemblies from live memory.",
                    )
                else:
                    emit("INFO", "INFO", f"Live class memory walk did not match: {walk_res.get('reason', 'unknown')}")
            except Exception as walk_err:
                emit("INFO", "INFO", f"Live class memory walk skipped ({walk_err}).")

        if errors and not mod_res:
            raise DumpError(errors[-1])
    finally:
        try:
            script.unload()
        except Exception:
            pass
        try:
            session.detach()
        except Exception:
            pass

    progress_cb(78, "PULLING ARTIFACTS")
    if meta_mem_res.get("found"):
        mem_meta_path = run_dir / "global-metadata.dat"
        _pull_remote_file(adb_path, serial, str(meta_mem_res["path"]), mem_meta_path, meta_file)
        emit("DUMP", "SUCCESS", f"Recovered decrypted global-metadata.dat from memory (v{meta_mem_res.get('version')}, {mem_meta_path.stat().st_size:,} bytes)")

    if bundle_res:
        runtime_json_path = run_dir / "_runtime_symbols.json"
        _pull_remote_file(adb_path, serial, str(bundle_res["dumpPath"]), dump_cs_path, dump_file)
        _pull_remote_file(adb_path, serial, str(bundle_res["jsonPath"]), runtime_json_path, json_file)

    if need_metadata_from_mem and not meta_mem_res.get("found") and reconstructed_so.is_file():
        embedded = find_and_extract_metadata_in_bytes(reconstructed_so.read_bytes())
        if embedded:
            meta_bytes, meta_ver = embedded
            (run_dir / "global-metadata.dat").write_bytes(meta_bytes)
            meta_mem_res = {"found": True, "version": meta_ver, "source": "embedded-in-libil2cpp"}
            emit("DUMP", "SUCCESS", f"Recovered embedded global-metadata.dat (v{meta_ver}, {len(meta_bytes):,} bytes)")

    class_count = 0
    if dump_cs_path.is_file() and dump_cs_path.stat().st_size >= 256:
        class_count = len(re.findall(r"^\s*(?:class|struct|enum|interface)\s+", dump_cs_path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE))

    return {
        "pid": pid,
        "method": "frida-runtime",
        "fridaHost": frida_host,
        "target": info,
        "moduleDump": mod_res,
        "metadataFromMemory": meta_mem_res,
        "elfInspection": (
            {
                "isValid": elf_info.is_valid,
                "architecture": elf_info.architecture,
                "bitness": elf_info.bitness,
                "loadSegments": elf_info.load_segments,
                "sections": elf_info.shnum,
                "dynamicSymbols": elf_info.dynamic_symbols,
                "issues": list(elf_info.issues),
            }
            if elf_info
            else None
        ),
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "dump": {
            "path": str(dump_cs_path),
            "runtimeJsonPath": str(runtime_json_path) if runtime_json_path and runtime_json_path.is_file() else None,
            "reconstructedLibPath": str(reconstructed_so),
            "size": dump_cs_path.stat().st_size if dump_cs_path.is_file() else 0,
            "sha256": sha256(dump_cs_path) if dump_cs_path.is_file() else None,
            "typeDeclarations": class_count,
        },
    }


def _metadata_is_valid(path: Path | None) -> bool:
    return bool(path and path.is_file() and path.stat().st_size >= 256 and path.read_bytes()[:4] == METADATA_MAGIC)


def execute_dump(
    *,
    apk_path: Path | None = None,
    package: str | None = None,
    serial: str | None = None,
    adb_port: int | None = None,
    output_root: Path | None = None,
    launch_if_stopped: bool = True,
    auto_open: bool = True,
    log: Callable[[str], None] = print,
    event_cb: Callable[[str, object], None] | None = None,
) -> Path:
    def emit(tag: str, level: str, message: str) -> None:
        formatted = f"[{tag}] {message}"
        log(formatted)
        if event_cb:
            event_cb("tagged_log", (tag, level, message))

    def progress(percent: int, stage: str) -> None:
        if event_cb:
            event_cb("progress", (percent, stage))

    root = data_root()
    tools_dir = root / "tools"
    output_root = (output_root or root / "dumps").resolve()
    frida_port = 27042

    if apk_path:
        apk_path = apk_path.resolve()
        if not apk_path.is_file():
            raise DumpError(f"Local APK file not found: {apk_path}")

    progress(5, "SCANNING")
    emit("ADB", "INFO", "Locating Android Platform Tools (ADB)...")
    adb_path = ensure_adb(tools_dir)

    target_serial = (serial or "").strip()
    if not target_serial and adb_port:
        target_serial = f"127.0.0.1:{adb_port}"

    if not target_serial:
        emit("ADB", "INFO", "Auto-scanning USB devices and emulator ports...")
        devices: list[DeviceInfo] = scan_devices(adb_path)
        if devices:
            chosen = devices[0]
            target_serial = chosen.serial
            emit("ADB", "SUCCESS", f"Selected device: {chosen.dropdown_label}")
        elif not apk_path:
            raise DumpError("No connected Android device or emulator found. Start your emulator or select a local APK.")
        else:
            emit("ADB", "INFO", "No ADB device attached; proceeding with offline static APK extraction.")
    else:
        connect_adb(adb_path, target_serial)
        emit("ADB", "SUCCESS", f"Connected to {target_serial}")

    android_abi = ""
    has_root = False
    if target_serial:
        android_abi = device_abi(adb_path, target_serial)
        emit("ARCH", "INFO", f"Device primary ABI: {format_arch_badge(android_abi)}")
        has_root = detect_root_method(adb_path, target_serial) is not None
        if not has_root:
            emit("ADB", "INFO", "Root access (uid=0) not detected on device — static APK/metadata mode will be used unless root is enabled.")

    target_package = (package or "").strip()
    detected_app: UnityAppInfo | None = None
    if not target_package and apk_path:
        parsed = parse_apk_info(apk_path)
        if parsed.package:
            target_package = parsed.package
            emit("TARGET", "SUCCESS", f"Extracted package name from APK manifest: {target_package}")

    if not target_package and target_serial:
        emit("TARGET", "INFO", "Auto-detecting running Unity IL2CPP processes...")
        apps = detect_unity_apps(adb_path, target_serial, include_installed=True)
        if not apps:
            raise DumpError("No running or installed Unity IL2CPP application detected on the device. Type the package name manually or select a local APK.")
        detected_app = apps[0]
        target_package = detected_app.package
        emit("TARGET", "SUCCESS", f"Auto-detected target: {detected_app.dropdown_label}")
    elif target_package:
        target_package = validate_name(target_package, "package")
        emit("TARGET", "INFO", f"Target package: {target_package}")
    else:
        raise DumpError("Could not determine target package name. Enter the package name or select a valid APK.")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = output_root / target_package / stamp
    run_dir.mkdir(parents=True, exist_ok=False)

    manifest: dict[str, object] = {
        "createdAt": datetime.now().astimezone().isoformat(),
        "package": target_package,
        "serial": target_serial or None,
        "deviceAbi": android_abi or None,
        "rooted": has_root,
        "apkProvided": str(apk_path) if apk_path else None,
    }

    progress(18, "EXTRACTING METADATA")
    metadata_dest = run_dir / "global-metadata.dat"
    static_so_dest = run_dir / "libil2cpp.so"
    if apk_path:
        emit("DUMP", "INFO", f"Extracting static artifacts from {apk_path.name}...")
        static_res = extract_local_apk(apk_path, run_dir, detected_app.abi if detected_app else None)
        manifest["static"] = static_res
        static_meta = run_dir / "static" / "global-metadata.dat"
        static_lib = run_dir / "static" / "libil2cpp.so"
        if static_meta.is_file():
            shutil.copy2(static_meta, metadata_dest)
        if static_lib.is_file():
            shutil.copy2(static_lib, static_so_dest)
    elif target_serial:
        emit("ADB", "INFO", f"Pulling APK / split APKs from device for {target_package}...")
        device_apk_res = pull_installed_apk_artifacts(
            adb_path,
            target_serial,
            target_package,
            run_dir,
            detected_app.abi if detected_app else None,
        )
        manifest["deviceApkExtraction"] = device_apk_res
        if device_apk_res.get("metadataPath"):
            shutil.copy2(Path(str(device_apk_res["metadataPath"])), metadata_dest)
        if device_apk_res.get("libPath"):
            shutil.copy2(Path(str(device_apk_res["libPath"])), static_so_dest)

    need_mem_meta = not _metadata_is_valid(metadata_dest)
    if need_mem_meta:
        emit("INFO", "INFO", "Static global-metadata.dat is missing or encrypted on disk.")

    dump_cs_path = run_dir / "dump.cs"
    reconstructed_so = run_dir / "libil2cpp.so"
    runtime_bundle: dict[str, object] | None = None
    runtime_json_path: Path | None = None

    if target_serial and has_root:
        progress(30, "STARTING FRIDA")
        emit("ADB", "INFO", f"Preparing architecture-matched frida-server ({FRIDA_ABI[android_abi]})...")
        server = ensure_frida_server(tools_dir, android_abi)
        start_frida_server(adb_path, target_serial, server, frida_port)

        pid_output = adb(adb_path, target_serial, "shell", "pidof", target_package, check=False).stdout.strip()
        if not pid_output:
            if not launch_if_stopped:
                raise DumpError(f"Target package '{target_package}' is not currently running.")
            emit("TARGET", "INFO", f"Launching {target_package}...")
            adb(adb_path, target_serial, "shell", "monkey", "-p", target_package, "-c", "android.intent.category.LAUNCHER", "1", check=False)
        pid = wait_for_pid(adb_path, target_serial, target_package, 60)

        proc_abi = detect_process_abi(adb_path, target_serial, pid, android_abi)
        emit("ARCH", "SUCCESS", f"Target PID {pid} active architecture: {format_arch_badge(proc_abi)}")
        manifest["processPid"] = pid
        manifest["processAbi"] = proc_abi

        progress(38, "ATTACHING FRIDA")
        agent_path = ensure_agent(app_root())
        runtime_res = runtime_dump(
            adb_path=adb_path,
            serial=target_serial,
            package=target_package,
            pid=pid,
            agent_path=agent_path,
            run_dir=run_dir,
            frida_host=f"127.0.0.1:{frida_port}",
            need_metadata_from_mem=need_mem_meta,
            emit=emit,
            progress_cb=progress,
        )
        manifest["runtime"] = runtime_res
        raw_json_val = runtime_res["dump"].get("runtimeJsonPath")
        runtime_json_path = Path(str(raw_json_val)) if raw_json_val else None
        reconstructed_so = Path(str(runtime_res["dump"]["reconstructedLibPath"]))
        if runtime_json_path and runtime_json_path.is_file():
            runtime_bundle = json.loads(runtime_json_path.read_text(encoding="utf-8"))
        elif _metadata_is_valid(metadata_dest):
            emit("DUMP", "INFO", "Building dump.cs & symbol bundle from reconstructed libil2cpp.so + recovered global-metadata.dat...")
            ext_ok = try_external_il2cppdumper(tools_dir, reconstructed_so, metadata_dest, run_dir)
            if not ext_ok:
                runtime_bundle = parse_static_il2cpp_metadata(metadata_dest)
                if not runtime_bundle:
                    raise DumpError("Failed to decode recovered global-metadata.dat.")
                cls_count = write_static_dump_cs(runtime_bundle, dump_cs_path)
                emit("DUMP", "SUCCESS", f"Generated dump.cs ({cls_count} types) from recovered global-metadata.dat.")
            else:
                emit("DUMP", "SUCCESS", "Generated full Il2CppDumper output bundle.")
        else:
            raise DumpError(
                f"Reconstructed libil2cpp.so saved to {run_dir}, but decrypted global-metadata.dat was not found in runtime memory."
            )
    else:
        # Non-rooted or offline static fallback
        if not _metadata_is_valid(metadata_dest):
            raise DumpError(
                "Root access is required for runtime Frida dumping because global-metadata.dat is encrypted or missing on disk. "
                "Enable Root in your emulator (e.g. BlueStacks Tweaker / Magisk) and click SCAN again. "
                f"Static files extracted so far were saved to: {run_dir}"
            )
        emit("DUMP", "INFO", "Running static IL2CPP metadata & binary analysis (no-root fallback)...")
        progress(65, "GENERATING DUMP.CS")
        ext_ok = try_external_il2cppdumper(tools_dir, reconstructed_so, metadata_dest, run_dir)
        if not ext_ok:
            runtime_bundle = parse_static_il2cpp_metadata(metadata_dest)
            if not runtime_bundle:
                raise DumpError("Failed to decode global-metadata.dat statically.")
            cls_count = write_static_dump_cs(runtime_bundle, dump_cs_path)
            emit("DUMP", "SUCCESS", f"Generated static dump.cs ({cls_count} types) from global-metadata.dat.")
        else:
            emit("DUMP", "SUCCESS", "Generated full Il2CppDumper static bundle.")

    # Generate script.json, il2cpp.h, DummyDll/
    progress(88, "BUILDING OUTPUT BUNDLE")
    if runtime_bundle is not None:
        emit("DUMP", "INFO", "Generating script.json, il2cpp.h, and DummyDll/ assemblies...")
        ext_ok = False
        if _metadata_is_valid(metadata_dest) and reconstructed_so.is_file():
            ext_ok = try_external_il2cppdumper(tools_dir, reconstructed_so, metadata_dest, run_dir)
            if ext_ok:
                emit("DUMP", "SUCCESS", "Generated full Il2CppDumper output bundle (script.json, il2cpp.h, DummyDll/).")

        if not ext_ok:
            script_stats = generate_script_json(
                runtime_bundle,
                run_dir / "script.json",
                metadata_dest if _metadata_is_valid(metadata_dest) else None,
            )
            struct_count = generate_il2cpp_header(runtime_bundle, run_dir / "il2cpp.h")
            dummy_files = generate_dummy_dlls(runtime_bundle, run_dir / "DummyDll")
            emit(
                "DUMP",
                "SUCCESS",
                f"Generated script.json ({script_stats['methods']} methods), il2cpp.h ({struct_count} structs), and {len(dummy_files)} DummyDll assemblies.",
            )

    if runtime_json_path:
        runtime_json_path.unlink(missing_ok=True)

    # Automatic semantic deobfuscation check
    progress(95, "ANALYZING OBFUSCATION")
    dump_cs_path = run_dir / "dump.cs"
    dump_text = dump_cs_path.read_text(encoding="utf-8", errors="replace")
    obf_info = detect_obfuscation(dump_text)
    if obf_info["detected"]:
        emit(
            "DUMP",
            "INFO",
            f"Obfuscated symbols detected ({obf_info['totalIndicators']} indicators). Running deobfuscate_dump...",
        )
        manifest["deobfuscation"] = generate_outputs(dump_cs_path, run_dir)
        emit(
            "DUMP",
            "SUCCESS",
            f"Recovered {manifest['deobfuscation']['fieldAliasCount']} field aliases and {manifest['deobfuscation']['typeAliasCount']} type aliases.",
        )
    else:
        manifest["deobfuscation"] = {"skipped": True, "reason": "No BeeByte or symbol obfuscation detected", "detection": obf_info}
        emit("INFO", "INFO", "No obfuscated symbols detected; clean symbol names preserved.")

    manifest["artifacts"] = {
        "libil2cpp": str(reconstructed_so) if reconstructed_so.is_file() else None,
        "globalMetadata": str(metadata_dest) if metadata_dest.is_file() else None,
        "dumpCs": str(dump_cs_path),
        "scriptJson": str(run_dir / "script.json"),
        "il2cppHeader": str(run_dir / "il2cpp.h"),
        "dummyDllDir": str(run_dir / "DummyDll"),
    }

    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    progress(100, "COMPLETED")
    emit("SUCCESS", "SUCCESS", f"Dump completed! Output folder: {run_dir}")

    if auto_open and os.name == "nt":
        try:
            os.startfile(run_dir)
        except OSError:
            pass

    return run_dir


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Universal Unity IL2CPP Runtime Dumper for rooted Android devices and emulators."
    )
    parser.add_argument("--package", help="Target Android package name (auto-detected if omitted)")
    parser.add_argument("--serial", help="ADB device serial, e.g. 127.0.0.1:5555 or USB serial (auto-scanned if omitted)")
    parser.add_argument("--port", type=int, help="Emulator localhost ADB port (alternative to --serial)")
    parser.add_argument("--apk", type=Path, help="Optional local APK / split-APK archive path")
    parser.add_argument("--output", type=Path, help="Output base directory")
    parser.add_argument("--no-launch", action="store_true", help="Do not auto-launch the target app if not running")
    parser.add_argument("--no-open", action="store_true", help="Do not open the output folder in Explorer on completion")
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    try:
        execute_dump(
            apk_path=args.apk,
            package=args.package,
            serial=args.serial,
            adb_port=args.port,
            output_root=args.output,
            launch_if_stopped=not args.no_launch,
            auto_open=not args.no_open,
        )
        return 0
    except (DumpError, AdbError, zipfile.BadZipFile, subprocess.TimeoutExpired) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
