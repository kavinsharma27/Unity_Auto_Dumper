from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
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
from elf_reconstructor import ElfInspection, inspect_elf, reconstruct_elf_from_memory
from il2cpp_artifacts import (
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


def _pull_remote_file(adb_path: Path, serial: str, remote_path: str, local_path: Path, stage_name: str) -> None:
    validate_name(stage_name, "remote temp filename")
    remote_copy = f"/sdcard/Download/{stage_name}"
    adb_root_shell(adb_path, serial, f"cp {remote_path} {remote_copy}; chmod 664 {remote_copy}", timeout=180)
    local_path.parent.mkdir(parents=True, exist_ok=True)
    adb(adb_path, serial, "pull", remote_copy, str(local_path), timeout=300)
    adb_root_shell(adb_path, serial, f"rm -f {remote_path} {remote_copy}", check=False)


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

    manager = frida.get_device_manager()
    device = manager.add_remote_device(f"{host}:{int(port_text)}")
    session = device.attach(pid)
    script = session.create_script(agent_path.read_text(encoding="utf-8"), runtime="qjs")
    errors: list[str] = []

    def on_message(message: dict[str, object], _data: object) -> None:
        if message.get("type") == "error":
            errors.append(str(message.get("stack") or message.get("description")))

    script.on("message", on_message)
    script.load()

    stamp_id = int(time.time())
    target_dir = f"/data/data/{package}/cache"
    dump_file = f"il2cpp-{stamp_id}.cs"
    json_file = f"il2cpp-symbols-{stamp_id}.json"
    so_file = f"libil2cpp-mem-{stamp_id}.so"
    meta_file = f"global-metadata-{stamp_id}.dat"

    started = time.monotonic()
    try:
        info = dict(script.exports_sync.info())
        emit("TARGET", "INFO", f"Attached to {info.get('identifier') or package} (Unity {info.get('unityVersion') or 'unknown'}, {info.get('assemblies', '?')} assemblies)")
        emit("ARCH", "INFO", f"Runtime module: {info.get('moduleName')} @ {info.get('moduleBase')} ({info.get('arch')}, {int(info.get('pointerSize', 8)) * 8}-bit)")

        progress_cb(45, "DUMPING MEMORY")
        emit("DUMP", "INFO", "Dumping libil2cpp.so directly from runtime memory...")
        mod_res = dict(script.exports_sync.dumpModule(so_file, target_dir))

        meta_mem_res: dict[str, object] = {"found": False}
        if need_metadata_from_mem:
            emit("DUMP", "INFO", "Scanning process memory for decrypted global-metadata.dat...")
            meta_mem_res = dict(script.exports_sync.dumpMetadataFromMemory(meta_file, target_dir))

        progress_cb(62, "GENERATING DUMP.CS")
        emit("DUMP", "INFO", "Enumerating IL2CPP domain classes, fields, and method RVAs...")
        bundle_res = dict(script.exports_sync.dumpRuntimeBundle(dump_file, json_file, target_dir))

        if errors:
            raise DumpError(errors[-1])
    finally:
        script.unload()
        session.detach()

    # Pull dumped runtime files
    progress_cb(74, "PULLING ARTIFACTS")
    dump_cs_path = run_dir / "dump.cs"
    runtime_json_path = run_dir / "_runtime_symbols.json"
    raw_so_path = run_dir / "_libil2cpp_mem.so"

    _pull_remote_file(adb_path, serial, str(bundle_res["dumpPath"]), dump_cs_path, dump_file)
    _pull_remote_file(adb_path, serial, str(bundle_res["jsonPath"]), runtime_json_path, json_file)
    _pull_remote_file(adb_path, serial, str(mod_res["path"]), raw_so_path, so_file)

    if meta_mem_res.get("found"):
        mem_meta_path = run_dir / "global-metadata.dat"
        _pull_remote_file(adb_path, serial, str(meta_mem_res["path"]), mem_meta_path, meta_file)
        emit("DUMP", "SUCCESS", f"Recovered decrypted global-metadata.dat from memory (v{meta_mem_res.get('version')}, {mem_meta_path.stat().st_size:,} bytes)")

    if not dump_cs_path.is_file() or dump_cs_path.stat().st_size < 256:
        raise DumpError("Runtime dump.cs returned empty or incomplete.")

    # Reconstruct ELF headers of memory-dumped libil2cpp.so
    progress_cb(82, "RECONSTRUCTING ELF")
    emit("DUMP", "INFO", "Reconstructing ELF program headers & dynamic sections for IDA/Ghidra...")
    runtime_base_int = int(str(mod_res.get("base") or "0"), 16)
    reconstructed_so = run_dir / "libil2cpp.so"
    elf_info: ElfInspection = reconstruct_elf_from_memory(
        raw_so_path,
        reconstructed_so,
        runtime_base=runtime_base_int,
    )
    raw_so_path.unlink(missing_ok=True)
    emit(
        "ARCH",
        "SUCCESS" if elf_info.is_valid else "INFO",
        f"ELF reconstructed: {elf_info.architecture} | Segments: {elf_info.load_segments} | Sections: {elf_info.shnum} | Dynamic symbols: {elf_info.dynamic_symbols}",
    )

    class_count = len(re.findall(r"^\s*(?:class|struct|enum|interface)\s+", dump_cs_path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE))
    return {
        "pid": pid,
        "fridaHost": frida_host,
        "target": info,
        "moduleDump": mod_res,
        "metadataFromMemory": meta_mem_res,
        "elfInspection": {
            "isValid": elf_info.is_valid,
            "architecture": elf_info.architecture,
            "bitness": elf_info.bitness,
            "loadSegments": elf_info.load_segments,
            "sections": elf_info.shnum,
            "dynamicSymbols": elf_info.dynamic_symbols,
            "issues": list(elf_info.issues),
        },
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "dump": {
            "path": str(dump_cs_path),
            "runtimeJsonPath": str(runtime_json_path),
            "reconstructedLibPath": str(reconstructed_so),
            "size": dump_cs_path.stat().st_size,
            "sha256": sha256(dump_cs_path),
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
        runtime_json_path = Path(str(runtime_res["dump"]["runtimeJsonPath"]))
        reconstructed_so = Path(str(runtime_res["dump"]["reconstructedLibPath"]))
        runtime_bundle = json.loads(runtime_json_path.read_text(encoding="utf-8"))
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
