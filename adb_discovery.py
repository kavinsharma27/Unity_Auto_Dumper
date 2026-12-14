from __future__ import annotations

import base64
import re
import shutil
import socket
import struct
import subprocess
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path


COMMON_EMULATOR_PORTS: tuple[tuple[int, str], ...] = (
    (5555, "BlueStacks / Emulator"),
    (5554, "Android Emulator"),
    (5565, "BlueStacks Instance"),
    (5575, "BlueStacks Instance"),
    (5585, "BlueStacks Instance"),
    (7555, "MuMu Player"),
    (62001, "NoxPlayer"),
    (62025, "NoxPlayer Instance"),
    (21503, "MEmu Player"),
    (21513, "MEmu Instance"),
    (5557, "LDPlayer Instance"),
    (5559, "LDPlayer Instance"),
)

ARCH_BADGES: dict[str, str] = {
    "arm64-v8a": "ARM64-V8A (64-BIT)",
    "arm64": "ARM64-V8A (64-BIT)",
    "armeabi-v7a": "ARMEABI-V7A (32-BIT)",
    "armeabi": "ARMEABI-V7A (32-BIT)",
    "arm": "ARMEABI-V7A (32-BIT)",
    "x86_64": "X86_64 (64-BIT)",
    "x86": "X86 (32-BIT)",
}

SU_CANDIDATES: tuple[str, ...] = (
    "su",
    "/system/xbin/bstk/su",
    "/system/xbin/su",
    "/sbin/su",
    "/vendor/bin/su",
    "/magisk/.core/bin/su",
)

# Cache working root command template per device serial: ("direct" | "su_c" | "su_0", binary)
_ROOT_METHOD_CACHE: dict[str, tuple[str, str] | None] = {}


class AdbError(RuntimeError):
    pass


@dataclass(frozen=True)
class DeviceInfo:
    serial: str
    display_name: str
    abi: str
    abilist: tuple[str, ...]
    arch_badge: str
    android_version: str
    is_rooted: bool
    is_emulator: bool

    @property
    def dropdown_label(self) -> str:
        root_tag = "Rooted" if self.is_rooted else "No Root"
        return f"{self.display_name} • {root_tag} ({self.serial})"


@dataclass(frozen=True)
class UnityAppInfo:
    package: str
    label: str
    pid: int | None
    abi: str
    arch_badge: str
    is_running: bool
    is_foreground: bool
    source: str

    @property
    def dropdown_label(self) -> str:
        tags: list[str] = []
        if self.is_foreground:
            tags.append("FOREGROUND")
        elif self.is_running:
            tags.append(f"PID {self.pid}")
        else:
            tags.append("INSTALLED")
        if self.abi:
            tags.append("v8a" if "64" in self.abi else ("v7a" if "arm" in self.abi else self.abi))
        tag_str = " • ".join(tags)
        if self.label and self.label != self.package:
            return f"{self.label} ({self.package}) [{tag_str}]"
        return f"{self.package} [{tag_str}]"


@dataclass(frozen=True)
class ApkInfo:
    package: str | None
    available_abis: tuple[str, ...]
    has_il2cpp: bool
    has_metadata: bool


def format_arch_badge(abi: str) -> str:
    cleaned = (abi or "").strip().lower()
    return ARCH_BADGES.get(cleaned, cleaned.upper() if cleaned else "UNKNOWN ARCH")


def normalize_abi(raw: str) -> str:
    val = (raw or "").strip().lower()
    if val in ("arm64", "arm64-v8a", "aarch64"):
        return "arm64-v8a"
    if val in ("arm", "armeabi", "armeabi-v7a", "armv7", "armv7l"):
        return "armeabi-v7a"
    if val in ("x86_64", "amd64"):
        return "x86_64"
    if val in ("x86", "i386", "i686"):
        return "x86"
    return val


def run_cmd(command: list[str], *, timeout: int = 30, check: bool = True) -> subprocess.CompletedProcess[str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(
        command,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
        creationflags=creationflags,
    )
    if check and result.returncode:
        details = (result.stderr or result.stdout).strip()
        raise AdbError(f"Command failed ({result.returncode}): {' '.join(command)}\n{details}")
    return result


def ensure_adb(tools_dir: Path) -> Path:
    discovered = shutil.which("adb.exe") or shutil.which("adb")
    known = Path.home() / "AppData/Local/Android/Sdk/platform-tools/adb.exe"
    bundled = tools_dir / "platform-tools" / "adb.exe"
    for candidate in (Path(discovered) if discovered else None, known, bundled):
        if candidate and candidate.is_file():
            return candidate

    tools_dir.mkdir(parents=True, exist_ok=True)
    archive = tools_dir / "platform-tools-windows.zip"
    temporary = archive.with_suffix(".download")
    url = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip"
    req = urllib.request.Request(url, headers={"User-Agent": "UnityAutoDumper/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as source, temporary.open("wb") as target:
            shutil.copyfileobj(source, target)
        temporary.replace(archive)
        with zipfile.ZipFile(archive) as pkg:
            pkg.extractall(tools_dir)
    except Exception as error:
        temporary.unlink(missing_ok=True)
        raise AdbError(f"Failed to download Android Platform Tools (ADB): {error}") from error
    finally:
        archive.unlink(missing_ok=True)

    if not bundled.is_file():
        raise AdbError("Android Platform Tools archive extracted, but adb.exe was not found.")
    return bundled


def adb(adb_path: Path, serial: str, *arguments: str, timeout: int = 30, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run_cmd([str(adb_path), "-s", serial, *arguments], timeout=timeout, check=check)


def detect_root_method(adb_path: Path, serial: str, *, force_refresh: bool = False) -> tuple[str, str] | None:
    if not force_refresh and serial in _ROOT_METHOD_CACHE:
        return _ROOT_METHOD_CACHE[serial]

    # 1. Check if adbd already runs as root
    direct_id = adb(adb_path, serial, "shell", "id", timeout=6, check=False).stdout.strip()
    if "uid=0" in direct_id:
        _ROOT_METHOD_CACHE[serial] = ("direct", "")
        return _ROOT_METHOD_CACHE[serial]

    # 2. Try `adb root` for eng/userdebug emulators
    adb_root_res = adb(adb_path, serial, "root", timeout=8, check=False)
    if "restarting adbd as root" in (adb_root_res.stdout + adb_root_res.stderr).lower():
        after_id = adb(adb_path, serial, "shell", "id", timeout=6, check=False).stdout.strip()
        if "uid=0" in after_id:
            _ROOT_METHOD_CACHE[serial] = ("direct", "")
            return _ROOT_METHOD_CACHE[serial]

    # 3. Probe standard and emulator-specific su binaries (including BlueStacks bstk/su)
    for su_bin in SU_CANDIDATES:
        for mode in ("su_c", "su_0"):
            cmd = f"{su_bin} -c id" if mode == "su_c" else f"{su_bin} 0 id"
            res = adb(adb_path, serial, "shell", cmd, timeout=6, check=False)
            if "uid=0" in res.stdout:
                _ROOT_METHOD_CACHE[serial] = (mode, su_bin)
                return _ROOT_METHOD_CACHE[serial]

    _ROOT_METHOD_CACHE[serial] = None
    return None


def adb_root_shell(adb_path: Path, serial: str, command: str, timeout: int = 30, check: bool = True) -> str:
    method = detect_root_method(adb_path, serial)
    if method is None:
        if check:
            raise AdbError(f"Root access (uid=0) is not available on {serial}.")
        return ""

    mode, su_bin = method
    encoded = base64.b64encode(command.encode("utf-8")).decode("ascii")
    if mode == "direct":
        wrapper = f"echo {encoded} | base64 -d | sh"
    elif mode == "su_0":
        wrapper = f"echo {encoded} | base64 -d | {su_bin} 0 sh"
    else:
        wrapper = f"echo {encoded} | base64 -d | {su_bin} -c sh"
    result = adb(adb_path, serial, "shell", wrapper, timeout=timeout, check=check)
    return result.stdout.strip()


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.15) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _friendly_device_name(adb_path: Path, serial: str) -> tuple[str, bool]:
    props_raw = adb(
        adb_path,
        serial,
        "shell",
        "getprop ro.product.manufacturer; getprop ro.product.model; getprop ro.hardware; getprop ro.boot.hardware; getprop ro.product.brand",
        timeout=10,
        check=False,
    ).stdout
    lines = [line.strip() for line in props_raw.splitlines()]
    while len(lines) < 5:
        lines.append("")
    manufacturer, model, hardware, boot_hw, brand = lines[:5]
    combined = " ".join(lines).lower()

    is_emu = serial.startswith("127.0.0.1:") or serial.startswith("emulator-") or any(
        key in combined for key in ("bluestacks", "bst", "ldplayer", "nox", "memu", "mumu", "goldfish", "ranchu", "vbox")
    )

    if "msi" in combined:
        return "MSI App Player", True
    if "bluestacks" in combined or "bst" in combined:
        return "BlueStacks", True
    if "ldplayer" in combined or "changzhi" in combined:
        return "LDPlayer", True
    if "nox" in combined or ":620" in serial:
        return "NoxPlayer", True
    if "mumu" in combined or ":7555" in serial:
        return "MuMu Player", True
    if "memu" in combined or ":215" in serial:
        return "MEmu Player", True
    if serial.startswith("127.0.0.1:"):
        port_num = int(serial.split(":", 1)[1]) if serial.split(":", 1)[1].isdigit() else 0
        for port, label in COMMON_EMULATOR_PORTS:
            if port == port_num:
                return label, True

    name_parts = [p for p in (brand or manufacturer, model) if p and p.lower() != "unknown"]
    friendly = " ".join(dict.fromkeys(name_parts)) if name_parts else (hardware or boot_hw or "Android Device")
    if is_emu and "emulator" not in friendly.lower():
        friendly = f"{friendly} (Emulator)"
    return friendly, is_emu


def scan_devices(adb_path: Path, extra_ports: tuple[int, ...] = ()) -> list[DeviceInfo]:
    run_cmd([str(adb_path), "start-server"], timeout=20, check=False)

    ports_to_probe = list(dict.fromkeys([port for port, _ in COMMON_EMULATOR_PORTS] + list(extra_ports)))
    for port in ports_to_probe:
        if _is_tcp_port_open("127.0.0.1", port):
            run_cmd([str(adb_path), "connect", f"127.0.0.1:{port}"], timeout=6, check=False)

    raw_devices = run_cmd([str(adb_path), "devices", "-l"], timeout=15, check=False).stdout
    serials: list[str] = []
    for line in raw_devices.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])

    devices: list[DeviceInfo] = []
    for serial in serials:
        state = adb(adb_path, serial, "get-state", timeout=5, check=False).stdout.strip()
        if state != "device":
            continue
        abi_raw = adb(adb_path, serial, "shell", "getprop ro.product.cpu.abi", timeout=8, check=False).stdout.strip()
        if not abi_raw:
            continue
        abilist_raw = adb(adb_path, serial, "shell", "getprop ro.product.cpu.abilist", timeout=8, check=False).stdout.strip()
        android_ver = adb(adb_path, serial, "shell", "getprop ro.build.version.release", timeout=8, check=False).stdout.strip()
        is_rooted = detect_root_method(adb_path, serial, force_refresh=True) is not None
        display_name, is_emu = _friendly_device_name(adb_path, serial)
        abi = normalize_abi(abi_raw)
        abilist = tuple(dict.fromkeys(normalize_abi(item) for item in abilist_raw.split(",") if item.strip()))
        devices.append(
            DeviceInfo(
                serial=serial,
                display_name=display_name,
                abi=abi,
                abilist=abilist or ((abi,) if abi else ()),
                arch_badge=format_arch_badge(abi),
                android_version=android_ver or "?",
                is_rooted=is_rooted,
                is_emulator=is_emu,
            )
        )

    devices.sort(key=lambda d: (not d.is_rooted, not d.serial.startswith("127.0.0.1:"), d.serial))
    return devices


def get_foreground_package(adb_path: Path, serial: str) -> str | None:
    for cmd in (
        "dumpsys window windows | grep -E 'mCurrentFocus|mFocusedApp'",
        "dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity'",
        "dumpsys activity top | grep -E '^TASK |ACTIVITY '",
    ):
        out = adb(adb_path, serial, "shell", cmd, timeout=8, check=False).stdout
        for match in re.finditer(r"([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", out):
            pkg = match.group(1)
            if not pkg.startswith(("com.android.", "com.google.android.inputmethod", "com.bluestacks.", "android")):
                return pkg
    return None


def _abi_from_lib_path(path: str) -> str:
    lower = path.lower()
    if "/arm64/" in lower or "/arm64-v8a/" in lower:
        return "arm64-v8a"
    if "/arm/" in lower or "/armeabi-v7a/" in lower:
        return "armeabi-v7a"
    if "/x86_64/" in lower:
        return "x86_64"
    if "/x86/" in lower:
        return "x86"
    return ""


def _parse_running_processes(adb_path: Path, serial: str) -> list[tuple[int, str]]:
    out = adb(adb_path, serial, "shell", "ps -A -o PID,NAME", timeout=10, check=False).stdout
    if "PID" not in out:
        out = adb(adb_path, serial, "shell", "ps", timeout=10, check=False).stdout

    procs: list[tuple[int, str]] = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2:
            continue
        pid_str = parts[0] if parts[0].isdigit() else (parts[1] if parts[1].isdigit() else "")
        if not pid_str:
            continue
        name = parts[-1].split(":")[0]
        if "." in name and not name.startswith(("/", "[")):
            procs.append((int(pid_str), name))
    return procs


def _check_package_il2cpp_nonroot(adb_path: Path, serial: str, pkg: str) -> tuple[bool, str]:
    """Check without root whether an installed package contains libil2cpp.so and determine its ABI."""
    script = (
        f"for p in $(pm path {pkg} 2>/dev/null | sed 's/^package://'); do "
        "dir=$(dirname \"$p\"); "
        "hit=$(find \"$dir/lib\" -name 'libil2cpp.so' 2>/dev/null | head -n 1); "
        "if [ -n \"$hit\" ]; then echo \"FOUND|$hit\"; exit 0; fi; "
        "if command -v unzip >/dev/null 2>&1; then "
        "zhit=$(unzip -l \"$p\" 2>/dev/null | grep -m1 'libil2cpp\\.so'); "
        "if [ -n \"$zhit\" ]; then echo \"FOUND|$zhit\"; exit 0; fi; "
        "fi; "
        "done"
    )
    out = adb(adb_path, serial, "shell", script, timeout=8, check=False).stdout.strip()
    if out.startswith("FOUND|"):
        return True, _abi_from_lib_path(out.split("|", 1)[1])

    # Fallback: check dumpsys package nativeLibraryDir + primaryCpuAbi
    dump = adb(adb_path, serial, "shell", f"dumpsys package {pkg} | grep -E 'nativeLibraryDir|primaryCpuAbi'", timeout=6, check=False).stdout
    lib_match = re.search(r"nativeLibraryDir=([^\s]+)", dump)
    abi_match = re.search(r"primaryCpuAbi=([^\s]+)", dump)
    if lib_match:
        lib_dir = lib_match.group(1)
        check_so = adb(adb_path, serial, "shell", f"find '{lib_dir}' -name 'libil2cpp.so' 2>/dev/null", timeout=5, check=False).stdout.strip()
        if check_so:
            abi = _abi_from_lib_path(check_so) or (normalize_abi(abi_match.group(1)) if abi_match and abi_match.group(1) != "null" else "")
            return True, abi
    return False, ""


def detect_unity_apps(adb_path: Path, serial: str, *, include_installed: bool = True) -> list[UnityAppInfo]:
    foreground_pkg = get_foreground_package(adb_path, serial)
    device_default_abi = normalize_abi(
        adb(adb_path, serial, "shell", "getprop ro.product.cpu.abi", timeout=6, check=False).stdout.strip()
    )
    has_root = detect_root_method(adb_path, serial) is not None

    running = _parse_running_processes(adb_path, serial)
    pid_by_pkg: dict[str, int] = {}
    for pid, name in running:
        pid_by_pkg.setdefault(name, pid)

    installed_raw = adb(adb_path, serial, "shell", "pm list packages -3", timeout=12, check=False).stdout
    third_party = [
        line.split(":", 1)[1].strip()
        for line in installed_raw.splitlines()
        if line.startswith("package:")
    ]
    third_party_set = set(third_party)

    detected: dict[str, UnityAppInfo] = {}
    candidate_pids = [
        (pkg, pid)
        for pkg, pid in pid_by_pkg.items()
        if not pkg.startswith(("com.android.", "com.google.android.gms", "com.google.android.gsf", "com.bluestacks.", "android."))
    ]

    # 1. Fast rooted /proc/<pid>/maps scan
    if has_root and candidate_pids:
        script_lines = [
            f"if grep -m1 -q 'libil2cpp.so' /proc/{pid}/maps 2>/dev/null; then "
            f"line=$(grep -m1 'libil2cpp.so' /proc/{pid}/maps); echo '{pkg}|{pid}|'\"$line\"; fi"
            for pkg, pid in candidate_pids[:60]
        ]
        batch_out = adb_root_shell(adb_path, serial, "\n".join(script_lines), timeout=18, check=False)
        for line in batch_out.splitlines():
            if "|" not in line:
                continue
            pkg, pid_txt, maps_line = line.split("|", 2)
            abi = _abi_from_lib_path(maps_line) or device_default_abi
            detected[pkg] = UnityAppInfo(
                package=pkg,
                label=pkg,
                pid=int(pid_txt),
                abi=abi,
                arch_badge=format_arch_badge(abi),
                is_running=True,
                is_foreground=(pkg == foreground_pkg),
                source="runtime-maps",
            )

    # 2. Non-root foreground & running third-party package inspection
    priority_pkgs: list[str] = []
    if foreground_pkg and foreground_pkg not in detected:
        priority_pkgs.append(foreground_pkg)
    for pkg, _pid in candidate_pids:
        if pkg in third_party_set and pkg not in detected and pkg not in priority_pkgs:
            priority_pkgs.append(pkg)

    for pkg in priority_pkgs[:15]:
        found, abi = _check_package_il2cpp_nonroot(adb_path, serial, pkg)
        if found:
            pid = pid_by_pkg.get(pkg)
            final_abi = abi or device_default_abi
            detected[pkg] = UnityAppInfo(
                package=pkg,
                label=pkg,
                pid=pid,
                abi=final_abi,
                arch_badge=format_arch_badge(final_abi),
                is_running=(pid is not None or pkg == foreground_pkg),
                is_foreground=(pkg == foreground_pkg),
                source="package-probe",
            )

    # 3. Installed third-party packages containing libil2cpp.so (works with or without root)
    if include_installed:
        find_cmd = "find /data/app -maxdepth 5 -name 'libil2cpp.so' 2>/dev/null"
        so_paths = (
            adb_root_shell(adb_path, serial, find_cmd, timeout=18, check=False)
            if has_root
            else adb(adb_path, serial, "shell", find_cmd, timeout=12, check=False).stdout
        )
        for so_path in so_paths.splitlines():
            so_path = so_path.strip()
            if not so_path:
                continue
            abi = _abi_from_lib_path(so_path) or device_default_abi
            matched_pkg = next((pkg for pkg in third_party if f"/{pkg}-" in so_path or f"/{pkg}/" in so_path), None)
            if not matched_pkg:
                seg_match = re.search(r"/([A-Za-z0-9_.]+)-[A-Za-z0-9_+/=]+/lib/", so_path)
                if seg_match and seg_match.group(1) in third_party_set:
                    matched_pkg = seg_match.group(1)
            if matched_pkg and matched_pkg not in detected:
                pid = pid_by_pkg.get(matched_pkg)
                detected[matched_pkg] = UnityAppInfo(
                    package=matched_pkg,
                    label=matched_pkg,
                    pid=pid,
                    abi=abi,
                    arch_badge=format_arch_badge(abi),
                    is_running=(pid is not None or matched_pkg == foreground_pkg),
                    is_foreground=(matched_pkg == foreground_pkg),
                    source="installed-lib",
                )

        # If /data/app find was restricted on non-rooted Android 11+, probe remaining third-party packages via pm path
        if not has_root and not detected:
            for pkg in third_party[:20]:
                if pkg in detected:
                    continue
                found, abi = _check_package_il2cpp_nonroot(adb_path, serial, pkg)
                if found:
                    pid = pid_by_pkg.get(pkg)
                    final_abi = abi or device_default_abi
                    detected[pkg] = UnityAppInfo(
                        package=pkg,
                        label=pkg,
                        pid=pid,
                        abi=final_abi,
                        arch_badge=format_arch_badge(final_abi),
                        is_running=(pid is not None or pkg == foreground_pkg),
                        is_foreground=(pkg == foreground_pkg),
                        source="pm-probe",
                    )

    apps = list(detected.values())
    apps.sort(key=lambda a: (not a.is_foreground, not a.is_running, a.package))
    return apps


def detect_process_abi(adb_path: Path, serial: str, pid: int, fallback_abi: str) -> str:
    if detect_root_method(adb_path, serial) is not None:
        maps_line = adb_root_shell(
            adb_path,
            serial,
            f"grep -m1 'libil2cpp.so' /proc/{pid}/maps 2>/dev/null || true",
            timeout=8,
            check=False,
        )
        inferred = _abi_from_lib_path(maps_line)
        if inferred:
            return inferred
        exe_file = adb_root_shell(
            adb_path,
            serial,
            f"readlink /proc/{pid}/exe 2>/dev/null || true",
            timeout=8,
            check=False,
        )
        if "app_process64" in exe_file:
            return "x86_64" if "x86" in fallback_abi else "arm64-v8a"
        if "app_process32" in exe_file:
            return "x86" if "x86" in fallback_abi else "armeabi-v7a"
    return normalize_abi(fallback_abi)


def _extract_package_from_axml(data: bytes) -> str | None:
    """Parse Android binary XML (AXML) string pool to extract the manifest package name without dependencies."""
    if len(data) < 28:
        return None
    chunk_type, _hdr_size, _file_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != 0x0003:  # RES_XML_TYPE
        return None

    pos = 8
    strings: list[str] = []
    if pos + 28 <= len(data):
        sp_type, _sp_hdr, sp_size = struct.unpack_from("<HHI", data, pos)
        if sp_type == 0x0001 and sp_size >= 28:  # RES_STRING_POOL_TYPE
            str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, pos + 8)
            is_utf8 = bool(flags & (1 << 8))
            offsets_base = pos + 28
            pool_base = pos + strings_start
            for i in range(str_count):
                if offsets_base + (i + 1) * 4 > len(data):
                    break
                rel = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
                s_off = pool_base + rel
                if s_off + 2 > len(data):
                    strings.append("")
                    continue
                if is_utf8:
                    # UTF-8 length encoded as 1 or 2 bytes (chars count then bytes count)
                    c_len = data[s_off]
                    s_off += 2 if (c_len & 0x80) else 1
                    b_len = data[s_off]
                    if b_len & 0x80:
                        b_len = ((b_len & 0x7F) << 8) | data[s_off + 1]
                        s_off += 2
                    else:
                        s_off += 1
                    strings.append(data[s_off : s_off + b_len].decode("utf-8", errors="replace"))
                else:
                    c_len = struct.unpack_from("<H", data, s_off)[0]
                    if c_len & 0x8000:
                        c_len = ((c_len & 0x7FFF) << 16) | struct.unpack_from("<H", data, s_off + 2)[0]
                        s_off += 4
                    else:
                        s_off += 2
                    strings.append(data[s_off : s_off + c_len * 2].decode("utf-16-le", errors="replace"))
            pos += sp_size

    # Walk XML start-element chunks looking for <manifest package="...">
    while pos + 8 <= len(data):
        c_type, c_hdr, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > len(data):
            break
        if c_type == 0x0102 and c_size >= 36:  # RES_XML_START_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", data, pos + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
            elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if elem_name == "manifest":
                attr_pos = pos + 16 + attr_start
                for i in range(attr_count):
                    cur = attr_pos + i * attr_size
                    if cur + 20 > pos + c_size:
                        break
                    _ns, a_name_idx, raw_val_idx, _val_size, _res0, data_type, data_val = struct.unpack_from("<IIIHBBI", data, cur)
                    a_name = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                    if a_name == "package":
                        idx = raw_val_idx if raw_val_idx != 0xFFFFFFFF else (data_val if data_type == 3 else -1)
                        if 0 <= idx < len(strings):
                            return strings[idx]
        pos += c_size
    return None


def parse_apk_info(apk_path: Path) -> ApkInfo:
    """Inspect a local .apk / .apks / .xapk archive to extract package name, ABIs, and IL2CPP presence."""
    package: str | None = None
    abis: list[str] = []
    has_il2cpp = False
    has_metadata = False

    def inspect_zip(zf: zipfile.ZipFile) -> None:
        nonlocal package, has_il2cpp, has_metadata
        names = zf.namelist()
        if "AndroidManifest.xml" in names and not package:
            package = _extract_package_from_axml(zf.read("AndroidManifest.xml"))
        if "assets/bin/Data/Managed/Metadata/global-metadata.dat" in names:
            has_metadata = True
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
            if f"lib/{abi}/libil2cpp.so" in names:
                has_il2cpp = True
                if abi not in abis:
                    abis.append(abi)

    with zipfile.ZipFile(apk_path) as outer:
        outer_names = outer.namelist()
        if "manifest.json" in outer_names and any(n.endswith(".apk") for n in outer_names):
            try:
                import json

                meta = json.loads(outer.read("manifest.json").decode("utf-8", errors="replace"))
                if isinstance(meta, dict) and meta.get("package_name"):
                    package = str(meta["package_name"])
            except Exception:
                pass
        nested_apks = [n for n in outer_names if n.lower().endswith(".apk")]
        if nested_apks and not any(n.startswith("lib/") for n in outer_names):
            for member in nested_apks:
                import io

                with zipfile.ZipFile(io.BytesIO(outer.read(member))) as inner:
                    inspect_zip(inner)
        else:
            inspect_zip(outer)

    return ApkInfo(
        package=package,
        available_abis=tuple(abis),
        has_il2cpp=has_il2cpp,
        has_metadata=has_metadata,
    )


def pull_installed_apk_artifacts(
    adb_path: Path,
    serial: str,
    package: str,
    destination_dir: Path,
    requested_abi: str | None = None,
) -> dict[str, object]:
    """Pull installed APK(s) or split APKs from device via `pm path` and extract metadata/libil2cpp.so."""
    raw_paths = adb(adb_path, serial, "shell", "pm", "path", package, timeout=15, check=False).stdout
    apk_remote_paths = [
        line.split(":", 1)[1].strip()
        for line in raw_paths.splitlines()
        if line.startswith("package:")
    ]
    if not apk_remote_paths:
        return {"found": False, "reason": f"No APK paths returned by pm path for {package}"}

    tmp_apks = destination_dir / "_device_apks"
    tmp_apks.mkdir(parents=True, exist_ok=True)
    static_dir = destination_dir / "static"
    static_dir.mkdir(parents=True, exist_ok=True)

    pulled_apks: list[Path] = []
    found_metadata: Path | None = None
    found_lib: Path | None = None
    found_abi: str = ""
    available_abis: list[str] = []

    try:
        for idx, remote_apk in enumerate(apk_remote_paths):
            local_apk = tmp_apks / f"pkg_{idx}_{Path(remote_apk).name}"
            adb(adb_path, serial, "pull", remote_apk, str(local_apk), timeout=180)
            pulled_apks.append(local_apk)

            with zipfile.ZipFile(local_apk) as zf:
                names = set(zf.namelist())
                meta_member = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
                if meta_member in names and found_metadata is None:
                    found_metadata = static_dir / "global-metadata.dat"
                    with zf.open(meta_member) as src, found_metadata.open("wb") as dst:
                        shutil.copyfileobj(src, dst)

                for abi in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
                    lib_member = f"lib/{abi}/libil2cpp.so"
                    if lib_member in names:
                        if abi not in available_abis:
                            available_abis.append(abi)
                        should_pick = (
                            (requested_abi and abi == normalize_abi(requested_abi))
                            or (not requested_abi and found_lib is None)
                        )
                        if should_pick:
                            found_lib = static_dir / "libil2cpp.so"
                            found_abi = abi
                            with zf.open(lib_member) as src, found_lib.open("wb") as dst:
                                shutil.copyfileobj(src, dst)
    finally:
        shutil.rmtree(tmp_apks, ignore_errors=True)

    return {
        "found": True,
        "apkCount": len(pulled_apks),
        "availableAbis": available_abis,
        "selectedAbi": found_abi,
        "metadataPath": str(found_metadata) if found_metadata else None,
        "libPath": str(found_lib) if found_lib else None,
    }
