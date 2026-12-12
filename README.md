<div align="center">

# Unity Auto Dumper

### Universal One-Click Unity IL2CPP Runtime Dumper for Rooted Android Devices & Emulators

[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows11&logoColor=white)](#requirements)
[![Android](https://img.shields.io/badge/Android-Root%20Required-3DDC84?logo=android&logoColor=white)](#requirements)
[![Unity IL2CPP](https://img.shields.io/badge/Unity-2018%20--%20Unity%206%2B-111111?logo=unity&logoColor=white)](#what-it-delivers)
[![Architecture](https://img.shields.io/badge/Arch-ARMv7%20%7C%20ARM64--v8a%20%7C%20x86%20%7C%20x86__64-00E676)](#key-features)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Auto-scan connected devices, auto-detect any running Unity game, dump `libil2cpp.so` from runtime memory with ELF reconstruction, recover `global-metadata.dat`, and generate `dump.cs`, `script.json`, `il2cpp.h`, and `DummyDll/` in one click.**

</div>

---

## Overview

**Unity Auto Dumper** is a universal Windows desktop and CLI reverse-engineering tool for Unity IL2CPP Android applications on rooted devices and emulators (BlueStacks, LDPlayer, NoxPlayer, MSI App Player, MuMu, MEmu, and rooted physical USB devices).

Unlike legacy dumpers that require manual APK paths, hardcoded package names, or manual ADB port entries, Unity Auto Dumper automatically:

1. **Discovers Connected Devices & Emulators** across USB ADB and common emulator localhost ports (`5555`, `5554`, `5565`, `5575`, `7555`, `62001`, `21503`, etc.).
2. **Detects Running & Installed Unity Processes** via `/proc/<pid>/maps`, foreground window inspection, and installed package scanning — capturing exact package names, PIDs, and process CPU architecture (**`ARM64-V8A (64-BIT)`** vs **`ARMEABI-V7A (32-BIT)`**).
3. **Dumps & Reconstructs `libil2cpp.so` from Memory**, fixing ELF32/ELF64 program headers, rebasing relocated `.dynamic` pointers, and synthesizing clean section headers so dumped `.so` binaries load cleanly in **IDA Pro**, **Ghidra**, and **Il2CppDumper**.
4. **Recovers `global-metadata.dat`** from split APKs on the device, an optional local APK, or directly from runtime memory if decrypted dynamically at launch.
5. **Generates the Complete Reverse-Engineering Output Bundle** and automatically runs semantic deobfuscation (`deobfuscate_dump.py`) whenever BeeByte or symbol-mangled identifiers are detected.

---

## What It Delivers

Every dump creates a timestamped output folder (`dumps/<package>/<timestamp>/` when running from source, or `Documents/UnityAutoDumper/dumps/<package>/<timestamp>/` for the standalone `.exe`) and opens it automatically in Windows Explorer:

| Artifact | Purpose |
|---|---|
| `libil2cpp.so` | Memory-dumped and ELF-reconstructed native IL2CPP binary (IDA / Ghidra ready) |
| `global-metadata.dat` | Extracted or runtime-recovered Unity IL2CPP metadata |
| `dump.cs` | Complete C# class, struct, enum, interface, field, property, method, and offset dump |
| `script.json` | Method RVAs, signatures, and metadata strings for IDA/Ghidra loader scripts |
| `il2cpp.h` | C/C++ struct and class header definitions for IDA Pro and Ghidra type import |
| `DummyDll/` | Managed PE/CLI dummy `.dll` assemblies (`Assembly-CSharp.dll`, `UnityEngine.*.dll`, etc.) |
| `dump.annotated.cs` | *(When obfuscation detected)* Original symbols annotated with semantic aliases and confidence scores |
| `dump.deobfuscated.cs` | *(When obfuscation detected)* Readable dump with inferred field and nested-type names applied |
| `deobfuscation-map.json` | *(When obfuscation detected)* Machine-readable mapping of obfuscated symbols to semantic aliases |
| `manifest.json` | Full run metadata, SHA-256 hashes, ELF verification report, Unity version, and paths |

---

## Key Features

- **Universal Unity Support:** Works with any Unity IL2CPP Android app or game (Unity 2018 through Unity 6+) across **32-bit (`armeabi-v7a`)** and **64-bit (`arm64-v8a`)**, as well as `x86` and `x86_64`.
- **Zero-Config Device & Process Auto-Discovery:** Automatically finds rooted USB devices and emulator instances, identifies foreground Unity games, and detects active process bitness.
- **Runtime ELF Reconstruction:** Fixes memory-dumped `libil2cpp.so` `PT_LOAD` offsets, un-relocates `.dynamic` pointers, and rebuilds `.dynsym`, `.dynstr`, `.hash`, `.rel*`, `.text`, `.rodata`, `.data`, and `.shstrtab` sections.
- **Encrypted Metadata Support:** Extracts split APKs from the device automatically or scans process memory (`0xFAB11BAF`) to recover decrypted `global-metadata.dat` at runtime.
- **Modern Dark-Mode Desktop UI:** Built with PySide6 featuring a live **5-color Accent Theme Switcher** (`Emerald Green`, `Electric Purple`, `Neon Orange`, `Cyber Cyan`, `Solar Gold`), searchable package selector, live architecture badge, and color-coded terminal console with `AUTO-SCROLL` and `COPY LOG`.

---

## Quick Start

### Option 1: Standalone Windows Release
1. Start your rooted Android emulator or connect a rooted USB Android device with USB Debugging enabled.
2. Launch the Unity game or app you want to inspect.
3. Open `UnityAutoDumper.exe`.
4. Verify the auto-detected **Target Unity Application** and **Active Device / Emulator**.
5. Click **`START DUMP`**.
6. Wait for the progress bar to complete — your output directory opens automatically in Windows Explorer.

### Option 2: Running from Source

#### Prerequisites
- Windows 10 or Windows 11 (x64)
- Python 3.11 or newer
- Node.js 20 or newer
- Rooted Android device or emulator with ADB enabled

#### Setup & Launch
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
.\run_gui.bat
```

#### Build Standalone `.exe`
```powershell
.\build_release.ps1
```
Output executable: `dist/UnityAutoDumper.exe`

#### Command-Line Usage (`dump_il2cpp.py` / `dump.bat`)
```powershell
# Auto-detect connected device and foreground Unity process
.\dump.bat

# Target a specific package and emulator serial
.\dump.bat --package com.company.unitygame --serial 127.0.0.1:5555

# Include an optional local APK / XAPK for hybrid static extraction
.\dump.bat --package com.company.unitygame --apk C:\path\to\game.apk
```

---

## Troubleshooting

- **No device found after clicking `SCAN`:** Ensure ADB is enabled in your emulator settings (BlueStacks, LDPlayer, Nox, MSI App Player) or USB Debugging is enabled on your physical device.
- **Root access denied:** Confirm `su -c id` returns `uid=0(root)` inside the device or emulator.
- **Target closes on attach:** Some builds include runtime anti-tamper protections. Inspect authorized development builds or disable anti-tamper hooks in an environment you control.

---

## License and Responsible Use

Distributed under the [MIT License](LICENSE).

Use this project strictly with applications, devices, and environments you own or are explicitly authorized to analyze.
