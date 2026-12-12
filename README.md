<div align="center">

# Unity Auto Dumper

### Universal One-Click Unity IL2CPP Runtime & Static Dumper for Android (v7a / v8a)

[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows11&logoColor=white)](#requirements)
[![Android](https://img.shields.io/badge/Android-Root%20%2B%20Static%20Fallback-3DDC84?logo=android&logoColor=white)](#how-the-dumping-pipeline-works)
[![Unity IL2CPP](https://img.shields.io/badge/Unity-2018%20--%20Unity%206%2B-111111?logo=unity&logoColor=white)](#supported-targets)
[![Architecture](https://img.shields.io/badge/Arch-ARMv7%20%7C%20ARM64--v8a%20%7C%20x86%20%7C%20x86__64-00E676)](#key-features)
[![UI](https://img.shields.io/badge/UI-PySide6%20Dark%20Mode-A855F7)](#desktop-interface-overview)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Auto-scan connected Android devices and emulators, auto-detect any running Unity IL2CPP game, dump `libil2cpp.so` from runtime memory with ELF header reconstruction, recover `global-metadata.dat`, and generate `dump.cs`, `script.json`, `il2cpp.h`, and `DummyDll/` in a single click.**

</div>

---

## Table of Contents

1. [Overview](#overview)
2. [Key Features](#key-features)
3. [How the Dumping Pipeline Works](#how-the-dumping-pipeline-works)
4. [Project Architecture & Module Breakdown](#project-architecture--module-breakdown)
5. [Generated Output Bundle](#generated-output-bundle)
6. [Desktop Interface Overview](#desktop-interface-overview)
7. [Quick Start Guide](#quick-start-guide)
8. [Emulator & Device Setup (Root vs. Non-Root)](#emulator--device-setup-root-vs-non-root)
9. [Command-Line Interface (CLI)](#command-line-interface-cli)
10. [Building from Source & Standalone EXE](#building-from-source--standalone-exe)
11. [Troubleshooting](#troubleshooting)
12. [License & Responsible Use](#license--responsible-use)

---

## Overview

**Unity Auto Dumper** is a universal Windows desktop and CLI reverse-engineering tool for Unity IL2CPP Android applications on rooted Android devices, emulators (BlueStacks, LDPlayer, NoxPlayer, MSI App Player, MuMu Player, MEmu), and local `.apk` / `.apks` / `.xapk` packages.

Traditional static dumpers often fail when games:
- encrypt or obfuscate `global-metadata.dat` on disk;
- pack or protect `libil2cpp.so` until runtime initialization;
- split native libraries across App Bundles (`base.apk` + `split_config.arm64_v8a.apk`); or
- obfuscate class and field identifiers with BeeByte / symbol-mangling tools.

Unity Auto Dumper automates the entire end-to-end workflow—from ADB discovery and Frida instrumentation to ELF32/ELF64 reconstruction, static/runtime metadata recovery, C# / IDA / Ghidra artifact generation, and semantic deobfuscation—without hardcoded game names or mandatory manual APK selection.

---

## Key Features

- **Universal Unity Support (`Unity 2018` through `Unity 6+`):** Supports IL2CPP metadata versions `24`, `27`, `29`, `31`, and `39`, across **32-bit (`armeabi-v7a`)**, **64-bit (`arm64-v8a`)**, **`x86`**, and **`x86_64`** (including `libhoudini` translation on x86_64 emulators).
- **Zero-Config Device & Emulator Discovery:** Automatically detects USB ADB devices and probes common emulator localhost ports (`5555`, `5554`, `5565`, `5575`, `5585`, `7555`, `62001`, `62025`, `21503`, `21513`, `5557`, `5559`).
- **Automatic Unity Process & Package Detection:** Identifies foreground and running Unity apps via `dumpsys`, `ps`, `/proc/<pid>/maps`, and `pm path` / `/data/app` checks, displaying package name, PID, and active CPU architecture.
- **Runtime `libil2cpp.so` Dump + ELF Reconstruction:** Dumps the live mapped `libil2cpp.so` virtual memory span via Frida and rebuilds `PT_LOAD` / `PT_DYNAMIC` offsets, un-relocates runtime-patched `DT_*` pointers, and synthesizes clean `.dynsym`, `.dynstr`, `.hash`, `.rel*`/`.rela*`, `.text`, `.rodata`, `.data`, and `.shstrtab` sections so the dumped `.so` opens cleanly in **IDA Pro**, **Ghidra**, and **Il2CppDumper**.
- **Smart `global-metadata.dat` Recovery:** Extracts `global-metadata.dat` from installed split APKs or an optional local `.apk`/`.apks`/`.xapk`. If missing or encrypted on disk (`magic != 0xFAB11BAF`), scans readable process memory to dump the decrypted metadata directly from RAM.
- **Non-Root & Offline Static Fallback:** Automatically parses `AndroidManifest.xml` (binary AXML) when a local APK is selected and falls back to static IL2CPP metadata decoding on unrooted devices when `global-metadata.dat` is unencrypted.
- **Complete Reverse-Engineering Output Bundle:** Produces `libil2cpp.so`, `global-metadata.dat`, `dump.cs`, `script.json`, `il2cpp.h`, and valid ECMA-335 PE/CLI `DummyDll/*.dll` assemblies—plus automatic BeeByte/mangled-symbol alias recovery when obfuscation is detected.
- **Modern Dark-Mode PySide6 GUI:** Includes a live 5-color **Accent Theme Switcher**, searchable package selector, live architecture badge, progress/stage bar, and timestamped color-coded terminal console.

---

## How the Dumping Pipeline Works

```text
[1. Device Discovery]
   ADB USB + Fast TCP Port Probe (5555, 5554, 5565, 7555, 62001, ...)
   └─> Multi-method root check (uid=0, adb root, su, /system/xbin/bstk/su, su 0)
        │
[2. Target Detection]
   Foreground Window + Running Processes + /proc/<pid>/maps + pm path
   └─> Resolves package name, PID, and process ABI (v7a 32-bit vs v8a 64-bit)
        │
[3. Metadata & Binary Acquisition]
   ├─ Rooted Device ──> Push & start arch-matched frida-server (uid=0)
   │                    ├─ dumpModule(): dump libil2cpp.so from RAM -> ELF32/64 rebuild
   │                    ├─ dumpMetadataFromMemory(): scan RAM for 0xFAB11BAF (if encrypted)
   │                    └─ dumpRuntimeBundle(): dump live dump.cs + method RVAs/fields
   │
   └─ Non-Root / Offline ──> Pull device APKs or read optional local APK/XAPK
                             └─ Decode unencrypted global-metadata.dat statically
        │
[4. Output Bundle & Deobfuscation]
   ├─ libil2cpp.so + global-metadata.dat + dump.cs
   ├─ script.json + il2cpp.h + DummyDll/*.dll
   ├─ deobfuscate_dump.py (runs automatically if BeeByte/mangled names detected)
   └─ manifest.json ──> Auto-opens output directory in Windows Explorer
```

---

## Project Architecture & Module Breakdown

| File | Role |
|---|---|
| [`gui.py`](gui.py) | PySide6 dark-mode desktop window (`UnityAutoDumperWindow`), background worker threads, searchable package selector, collapsible local APK drawer, live progress bar, and color-coded terminal console. |
| [`ui_theme.py`](ui_theme.py) | Design tokens, QSS stylesheet generator, terminal tag color map, and 5 live accent presets (`Emerald Green`, `Electric Purple`, `Neon Orange`, `Cyber Cyan`, `Solar Gold`). |
| [`dump_il2cpp.py`](dump_il2cpp.py) | Main pipeline orchestrator (`execute_dump`) and CLI entry point coordinating ADB, Frida, ELF reconstruction, artifact generation, deobfuscation, and manifest writing. |
| [`adb_discovery.py`](adb_discovery.py) | Automatic ADB provisioning, USB/emulator port scanning, multi-path root detection (`bstk/su`, `su 0`, `adb root`), non-root/rooted Unity app discovery, split-APK pulling, and pure-Python AXML `AndroidManifest.xml` parser. |
| [`agent.ts`](agent.ts) | TypeScript Frida agent (`frida-il2cpp-bridge`) compiled to `build/agent.js`, exporting `info`, `dump`, `dumpRuntimeBundle`, `dumpModule`, and `dumpMetadataFromMemory`. |
| [`elf_reconstructor.py`](elf_reconstructor.py) | Pure-Python ELF32/ELF64 parser, runtime memory reconstructor (`reconstruct_elf_from_memory`), `.dynamic` pointer rebaser, section synthesizer, and integrity validator (`inspect_elf`). |
| [`il2cpp_artifacts.py`](il2cpp_artifacts.py) | Generates `script.json`, C/C++ `il2cpp.h`, pure-Python ECMA-335 PE32/CLR `DummyDll/*.dll` assemblies, static `global-metadata.dat` fallback parser, and optional external `Il2CppDumper.exe` integration. |
| [`deobfuscate_dump.py`](deobfuscate_dump.py) | Detects BeeByte/mangled symbols (`detect_obfuscation`) and infers confidence-scored semantic field and nested-type aliases from getters and type signatures. |
| [`tests/test_engine.py`](tests/test_engine.py) | Automated unit tests for ELF32/ELF64 reconstruction, artifact generation, AXML parsing, static metadata parsing, deobfuscation, and ABI normalization. |
| [`setup.ps1`](setup.ps1) / [`build_release.ps1`](build_release.ps1) | PowerShell scripts to set up `.venv`, compile `build/agent.js`, and package the standalone `dist/UnityAutoDumper.exe` via PyInstaller. |

---

## Generated Output Bundle

Each run creates a timestamped directory (`dumps/<package>/<timestamp>/` when running from source, or `Documents\UnityAutoDumper\dumps\<package>\<timestamp>\` for the standalone `.exe`) and opens it automatically in Windows Explorer:

| Artifact | Purpose |
|---|---|
| `libil2cpp.so` | Memory-dumped and ELF-reconstructed native IL2CPP library (ready for IDA Pro, Ghidra, and Il2CppDumper) |
| `global-metadata.dat` | Extracted or runtime-decrypted Unity IL2CPP metadata |
| `dump.cs` | Complete C# class, struct, enum, interface, field, property, method, and offset definitions |
| `script.json` | Method RVAs, signatures, and metadata strings compatible with IDA/Ghidra loader scripts |
| `il2cpp.h` | C/C++ struct and class definitions for IDA Pro and Ghidra type import |
| `DummyDll/` | Valid PE32/CLI managed dummy `.dll` assemblies (`Assembly-CSharp.dll`, `UnityEngine.*.dll`, etc.) |
| `dump.annotated.cs` | *(Auto-generated when obfuscation detected)* Original symbols annotated with inferred aliases and confidence scores |
| `dump.deobfuscated.cs` | *(Auto-generated when obfuscation detected)* Readable C# dump with semantic aliases applied |
| `deobfuscation-map.json` | *(Auto-generated when obfuscation detected)* Machine-readable symbol-to-alias mapping with evidence |
| `manifest.json` | Run report containing device info, Unity version, ABI, ELF validation summary, SHA-256 hashes, and output paths |

---

## Desktop Interface Overview

1. **Top Header Bar:** Displays `UNITY AUTO DUMPER`, `UNIVERSAL IL2CPP` badge, architecture subtitle, and **5 interactive circular accent swatches** (`#00E676` Emerald Green, `#A855F7` Electric Purple, `#FF6D00` Neon Orange, `#06B6D4` Cyber Cyan, `#FACC15` Solar Gold) that update the entire UI live without restarting.
2. **Target Unity Application Card:** Shows a live `DETECTED` or `MANUAL` status pill, a searchable editable dropdown of detected Unity apps, an `AUTO-DETECT` refresh button, and a collapsible `LOCAL APK (OPTIONAL)` drawer that auto-reads package metadata on selection.
3. **Active Device / Emulator Card:** Displays connected USB/emulator targets alongside a live architecture badge (`ARM64-V8A (64-BIT)`, `ARMEABI-V7A (32-BIT)`, `X86_64 (64-BIT)`, etc.) and a `SCAN` button.
4. **Action Controls:** Full-width `START DUMP` button that transitions into a dual-contrast percentage/stage progress bar during execution, plus `OPEN DUMP FOLDER` and `CLEAR LOG`.
5. **Live Terminal Console:** Glowing state indicator (`STANDBY`, `SCANNING`, `DUMPING MEMORY`, `GENERATING DUMP.CS`, `COMPLETED`, `ERROR`), `AUTO-SCROLL` toggle switch, `COPY LOG` button, and color-coded English log tags (`[INFO]`, `[ADB]`, `[TARGET]`, `[ARCH]`, `[DUMP]`, `[SUCCESS]`, `[ERROR]`).

---

## Quick Start Guide

### Option 1: Standalone Windows Executable (`UnityAutoDumper.exe`)
1. Start your rooted Android emulator (or connect a rooted Android device via USB Debugging).
2. Launch the Unity game or application you want to inspect.
3. Run `UnityAutoDumper.exe`.
4. Confirm the auto-detected **Target Unity Application** and **Active Device / Emulator**.
5. Click **`START DUMP`**.
6. Wait for completion — the timestamped output folder opens automatically in Windows Explorer.

### Option 2: Running from Source
#### Requirements
- Windows 10 or Windows 11 (x64)
- Python 3.11+
- Node.js 20+
- Rooted Android device or emulator with ADB enabled (for runtime Frida dumping)

```powershell
git clone https://github.com/kavinsharma27/Unity_Auto_Dumper.git
cd Unity_Auto_Dumper
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
.\run_gui.bat
```

---

## Emulator & Device Setup (Root vs. Non-Root)

- **Rooted Devices / Emulators (Recommended):**
  - Required for attaching Frida (`frida-server` running as `uid=0`) to dump `libil2cpp.so` from RAM and recover encrypted `global-metadata.dat` at runtime.
  - **BlueStacks 5 / MSI App Player:** Enable ADB in Emulator Settings (`Preferences -> Enable Android Debug Bridge`) and enable root access (`bst.feature.rooting="1"` in `bluestacks.conf` or via BlueStacks Tweaker).
  - **LDPlayer / NoxPlayer / MEmu / MuMu:** Enable **ADB Debugging** and **Root Permission** in the emulator's system settings.
  - **Physical Android Devices:** Enable **USB Debugging** and grant root via Magisk (`su`).
- **Non-Rooted Devices / Offline Mode:**
  - Unity Auto Dumper still auto-detects foreground/installed Unity packages and extracts APKs/split APKs. If the target app's `global-metadata.dat` is unencrypted (`0xFAB11BAF`), the tool generates `dump.cs`, `script.json`, `il2cpp.h`, and `DummyDll/` statically. If `global-metadata.dat` is encrypted on disk, root access is required for runtime memory recovery.

---

## Command-Line Interface (CLI)

You can also run the dumper headlessly via `dump.bat` or `dump_il2cpp.py`:

```powershell
# Auto-scan ADB device and auto-detect foreground Unity app
.\dump.bat

# Target a specific package and emulator serial
.\dump.bat --package com.company.unitygame --serial 127.0.0.1:5555

# Specify an emulator port and custom output folder
.\dump.bat --package com.company.unitygame --port 5555 --output D:\UnityDumps

# Hybrid or offline dump with an optional local APK / XAPK
.\dump.bat --apk C:\path\to\game.apk --no-open
```

---

## Building from Source & Standalone EXE

Build a standalone single-file Windows executable (`dist/UnityAutoDumper.exe`):

```powershell
.\build_release.ps1
```

Run the automated unit test suite:

```powershell
.\.venv\Scripts\python.exe tests\test_engine.py -v
```

---

## Troubleshooting

- **Device shows `No Root`:** Root access (`uid=0`) is not enabled on the emulator/device. Enable Root in BlueStacks/emulator settings and click **`SCAN`** again.
- **No device found after clicking `SCAN`:** Verify ADB is enabled in your emulator preferences or confirm `adb devices` lists your device.
- **Process exits immediately when Frida attaches:** Some apps employ anti-instrumentation or anti-tamper checks. Inspect an authorized build or disable anti-tamper layers in a controlled test environment.
- **First-run internet requirement:** On a fresh system without cached tools, Unity Auto Dumper automatically downloads official Android Platform Tools (`adb.exe`) and the matching `frida-server` binary into `tools/`.

---

## License & Responsible Use

Distributed under the [MIT License](LICENSE).

Use this project strictly with applications, devices, and environments you own or are explicitly authorized to analyze.
