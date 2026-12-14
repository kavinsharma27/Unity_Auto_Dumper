import "frida-il2cpp-bridge";

interface RuntimeMethodExport {
    name: string;
    rva: string;
    va: string;
    returnType: string;
    parameters: { name: string; type: string }[];
    isStatic: boolean;
}

interface RuntimeFieldExport {
    name: string;
    type: string;
    offset: string;
    isStatic: boolean;
}

interface RuntimeClassExport {
    assembly: string;
    namespace: string;
    name: string;
    fullName: string;
    isEnum: boolean;
    isValueType: boolean;
    isInterface: boolean;
    fields: RuntimeFieldExport[];
    methods: RuntimeMethodExport[];
}

const IL2CPP_METADATA_MAGIC = 0xfab11baf;
const SUPPORTED_METADATA_VERSIONS = new Set([24, 27, 29, 31, 39]);
const MAX_MODULE_SPAN = 512 * 1024 * 1024;
const MAX_CLUSTER_GAP = 16 * 1024 * 1024;
const MIN_METADATA_BYTES = 131072;
const MAX_METADATA_BYTES = 200 * 1024 * 1024;

interface Il2CppSpan {
    name: string;
    path: string;
    base: NativePointer;
    end: NativePointer;
    size: number;
    elfMachine: number;
    isHoudini: boolean;
}

interface MergedRange {
    base: NativePointer;
    end: NativePointer;
    size: number;
}

function ptrDiff(hi: NativePointer, lo: NativePointer): number {
    if (hi.compare(lo) < 0) {
        return -1;
    }
    return Number(hi.sub(lo).toString());
}

function hasElfMagic(ptr: NativePointer): boolean {
    try {
        return ptr.readU32() === 0x464c457f;
    } catch (_) {
        return false;
    }
}

function readElfMachine(ptr: NativePointer): number {
    try {
        if (!hasElfMagic(ptr)) {
            return 0;
        }
        return ptr.add(18).readU16();
    } catch (_) {
        return 0;
    }
}

function findIl2CppSpan(): Il2CppSpan {
    const direct =
        Process.findModuleByName("libil2cpp.so") ??
        Process.enumerateModules().find(m => m.name.toLowerCase().includes("libil2cpp"));

    if (direct && direct.size > 0 && direct.size <= MAX_MODULE_SPAN) {
        let minBase = direct.base;
        let maxEnd = direct.base.add(direct.size);
        const modPath = direct.path;
        const nearby = Process.enumerateRanges("---").filter(r => {
            if (r.file && r.file.path === modPath) {
                const dist = r.base.compare(minBase) >= 0 ? ptrDiff(r.base, minBase) : ptrDiff(minBase, r.base);
                return dist >= 0 && dist <= MAX_MODULE_SPAN;
            }
            return r.base.compare(minBase) >= 0 && r.base.compare(maxEnd) <= 0;
        });
        for (const r of nearby) {
            if (r.base.compare(minBase) < 0) {
                minBase = r.base;
            }
            const rEnd = r.base.add(r.size);
            if (rEnd.compare(maxEnd) > 0 && ptrDiff(rEnd, minBase) <= MAX_MODULE_SPAN) {
                maxEnd = rEnd;
            }
        }
        const elfMachine = readElfMachine(minBase);
        const isHoudini = (Process.arch === "x64" || Process.arch === "ia32") && (elfMachine === 183 || elfMachine === 40);
        return {
            name: direct.name,
            path: direct.path,
            base: minBase,
            end: maxEnd,
            size: ptrDiff(maxEnd, minBase),
            elfMachine,
            isHoudini
        };
    }

    const libRanges = Process.enumerateRanges("---")
        .filter(r => r.file && r.file.path.toLowerCase().includes("libil2cpp"))
        .sort((a, b) => a.base.compare(b.base));

    if (libRanges.length === 0) {
        throw new Error("libil2cpp.so is not mapped in target process.");
    }

    const clusters: { base: NativePointer; end: NativePointer; path: string; hasExec: boolean }[] = [];
    for (const r of libRanges) {
        const rEnd = r.base.add(r.size);
        const rExec = r.protection.includes("x");
        const prev = clusters.length > 0 ? clusters[clusters.length - 1] : null;
        const gap = prev ? ptrDiff(r.base, prev.end) : -1;
        const nextSpan = prev ? ptrDiff(rEnd, prev.base) : -1;
        if (prev && gap >= 0 && gap <= MAX_CLUSTER_GAP && nextSpan > 0 && nextSpan <= MAX_MODULE_SPAN) {
            if (rEnd.compare(prev.end) > 0) {
                prev.end = rEnd;
            }
            prev.hasExec = prev.hasExec || rExec;
        } else {
            clusters.push({
                base: r.base,
                end: rEnd,
                path: r.file ? r.file.path : "libil2cpp.so",
                hasExec: rExec
            });
        }
    }

    const chosen =
        clusters.find(c => hasElfMagic(c.base) && c.hasExec) ??
        clusters.find(c => hasElfMagic(c.base)) ??
        clusters.find(c => c.hasExec) ??
        clusters[0];

    const spanSize = ptrDiff(chosen.end, chosen.base);
    if (spanSize <= 0 || spanSize > MAX_MODULE_SPAN) {
        throw new Error(`Invalid libil2cpp.so cluster span: ${spanSize}`);
    }

    const elfMachine = readElfMachine(chosen.base);
    const isHoudini = (Process.arch === "x64" || Process.arch === "ia32") && (elfMachine === 183 || elfMachine === 40);

    return {
        name: "libil2cpp.so",
        path: chosen.path,
        base: chosen.base,
        end: chosen.end,
        size: spanSize,
        elfMachine,
        isHoudini
    };
}

function getMergedReadableRanges(minSize = 4096): MergedRange[] {
    const raw = Process.enumerateRanges("r--").sort((a, b) => a.base.compare(b.base));
    const merged: MergedRange[] = [];
    for (const r of raw) {
        if (r.size <= 0 || r.size > 512 * 1024 * 1024) {
            continue;
        }
        const rEnd = r.base.add(r.size);
        const prev = merged.length > 0 ? merged[merged.length - 1] : null;
        if (prev && r.base.equals(prev.end) && ptrDiff(rEnd, prev.base) <= 512 * 1024 * 1024) {
            prev.end = rEnd;
            prev.size = ptrDiff(prev.end, prev.base);
        } else {
            merged.push({ base: r.base, end: rEnd, size: r.size });
        }
    }
    return merged.filter(m => m.size >= minSize);
}

function writeBytesChunked(
    filePath: string,
    base: NativePointer,
    totalSize: number,
    patchPrefix?: Uint8Array
): { bytesWritten: number; zeroedPages: number } {
    const file = new File(filePath, "wb");
    const pageSize = Process.pageSize || 4096;
    const chunkSize = Math.max(pageSize * 16, 65536);
    const zeroPage = new Uint8Array(pageSize);
    let zeroedPages = 0;
    let bytesWritten = 0;

    try {
        for (let offset = 0; offset < totalSize; offset += chunkSize) {
            const toRead = Math.min(chunkSize, totalSize - offset);
            const ptr = base.add(offset);
            let writtenChunk = false;
            try {
                const buf = ptr.readByteArray(toRead);
                if (buf) {
                    if (offset === 0 && patchPrefix && patchPrefix.length <= buf.byteLength) {
                        const view = new Uint8Array(buf);
                        view.set(patchPrefix, 0);
                        file.write(view.buffer);
                    } else {
                        file.write(buf);
                    }
                    bytesWritten += toRead;
                    writtenChunk = true;
                }
            } catch (_) {
                // Fall back to page-by-page safe copy.
            }
            if (writtenChunk) {
                continue;
            }

            for (let pageOff = 0; pageOff < toRead; pageOff += pageSize) {
                const segSize = Math.min(pageSize, toRead - pageOff);
                const pagePtr = ptr.add(pageOff);
                let outBuf: ArrayBuffer | null = null;
                try {
                    outBuf = pagePtr.readByteArray(segSize);
                } catch (_) {
                    try {
                        Memory.protect(pagePtr, segSize, "r--");
                        outBuf = pagePtr.readByteArray(segSize);
                    } catch (_) {
                        outBuf = null;
                    }
                }
                if (outBuf) {
                    if (offset === 0 && pageOff === 0 && patchPrefix && patchPrefix.length <= outBuf.byteLength) {
                        const view = new Uint8Array(outBuf);
                        view.set(patchPrefix, 0);
                        file.write(view.buffer);
                    } else {
                        file.write(outBuf);
                    }
                } else {
                    file.write(zeroPage.slice(0, segSize).buffer);
                    zeroedPages += 1;
                }
                bytesWritten += segSize;
            }
        }
        file.flush();
    } finally {
        file.close();
    }

    return { bytesWritten, zeroedPages };
}

function validateMetadataAt(
    ptr: NativePointer,
    remainingBytes: number,
    allowWipedMagic: boolean
): { size: number; version: number; wipedMagic: boolean } | null {
    if (remainingBytes < 256) {
        return null;
    }
    try {
        const magic = ptr.readU32();
        const wipedMagic = magic !== IL2CPP_METADATA_MAGIC;
        if (wipedMagic && !allowWipedMagic) {
            return null;
        }
        let version = ptr.add(4).readU32();
        if (!SUPPORTED_METADATA_VERSIONS.has(version)) {
            if (!wipedMagic) {
                return null;
            }
            // If magic + version were wiped, infer version from first section offset.
            const firstOff = ptr.add(8).readU32();
            if (firstOff === 264) {
                version = 24;
            } else if (firstOff === 256) {
                version = 29;
            } else if (firstOff === 380) {
                version = 39;
            } else {
                return null;
            }
        }

        const pairCount = version === 24 ? 32 : 31;
        const entryBytes = version === 39 ? 12 : 8;
        const headerBytes = 8 + pairCount * entryBytes;
        if (remainingBytes < headerBytes) {
            return null;
        }

        const firstOff = ptr.add(8).readU32();
        if (wipedMagic && firstOff !== headerBytes) {
            return null;
        }

        let maxEnd = headerBytes;
        let validPairs = 0;
        for (let i = 0; i < pairCount; i++) {
            const offset = ptr.add(8 + i * entryBytes).readU32();
            const size = ptr.add(8 + i * entryBytes + 4).readU32();
            if (size > 0) {
                if (offset < headerBytes || offset > MAX_METADATA_BYTES || size > MAX_METADATA_BYTES) {
                    return null;
                }
                const end = offset + size;
                if (end > maxEnd) {
                    maxEnd = end;
                }
                validPairs += 1;
            }
        }
        if (validPairs < 10 || maxEnd < MIN_METADATA_BYTES || maxEnd > remainingBytes || maxEnd > MAX_METADATA_BYTES) {
            return null;
        }
        return { size: maxEnd, version, wipedMagic };
    } catch (_) {
        return null;
    }
}

function readSafeAscii(ptr: NativePointer, maxLen = 180): string | null {
    try {
        if (ptr.isNull() || ptr.compare(0x10000) < 0) {
            return null;
        }
        const str = ptr.readCString(maxLen);
        if (str === null) {
            return null;
        }
        for (let i = 0; i < str.length; i++) {
            const code = str.charCodeAt(i);
            if (code < 0x20 || code > 0x7e) {
                return null;
            }
        }
        return str;
    } catch (_) {
        return null;
    }
}

function formatPointerPattern(ptr: NativePointer, ptrSize: number): string {
    const bytes: string[] = [];
    let val = ptr.toString(16);
    if (val.startsWith("0x") || val.startsWith("0X")) {
        val = val.slice(2);
    }
    val = val.padStart(ptrSize * 2, "0");
    for (let i = ptrSize - 1; i >= 0; i--) {
        bytes.push(val.slice(i * 2, i * 2 + 2).toUpperCase());
    }
    return bytes.join(" ");
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
    return new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => {
            reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`));
        }, ms);
        promise.then(
            val => {
                clearTimeout(timer);
                resolve(val);
            },
            err => {
                clearTimeout(timer);
                reject(err);
            }
        );
    });
}

rpc.exports = {
    info(): Record<string, string | number | boolean> {
        const span = findIl2CppSpan();
        return {
            moduleName: span.name,
            modulePath: span.path,
            moduleBase: span.base.toString(),
            moduleSize: span.size,
            arch: Process.arch,
            pointerSize: Process.pointerSize,
            elfMachine: span.elfMachine,
            isHoudini: span.isHoudini
        };
    },

    dumpModule(fileName: string, directory: string): Record<string, unknown> {
        const span = findIl2CppSpan();
        const destination = `${directory}/${fileName}`;
        const stats = writeBytesChunked(destination, span.base, span.size);

        return {
            path: destination,
            moduleName: span.name,
            modulePath: span.path,
            base: span.base.toString(),
            end: span.end.toString(),
            size: span.size,
            bytesWritten: stats.bytesWritten,
            zeroedPages: stats.zeroedPages,
            arch: Process.arch,
            pointerSize: Process.pointerSize,
            elfMachine: span.elfMachine,
            isHoudini: span.isHoudini
        };
    },

    dumpMetadataFromMemory(fileName: string, directory: string): Record<string, unknown> {
        const destination = `${directory}/${fileName}`;
        const ranges = getMergedReadableRanges(262144);

        // Pass 1: Standard 0xFAB11BAF magic across merged readable ranges
        for (const range of ranges) {
            try {
                const matches = Memory.scanSync(range.base, range.size, "AF 1B B1 FA");
                for (const match of matches) {
                    const remaining = ptrDiff(range.end, match.address);
                    const res = validateMetadataAt(match.address, remaining, false);
                    if (res !== null) {
                        const stats = writeBytesChunked(destination, match.address, res.size);
                        return {
                            found: true,
                            path: destination,
                            address: match.address.toString(),
                            size: res.size,
                            version: res.version,
                            wipedMagic: false,
                            bytesWritten: stats.bytesWritten
                        };
                    }
                }
            } catch (_) {
                // Skip unreadable/volatile region
            }
        }

        // Pass 2: Wiped-magic metadata header scan (header +8 == 256 / 264 / 380)
        const offsetPatterns = ["00 01 00 00", "08 01 00 00", "7C 01 00 00"];
        for (const range of ranges) {
            if (range.size < 1024 * 1024) {
                continue;
            }
            for (const pat of offsetPatterns) {
                try {
                    const matches = Memory.scanSync(range.base, range.size, pat);
                    for (const match of matches) {
                        if (ptrDiff(match.address, range.base) < 8) {
                            continue;
                        }
                        const headerBase = match.address.sub(8);
                        const remaining = ptrDiff(range.end, headerBase);
                        const res = validateMetadataAt(headerBase, remaining, true);
                        if (res !== null) {
                            const patch = new Uint8Array(8);
                            const view = new DataView(patch.buffer);
                            view.setUint32(0, IL2CPP_METADATA_MAGIC, true);
                            view.setUint32(4, res.version, true);
                            const stats = writeBytesChunked(destination, headerBase, res.size, patch);
                            return {
                                found: true,
                                path: destination,
                                address: headerBase.toString(),
                                size: res.size,
                                version: res.version,
                                wipedMagic: true,
                                bytesWritten: stats.bytesWritten
                            };
                        }
                    }
                } catch (_) {
                    // Skip volatile region
                }
            }
        }

        return { found: false };
    },

    // Version-agnostic live Il2CppImage + Il2CppClass + FieldInfo + MethodInfo memory walker.
    // Uses optional ELF .dynsym/.bss hints first, then falls back to readable heap scanning.
    dumpLiveClassesFromMemory(
        dumpFileName: string,
        jsonFileName: string,
        directory: string,
        bssHints?: { corlibRvas?: number[]; assembliesRvas?: number[]; typeTableRvas?: number[]; domainRvas?: number[] }
    ): Record<string, unknown> {
        const span = findIl2CppSpan();
        const ptrSize = Process.pointerSize;
        const ranges = getMergedReadableRanges(4096);
        const searchRanges = ranges.filter(r => r.size <= 256 * 1024 * 1024);

        function isReadablePtr(p: NativePointer): boolean {
            if (p.isNull() || p.compare(0x10000) < 0) {
                return false;
            }
            return Process.findRangeByAddress(p) !== null;
        }

        function tryParseImageAt(imgPtr: NativePointer): { ptr: NativePointer; name: string; shortName: string } | null {
            if (!isReadablePtr(imgPtr)) {
                return null;
            }
            try {
                const pName = imgPtr.readPointer();
                const nameStr = readSafeAscii(pName, 140);
                if (!nameStr || !nameStr.endsWith(".dll") || nameStr.length < 5) {
                    return null;
                }
                const shortExpected = nameStr.slice(0, -4);
                const pShort = imgPtr.add(ptrSize).readPointer();
                const shortStr = readSafeAscii(pShort, 140);
                if (shortStr === shortExpected) {
                    return { ptr: imgPtr, name: nameStr, shortName: shortExpected };
                }
                return { ptr: imgPtr, name: nameStr, shortName: shortExpected };
            } catch (_) {
                return null;
            }
        }

        const images: { ptr: NativePointer; name: string; shortName: string }[] = [];
        const seenImages = new Set<string>();
        const addImage = (img: { ptr: NativePointer; name: string; shortName: string } | null): void => {
            if (!img) {
                return;
            }
            const k = img.ptr.toString();
            if (!seenImages.has(k)) {
                seenImages.add(k);
                images.push(img);
            }
        };

        // Strategy 1: Resolve s_Assemblies and s_Corlib directly from ELF .dynsym/.bss hints
        const hints = bssHints ?? {};
        for (const rva of hints.assembliesRvas ?? []) {
            if (rva <= 0 || rva >= span.size) {
                continue;
            }
            const slot = span.base.add(rva);
            const candidates = [slot];
            try {
                const deref = slot.readPointer();
                if (isReadablePtr(deref)) {
                    candidates.push(deref);
                }
            } catch (_) {}

            for (const vecPtr of candidates) {
                try {
                    const begin = vecPtr.readPointer();
                    const end = vecPtr.add(ptrSize).readPointer();
                    if (!isReadablePtr(begin) || end.compare(begin) <= 0) {
                        continue;
                    }
                    const byteSpan = ptrDiff(end, begin);
                    const count = Math.floor(byteSpan / ptrSize);
                    if (count < 2 || count > 600) {
                        continue;
                    }
                    for (let i = 0; i < count; i++) {
                        const asmPtr = begin.add(i * ptrSize).readPointer();
                        if (!isReadablePtr(asmPtr)) {
                            continue;
                        }
                        const img0 = tryParseImageAt(asmPtr.readPointer());
                        if (img0) {
                            addImage(img0);
                            continue;
                        }
                        const img1 = tryParseImageAt(asmPtr.add(ptrSize).readPointer());
                        addImage(img1);
                    }
                } catch (_) {}
            }
        }

        for (const rva of hints.corlibRvas ?? []) {
            if (rva <= 0 || rva >= span.size) {
                continue;
            }
            try {
                const slot = span.base.add(rva);
                const p1 = slot.readPointer();
                addImage(tryParseImageAt(p1));
                if (isReadablePtr(p1)) {
                    addImage(tryParseImageAt(p1.readPointer()));
                }
            } catch (_) {}
        }

        // Strategy 2: Scan all readable ranges (including r--) for mscorlib.dll / Assembly-CSharp.dll Il2CppImage
        function findAnchorImage(dllName: string, shortName: string): { imagePtr: NativePointer; range: MergedRange } | null {
            const hexPat = Array.from(dllName + "\0")
                .map(c => c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase())
                .join(" ");
            const strAddrs: NativePointer[] = [];
            for (const r of searchRanges) {
                try {
                    for (const m of Memory.scanSync(r.base, r.size, hexPat)) {
                        strAddrs.push(m.address);
                    }
                } catch (_) {}
            }
            for (const sAddr of strAddrs) {
                const pPat = formatPointerPattern(sAddr, ptrSize);
                for (const r of searchRanges) {
                    try {
                        for (const m of Memory.scanSync(r.base, r.size, pPat)) {
                            const shortPtr = m.address.add(ptrSize).readPointer();
                            const s2 = readSafeAscii(shortPtr, 128);
                            if (s2 === shortName) {
                                return { imagePtr: m.address, range: r };
                            }
                        }
                    } catch (_) {}
                }
            }
            return null;
        }

        if (images.length === 0) {
            const anchor =
                findAnchorImage("mscorlib.dll", "mscorlib") ??
                findAnchorImage("Assembly-CSharp.dll", "Assembly-CSharp") ??
                findAnchorImage("UnityEngine.CoreModule.dll", "UnityEngine.CoreModule");
            if (anchor) {
                const scanStart = anchor.imagePtr.sub(Math.min(24576, ptrDiff(anchor.imagePtr, anchor.range.base)));
                const scanEnd = anchor.imagePtr.add(Math.min(49152, ptrDiff(anchor.range.end, anchor.imagePtr)));
                for (let cur = scanStart; cur.compare(scanEnd.sub(ptrSize * 2)) <= 0; cur = cur.add(ptrSize)) {
                    const parsed = tryParseImageAt(cur);
                    if (parsed && readSafeAscii(cur.add(ptrSize).readPointer(), 140) === parsed.shortName) {
                        addImage(parsed);
                    }
                }
            }
        }

        if (images.length === 0) {
            return { found: false, reason: "Could not locate Il2CppImage structures in memory." };
        }

        // Auto-detect FieldInfo / MethodInfo struct offsets inside Il2CppClass
        const nameOff = ptrSize * 2;
        const nsOff = ptrSize * 3;
        const fieldParentOff = ptrSize * 2;
        const fieldOffsetPos = ptrSize * 3;
        const fieldStride = ptrSize * 4;
        const klassCandidateOffs = ptrSize === 8 ? [0x18, 0x20] : [0x0c, 0x10];

        let detectedFieldsOff = -1;
        let detectedMethodsOff = -1;
        let detectedMethodKlassOff = -1;
        let detectedMethodNameOff = -1;

        function tryCalibrateClass(klassPtr: NativePointer): boolean {
            if (detectedFieldsOff !== -1 && detectedMethodsOff !== -1) {
                return true;
            }
            const maxScan = ptrSize === 8 ? 0x130 : 0x98;
            const startScan = ptrSize * 8;
            for (let off = startScan; off <= maxScan; off += ptrSize) {
                try {
                    const ptr = klassPtr.add(off).readPointer();
                    if (!isReadablePtr(ptr)) {
                        continue;
                    }
                    if (detectedFieldsOff === -1) {
                        const fName = readSafeAscii(ptr.readPointer(), 120);
                        const fParent = ptr.add(fieldParentOff).readPointer();
                        if (fName && fName.length > 0 && fParent.equals(klassPtr)) {
                            detectedFieldsOff = off;
                        }
                    }
                    if (detectedMethodsOff === -1) {
                        const m0 = ptr.readPointer();
                        if (isReadablePtr(m0)) {
                            for (const mkOff of klassCandidateOffs) {
                                try {
                                    if (m0.add(mkOff).readPointer().equals(klassPtr)) {
                                        const mnOff = mkOff - ptrSize;
                                        const mName = readSafeAscii(m0.add(mnOff).readPointer(), 120);
                                        if (mName && mName.length > 0) {
                                            detectedMethodsOff = off;
                                            detectedMethodKlassOff = mkOff;
                                            detectedMethodNameOff = mnOff;
                                            break;
                                        }
                                    }
                                } catch (_) {}
                            }
                        }
                    }
                } catch (_) {}
            }
            return detectedFieldsOff !== -1 && detectedMethodsOff !== -1;
        }

        const classesOut: RuntimeClassExport[] = [];
        const assembliesOut: string[] = [];
        const dumpPath = `${directory}/${dumpFileName}`;
        const jsonPath = `${directory}/${jsonFileName}`;
        const dumpFile = new File(dumpPath, "w");
        const seenClasses = new Set<string>();
        const imageMap = new Map<string, string>();
        for (const img of images) {
            assembliesOut.push(img.shortName);
            imageMap.set(img.ptr.toString(), img.shortName);
        }

        let methodTotal = 0;
        const processClassPtr = (klassPtr: NativePointer, asmShortName: string, asmFullName: string): void => {
            const kKey = klassPtr.toString();
            if (seenClasses.has(kKey)) {
                return;
            }
            let clsName: string | null = null;
            let clsNs: string | null = null;
            try {
                clsName = readSafeAscii(klassPtr.add(nameOff).readPointer(), 160);
                clsNs = readSafeAscii(klassPtr.add(nsOff).readPointer(), 160);
            } catch (_) {
                return;
            }
            if (!clsName || clsName.length === 0 || clsNs === null) {
                return;
            }
            seenClasses.add(kKey);

            if (detectedFieldsOff === -1 || detectedMethodsOff === -1) {
                tryCalibrateClass(klassPtr);
            }

            const fieldsOut: RuntimeFieldExport[] = [];
            if (detectedFieldsOff !== -1) {
                try {
                    const fPtr = klassPtr.add(detectedFieldsOff).readPointer();
                    if (isReadablePtr(fPtr)) {
                        for (let fi = 0; fi < 512; fi++) {
                            const entry = fPtr.add(fi * fieldStride);
                            const parent = entry.add(fieldParentOff).readPointer();
                            if (!parent.equals(klassPtr)) {
                                break;
                            }
                            const fname = readSafeAscii(entry.readPointer(), 140);
                            if (!fname) {
                                break;
                            }
                            const foff = entry.add(fieldOffsetPos).readS32();
                            fieldsOut.push({
                                name: fname,
                                type: "System.Object",
                                offset: `0x${Math.max(0, foff).toString(16)}`,
                                isStatic: foff < 0
                            });
                        }
                    }
                } catch (_) {}
            }

            const methodsOut: RuntimeMethodExport[] = [];
            if (detectedMethodsOff !== -1) {
                try {
                    const mListPtr = klassPtr.add(detectedMethodsOff).readPointer();
                    if (isReadablePtr(mListPtr)) {
                        for (let mi = 0; mi < 1024; mi++) {
                            const mPtr = mListPtr.add(mi * ptrSize).readPointer();
                            if (!isReadablePtr(mPtr)) {
                                break;
                            }
                            const mKlass = mPtr.add(detectedMethodKlassOff).readPointer();
                            if (!mKlass.equals(klassPtr)) {
                                break;
                            }
                            const mName = readSafeAscii(mPtr.add(detectedMethodNameOff).readPointer(), 160);
                            if (!mName) {
                                break;
                            }
                            let vaHex = "0x0";
                            let rvaHex = "0x0";
                            try {
                                const codePtr = mPtr.readPointer();
                                if (!codePtr.isNull() && codePtr.compare(span.base) >= 0 && codePtr.compare(span.end) < 0) {
                                    vaHex = codePtr.toString();
                                    rvaHex = codePtr.sub(span.base).toString();
                                }
                            } catch (_) {}
                            methodTotal += 1;
                            methodsOut.push({
                                name: mName,
                                rva: rvaHex,
                                va: vaHex,
                                returnType: "System.Void",
                                parameters: [],
                                isStatic: false
                            });
                        }
                    }
                } catch (_) {}
            }

            const fullName = clsNs ? `${clsNs}.${clsName}` : clsName;
            dumpFile.write(`// Image: ${asmFullName}\n`);
            if (clsNs) {
                dumpFile.write(`// Namespace: ${clsNs}\n`);
            }
            dumpFile.write(`class ${fullName}\n{\n`);
            for (const fld of fieldsOut) {
                dumpFile.write(`    ${fld.type} ${fld.name}; // ${fld.offset}\n`);
            }
            for (const mtd of methodsOut) {
                dumpFile.write(`    ${mtd.returnType} ${mtd.name}(); // RVA: ${mtd.rva}\n`);
            }
            dumpFile.write(`}\n\n`);

            classesOut.push({
                assembly: asmShortName,
                namespace: clsNs,
                name: clsName,
                fullName,
                isEnum: false,
                isValueType: false,
                isInterface: false,
                fields: fieldsOut,
                methods: methodsOut
            });
        };

        try {
            // Walk s_TypeInfoDefinitionTable candidates from ELF .bss hints if present
            for (const rva of hints.typeTableRvas ?? []) {
                if (rva <= 0 || rva >= span.size) {
                    continue;
                }
                try {
                    const slot = span.base.add(rva);
                    for (const tblPtr of [slot.readPointer()]) {
                        if (!isReadablePtr(tblPtr)) {
                            continue;
                        }
                        let matched = 0;
                        for (let ti = 0; ti < 150000; ti++) {
                            const kPtr = tblPtr.add(ti * ptrSize).readPointer();
                            if (kPtr.isNull()) {
                                continue;
                            }
                            if (!isReadablePtr(kPtr)) {
                                if (ti > 16 && matched === 0) {
                                    break;
                                }
                                continue;
                            }
                            const imgP = kPtr.readPointer();
                            const asmName = imageMap.get(imgP.toString());
                            if (asmName) {
                                matched += 1;
                                processClassPtr(kPtr, asmName, `${asmName}.dll`);
                            } else if (ti > 16 && matched === 0) {
                                break;
                            }
                        }
                    }
                } catch (_) {}
            }

            // Also scan readable heap for Il2CppClass* entries referencing each Il2CppImage*
            const rwAndRoScan = searchRanges.filter(r => !r.base.equals(span.base));
            for (const img of images) {
                const imgPat = formatPointerPattern(img.ptr, ptrSize);
                for (const r of rwAndRoScan) {
                    try {
                        for (const m of Memory.scanSync(r.base, r.size, imgPat)) {
                            if (!m.address.equals(img.ptr)) {
                                processClassPtr(m.address, img.shortName, img.name);
                            }
                        }
                    } catch (_) {}
                }
            }
            dumpFile.flush();
        } finally {
            dumpFile.close();
        }

        if (classesOut.length === 0) {
            return { found: false, reason: "No live Il2CppClass instances recovered from heap." };
        }

        const jsonFile = new File(jsonPath, "w");
        try {
            jsonFile.write(
                JSON.stringify({
                    unityVersion: "live-memory-walk",
                    arch: Process.arch,
                    pointerSize: Process.pointerSize,
                    moduleBase: span.base.toString(),
                    moduleSize: span.size,
                    assemblies: assembliesOut,
                    classes: classesOut
                })
            );
            jsonFile.flush();
        } finally {
            jsonFile.close();
        }

        return {
            found: true,
            dumpPath,
            jsonPath,
            assemblyCount: assembliesOut.length,
            classCount: classesOut.length,
            methodCount: methodTotal
        };
    },

    async dump(fileName: string, directory: string): Promise<string> {
        const destination = `${directory}/${fileName}`;
        await withTimeout(
            Il2Cpp.perform(() => {
                const file = new File(destination, "w");
                try {
                    for (const assembly of Il2Cpp.domain.assemblies) {
                        for (const klass of assembly.image.classes) {
                            file.write(`${klass}\n\n`);
                        }
                    }
                    file.flush();
                } finally {
                    file.close();
                }
            }),
            45000,
            "Il2Cpp.perform(dump)"
        );
        return destination;
    },

    async dumpRuntimeBundle(dumpFileName: string, jsonFileName: string, directory: string): Promise<Record<string, unknown>> {
        const dumpPath = `${directory}/${dumpFileName}`;
        const jsonPath = `${directory}/${jsonFileName}`;
        let classCount = 0;
        let methodCount = 0;
        let assemblyCount = 0;
        let unityVersion = "";
        let identifier = "";
        let appVersion = "";
        let moduleBaseStr = "0x0";
        let moduleSize = 0;

        await withTimeout(
            Il2Cpp.perform(() => {
                const span = findIl2CppSpan();
                const baseAddr = span.base;
                moduleBaseStr = baseAddr.toString();
                moduleSize = span.size;
                unityVersion = Il2Cpp.unityVersion;
                identifier = Il2Cpp.application.identifier ?? "";
                appVersion = Il2Cpp.application.version ?? "";

                const dumpFile = new File(dumpPath, "w");
                const classesOut: RuntimeClassExport[] = [];
                const assembliesOut: string[] = [];

                try {
                    for (const assembly of Il2Cpp.domain.assemblies) {
                        assemblyCount += 1;
                        const asmName = assembly.name;
                        assembliesOut.push(asmName);

                        for (const klass of assembly.image.classes) {
                            classCount += 1;
                            dumpFile.write(`${klass}\n\n`);

                            const fieldsOut: RuntimeFieldExport[] = [];
                            for (const field of klass.fields) {
                                fieldsOut.push({
                                    name: field.name,
                                    type: field.type.name,
                                    offset: `0x${field.offset.toString(16)}`,
                                    isStatic: field.isStatic
                                });
                            }

                            const methodsOut: RuntimeMethodExport[] = [];
                            for (const method of klass.methods) {
                                methodCount += 1;
                                let rvaHex = "0x0";
                                let vaHex = "0x0";
                                try {
                                    const va = method.virtualAddress;
                                    if (!va.isNull()) {
                                        vaHex = va.toString();
                                        if (va.compare(baseAddr) >= 0) {
                                            rvaHex = va.sub(baseAddr).toString();
                                        }
                                    }
                                } catch (_) {}

                                const paramsOut: { name: string; type: string }[] = [];
                                try {
                                    for (const param of method.parameters) {
                                        paramsOut.push({
                                            name: param.name,
                                            type: param.type.name
                                        });
                                    }
                                } catch (_) {}

                                methodsOut.push({
                                    name: method.name,
                                    rva: rvaHex,
                                    va: vaHex,
                                    returnType: method.returnType.name,
                                    parameters: paramsOut,
                                    isStatic: method.isStatic
                                });
                            }

                            classesOut.push({
                                assembly: asmName,
                                namespace: klass.namespace ?? "",
                                name: klass.name,
                                fullName: klass.fullName,
                                isEnum: klass.isEnum,
                                isValueType: klass.isValueType,
                                isInterface: klass.isInterface,
                                fields: fieldsOut,
                                methods: methodsOut
                            });
                        }
                    }
                    dumpFile.flush();
                } finally {
                    dumpFile.close();
                }

                const jsonFile = new File(jsonPath, "w");
                try {
                    jsonFile.write(
                        JSON.stringify({
                            identifier,
                            version: appVersion,
                            unityVersion,
                            arch: Process.arch,
                            pointerSize: Process.pointerSize,
                            moduleBase: moduleBaseStr,
                            moduleSize,
                            assemblies: assembliesOut,
                            classes: classesOut
                        })
                    );
                    jsonFile.flush();
                } finally {
                    jsonFile.close();
                }
            }),
            45000,
            "Il2Cpp.perform(dumpRuntimeBundle)"
        );

        return {
            dumpPath,
            jsonPath,
            identifier,
            version: appVersion,
            unityVersion,
            moduleBase: moduleBaseStr,
            moduleSize,
            assemblyCount,
            classCount,
            methodCount
        };
    }
};
