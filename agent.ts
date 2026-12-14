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

interface Il2CppSpan {
    name: string;
    path: string;
    base: NativePointer;
    end: NativePointer;
    size: number;
}

function hasElfMagic(ptr: NativePointer): boolean {
    try {
        return ptr.readU32() === 0x464c457f; // "\x7fELF" little-endian
    } catch (_) {
        return false;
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
                const distFromStart = r.base.compare(minBase) >= 0
                    ? r.base.sub(minBase).toInt32()
                    : minBase.sub(r.base).toInt32();
                return distFromStart <= MAX_MODULE_SPAN;
            }
            return r.base.compare(minBase) >= 0 && r.base.compare(maxEnd) <= 0;
        });
        for (const r of nearby) {
            if (r.base.compare(minBase) < 0) {
                minBase = r.base;
            }
            const rEnd = r.base.add(r.size);
            if (rEnd.compare(maxEnd) > 0 && rEnd.sub(minBase).toInt32() <= MAX_MODULE_SPAN) {
                maxEnd = rEnd;
            }
        }
        return {
            name: direct.name,
            path: direct.path,
            base: minBase,
            end: maxEnd,
            size: maxEnd.sub(minBase).toInt32()
        };
    }

    // Fallback for Houdini / custom loaders where libil2cpp.so is mapped in /proc/self/maps
    // via Process.enumerateRanges("---") without appearing in linker64's module list.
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
        if (
            prev &&
            r.base.compare(prev.end) >= 0 &&
            r.base.sub(prev.end).toInt32() <= MAX_CLUSTER_GAP &&
            rEnd.sub(prev.base).toInt32() <= MAX_MODULE_SPAN
        ) {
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

    const spanSize = chosen.end.sub(chosen.base).toInt32();
    if (spanSize <= 0 || spanSize > MAX_MODULE_SPAN) {
        throw new Error(`Invalid libil2cpp.so cluster span: ${spanSize}`);
    }

    return {
        name: "libil2cpp.so",
        path: chosen.path,
        base: chosen.base,
        end: chosen.end,
        size: spanSize
    };
}

function writeBytesChunked(filePath: string, base: NativePointer, totalSize: number): { bytesWritten: number; zeroedPages: number } {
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
            try {
                const buf = ptr.readByteArray(toRead);
                if (buf) {
                    file.write(buf);
                    bytesWritten += toRead;
                    continue;
                }
            } catch (_) {
                // Fall back to page-by-page safe copy so unreadable guard pages do not abort the dump.
            }

            for (let pageOff = 0; pageOff < toRead; pageOff += pageSize) {
                const segSize = Math.min(pageSize, toRead - pageOff);
                const pagePtr = ptr.add(pageOff);
                try {
                    const pageBuf = pagePtr.readByteArray(segSize);
                    if (pageBuf) {
                        file.write(pageBuf);
                    } else {
                        file.write(zeroPage.slice(0, segSize).buffer);
                        zeroedPages += 1;
                    }
                } catch (_) {
                    try {
                        Memory.protect(pagePtr, segSize, "r--");
                        const retryBuf = pagePtr.readByteArray(segSize);
                        if (retryBuf) {
                            file.write(retryBuf);
                        } else {
                            file.write(zeroPage.slice(0, segSize).buffer);
                            zeroedPages += 1;
                        }
                    } catch (_) {
                        file.write(zeroPage.slice(0, segSize).buffer);
                        zeroedPages += 1;
                    }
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

function validateMetadataCandidate(ptr: NativePointer, remainingBytes: number): number | null {
    if (remainingBytes < 256) {
        return null;
    }
    try {
        const magic = ptr.readU32();
        if (magic !== IL2CPP_METADATA_MAGIC) {
            return null;
        }
        const version = ptr.add(4).readU32();
        if (!SUPPORTED_METADATA_VERSIONS.has(version)) {
            return null;
        }
        const pairCount = version === 24 ? 32 : 31;
        const entryBytes = version === 39 ? 12 : 8;
        const headerBytes = 8 + pairCount * entryBytes;
        if (remainingBytes < headerBytes) {
            return null;
        }

        let maxEnd = headerBytes;
        let validPairs = 0;
        for (let i = 0; i < pairCount; i++) {
            const offset = ptr.add(8 + i * entryBytes).readU32();
            const size = ptr.add(8 + i * entryBytes + 4).readU32();
            if (size > 0) {
                if (offset < headerBytes || offset > 0x10000000 || size > 0x10000000) {
                    return null;
                }
                const end = offset + size;
                if (end > maxEnd) {
                    maxEnd = end;
                }
                validPairs += 1;
            }
        }
        if (validPairs < 4 || maxEnd > remainingBytes) {
            return null;
        }
        return maxEnd;
    } catch (_) {
        return null;
    }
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
    // Pure module/process query — never calls Il2Cpp.perform() so it cannot hang on Houdini or custom builds.
    info(): Record<string, string | number> {
        const span = findIl2CppSpan();
        return {
            moduleName: span.name,
            modulePath: span.path,
            moduleBase: span.base.toString(),
            moduleSize: span.size,
            arch: Process.arch,
            pointerSize: Process.pointerSize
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
            pointerSize: Process.pointerSize
        };
    },

    dumpMetadataFromMemory(fileName: string, directory: string): Record<string, unknown> {
        const destination = `${directory}/${fileName}`;
        const ranges = Process.enumerateRanges("r--");
        const pattern = "AF 1B B1 FA";

        for (const range of ranges) {
            if (range.size < 4096 || range.size > 512 * 1024 * 1024) {
                continue;
            }
            try {
                const matches = Memory.scanSync(range.base, range.size, pattern);
                for (const match of matches) {
                    const offsetInRange = match.address.sub(range.base).toInt32();
                    const remaining = range.size - offsetInRange;
                    const metaSize = validateMetadataCandidate(match.address, remaining);
                    if (metaSize !== null) {
                        const stats = writeBytesChunked(destination, match.address, metaSize);
                        const version = match.address.add(4).readU32();
                        return {
                            found: true,
                            path: destination,
                            address: match.address.toString(),
                            size: metaSize,
                            version,
                            bytesWritten: stats.bytesWritten
                        };
                    }
                }
            } catch (_) {
                // Skip regions whose protection changed mid-scan.
            }
        }

        return { found: false };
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
                                } catch (_) {
                                    // Abstract or generic methods may have no materialized address.
                                }

                                const paramsOut: { name: string; type: string }[] = [];
                                try {
                                    for (const param of method.parameters) {
                                        paramsOut.push({
                                            name: param.name,
                                            type: param.type.name
                                        });
                                    }
                                } catch (_) {
                                    // Ignore unreadable parameter metadata.
                                }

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
