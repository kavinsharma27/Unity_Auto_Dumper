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

function findIl2CppModule(): Module {
    const direct = Process.findModuleByName("libil2cpp.so");
    if (direct) {
        return direct;
    }
    const candidates = Process.enumerateModules().filter(m =>
        m.name.toLowerCase().includes("libil2cpp")
    );
    if (candidates.length > 0) {
        return candidates[0];
    }
    throw new Error("libil2cpp.so is not loaded in target process.");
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
        const mod = findIl2CppModule();
        return {
            moduleName: mod.name,
            modulePath: mod.path,
            moduleBase: mod.base.toString(),
            moduleSize: mod.size,
            arch: Process.arch,
            pointerSize: Process.pointerSize
        };
    },

    dumpModule(fileName: string, directory: string): Record<string, unknown> {
        const mod = findIl2CppModule();
        const modPath = mod.path;
        let minBase = mod.base;
        let maxEnd = mod.base.add(mod.size);

        const ranges = Process.enumerateRanges("---").filter(r => {
            if (r.file && r.file.path === modPath) {
                return true;
            }
            return r.base.compare(minBase) >= 0 && r.base.compare(maxEnd) < 0;
        });

        for (const r of ranges) {
            if (r.base.compare(minBase) < 0) {
                minBase = r.base;
            }
            const rEnd = r.base.add(r.size);
            if (rEnd.compare(maxEnd) > 0) {
                maxEnd = rEnd;
            }
        }

        const totalSize = maxEnd.sub(minBase).toInt32();
        const destination = `${directory}/${fileName}`;
        const stats = writeBytesChunked(destination, minBase, totalSize);

        return {
            path: destination,
            moduleName: mod.name,
            modulePath: modPath,
            base: minBase.toString(),
            end: maxEnd.toString(),
            size: totalSize,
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
                const mod = findIl2CppModule();
                const baseAddr = mod.base;
                moduleBaseStr = baseAddr.toString();
                moduleSize = mod.size;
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
