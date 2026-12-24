# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Background features: strings and chunks so common that they identify nobody.

Every Windows executable contains "This program cannot be run in DOS mode";
every Linux binary contains glibc symbol names; zero-filled regions produce the
same chunks everywhere. Counting those as evidence would make unrelated files
"match". They are removed on both sides (when registering and when checking).

The lists are protocol data, versioned. v1 combines a hand-curated list of
common Windows/PE and runtime strings with features that appear in three or
more distinct Linux system binaries (built by scripts/build_background.py).
The registry also suppresses, at match time, features shared by three or more
different owners.

Prose (0.7.5) has a list of its own: the prose features of texts that many files carry word for word, such as
every licence on the SPDX list, the notices that point to them, the headers and stock lines tools write, the
Project Gutenberg licence and placeholder text (built by scripts/build_background_prose.py). It holds some 493,000
features, so it is kept as a sorted array, 8 bytes a feature, and searched (eleventh and twelfth reviews).
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Any

import numpy as np

from .sampling import DOMAIN_CHUNK, DOMAIN_STRING, h64

VERSION = 1

# Hand-curated strings present in most Windows/MSVC builds and common runtimes.
CURATED_STRINGS = [
    "!This program cannot be run in DOS mode.", "This program cannot be run in DOS mode.",
    "Microsoft Visual C++ Runtime Library", "Runtime Error!", "bad allocation", "bad array new length",
    "string too long", "invalid string position", "vector too long", "map/set too long", "deque too long",
    "Unknown exception", "bad exception", "bad cast", "bad typeid", "bad function call",
    "ios_base::badbit set", "ios_base::failbit set", "ios_base::eofbit set", "iostream stream error",
    "invalid argument", "argument out of domain", "result out of range", "permission denied",
    "no such file or directory", "resource unavailable try again", "not enough memory",
    "KERNEL32.dll", "kernel32.dll", "USER32.dll", "user32.dll", "ADVAPI32.dll", "SHELL32.dll", "ole32.dll",
    "OLEAUT32.dll", "GDI32.dll", "WS2_32.dll", "VCRUNTIME140.dll", "VCRUNTIME140_1.dll", "MSVCP140.dll",
    "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll", "api-ms-win-crt-stdio-l1-1-0.dll",
    "api-ms-win-crt-string-l1-1-0.dll", "api-ms-win-crt-math-l1-1-0.dll", "api-ms-win-crt-locale-l1-1-0.dll",
    "api-ms-win-crt-convert-l1-1-0.dll", "api-ms-win-crt-filesystem-l1-1-0.dll", "api-ms-win-crt-time-l1-1-0.dll",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExW", "GetModuleHandleA", "GetModuleHandleW",
    "GetModuleFileNameW", "ExitProcess", "TerminateProcess", "GetCurrentProcess", "GetCurrentProcessId",
    "GetCurrentThreadId", "GetSystemTimeAsFileTime", "QueryPerformanceCounter", "InitializeSListHead",
    "IsDebuggerPresent", "UnhandledExceptionFilter", "SetUnhandledExceptionFilter", "IsProcessorFeaturePresent",
    "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind", "GetLastError", "SetLastError",
    "CloseHandle", "CreateFileW", "CreateFileA", "WriteFile", "ReadFile", "VirtualAlloc", "VirtualFree",
    "VirtualProtect", "HeapAlloc", "HeapFree", "HeapReAlloc", "GetProcessHeap", "EnterCriticalSection",
    "LeaveCriticalSection", "InitializeCriticalSectionAndSpinCount", "DeleteCriticalSection", "TlsAlloc",
    "TlsGetValue", "TlsSetValue", "TlsFree", "FlsAlloc", "FlsGetValue", "FlsSetValue", "FlsFree",
    "MultiByteToWideChar", "WideCharToMultiByte", "GetStartupInfoW", "GetCommandLineA", "GetCommandLineW",
    "GetEnvironmentStringsW", "FreeEnvironmentStringsW", "GetStdHandle", "GetFileType", "SetFilePointerEx",
    "FlushFileBuffers", "GetConsoleMode", "GetConsoleOutputCP", "WriteConsoleW", "RaiseException",
    "RtlUnwindEx", "RtlPcToFileHeader", "InterlockedFlushSList", "EncodePointer", "DecodePointer",
    "OutputDebugStringA", "OutputDebugStringW", "WaitForSingleObject", "WaitForSingleObjectEx", "CreateEventW",
    "SetEvent", "ResetEvent", "CreateThread", "Sleep", "SwitchToThread", "GetSystemInfo", "GetVersionExW",
    "memset", "memcpy", "memmove", "memcmp", "strlen", "strcmp", "malloc", "calloc", "realloc", "free",
    "__CxxFrameHandler3", "__CxxFrameHandler4", "__std_terminate", "__C_specific_handler",
    "_initialize_onexit_table", "_register_onexit_function", "_crt_atexit", "_configure_narrow_argv",
    "_initialize_narrow_environment", "_get_initial_narrow_environment", "_set_app_type", "_seh_filter_exe",
    "_set_fmode", "__p___argc", "__p___argv", "_cexit", "_c_exit", "_exit", "_initterm", "_initterm_e",
    "_set_new_mode", "__p__commode", "_configthreadlocale", "__setusermatherr", "_invalid_parameter_noinfo",
    "_invalid_parameter_noinfo_noreturn", "terminate", "_callnewh", "operator new", "operator delete",
    "GCC: (GNU)", "GLIBC_2.2.5", "GLIBC_2.14", "GLIBC_2.17", "GLIBC_2.34", "GLIBCXX_3.4", "CXXABI_1.3",
    "__libc_start_main", "__cxa_finalize", "__cxa_atexit", "_ITM_deregisterTMCloneTable",
    "_ITM_registerTMCloneTable", "__gmon_start__", "libc.so.6", "libm.so.6", "libstdc++.so.6",
    "libgcc_s.so.1", "ld-linux-x86-64.so.2", "libpthread.so.0", "libdl.so.2", ".note.gnu.build-id",
    ".note.ABI-tag", ".gnu.hash", ".dynsym", ".dynstr", ".gnu.version", ".gnu.version_r", ".rela.dyn",
    ".rela.plt", ".init_array", ".fini_array", ".eh_frame_hdr", ".eh_frame", ".comment", ".symtab",
    ".strtab", ".shstrtab", ".interp", ".dynamic", "crtstuff.c", "deregister_tm_clones",
    "register_tm_clones", "__do_global_dtors_aux", "completed.0", "frame_dummy", "__FRAME_END__",
    "_GLOBAL_OFFSET_TABLE_", "__dso_handle", "_DYNAMIC", "__GNU_EH_FRAME_HDR", "__TMC_END__",
    "__bss_start", "__data_start", "_edata", "_end", "_fini", "_init", "_start", "main",
    "Mono.Runtime", "mscorlib", "System.Runtime", "System.Private.CoreLib", "UnityEngine.CoreModule",
]


def _load(name: str) -> frozenset[int]:
    try:
        data = resources.files(__package__).joinpath(name).read_bytes()
    except (FileNotFoundError, OSError, ModuleNotFoundError):
        return frozenset()
    return frozenset(int.from_bytes(data[i:i + 8], "big") for i in range(0, len(data) - 7, 8))


@lru_cache(maxsize=1)
def strings_set() -> frozenset[int]:
    from .strings import normalize

    curated = {h64(DOMAIN_STRING, n.encode("ascii")) for s in CURATED_STRINGS if (n := normalize(s))}
    return frozenset(curated) | _load("background_strings_v1.u64")


@lru_cache(maxsize=1)
def chunks_set() -> frozenset[int]:
    special = set()
    for size in (2048, 4096, 8192, 16384, 32768, 65536):
        for byte in (b"\x00", b"\xff", b"\xcc", b"\x90"):
            special.add(h64(DOMAIN_CHUNK, byte * size))
    return frozenset(special) | _load("background_chunks_v1.u64")


@lru_cache(maxsize=1)
def prose_array() -> np.ndarray:
    """The prose list as a sorted array of unsigned 64-bit features."""
    try:
        data = resources.files(__package__).joinpath("background_prose_v1.u64").read_bytes()
    except (FileNotFoundError, OSError, ModuleNotFoundError):
        data = b""
    return np.sort(np.frombuffer(data[:len(data) & ~7], dtype=">u8").astype(np.uint64))


def _in_prose(hashes: list[int]) -> list[bool]:
    """Whether each hash is on the prose list. A value that is no unsigned 64-bit number is on no list."""
    bg = prose_array()
    if not len(bg) or not hashes:
        return [False] * len(hashes)
    try:
        want = np.array(hashes, dtype=np.uint64)
    except (OverflowError, TypeError, ValueError):
        ok = [isinstance(h, int) and 0 <= h < 1 << 64 for h in hashes]
        got = iter(_in_prose([h for h, good in zip(hashes, ok) if good]))
        return [next(got) if good else False for good in ok]
    at = np.minimum(np.searchsorted(bg, want), len(bg) - 1)
    return (bg[at] == want).tolist()


def _set_of(layer: str) -> frozenset[int] | None:
    if layer in ("strings", "symbols"):
        return strings_set()
    if layer == "chunks":
        return chunks_set()
    return None


def is_background(layer: str, h: int) -> bool:
    if layer == "prose":
        return _in_prose([h])[0]
    bg = _set_of(layer)
    return bg is not None and h in bg


@lru_cache(maxsize=None)
def _array_of(layer: str) -> np.ndarray:
    """A layer's background list as a sorted array of unsigned 64-bit features."""
    if layer == "prose":
        return prose_array()
    bg = _set_of("strings" if layer == "symbols" else layer) or frozenset()
    return np.sort(np.fromiter(bg, dtype=np.uint64, count=len(bg)))


def read_all() -> None:
    """Read every list now. A server does so as it begins, so that what its process has then counts them: else the
    first large check took some 12 MiB more for good (0.7.8, nineteenth review)."""
    for layer in ("strings", "symbols", "chunks", "prose"):
        _array_of(layer)


def filter_layer(layer: str, hashes: Any) -> Any:
    """A layer's features without the background ones, in their order: a list from a list, and an array from an array of
    unsigned 64-bit numbers (0.7.8)."""
    if isinstance(hashes, np.ndarray):
        bg = _array_of(layer)
        if not len(bg) or not len(hashes):
            return hashes
        return hashes[bg[np.minimum(np.searchsorted(bg, hashes), len(bg) - 1)] != hashes]
    if layer == "prose":
        return [h for h, common in zip(hashes, _in_prose(hashes)) if not common]
    bg = _set_of(layer)
    if bg is None:
        return hashes
    return [h for h in hashes if h not in bg]
