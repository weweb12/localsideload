"""Separate, fail-closed AuthKitWin runtime compatibility host.

This is a native loader test, not a sign-in or entitlement implementation.
No private Apple function is called: the exported account-validation name is
resolved only. Native Apple DLL initialization can execute code; use only on a
physically disconnected Windows PC. The adapter check is a guard, not a sandbox.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

# -I excludes the script directory. Import only our adjacent reviewed module.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_provider_probe as pe

PACKAGE = "AppleInc.AppleDevices"
VERSION = "1.1795.14600.0"
DIGEST = "f2bfdb87d7f2b4e132b9ddd53c6e23249036c1f680eff031deee2cd6916c4ddb"
EXPORT = b"?AKValidateAppleIDCredentials@@YAXPEAU__CFDictionary@@PEBU1@P6AXPEAUAKAuthResults@@PEAX@Z3@Z"
SYSTEM32 = 0x00000800
DLL_LOAD_DIR = 0x00000100
MAX_ADAPTER_BUFFER = 1024 * 1024
MAX_RESULT = 256
STATUSES = frozenset({
    "NativeLibraryLoadedExportResolved", "OfflineRequired", "UnsupportedWindows",
    "PackageMismatch", "UnverifiedFile", "UnknownBinary", "InvalidPE",
    "AccountExportNotExecutable", "LoaderPolicyFailed", "NativeLoadFailed",
    "LoadedModuleMismatch", "AccountExportMissing", "OfflineGuardChanged",
    "NativeWorkerFailed", "NativeWorkerTimedOut", "InvalidWorkerResult",
    "NativeUnloadFailed",
})


class Stop(Exception):
    def __init__(self, status, code=0):
        super().__init__(status)
        self.status = status
        self.code = code


def result(status, code=0):
    if status not in STATUSES or type(code) is not int or not 0 <= code <= 0xffffffff:
        return {"status": "InvalidWorkerResult", "win32": 0}
    return {"status": status, "win32": code}


def package_file(root: Path, version: str) -> Path:
    if version != VERSION or not pe._expected_package_root(str(root), PACKAGE, VERSION):
        raise Stop("PackageMismatch")
    return root / "AuthKitWin.dll"


def verify_image(path: Path):
    try:
        with path.open("rb") as stream:
            if not pe._opened_windows_path_matches(stream, path):
                raise Stop("UnverifiedFile")
            data = stream.read(pe.MAX_SIZE + 1)
    except OSError:
        raise Stop("UnverifiedFile") from None
    if not 64 <= len(data) <= pe.MAX_SIZE:
        raise Stop("InvalidPE")
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise Stop("UnknownBinary")
    try:
        evidence = pe.inspect_buffer("authkitwin.dll", data)
    except (ValueError, struct.error, OverflowError):
        raise Stop("InvalidPE") from None
    if evidence.architecture != "x64" or evidence.layout is None:
        raise Stop("InvalidPE")
    if evidence.layout.account_validation_export != "executable-section":
        raise Stop("AccountExportNotExecutable")
    return evidence


class AdapterPrefix(ctypes.Structure):
    # IP_ADAPTER_ADDRESSES_LH prefix, x64 Windows SDK layout. Pointer fields
    # are not dereferenced except Next, which is bounded to the returned buffer.
    _fields_ = [
        ("length", ctypes.c_uint32), ("index", ctypes.c_uint32),
        ("next", ctypes.c_void_p), ("name", ctypes.c_void_p),
        ("unicast", ctypes.c_void_p), ("anycast", ctypes.c_void_p),
        ("multicast", ctypes.c_void_p), ("dns", ctypes.c_void_p),
        ("suffix", ctypes.c_void_p), ("description", ctypes.c_void_p),
        ("friendly", ctypes.c_void_p), ("physical", ctypes.c_ubyte * 8),
        ("physical_length", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ("mtu", ctypes.c_uint32), ("if_type", ctypes.c_uint32),
        ("oper_status", ctypes.c_uint32),
    ]


def adapters_disconnected(buf, size):
    # No adapter names, network addresses or MAC addresses are extracted.
    base = ctypes.addressof(buf)
    pos = base
    seen = set()
    prefix_size = AdapterPrefix.oper_status.offset + 4
    if not 0 < size <= ctypes.sizeof(buf):
        return False
    while pos:
        if pos in seen or len(seen) >= 4096 or pos < base or pos + prefix_size > base + size or pos % 8:
            return False
        seen.add(pos)
        raw = ctypes.string_at(pos, prefix_size)
        adapter = AdapterPrefix.from_buffer_copy(raw + bytes(ctypes.sizeof(AdapterPrefix) - prefix_size))
        if adapter.length < prefix_size or pos + adapter.length > base + size:
            return False
        # IF_TYPE_SOFTWARE_LOOPBACK = 24. Only definitely disconnected
        # non-loopback interfaces are accepted; dormant/unknown fail closed.
        if adapter.if_type != 24 and adapter.oper_status not in (2, 6, 7):
            return False
        pos = adapter.next or 0
    return bool(seen)


def offline_guard():
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        return False
    try:
        dll = ctypes.WinDLL("iphlpapi.dll", winmode=SYSTEM32)
        fn = dll.GetAdaptersAddresses
        fn.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                       ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        fn.restype = ctypes.c_uint32
        size = ctypes.c_uint32(15000)
        # All interfaces, skip unicast/anycast/multicast/DNS/friendly names.
        for _ in range(2):
            if not 0 < size.value <= MAX_ADAPTER_BUFFER:
                return False
            buf = ctypes.create_string_buffer(size.value)
            code = fn(0, 0x12f, None, buf, ctypes.byref(size))
            if code == 0:
                return adapters_disconnected(buf, size.value)
            if code != 111:  # ERROR_BUFFER_OVERFLOW
                return False
        return False
    except (OSError, AttributeError, ValueError):
        return False


def native_load(path: Path):
    """Real Windows loader, with dependency search restricted to DLL dir/System32.

    No function pointer is cast or invoked. Loader initialization/detach is
    native code, not under Python's control.
    """
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32.dll", winmode=SYSTEM32, use_last_error=True)
    policy = kernel.SetDefaultDllDirectories
    policy.argtypes = [wintypes.DWORD]
    policy.restype = wintypes.BOOL
    load = kernel.LoadLibraryExW
    load.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
    load.restype = wintypes.HMODULE
    filename = kernel.GetModuleFileNameW
    filename.argtypes = [wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
    filename.restype = wintypes.DWORD
    resolve = kernel.GetProcAddress
    resolve.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
    resolve.restype = ctypes.c_void_p
    unload = kernel.FreeLibrary
    unload.argtypes = [wintypes.HMODULE]
    unload.restype = wintypes.BOOL
    if not policy(SYSTEM32):
        raise Stop("LoaderPolicyFailed", ctypes.get_last_error())
    if not offline_guard():
        raise Stop("OfflineGuardChanged")
    module = load(str(path), None, DLL_LOAD_DIR | SYSTEM32)
    if not module:
        raise Stop("NativeLoadFailed", ctypes.get_last_error())
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = filename(module, buf, len(buf))
        if n == 0 or n >= len(buf):
            raise Stop("LoadedModuleMismatch")
        if pe._canonical_local_windows_path(buf.value) != pe._canonical_local_windows_path(str(path)):
            raise Stop("LoadedModuleMismatch")
        if not resolve(module, EXPORT):
            raise Stop("AccountExportMissing", ctypes.get_last_error())
    finally:
        if not unload(module):
            raise Stop("NativeUnloadFailed", ctypes.get_last_error())


def probe(root, version, *, verified=verify_image, disconnected=offline_guard, loader=native_load):
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        return result("UnsupportedWindows")
    try:
        path = package_file(root, version)
        if not disconnected():
            raise Stop("OfflineRequired")
        verified(path)
        if not disconnected():
            raise Stop("OfflineGuardChanged")
        loader(path)
        if not disconnected():
            raise Stop("OfflineGuardChanged")
        return result("NativeLibraryLoadedExportResolved")
    except Stop as exc:
        return result(exc.status, exc.code)
    except (OSError, AttributeError, ValueError):
        return result("NativeWorkerFailed")


def parse_worker_response(raw, exit_code):
    if exit_code != 0:
        return result("NativeWorkerFailed")
    if len(raw) > MAX_RESULT:
        return result("InvalidWorkerResult")
    try:
        obj = json.loads(raw)
        if not isinstance(obj, dict) or set(obj) != {"status", "win32"}:
            raise ValueError()
        if type(obj["status"]) is not str:
            raise ValueError()
        return result(obj["status"], obj["win32"])
    except (ValueError, TypeError, UnicodeError):
        return result("InvalidWorkerResult")


def run_worker(root, version):
    if os.name != "nt":
        return result("UnsupportedWindows")
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker",
             "--root", str(root), "--version", version],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=30, check=False,
        )
        return parse_worker_response(completed.stdout, completed.returncode)
    except subprocess.TimeoutExpired:
        return result("NativeWorkerTimedOut")
    except OSError:
        return result("NativeWorkerFailed")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ns = ap.parse_args(argv)
    if ns.worker:
        print(json.dumps(probe(ns.root, ns.version), separators=(",", ":")))
        return 0
    outcome = run_worker(ns.root, ns.version)
    print("Native AuthKitWin loader:", outcome["status"])
    if outcome["win32"]:
        print("Windows error:", outcome["win32"])
    print("Account validation: NOT INVOKED.")
    print("Developer authorization: NOT VERIFIED. No signing or installation attempted.")
    return 0 if outcome["status"] == "NativeLibraryLoadedExportResolved" else 1


if __name__ == "__main__":
    raise SystemExit(main())
