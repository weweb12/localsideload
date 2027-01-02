"""Credential-free inventory of native Apple authentication capability.

Inspect package files only, not installed processes, system credential stores,
or account state. A marker is research evidence, never a callable API contract.
No DLL loading, network activity, writes to installed packages or account login.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import mmap
import os
from pathlib import Path
import re
import stat
import struct

PACKAGES = ("AppleInc.AppleDevices", "AppleInc.iTunes")
TARGETS = frozenset(s.lower() for s in (
    "AuthKitWin.dll", "AuthKit.dll", "AppleMediaServicesKit.dll",
    "AppleMediaServices.dll", "AOSKit.dll", "iCloud_main.dll",
    "iTunes.exe", "iTunesCore.dll", "CoreADI.dll", "CoreADI64.dll",
    "objc.dll", "Foundation.dll", "CoreFoundation.dll",
    "AppleAccountKit.dll", "AppleIDAuthSupport.dll",
    "StoreServicesCore.dll", "StoreServices.dll",
))
# Publicly visible surface names or service identifiers only. No pattern for
# secrets, no extraction of header values, no arbitrary user-provided strings.
MARKERS = (
    ("account-validation", "AKValidateAppleIDCredentials"),
    ("anisette-domain", "AKAnisetteErrorDomain"),
    ("authkit-session", "AKAuthenticationIdentityTokenKey"),
    ("objc-otp-class", "AOSUtilities"),
    ("objc-otp-selector", "retrieveOTPHeadersForDSID:"),
    ("objc-runtime", "objc_msgSend"),
    ("developer-service", "com.apple.gs.xcode.auth"),
    ("developer-exchange", "apptokens"),
)
MAX_FILES = 80
MAX_DIRS = 4000
MAX_ENTRIES = 100000
MAX_SIZE = 256 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


@dataclass(frozen=True)
class Binary:
    name: str
    architecture: str
    sha256: str
    markers: tuple[str, ...]


def _is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE)


def _no_link_path(path: Path) -> bool:
    """Reject reparse points in all ancestors, including the package root."""
    return path.is_absolute() and all(not _is_link(p.lstat()) for p in (path, *path.parents))


def inspect_buffer(name: str, data) -> Binary:
    """Bounded PE header validation followed by static marker detection."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not PE")
    offset = struct.unpack_from("<I", data, 60)[0]
    if offset < 64 or offset > len(data)-24 or data[offset:offset+4] != b"PE\x00\x00":
        raise ValueError("bad PE header")
    machine, sections = struct.unpack_from("<HH", data, offset+4)
    optional_size = struct.unpack_from("<H", data, offset+20)[0]
    optional = offset+24
    if not 1 <= sections <= 96 or optional_size < 2 or optional+optional_size+40*sections > len(data):
        raise ValueError("bad PE bounds")
    magic = struct.unpack_from("<H", data, optional)[0]
    arches = {(0x8664, 0x20b): "x64", (0x14c, 0x10b): "x86", (0xaa64, 0x20b): "ARM64"}
    if (machine, magic) not in arches:
        raise ValueError("unrecognized PE architecture")
    present = []
    for label, marker in MARKERS:
        if data.find(marker.encode("ascii")) >= 0 or data.find(marker.encode("utf-16-le")) >= 0:
            present.append(label)
    return Binary(name, arches[machine, magic], hashlib.sha256(data).hexdigest(), tuple(present))


def scan(root: Path) -> tuple[list[Binary], bool]:
    """No symlinks/reparse points, no recursion outside root, bounded scan."""
    rows: list[Binary] = []
    dirs, entries, candidates, total, partial = 0, 0, 0, 0, False
    try:
        if not _no_link_path(root) or not stat.S_ISDIR(root.lstat().st_mode):
            return rows, True
    except OSError:
        return rows, True
    queue = [root]
    while queue:
        path = queue.pop()
        dirs += 1
        if dirs > MAX_DIRS:
            return rows, True
        try:
            with os.scandir(path) as children:
                for entry in children:
                    entries += 1
                    if entries > MAX_ENTRIES:
                        return rows, True
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if _is_link(st):
                            partial = True
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            queue.append(Path(entry.path))
                            if len(queue) > MAX_DIRS:
                                return rows, True
                            continue
                        if entry.name.lower() not in TARGETS:
                            continue
                        candidates += 1
                        if candidates > MAX_FILES:
                            return rows, True
                        if not stat.S_ISREG(st.st_mode) or not 64 <= st.st_size <= MAX_SIZE:
                            partial = True
                            continue
                        total += st.st_size
                        if total > MAX_TOTAL:
                            return rows, True
                        # Read only; never load into executable memory or call an API.
                        with open(entry.path, "rb") as stream:
                            opened = os.fstat(stream.fileno())
                            if not stat.S_ISREG(opened.st_mode) or opened.st_size != st.st_size or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                                partial = True
                                continue
                            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
                                rows.append(inspect_buffer(entry.name.lower(), view))
                    except (OSError, ValueError, struct.error, OverflowError):
                        partial = True
        except OSError:
            partial = True
    return sorted(rows, key=lambda item: (item.name, item.architecture, item.sha256)), partial


def summarize(rows: list[Binary], partial: bool) -> list[str]:
    # Check within the same package and architecture, never merge mismatched DLLs.
    x64 = [r for r in rows if r.architecture == "x64"]
    names = {r.name for r in x64}
    markers = {m for r in x64 for m in r.markers}
    aos = any(r.name == "aoskit.dll" and {"objc-otp-class", "objc-otp-selector"} <= set(r.markers) for r in x64)
    runtime = {"objc.dll", "foundation.dll"} <= names
    authkit = any(r.name in ("authkitwin.dll", "authkit.dll") and "account-validation" in r.markers for r in x64)
    # Even a positive result isn't a developer-token API. Marker presence alone
    # cannot prove an export, method ABI, supported scope, or server acceptance.
    return [
        f"Inventory complete: {'no' if partial else 'yes (selected files only)'}",
        f"Native AuthKit account-validation marker: {'present' if authkit else 'not observed'}",
        f"Historical AOSKit OTP interface markers + runtime: {'present' if aos and runtime else 'not observed'}",
        f"Developer-service marker in x64 package file: {'present' if 'developer-service' in markers else 'not observed'}",
        f"Developer-exchange marker in x64 package file: {'present' if 'developer-exchange' in markers else 'not observed'}",
        "Developer authorization: NOT VERIFIED (no API called).",
    ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Local static Apple provider capability probe.")
    parser.add_argument("--package", action="append", nargs=3, metavar=("NAME", "VERSION", "ROOT"), default=[])
    args = parser.parse_args(argv)
    if not args.package or len(args.package) > len(PACKAGES):
        print("No eligible installed Apple package supplied.")
        return 2
    seen = set()
    for name, version, root in args.package:
        if name not in PACKAGES or name in seen or not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,10}){3}", version):
            print("Unexpected package metadata; stopped.")
            return 2
        seen.add(name)
    print("LocalSideload | Native provider capability probe (offline)")
    for name, version, root in args.package:
        print(f"Package: {name} {version}")
        rows, partial = scan(Path(root))
        for row in rows:
            print(f"  {row.name} {row.architecture} sha256={row.sha256} markers={','.join(row.markers) or 'none'}")
        for item in summarize(rows, partial):
            print("  " + item)
    print("No account, OTP values, session tokens, device identifiers, user paths or signing material read or reported.")
    print("No DLL loaded, no network, no package modifications. A marker is not an API contract.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
