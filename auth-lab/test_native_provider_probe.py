import contextlib
import io
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch

import native_provider_probe as probe


def fixture(*markers, x64=True):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HH", data, 132, 0x8664 if x64 else 0x14c, 1)
    struct.pack_into("<H", data, 148, 240 if x64 else 224)
    struct.pack_into("<H", data, 152, 0x20b if x64 else 0x10b)
    payload = b"\0".join(m.encode() if isinstance(m, str) else m for m in markers)
    data[512:512+len(payload)] = payload
    return bytes(data)


class ProbeTests(unittest.TestCase):
    def test_markers_and_hash(self):
        data = fixture("AKValidateAppleIDCredentials", "com.apple.gs.xcode.auth".encode("utf-16-le"), "private-not-reported")
        r = probe.inspect_buffer("authkitwin.dll", data)
        self.assertEqual(r.architecture, "x64")
        self.assertEqual(r.markers, ("account-validation", "developer-service"))
        self.assertEqual(len(r.sha256), 64)
        self.assertNotIn("private-not-reported", str(r))

    def test_pe_bounds_and_machine(self):
        for data in (b"", b"MZ" + bytes(80), fixture()[:100]):
            with self.assertRaises(ValueError):
                probe.inspect_buffer("authkitwin.dll", data)
        self.assertEqual(probe.inspect_buffer("aoskit.dll", fixture(x64=False)).architecture, "x86")

    def test_incomplete_and_no_false_success(self):
        rows = [probe.inspect_buffer("authkitwin.dll", fixture("AKValidateAppleIDCredentials", "com.apple.gs.xcode.auth", "apptokens"))]
        summary = probe.summarize(rows, True)
        self.assertIn("Inventory complete: no", summary)
        self.assertIn("Native AuthKit account-validation marker: present", summary)
        self.assertIn("Developer authorization: NOT VERIFIED (no API called).", summary)

    def test_aos_requires_compatible_runtime(self):
        rows = [probe.inspect_buffer("aoskit.dll", fixture("AOSUtilities", "retrieveOTPHeadersForDSID:")),
                probe.inspect_buffer("objc.dll", fixture()),
                probe.inspect_buffer("foundation.dll", fixture(x64=False))]
        self.assertIn("Historical AOSKit OTP interface markers + runtime: not observed", probe.summarize(rows, False))
        rows[-1] = probe.inspect_buffer("foundation.dll", fixture())
        self.assertIn("Historical AOSKit OTP interface markers + runtime: present", probe.summarize(rows, False))
        self.assertIn("Developer authorization: NOT VERIFIED (no API called).", probe.summarize(rows, False))

    def test_only_allowlisted_binary_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "AuthKitWin.dll").write_bytes(fixture("AKValidateAppleIDCredentials"))
            (root / "account.json").write_text("secret")
            (root / "unrelated.dll").write_bytes(fixture("apptokens"))
            rows, partial = probe.scan(root)
            self.assertFalse(partial)
            self.assertEqual([r.name for r in rows], ["authkitwin.dll"])

    def test_symlink_not_followed(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            other = Path(outside) / "AuthKitWin.dll"
            other.write_bytes(fixture("AKValidateAppleIDCredentials"))
            try:
                (root / "AuthKitWin.dll").symlink_to(other)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            rows, partial = probe.scan(root)
            self.assertEqual(rows, [])
            self.assertTrue(partial)

    def test_bad_file_and_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "AuthKitWin.dll").write_bytes(b"invalid")
            (root / "CoreADI.dll").write_bytes(fixture())
            with patch.object(probe, "MAX_FILES", 1):
                rows, partial = probe.scan(root)
            self.assertTrue(partial)
            self.assertLessEqual(len(rows), 1)

    def test_cli_no_paths_no_secrets_no_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "AuthKitWin.dll").write_bytes(fixture("AKValidateAppleIDCredentials", "private-not-reported"))
            output = io.StringIO()
            with contextlib.redirect_stdout(output), patch.object(socket.socket, "connect", side_effect=AssertionError("network")), patch.object(socket, "getaddrinfo", side_effect=AssertionError("network")):
                self.assertEqual(probe.main(["--package", "AppleInc.iTunes", "1.2.3.4", str(root)]), 0)
            self.assertNotIn(str(root), output.getvalue())
            self.assertNotIn("private-not-reported", output.getvalue())
            self.assertIn("Developer authorization: NOT VERIFIED", output.getvalue())

    def test_cli_rejects_unknown_package_and_duplicate(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(probe, "scan", side_effect=AssertionError("should not scan")):
            self.assertEqual(probe.main(["--package", "Unknown", "1.2.3.4", "/tmp"]), 2)
            self.assertEqual(probe.main(["--package", "AppleInc.iTunes", "1.2.3.4", "/tmp", "--package", "AppleInc.iTunes", "1.2.3.4", "/tmp"]), 2)


    def test_actual_appx_root_and_canonical_windows_handle_path(self):
        root = r"C:\Program Files\WindowsApps\AppleInc.AppleDevices_1.1795.14600.0_x64__nzyj5cx40ttqa"
        self.assertTrue(probe._expected_package_root(root, "AppleInc.AppleDevices", "1.1795.14600.0"))
        self.assertFalse(probe._expected_package_root(root, "AppleInc.AppleDevices", "1.0.0.0"))
        self.assertFalse(probe._expected_package_root(root.replace("nzyj5cx40ttqa", "other"), "AppleInc.AppleDevices", "1.1795.14600.0"))
        filename = root + r"\AuthKitWin.dll"
        self.assertEqual(probe._canonical_local_windows_path(filename),
                         probe._canonical_local_windows_path("\\\\?\\" + filename.lower()))
        for invalid in (r"\\server\share\AuthKitWin.dll", r"C:relative.dll",
                        r"C:\x\..\y.dll", r"C:\x\y.dll:stream", r"\\?\GLOBALROOT\Device\file"):
            self.assertIsNone(probe._canonical_local_windows_path(invalid), invalid)

    def test_direct_read_bypasses_directory_listing_not_handle_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "authkitwin.dll").write_bytes(fixture("AKValidateAppleIDCredentials"))
            with patch.object(probe, "_opened_windows_path_matches", return_value=True) as verify, \
                 patch.object(probe.os, "scandir", side_effect=AssertionError("must not enumerate")):
                rows, stats = probe.scan_known_paths(root)
            self.assertEqual([r.name for r in rows], ["authkitwin.dll"])
            self.assertEqual(stats.attempted, len(probe.KNOWN_SUBDIRS)*len(probe.TARGETS))
            self.assertEqual(stats.missing, stats.attempted - 1)
            self.assertEqual(verify.call_count, 1)

    def test_direct_reject_unverified_before_mapping(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "authkitwin.dll").write_bytes(fixture("AKValidateAppleIDCredentials"))
            with patch.object(probe, "_opened_windows_path_matches", return_value=False), \
                 patch.object(probe.mmap, "mmap", side_effect=AssertionError("must not read")):
                rows, stats = probe.scan_known_paths(root)
            self.assertFalse(rows)
            self.assertEqual(stats.unverified, 1)

    def test_direct_access_denial_reported_without_paths(self):
        with patch("builtins.open", side_effect=PermissionError("secret path")), \
             patch.object(probe, "_opened_windows_path_matches", side_effect=AssertionError("no handle")):
            rows, stats = probe.scan_known_paths(Path("/fixture"))
        self.assertEqual(rows, [])
        self.assertEqual(stats.denied, stats.attempted)
        self.assertIn("Native AuthKit account-validation marker: UNKNOWN (no x64 binaries inspected)",
                      probe.summarize(rows, True))



    @staticmethod
    def layout_fixture():
        data = bytearray(1024)
        data[:2] = b"MZ"
        struct.pack_into("<I",data,60,128)
        data[128:132] = b"PE\0\0"
        struct.pack_into("<HH",data,132,0x8664,2)
        struct.pack_into("<H",data,148,240)
        struct.pack_into("<H",data,152,0x20b)
        struct.pack_into("<I",data,152+108,16)
        struct.pack_into("<II",data,152+112,0x2000,256)
        for i,(name,va,raw,flags) in enumerate((
            (b".text\0\0\0",0x1000,512,0x60000020),
            (b".edata\0\0",0x2000,768,0x40000040),
        )):
            at=392+40*i
            data[at:at+8]=name
            struct.pack_into("<IIII",data,at+8,256,va,256,raw)
            struct.pack_into("<I",data,at+36,flags)
        # Two exports: code and a forwarder. The fixture contains no real code.
        struct.pack_into("<IIIIII",data,768+16,1,2,2,0x2040,0x2048,0x2050)
        struct.pack_into("<II",data,768+0x40,0x1000,0x20c0)
        struct.pack_into("<II",data,768+0x48,0x2060,0x2090)
        struct.pack_into("<HH",data,768+0x50,0,1)
        a=b"AKValidateAppleIDCredentials\0"
        b=b"DeveloperTokenFixture\0"
        data[768+0x60:768+0x60+len(a)]=a
        data[768+0x90:768+0x90+len(b)]=b
        f=b"OTHER.Function\0"
        data[768+0xc0:768+0xc0+len(f)]=f
        return data

    def test_export_and_image_layout_evidence(self):
        r=probe.inspect_buffer("authkitwin.dll",self.layout_fixture())
        self.assertIsNotNone(r.layout)
        self.assertEqual(r.layout.named_exports,2)
        self.assertEqual(r.layout.ordinal_slots,2)
        self.assertEqual(r.layout.account_validation_export,"executable-section")
        self.assertEqual(r.layout.developer_named_exports,1)
        self.assertTrue(r.layout.executable_sha256)

    def test_overlay_change_vs_executable_change(self):
        original=self.layout_fixture()
        overlay=bytearray(original)+b"certificate-shaped-overlay-fixture"
        code=bytearray(original)
        code[512]=17
        a=probe.inspect_buffer("coreadi.dll",original)
        b=probe.inspect_buffer("coreadi.dll",overlay)
        c=probe.inspect_buffer("coreadi.dll",code)
        self.assertNotEqual(a.sha256,b.sha256)
        self.assertEqual(a.layout,b.layout)
        self.assertNotEqual(a.layout.executable_sha256,c.layout.executable_sha256)
        self.assertNotEqual(a.layout.mapped_sections_sha256,c.layout.mapped_sections_sha256)
        self.assertEqual(a.layout.exports_sha256,c.layout.exports_sha256)
        self.assertIn("  coreadi.dll: executable sections=different; mapped section fingerprints=different; exports=same",
                      probe.compare_coreadi(dict(zip(probe.PACKAGES,([a],[c])))))
        self.assertIn("  coreadi.dll: executable sections=same; mapped section fingerprints=same; exports=same",
                      probe.compare_coreadi(dict(zip(probe.PACKAGES,([a],[b])))))

    def test_bad_export_and_overlap_fail_closed(self):
        bad=self.layout_fixture()
        struct.pack_into("<H",bad,768+0x50,25)
        self.assertIsNone(probe.inspect_buffer("authkitwin.dll",bad).layout)
        bad=self.layout_fixture()
        struct.pack_into("<I",bad,392+40+12,0x1080)
        self.assertIsNone(probe.inspect_buffer("coreadi.dll",bad).layout)

    def test_no_comparison_with_ambiguous_or_missing_candidate(self):
        r=probe.inspect_buffer("coreadi.dll",self.layout_fixture())
        self.assertIn("  coreadi.dll: UNKNOWN (both unique x64 layouts required)",
                      probe.compare_coreadi(dict(zip(probe.PACKAGES,([r,r],[r])))))



if __name__ == "__main__":
    unittest.main()
