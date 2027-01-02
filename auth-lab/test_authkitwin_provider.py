"""Offline tests of native loader gates. No Apple DLL or Windows API is invoked."""
import ctypes
import hashlib
from pathlib import Path, PureWindowsPath
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import authkitwin_provider as p
import test_native_provider_probe as fixtures

ROOT = PureWindowsPath(r"C:\Program Files\WindowsApps\AppleInc.AppleDevices_1.1795.14600.0_x64__nzyj5cx40ttqa")


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.os = patch.object(p, "os", SimpleNamespace(name="nt"))
        self.os.start()
        self.addCleanup(self.os.stop)

    def test_binary_pin_and_resolved_path_before_load(self):
        with tempfile.TemporaryDirectory() as directory:
            # Create the Linux Path while not patching the actual os module.
            file = Path(directory) / "AuthKitWin.dll"
            data = fixtures.ProbeTests.layout_fixture()
            file.write_bytes(data)
            with patch.object(p.pe, "_opened_windows_path_matches", return_value=False):
                with self.assertRaisesRegex(p.Stop, "UnverifiedFile"):
                    p.verify_image(file)
            with patch.object(p.pe, "_opened_windows_path_matches", return_value=True), \
                 patch.object(p.pe, "inspect_buffer", side_effect=AssertionError("unverified bytes must not parse")):
                with self.assertRaisesRegex(p.Stop, "UnknownBinary"):
                    p.verify_image(file)
            with patch.object(p.pe, "_opened_windows_path_matches", return_value=True), \
                 patch.object(p, "DIGEST", hashlib.sha256(data).hexdigest()):
                evidence = p.verify_image(file)
                self.assertEqual(evidence.layout.account_validation_export, "executable-section")

    def test_nonexecuting_export_rejected(self):
        import struct
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "AuthKitWin.dll"
            data = fixtures.ProbeTests.layout_fixture()
            struct.pack_into("<I", data, 768 + 0x40, 0x20c0)
            file.write_bytes(data)
            with patch.object(p.pe, "_opened_windows_path_matches", return_value=True), \
                 patch.object(p, "DIGEST", hashlib.sha256(data).hexdigest()):
                with self.assertRaisesRegex(p.Stop, "AccountExportNotExecutable"):
                    p.verify_image(file)

    def test_package_version_and_publisher_pin(self):
        self.assertEqual(p.package_file(ROOT, p.VERSION).name, "AuthKitWin.dll")
        for root, version in ((ROOT, "1.2.3.4"), (PureWindowsPath(r"C:\fake\x"), p.VERSION),
                              (PureWindowsPath(str(ROOT).replace("nzyj5cx40ttqa", "other")), p.VERSION)):
            with self.assertRaises(p.Stop):
                p.package_file(root, version)

    def test_online_stops_before_file_or_loader(self):
        verified, loader = Mock(), Mock()
        r = p.probe(ROOT, p.VERSION, verified=verified, disconnected=lambda: False, loader=loader)
        self.assertEqual(r["status"], "OfflineRequired")
        verified.assert_not_called()
        loader.assert_not_called()

    def test_offline_gate_rechecked(self):
        verified, loader = Mock(), Mock()
        r = p.probe(ROOT, p.VERSION, verified=verified,
                    disconnected=Mock(side_effect=[True, False]), loader=loader)
        self.assertEqual(r["status"], "OfflineGuardChanged")
        verified.assert_called_once()
        loader.assert_not_called()

    def test_bad_file_stops_before_load(self):
        loader = Mock()
        r = p.probe(ROOT, p.VERSION, verified=Mock(side_effect=p.Stop("UnknownBinary")),
                    disconnected=lambda: True, loader=loader)
        self.assertEqual(r["status"], "UnknownBinary")
        loader.assert_not_called()

    def test_single_load_not_authorization(self):
        loader = Mock()
        r = p.probe(ROOT, p.VERSION, verified=Mock(), disconnected=lambda: True, loader=loader)
        self.assertEqual(r, {"status": "NativeLibraryLoadedExportResolved", "win32": 0})
        loader.assert_called_once_with(ROOT / "AuthKitWin.dll")

    def test_load_failure_no_retry_only_numeric_error(self):
        loader = Mock(side_effect=p.Stop("NativeLoadFailed", 126))
        r = p.probe(ROOT, p.VERSION, verified=Mock(), disconnected=lambda: True, loader=loader)
        self.assertEqual(r, {"status": "NativeLoadFailed", "win32": 126})
        loader.assert_called_once()

    def test_network_changes_during_load(self):
        r = p.probe(ROOT, p.VERSION, verified=Mock(), loader=Mock(),
                    disconnected=Mock(side_effect=[True, True, False]))
        self.assertEqual(r["status"], "OfflineGuardChanged")

    def test_validations_never_report_raw_worker_output(self):
        for data in (b'{"status":"secret","win32":0}', b'{"status":"NativeLoadFailed","win32":"secret"}',
                     b'{"status":"NativeLoadFailed","win32":0,"secret":1}',
                     b'{"status":[],"win32":0}', b'invalid secret', b'x' * 257,
                     b'{"status":"NativeLoadFailed","win32":true}'):
            self.assertEqual(p.parse_worker_response(data, 0)["status"], "InvalidWorkerResult")
        self.assertEqual(p.parse_worker_response(b'{"status":"NativeLoadFailed","win32":126}', 0),
                         {"status": "NativeLoadFailed", "win32": 126})
        self.assertEqual(p.parse_worker_response(b'anything', 17)["status"], "NativeWorkerFailed")

    def test_timeout_no_retry(self):
        with patch.object(p.subprocess, "run", side_effect=subprocess.TimeoutExpired("worker", 30)) as run:
            self.assertEqual(p.run_worker(ROOT, p.VERSION)["status"], "NativeWorkerTimedOut")
            run.assert_called_once()
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
            self.assertFalse(run.call_args.kwargs["check"])

    def test_x64_adapter_prefix(self):
        self.assertEqual(p.AdapterPrefix.next.offset, 8)
        self.assertEqual(p.AdapterPrefix.if_type.offset, 100)
        self.assertEqual(p.AdapterPrefix.oper_status.offset, 104)

    def test_adapter_guard(self):
        stride = ctypes.sizeof(p.AdapterPrefix)
        buf = ctypes.create_string_buffer(stride * 2)
        first = p.AdapterPrefix.from_buffer(buf)
        second = p.AdapterPrefix.from_buffer(buf, stride)
        first.length = second.length = stride
        first.if_type, first.oper_status = 24, 1
        first.next = ctypes.addressof(buf) + stride
        second.if_type, second.oper_status = 6, 2
        self.assertTrue(p.adapters_disconnected(buf, ctypes.sizeof(buf)))
        for state in (0, 1, 3, 4, 5, 99):
            second.oper_status = state
            self.assertFalse(p.adapters_disconnected(buf, ctypes.sizeof(buf)))
        second.oper_status = 7
        self.assertTrue(p.adapters_disconnected(buf, ctypes.sizeof(buf)))
        second.next = ctypes.addressof(buf)
        self.assertFalse(p.adapters_disconnected(buf, ctypes.sizeof(buf)))
        second.next = ctypes.addressof(buf) + ctypes.sizeof(buf)
        self.assertFalse(p.adapters_disconnected(buf, ctypes.sizeof(buf)))
        second.next = None
        second.length = 5
        self.assertFalse(p.adapters_disconnected(buf, ctypes.sizeof(buf)))

    def test_loader_exact_path_and_flags_without_calling_private_function(self):
        path = ROOT / "AuthKitWin.dll"
        kernel = SimpleNamespace(
            SetDefaultDllDirectories=Mock(return_value=1),
            LoadLibraryExW=Mock(return_value=123),
            GetModuleFileNameW=Mock(side_effect=lambda h, b, n: set_filename(b, str(path))),
            GetProcAddress=Mock(return_value=456),
            FreeLibrary=Mock(return_value=1),
        )
        with patch.object(p.ctypes, "WinDLL", return_value=kernel, create=True), patch.object(p, "offline_guard", return_value=True):
            p.native_load(path)
        kernel.SetDefaultDllDirectories.assert_called_once_with(p.SYSTEM32)
        kernel.LoadLibraryExW.assert_called_once_with(str(path), None, p.SYSTEM32 | p.DLL_LOAD_DIR)
        kernel.GetProcAddress.assert_called_once_with(123, p.EXPORT)
        kernel.FreeLibrary.assert_called_once_with(123)

    def test_loader_rejects_redirection_and_unloads(self):
        path = ROOT / "AuthKitWin.dll"
        kernel = SimpleNamespace(
            SetDefaultDllDirectories=Mock(return_value=1),
            LoadLibraryExW=Mock(return_value=123),
            GetModuleFileNameW=Mock(side_effect=lambda h, b, n: set_filename(b, r"C:\other\AuthKitWin.dll")),
            GetProcAddress=Mock(return_value=456), FreeLibrary=Mock(return_value=1),
        )
        with patch.object(p.ctypes, "WinDLL", return_value=kernel, create=True), patch.object(p, "offline_guard", return_value=True):
            with self.assertRaisesRegex(p.Stop, "LoadedModuleMismatch"):
                p.native_load(path)
        kernel.GetProcAddress.assert_not_called()
        kernel.FreeLibrary.assert_called_once()


def set_filename(buffer, name):
    buffer.value = name
    return len(name)


if __name__ == "__main__":
    unittest.main()
