"""Local, synthetic TLS regression test (OpenSSL curl; never contacts Apple).
This tests the curl policy pattern, not PowerShell or the Windows Schannel backend.
"""
import hashlib
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import sys
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
PIN = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"


class Reply(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/unexpected")
        elif self.path == "/unexpected":
            self.server.followed = True
            self.send_response(200)
        else:
            self.send_response(401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class TestServer(http.server.HTTPServer):
    def handle_error(self, request, client_address):
        # Rejected TLS peers may close before writing an HTTP request.
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
            super().handle_error(request, client_address)


class ConnectionPolicy(unittest.TestCase):
    def test_bundled_apple_root(self):
        pin = hashlib.sha256(
            (ROOT / "engine/sideloader/resources/AppleIncRootCertificate.cer").read_bytes()
        ).hexdigest()
        self.assertEqual(pin, PIN)

    def test_scoped_tls(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)

            def openssl(*args):
                subprocess.run(["openssl", *args], cwd=folder, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            for name in ("root", "wrong"):
                openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", name + ".key", "-out", name + ".pem",
                        "-subj", "/CN=Local test " + name, "-days", "1",
                        "-addext", "basicConstraints=critical,CA:TRUE")
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key",
                    "-out", "leaf.csr", "-subj", "/CN=localhost")
            (folder / "ext").write_text(
                "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
            )
            openssl("x509", "-req", "-in", "leaf.csr", "-CA", "root.pem",
                    "-CAkey", "root.key", "-CAcreateserial", "-days", "1",
                    "-out", "leaf.pem", "-extfile", "ext")
            # A malicious/user curlrc must not weaken the preflight.
            (folder / ".curlrc").write_text("insecure\nlocation\n")
            env = dict(os.environ)
            env.update(CURL_HOME=str(folder), HOME=str(folder), XDG_CONFIG_HOME=str(folder))
            for item in ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"):
                env.pop(item, None)
            server = TestServer(("127.0.0.1", 0), Reply)
            server.followed = False
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(folder / "leaf.pem", folder / "leaf.key")
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def curl(host="localhost", path="/", ca=None):
                    command = ["curl", "-q", "--noproxy", "*", "--proto", "=https",
                               "--connect-timeout", "5", "--max-time", "10",
                               "--silent", "--show-error", "--output", os.devnull,
                               "--write-out", "%{http_code}"]
                    if ca:
                        command += ["--cacert", str(folder / ca)]
                    command += [f"https://{host}:{server.server_port}{path}"]
                    return subprocess.run(command, env=env, capture_output=True, text=True)

                for response in (curl(), curl(ca="wrong.pem"),
                                 curl(host="127.0.0.1", ca="root.pem")):
                    self.assertEqual(response.returncode, 60, response.stderr)
                    self.assertEqual(response.stdout, "000")

                ok = curl(ca="root.pem")
                self.assertEqual((ok.returncode, ok.stdout), (0, "401"), ok.stderr)
                redirect = curl(path="/redirect", ca="root.pem")
                self.assertEqual((redirect.returncode, redirect.stdout), (0, "302"), redirect.stderr)
                self.assertFalse(server.followed)
            finally:
                server.shutdown()
                thread.join()
                server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
