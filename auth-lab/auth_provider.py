# SPDX-License-Identifier: GPL-3.0-only
"""Experimental direct Apple authorization. Independent of signing/installation.

No HTTP listener, proxies, redirects, credentials on command lines, persisted
ADI state, saved password/token, or non-Apple network destination.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import platform
import plistlib
import queue
import re
import secrets
import ssl
import subprocess
import sys
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit
import uuid
import warnings
import xml.etree.ElementTree as ET

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.padding import PKCS7

PIN = "1a75abd4891fab507a6fae3ab112f42a43da0c45b9e0fec7cbef45b946c7dcae"
ROOT_PIN = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"
LOOKUP = "https://gsa.apple.com/grandslam/GsService2/lookup"
DEVELOPER_TOKEN_URL = "https://gsa.apple.com/grandslam/GsService2"
DEV = "https://developerservices2.apple.com/services/QH65B2/"
CLIENT_ID = "XABBG36SBA"
APP = "com.apple.gs.xcode.auth"
ACCOUNT_GRANT = "com.apple.gs.idms.pet"
# Optional, unsupported Xcode-protocol compatibility descriptor. This is NOT
# the host's real OS/model, nor a hardware identifier or attestation. The
# account sign-in and native Windows ADI never use this descriptor. The
# November 2026 Apparition report demonstrates it with Android ADI, not
# Windows ADI; its provider was subsequently disabled. No guarantee.
COMPAT_CLIENT_INFO = "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
COMPAT_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# Describe our actual application independently of the requested developer
# service token scope (APP). This is not an Apple-registered app identifier.
APP_NAME = "LocalSideload"
APP_BUNDLE = "io.github.weweb12.localsideload"


def account_app_headers():
    return {"X-Apple-Client-App-Name": APP_NAME,
            "X-Apple-I-Client-Bundle-Id": APP_BUNDLE}

GSA_HOSTS = frozenset(("gsa.apple.com", "gsd.apple.com"))
DEV_HOSTS = frozenset(("developerservices2.apple.com",))
MAX_REPLY = 1024 * 1024
MAX_FRAME = 256 * 1024
MAX_FIELD = 64 * 1024
# RFC 5054 Appendix A, 2048-bit group.
N = int("""
AC6BDB41 324A9A9B F166DE5E 1389582F AF72B665 1987EE07 FC319294
3DB56050 A37329CB B4A099ED 8193E075 7767A13D D52312AB 4B03310D
CD7F48A9 DA04FD50 E8083969 EDB767B0 CF609517 9A163AB3 661A05FB
D5FAAAE8 2918A996 2F0B93B8 55F97993 EC975EEA A80D740A DBF4FF74
7359D041 D5C33EA7 1D281E44 6B14773B CA97B43A 23FB8016 76BD207A
436C6481 F1D2B907 8717461A 5B9D32E6 88F87748 544523B5 24B0D57D
5EA77A27 75D2ECFA 032CFBDB F52FB378 61602790 04E57AE6 AF874E73
03CE5329 9CCC041C 7BC308D8 2A5698F3 A8D0C382 71AE35F8 E9DBFBB6
94B5C803 D89F7AE4 35DE236D 525F5475 9B65E372 FCD68EF2 0FA7111F
9E4AFF73
""".replace(" ", "").replace("\n", ""), 16)
G = 2


class AuthError(Exception):
    """Only fixed stage identifiers and safe numeric status codes go to UI."""


def require(condition, stage):
    if not condition:
        raise AuthError(stage)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def decode(text):
    require(isinstance(text, str) and 0 < len(text) <= ((MAX_FIELD+2)//3)*4,
            "InvalidBinaryField")
    try:
        data = base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        raise AuthError("InvalidBinaryField") from None
    require(0 < len(data) <= MAX_FIELD, "InvalidBinaryField")
    return data


def opaque(value, maxlen=4096):
    require(isinstance(value, str) and 0 < len(value) <= maxlen and
            all(32 <= ord(c) < 127 for c in value), "InvalidAppleField")
    return value


def blob(value, maximum=MAX_FIELD):
    require(type(value) is bytes and 0 < len(value) <= maximum, "InvalidAppleField")
    return value


def dictionary(value):
    require(isinstance(value, dict), "InvalidAppleDictionary")
    return value


def integer(value, low, high):
    require(type(value) is int and low <= value <= high, "InvalidAppleInteger")
    return value


class UniqueDict(dict):
    def __setitem__(self, key, value):
        require(key not in self, "DuplicateResponseField")
        super().__setitem__(key, value)


def parse(data):
    require(type(data) is bytes and 0 < len(data) <= MAX_REPLY, "InvalidPlistSize")
    try:
        return dictionary(plistlib.loads(data, dict_type=UniqueDict))
    except AuthError:
        raise
    except Exception:
        raise AuthError("InvalidApplePlist") from None


def parse_stage(data, stage):
    try:
        return parse(data)
    except AuthError as exc:
        raise AuthError(f"{stage}.{exc}") from None


def parse_session(data, stage="SignInSession"):
    # Some decrypted GrandSlam payloads are a bare XML dictionary, not a complete
    # plist. Accept exactly one bounded dict fragment; never salvage a partly
    # parsed response. Called only after proof verification or authenticated decryption.
    require(type(data) is bytes and 0 < len(data) <= MAX_REPLY,
            f"{stage}.InvalidPlistSize")
    if data.lstrip(b" \t\r\n").startswith(b"<dict>"):
        require(b"<!" not in data and b"<?" not in data,
                f"{stage}.InvalidApplePlist")
        try:
            root = ET.fromstring(data)
            require(root.tag == "dict", f"{stage}.InvalidApplePlist")
        except ET.ParseError:
            raise AuthError(f"{stage}.InvalidApplePlist") from None
        # The XML parser above ensures there is exactly one root element.
        data = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + data + b"</plist>"
    return parse_stage(data, stage)


def plist(fields):
    return plistlib.dumps(fields, fmt=plistlib.FMT_XML, sort_keys=False)


def utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def endpoint(raw, allowed):
    require(isinstance(raw, str) and 0 < len(raw) <= 2048 and
            not any(ord(c) <= 32 or ord(c) >= 127 for c in raw), "UnexpectedAppleEndpoint")
    try:
        u = urlsplit(raw)
        valid = (u.scheme == "https" and u.hostname in allowed and
                 u.port in (None, 443) and u.username is None and
                 u.password is None and not u.fragment and u.path.startswith("/") and
                 not u.path.startswith("//") and "\\" not in raw)
    except ValueError:
        valid = False
    require(valid, "UnexpectedAppleEndpoint")
    return u


def read_root(path):
    with path.open("rb") as file:
        der = file.read(4097)
    require(0 < len(der) <= 4096 and hashlib.sha256(der).hexdigest() == ROOT_PIN,
            "AppleRootPinMismatch")
    return der


class DirectApple:
    """Only the two explicit HTTPS service groups. http.client ignores proxy env."""
    def __init__(self, root):
        self.gsa_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.gsa_tls.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(read_root(root)))
        # Construct explicitly rather than inheriting SSLKEYLOGFILE through
        # create_default_context. Retain normal system trust and hostname checks.
        self.dev_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.dev_tls.load_default_certs(ssl.Purpose.SERVER_AUTH)

    def call(self, url, headers, data=None, *, developer=False, stage="Apple", expect_plist=True):
        u = endpoint(url, DEV_HOSTS if developer else GSA_HOSTS)
        tls = self.dev_tls if developer else self.gsa_tls
        conn = http.client.HTTPSConnection(u.hostname, 443, timeout=25, context=tls)
        target = u.path + (("?" + u.query) if u.query else "")
        try:
            conn.request("GET" if data is None else "POST", target, body=data,
                         headers={**headers, "Connection": "close"})
            result = conn.getresponse()
            require(result.status == 200, f"{stage}.HTTP{result.status}")
            content = result.read(MAX_REPLY+1)
            require(len(content) <= MAX_REPLY, f"{stage}.ResponseSize")
            return parse_stage(content, stage) if expect_plist else None
        except AuthError:
            raise
        except (OSError, http.client.HTTPException, ValueError):
            raise AuthError(f"{stage}.Transport") from None
        finally:
            conn.close()


def verify_binary(path):
    require(path.name.casefold() == "coreadi.dll" and path.is_file(), "CoreADIFile")
    with path.open("rb") as file:
        data = file.read(1720673)
    require(len(data) == 1720672 and hashlib.sha256(data).hexdigest() == PIN,
            "CoreADIPinMismatch")


class PipeWorker:
    """Private child stdio, one request at a time; timeout kills the child."""
    def __init__(self, exe, dll, worker_pin):
        verify_binary(dll)
        require(exe.is_file() and exe.name.lower() in (
            "localsideload-adi-worker.exe", "localsideload-adi-worker"), "WorkerMissing")
        require(isinstance(worker_pin, str) and re.fullmatch(r"[a-fA-F0-9]{64}", worker_pin),
                "WorkerHashMissing")
        require(0 < exe.stat().st_size <= 256*1024*1024, "WorkerSize")
        with exe.open("rb") as f:
            actual = hashlib.file_digest(f, "sha256").hexdigest()
        require(hmac.compare_digest(actual, worker_pin.lower()), "WorkerHashMismatch")
        self.child = subprocess.Popen([str(exe.resolve()), str(dll.resolve())],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd=str(exe.resolve().parent), shell=False)
        self.responses = queue.Queue(maxsize=1)
        self.stopped = threading.Event()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        try:
            require(self._reply() == {"ok": True, "stage": "fresh"}, "WorkerNotFresh")
        except BaseException:
            self.close()
            raise

    def _enqueue(self, data):
        while not self.stopped.is_set():
            try:
                self.responses.put(data, timeout=0.1)
                return
            except queue.Full:
                pass

    def _read(self):
        try:
            while True:
                frame = self.child.stdout.readline(MAX_FRAME+1)
                if not frame or len(frame) > MAX_FRAME or not frame.endswith(b"\n"):
                    self._enqueue(None)
                    return
                self._enqueue(frame)
        except (OSError, ValueError):
            # Closing a pipe while reading is expected on cancellation.
            try:
                self.responses.put_nowait(None)
            except queue.Full:
                pass

    def _reply(self):
        try:
            data = self.responses.get(timeout=30)
        except queue.Empty:
            self.close()
            raise AuthError("WorkerTimeout") from None
        require(data is not None, "WorkerStopped")
        try:
            r = json.loads(data, object_pairs_hook=_unique_pairs)
        except Exception:
            raise AuthError("WorkerFrame") from None
        require(isinstance(r, dict) and r.get("ok") is True, "WorkerRejected")
        return r

    def call(self, op, **fields):
        try:
            line = json.dumps({"op": op, **fields}, separators=(",", ":")).encode()+b"\n"
            require(len(line) <= MAX_FRAME, "WorkerFrameSize")
            # The worker is actively reading. A bounded write is supervised by
            # the same 30s deadline as its reply, even if the child stops reading.
            error = []
            def write():
                try:
                    self.child.stdin.write(line)
                    self.child.stdin.flush()
                except (OSError, ValueError):
                    error.append(True)
            thread = threading.Thread(target=write, daemon=True)
            thread.start()
            thread.join(timeout=30)
            if thread.is_alive() or error:
                self.close()
                raise AuthError("WorkerWriteFailed")
            return self._reply()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.stopped.set()
        if self.child.poll() is None:
            self.child.kill()
            self.child.wait(timeout=5)
        for stream in (self.child.stdin, self.child.stdout):
            try:
                stream.close()
            except (OSError, ValueError):
                pass
        if threading.current_thread() is not self.reader:
            self.reader.join(timeout=1)

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def _unique_pairs(pairs):
    out = UniqueDict()
    for k, v in pairs:
        out[k] = v
    return out


def apple_status(response, stage, *, developer=False):
    status = response if developer else dictionary(response.get("Status"))
    code = integer(status.get("resultCode" if developer else "ec"), -(2**31), 2**31-1)
    require(code == 0, f"{stage}.ec={code}")
    return status


class Machine:
    """New LocalSideload-owned identity in RAM only; no imported iTunes state."""
    def __init__(self, transport, worker, client_info, user_agent):
        self.transport, self.worker = transport, worker
        self.device = uuid.uuid4()
        self.local_user = hashlib.sha256(self.device.bytes).hexdigest().upper()
        self.client_info = opaque(client_info, 512)
        self.user_agent = opaque(user_agent, 512)
        self.routing = None
        self.mid = None
        self.urls = None

    def static(self):
        return {
            "X-Mme-Device-Id": str(self.device).upper(),
            "X-Apple-I-MD-LU": self.local_user,
            # Preserve the confirmed machine setup exchange's no-serial sentinel.
            # Account requests omit it; never substitute another device's serial.
            "X-Apple-I-SRL-NO": "0",
            "X-Mme-Client-Info": self.client_info,
            "User-Agent": self.user_agent,
            "X-Apple-Client-App-Name": "Setup",
            "X-Apple-I-Client-Time": utc(),
            "X-Apple-I-TimeZone": "UTC",
            "X-Apple-Locale": "en_US",
        }

    def get_url(self, name):
        url = self.urls.get(name)
        endpoint(url, GSA_HOSTS)
        return url

    def provision(self):
        require(self.urls is None, "MachineAlreadyAttempted")
        h = {**self.static(), "Content-Type": "application/x-www-form-urlencoded"}
        self.urls = dictionary(self.transport.call(LOOKUP, h, stage="Lookup").get("urls"))
        # Validate every URL we actually use; never follow a third-party URL bag entry.
        start, finish = self.get_url("midStartProvisioning"), self.get_url("midFinishProvisioning")
        response = dictionary(self.transport.call(start, h,
            plist({"Header": {}, "Request": {}}), stage="MachineStart").get("Response"))
        apple_status(response, "MachineStart")
        cpim = self.worker.call("start", spim=b64(decode(response.get("spim"))))
        cpim_value = b64(decode(cpim.get("cpim")))
        response = dictionary(self.transport.call(finish, self.static() | {
            "Content-Type": "application/x-www-form-urlencoded"},
            plist({"Header": {}, "Request": {"cpim": cpim_value}}),
            stage="MachineFinish").get("Response"))
        apple_status(response, "MachineFinish")
        routing = response.get("X-Apple-I-MD-RINFO")
        if type(routing) is str:
            require(re.fullmatch(r"[0-9]{1,20}", routing), "MachineRouting")
            routing = int(routing)
        routing = integer(routing, 1, 2**64-1)
        result = self.worker.call("finish", ptm=b64(decode(response.get("ptm"))),
            tk=b64(decode(response.get("tk"))), routing=routing)
        require(result == {"ok": True, "stage": "ready"}, "MachineFinishWorker")
        self.routing = routing
        self.headers()  # A fresh OTP is required to validate the completed exchange.

    def headers(self):
        require(self.routing is not None, "MachineNotProvisioned")
        r = self.worker.call("otp")
        require(integer(r.get("routing"), 1, 2**64-1) == self.routing, "MachineRoutingChanged")
        raw_mid, raw_otp = decode(r.get("mid")), decode(r.get("otp"))
        # Check, never rewrite, the native Windows GrandSlam format. A valid
        # envelope is not proof that Apple will accept the underlying identity.
        require(len(raw_mid) == 60, "MachineIdLength")
        require(len(raw_otp) == 28 and raw_otp[:8] == bytes.fromhex("0000000500000010")
                and raw_otp[-4:] == bytes.fromhex("00000002"), "WindowsOtpEnvelopeFormat")
        mid = b64(raw_mid)
        if self.mid is None:
            self.mid = mid
        require(hmac.compare_digest(mid, self.mid), "MachineIdChanged")
        return {**self.static(), "X-Apple-I-MD": b64(raw_otp),
                "X-Apple-I-MD-M": mid, "X-Apple-I-MD-RINFO": str(self.routing)}

    def account_headers(self):
        # Windows is not an Apple-serialized Mac or iPhone. Omit the zero
        # sentinel on account requests rather than inventing a serial number.
        h = self.headers()
        h.pop("X-Apple-I-SRL-NO")
        return h | account_app_headers()

    def developer_headers(self, compatibility=False):
        """Fresh real Windows proof, with optional developer protocol metadata.

        Do not alter the device ID, MID, native OTP platform, routing, local
        user, serial handling or LocalSideload app identifiers. No alternate
        provider; use only in the developer-token request and its read-only
        session calls when explicitly selected before sign-in.
        """
        require(type(compatibility) is bool, "DeveloperCompatibilityMode")
        headers = self.account_headers()
        if compatibility:
            headers["X-Mme-Client-Info"] = COMPAT_CLIENT_INFO
            headers["User-Agent"] = COMPAT_USER_AGENT
        return headers

    def cpd(self, headers):
        # Derive CPD and HTTP headers from one native OTP/time snapshot.
        # Only explicit fields may enter the plist (no tokens or HTTP metadata).
        fields = ("X-Mme-Device-Id", "X-Apple-I-MD-LU",
                  "X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-Client-Time",
                  "X-Apple-I-TimeZone", "X-Apple-Locale",
                  "X-Apple-Client-App-Name", "X-Apple-I-Client-Bundle-Id")
        h = {k: headers[k] for k in fields}
        h["X-MMe-Client-Info"] = headers["X-Mme-Client-Info"]
        h["X-Apple-I-MD-RINFO"] = self.routing
        return h | {"capp": APP_NAME, "cbid": APP_BUNDLE,
                    "bootstrap": True, "icscrec": True, "loc": "en_US",
                    "pbe": False, "prkgen": True, "svct": "iCloud"}

    def developer_token_cpd(self, headers):
        """Service-specific CPD, independent of the successful SRP envelope.

        Match the field types and allowlist observed in apple-auth 0.1.7's
        developer exchange. Do not alter the native Windows proof, copy a
        serial, or include account credentials here. The mode-selected
        protocol descriptor is consistent with its HTTP counterpart; the
        real application name and bundle remain in the HTTP headers.
        """
        fields = ("X-Mme-Device-Id", "X-Apple-I-MD-LU", "X-Apple-I-MD",
                  "X-Apple-I-MD-M", "X-Apple-I-MD-RINFO", "X-Apple-I-Client-Time",
                  "X-Apple-I-TimeZone", "X-Apple-Locale")
        data = {k: headers[k] for k in fields}
        require(data["X-Apple-I-MD-RINFO"] == str(self.routing), "DeveloperToken.Routing")
        data["X-MMe-Client-Info"] = headers["X-Mme-Client-Info"]
        return data | {"bootstrap": True, "icscrec": True, "loc": data["X-Apple-Locale"],
                       "pbe": False, "prkgen": True, "svct": "iCloud"}


def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def num(data): return int.from_bytes(data, "big")
def minimal(n): return n.to_bytes(max(1, (n.bit_length()+7)//8), "big")
def pad(n): return n.to_bytes(256, "big")


class Srp:
    """Apple's historical SHA-256 SRP variant (s2k/s2k_fo).

    Python big-integer arithmetic is not a constant-time crypto implementation.
    Isolated, experimental use only; no password persistence.
    """
    def __init__(self, exponent=None):
        self.a = exponent if exponent is not None else secrets.randbelow(2**256-1)+1
        require(0 < self.a < 2**256, "SrpExponent")
        self.A = pow(G, self.a, N)
        self.A_bytes = minimal(self.A)
        self.key = None
        self.m1 = None
        self.expected = None

    def proof(self, user, password, protocol, salt, server_b, iterations):
        require(self.key is None and protocol in ("s2k", "s2k_fo"), "SrpProtocol")
        salt = blob(salt, 128)
        server_b = blob(server_b, 256)
        B = num(server_b)
        require(0 < B < N, "SrpServerPublicKey")
        integer(iterations, 1, 2_000_000)
        password_hash = H(password.encode("utf-8"))
        material = password_hash.hex().encode("ascii") if protocol == "s2k_fo" else password_hash
        derived = hashlib.pbkdf2_hmac("sha256", material, salt, iterations, dklen=32)
        x = num(H(salt, H(b":", derived)))
        k = num(H(pad(N), pad(G)))
        u = num(H(pad(self.A), pad(B)))
        require(u != 0, "SrpScrambling")
        base = (B - k*pow(G, x, N)) % N
        require(base != 0, "SrpSharedSecret")
        self.key = H(minimal(pow(base, self.a+u*x, N)))
        xor = bytes(a^b for a,b in zip(H(minimal(N)), H(pad(G))))
        self.m1 = H(xor, H(user.encode("utf-8")), salt, self.A_bytes, server_b, self.key)
        self.expected = H(self.A_bytes, self.m1, self.key)
        return self.m1

    def decrypt(self, m2, ciphertext):
        require(self.expected is not None and type(m2) is bytes and
                hmac.compare_digest(self.expected, m2), "SrpServerProof")
        require(type(ciphertext) is bytes and 0 < len(ciphertext) <= MAX_REPLY and
                len(ciphertext)%16 == 0, "EncryptedSessionSize")
        k = hmac.digest(self.key, b"extra data key:", "sha256")
        iv = hmac.digest(self.key, b"extra data iv:", "sha256")[:16]
        try:
            cipher = Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()
            data = cipher.update(ciphertext) + cipher.finalize()
            unpad = PKCS7(128).unpadder()
            clear = unpad.update(data)+unpad.finalize()
        except ValueError:
            raise AuthError("EncryptedSession") from None
        return parse_session(clear)


class Session:
    """Short-lived developer session, never serialized or displayed."""
    def __init__(self, machine, adsid, token, *, compatibility=False):
        require(type(compatibility) is bool, "DeveloperCompatibilityMode")
        self.machine = machine
        self.adsid, self.token = opaque(adsid), opaque(token)
        self._compatibility = compatibility

    def developer(self, op, **fields):
        # Deliberately no registration/profile/certificate mutation methods.
        require((op == "listTeams" and not fields) or
                (op == "ios/listAppIds" and set(fields) == {"teamId"} and
                 isinstance(fields["teamId"], str) and re.fullmatch(r"[A-Z0-9]{10}", fields["teamId"])),
                "DeveloperReadOnly")
        headers = self.machine.developer_headers(self._compatibility) | {
            "X-Apple-I-Identity-Id": self.adsid, "X-Apple-GS-Token": self.token,
            "X-Apple-App-Info": APP, "Content-Type": "text/x-xml-plist",
            "Accept": "text/x-xml-plist",
        }
        body = {"clientId": CLIENT_ID, "protocolVersion": "QH65B2",
                "requestId": str(uuid.uuid4()).upper(), "userLocale": ["en_US"], **fields}
        r = self.machine.transport.call(DEV+op+".action?clientId="+CLIENT_ID,
             headers, plist(body), developer=True, stage="DeveloperRead")
        apple_status(r, "DeveloperRead", developer=True)
        return r

    def check_teams(self):
        teams = self.developer("listTeams").get("teams")
        require(type(teams) is list and 0 < len(teams) <= 64, "DeveloperTeams")
        # IDs are not returned to the console. Quota consistent with Personal
        # Team is not sufficient on its own to assert membership or issue certs.
        team_ids = []
        for team in teams:
            team_id = dictionary(team).get("teamId")
            require(type(team_id) is str and re.fullmatch(r"[A-Z0-9]{10}", team_id),
                    "DeveloperTeamId")
            require(team_id not in team_ids, "DuplicateTeam")
            team_ids.append(team_id)
        compatible = 0
        for team_id in team_ids[:1]:  # first team only; no broad account enumeration
            q = self.developer("ios/listAppIds", teamId=team_id)
            if type(q.get("maxQuantity")) is int and q["maxQuantity"] == 10 and \
               type(q.get("availableQuantity")) is int and 0 <= q["availableQuantity"] <= 10:
                compatible += 1
        return len(team_ids), compatible


def developer_grant(payload):
    """Read only the requested service from an authenticated Apple response."""
    tokens = dictionary(payload.get("t", {}))
    if APP not in tokens:
        return None
    grant = dictionary(tokens[APP])
    expiry = integer(grant.get("expiry", 0), 0, 2**63-1)
    if expiry:
        require(expiry > int(datetime.now(timezone.utc).timestamp() * 1000),
                "DeveloperToken.Expired")
    return opaque(grant.get("token"))


def require_account_grant(payload):
    """SRP proof alone is not an authenticated account-service grant.

    Require a usable PET in the final verified session before requesting a
    developer token (as apple-auth does). Never send the PET to that endpoint,
    print it, or persist it. An actual inline developer grant is handled first.
    """
    try:
        grant = dictionary(dictionary(payload.get("t", {})).get(ACCOUNT_GRANT))
        opaque(grant.get("token"), 32768)
        expiry = integer(grant.get("expiry", 0), 0, 2**63-1)
        require(not expiry or expiry > int(datetime.now(timezone.utc).timestamp()*1000),
                "ExpiredAccountGrant")
    except AuthError:
        raise AuthError("DeveloperToken.AccountGrantUnavailable") from None


class GrandSlam:
    def __init__(self, machine, *, developer_compatibility=False):
        require(type(developer_compatibility) is bool, "DeveloperCompatibilityMode")
        self.machine = machine
        self._developer_compatibility = developer_compatibility
        self._preflight_used = False
        self._token_exchange_used = False

    @staticmethod
    def _init_fields(srp, user):
        return {"A2k": srp.A_bytes, "o": "init", "ps": ["s2k", "s2k_fo"], "u": user}

    def _request(self, fields, stage, *, snapshot=None):
        # The authenticated SRP init/complete pair can share one native proof
        # snapshot. Every other transaction obtains its own fresh proof.
        require(snapshot is None or (stage, fields.get("o")) in
                (("SignInInit", "init"), ("SignInProof", "complete")), "SrpSnapshotScope")
        require((stage, fields.get("o")) in (("SignInInit", "init"), ("SignInProof", "complete"),
                ("AccountFreeInit", "init"), ("DeveloperToken", "apptokens")), "GrandSlamOperationScope")
        token_exchange = stage == "DeveloperToken"
        if token_exchange:
            require(not self._token_exchange_used, "DeveloperToken.AlreadyAttempted")
            require(set(fields) == {"u", "app", "c", "t", "checksum", "o"} and fields["app"] == [APP],
                    "DeveloperToken.RequestScope")
            self._token_exchange_used = True
        if token_exchange:
            base_headers = self.machine.developer_headers(self._developer_compatibility)
        else:
            base_headers = self.machine.account_headers() if snapshot is None else snapshot
        headers = base_headers | {
            "X-Apple-App-Info": APP, "Content-Type": "text/x-xml-plist",
            "Accept": "*/*" if token_exchange else "text/x-xml-plist"}
        # Use the canonical Apple service for app-token exchange, not a
        # dynamically supplied alternate destination. The SRP flow is unchanged.
        url = DEVELOPER_TOKEN_URL if token_exchange else self.machine.get_url("gsService")
        cpd = self.machine.developer_token_cpd(headers) if token_exchange else self.machine.cpd(headers)
        result = self.machine.transport.call(url, headers,
            plist({"Header": {"Version": "1.0.1"},
                   "Request": fields | {"cpd": cpd}}), stage=stage)
        return dictionary(result.get("Response"))

    def _post(self, fields, stage, *, snapshot=None):
        response = self._request(fields, stage, snapshot=snapshot)
        return response, apple_status(response, stage)

    def preflight(self):
        """One account-free init. Never complete SRP or query the developer service."""
        require(not self._preflight_used, "PreflightAlreadyAttempted")
        self._preflight_used = True
        response = self._request(self._init_fields(Srp(), ""), "AccountFreeInit")
        return integer(dictionary(response.get("Status")).get("ec"), -(2**31), 2**31-1)

    def login(self, user, password_supplier, code, progress=lambda _: None):
        require(isinstance(user, str), "AppleAccount")
        user = user.strip().lower()
        require(0 < len(user) <= 254 and "\n" not in user and
                "\r" not in user, "AppleAccount")
        require(callable(password_supplier), "ApplePasswordSupplier")
        password = None
        verified_account = None
        for attempt in range(2):
            srp = Srp()
            # Bind the two messages of this SRP challenge to the same proof
            # and timestamp. Do not carry this snapshot into a later challenge,
            # verification transaction or the separate developer token exchange.
            snapshot = self.machine.account_headers()
            r, _ = self._post(self._init_fields(srp, user), "SignInInit", snapshot=snapshot)
            # The first request has no password/proof. Do not even prompt
            # for a password unless Apple accepts it and supplies a valid challenge.
            protocol = r.get("sp")
            require(protocol in ("s2k", "s2k_fo"), "SrpProtocol")
            salt, server_b = blob(r.get("s"), 128), blob(r.get("B"), 256)
            require(0 < num(server_b) < N, "SrpServerPublicKey")
            iterations = integer(r.get("i"), 1, 2_000_000)
            challenge_id = opaque(r.get("c"))
            if password is None:
                progress("Apple accepted sign-in initialization. Password proof is next.")
                password = password_supplier()
                require(isinstance(password, str) and 0 < len(password) <= 1024,
                        "ApplePassword")
            m1 = srp.proof(user, password, protocol, salt, server_b, iterations)
            r, status = self._post({"M1": m1, "c": challenge_id,
                                    "o": "complete", "u": user}, "SignInProof", snapshot=snapshot)
            del snapshot
            spd = srp.decrypt(r.get("M2"), r.get("spd"))
            adsid = opaque(spd.get("adsid"))
            require(verified_account is None or hmac.compare_digest(verified_account, adsid),
                    "VerificationAccountChanged")
            hsc = integer(status.get("hsc", 0), 0, 999)
            session_status = integer(spd.get("status-code", 0), 0, 999)
            action = status.get("au", "")
            require(action in ("", "trustedDeviceSecondaryAuth"), "UnsupportedVerification")
            require(hsc in (0, 200, 409) and session_status in (0, 200, 409),
                    "UnsupportedAppleNextStep")
            progress("Apple password proof verified.")
            if action == "trustedDeviceSecondaryAuth" or hsc == 409 or session_status == 409:
                require(attempt == 0, "RepeatedVerificationRequired")
                idms = opaque(spd.get("GsIdmsToken"))
                identity = b64(f"{adsid}:{idms}".encode("utf-8"))
                # Completion may already have pushed a code. Ask for an existing
                # code first; trigger at most once, only on explicit user request
                # and an explicit trusted-device action from Apple.
                progress("Apple requires trusted-device verification. Check your iPhone.")
                if action == "trustedDeviceSecondaryAuth":
                    progress("If no code arrived, enter REQUEST to ask Apple once.")
                value = code()
                if value == "REQUEST":
                    require(action == "trustedDeviceSecondaryAuth", "VerificationAlreadyRequested")
                    self.machine.transport.call(self.machine.get_url("trustedDeviceSecondaryAuth"),
                        self.machine.account_headers() |
                        {"X-Apple-Identity-Token": identity, "X-Apple-App-Info": APP,
                         "Accept": "text/x-xml-plist"},
                        stage="TwoFactorRequest", expect_plist=False)
                    value = code()
                require(type(value) is str and re.fullmatch(r"[0-9]{6}", value), "VerificationCodeFormat")
                verified = self.machine.transport.call(self.machine.get_url("validateCode"),
                    self.machine.account_headers() |
                    {"X-Apple-Identity-Token": identity,
                     "X-Apple-App-Info": APP, "Accept": "text/x-xml-plist",
                     "security-code": value}, stage="TwoFactorVerify")
                result = dictionary(verified.get("Status")) if "Status" in verified else verified
                ec = integer(result.get("ec"), -(2**31), 2**31-1)
                if result is not verified and "ec" in verified:
                    require(integer(verified["ec"], -(2**31), 2**31-1) == ec,
                            "TwoFactorVerify.ConflictingStatus")
                require(ec == 0, f"TwoFactorVerify.ec={ec}")
                verified_account = adsid
                progress("Trusted-device verification accepted.")
                continue
            password = None  # no longer needed, not a guarantee of memory zeroization
            # Only the final successful account response can supply a grant.
            # Never try an alternate scope or fall back after an Apple refusal.
            token = developer_grant(spd)
            if token is not None:
                progress("Apple included a developer token at sign-in. Checking access.")
                return Session(self.machine, adsid, token)
            require_account_grant(spd)
            progress("Apple account grant present. Requesting the developer token once with service-specific data.")
            if self._developer_compatibility:
                progress("Using the explicitly selected experimental developer protocol compatibility descriptor.")
            idms = opaque(spd.get("GsIdmsToken"))
            key = blob(spd.get("sk"), 32)
            require(len(key) == 32, "DeveloperSessionKey")
            challenge = blob(spd.get("c"), 4096)
            checksum = hmac.digest(key, b"apptokens"+adsid.encode()+APP.encode(), "sha256")
            r = self._request({"u": adsid, "app": [APP], "c": challenge,
                               "t": idms, "checksum": checksum, "o": "apptokens"}, "DeveloperToken")
            status = dictionary(r.get("Status"))
            hsc = status.get("hsc")
            # Only display a bounded numeric class, never a response message,
            # authentication challenge, token, or raw Apple response.
            if status.get("ec") == -80046 and type(hsc) is int and 0 <= hsc <= 999:
                progress(f"Apple developer-token refusal class: hsc={hsc}.")
            apple_status(r, "DeveloperToken")
            require(integer(status.get("hsc", 0), 0, 999) in (0, 200),
                    "DeveloperToken.UnexpectedResponseStatus")
            encrypted = blob(r.get("et"), MAX_REPLY)
            require(len(encrypted) > 35 and encrypted[:3] == b"XYZ", "DeveloperTokenFormat")
            try:
                clear = AESGCM(key).decrypt(encrypted[3:19], encrypted[19:], b"XYZ")
            except Exception:
                raise AuthError("DeveloperTokenAuthentication") from None
            token = developer_grant(parse_session(clear, "DeveloperToken"))
            require(token is not None, "DeveloperToken.MissingScope")
            progress("Apple developer-service token decrypted and authenticated.")
            return Session(self.machine, adsid, token, compatibility=self._developer_compatibility)
        raise AuthError("AccountAuthorizationIncomplete")


def secret(prompt):
    # getpass can fall back to visible input with a warning; make that fatal.
    require(sys.stdin.isatty() and sys.stderr.isatty(), "InteractiveConsoleRequired")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def is_windows_x64():
    return os.name == "nt" and platform.machine().lower() in ("amd64", "x86_64")

def main():
    ap = argparse.ArgumentParser(description="Experimental local Apple authentication; no installation.")
    ap.add_argument("--worker", required=True, type=Path)
    ap.add_argument("--worker-sha256", required=True, help="Expected digest of your reviewed local build")
    ap.add_argument("--coreadi", required=True, type=Path)
    ap.add_argument("--root", required=True, type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline", action="store_true", help="VM initialization only; no network")
    mode.add_argument("--live-machine", action="store_true", help="Apple machine provisioning; no account")
    mode.add_argument("--live-preflight", action="store_true",
                      help="Provision once, then send one account-free init; no password or developer requests")
    mode.add_argument("--live-signin", action="store_true", help="Apple sign-in and read-only developer check")
    mode.add_argument("--live-developer-compatibility", action="store_true",
                      help="Explicit opt-in: experimental developer protocol descriptor; read-only")
    args = ap.parse_args()
    try:
        require(is_windows_x64(), "WindowsX64Required")
        if args.live_developer_compatibility:
            print("Experimental, unofficial developer protocol compatibility mode.")
            print("The developer request reports a generic macOS client descriptor, not your real Windows OS.")
            print("This is unverified for Windows and may be rejected or cause account restrictions.")
            print("Native Windows machine proof and Apple password/2FA still apply. No third-party auth service.")
            require(sys.stdin.isatty() and input("Proceed with ONE read-only experiment? Type COMPAT: ") == "COMPAT", "Canceled")
        elif not args.offline:
            prompt = ("Contact Apple directly for one account-free initialization probe? Type YES: "
                      if args.live_preflight else
                      "Contact Apple directly for experimental authentication? Type YES: ")
            require(sys.stdin.isatty() and input(prompt) == "YES", "Canceled")
        with PipeWorker(args.worker, args.coreadi, args.worker_sha256) as worker:
            print("Verified Apple DLL initialized in an isolated local VM.")
            if args.offline:
                return 0
            # Real native Windows provisioning and account authentication.
            # No alternate profile retry. The optional compatibility descriptor
            # is restricted to the developer token and its read-only session.
            v = platform.version().split(".")
            require(len(v) >= 3 and all(p.isdigit() for p in v[:3]), "WindowsVersion")
            info = f"<PC> <Windows;{v[0]}.{v[1]}(0,0);{v[2]}> <com.apple.AuthKit/1 (com.apple.iTunes/12.13.12.3)>"
            machine = Machine(DirectApple(args.root), worker, info,
                              "akd/1.0 CFNetwork/808.1.4")
            machine.provision()
            print("Apple machine provisioning and local OTP generation completed.")
            print("Native Windows OTP format and platform verified locally.")
            if args.live_machine:
                return 0
            if args.live_preflight:
                print("Sending one sign-in initialization with an empty account field.")
                ec = GrandSlam(machine).preflight()
                print(f"Account-free initialization: ec={ec}")
                if ec == -20970:
                    print("The same refusal occurs without any Apple Account address.")
                elif ec == -80002:
                    print("Apple returned the empty-account response reported by other clients.")
                else:
                    print("Apple returned a different status; interpretation is unconfirmed.")
                print("Diagnostic complete. No account, password, proof, code or developer request was sent.")
                return 0
            user = input("Apple Account: ")
            session = GrandSlam(machine, developer_compatibility=args.live_developer_compatibility).login(user,
                lambda: secret("Apple password (hidden): "),
                lambda: secret("Trusted-device verification code (hidden): "), print)
            teams, quota = session.check_teams()
            print(f"Apple developer service accepted the session. Teams: {teams}.")
            print(f"First-team free-quota match: {'yes' if quota else 'not confirmed'}.")
            print("No profiles, certificates, devices, app registrations or installations changed.")
            return 0
    except (AuthError, KeyboardInterrupt, EOFError) as exc:
        if isinstance(exc, AuthError) and str(exc) == "DeveloperToken.ec=-80046":
            print("Apple declined the developer token after account sign-in. "
                  "No team lookup or signing attempted. Do not repeat sign-in.", file=sys.stderr)
        if isinstance(exc, AuthError) and str(exc) == "DeveloperToken.AccountGrantUnavailable":
            print("Apple verified the password but a usable account grant was not present. "
                  "No developer token was requested. Do not repeat sign-in.", file=sys.stderr)
        # Only our fixed errors contain no raw Apple response, paths or credentials.
        print(f"Stopped: {exc if isinstance(exc, AuthError) else 'Canceled'}.", file=sys.stderr)
        return 1
    except Exception:
        print("Stopped: local runtime or response validation failed; no details logged.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
