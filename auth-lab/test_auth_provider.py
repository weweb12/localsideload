# SPDX-License-Identifier: GPL-3.0-only
"""Offline protocol tests. Synthetic Apple service and synthetic ADI only."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.padding import PKCS7
import auth_provider as a

USER = "fixture@example.invalid"
PASSWORD = "synthetic-password-not-an-account"
ADS = "123456789"
TOKEN = "fake-developer-token"
PET = "synthetic-account-grant-not-a-developer-token"
IDMS = "fake-idms-token"
KEY = bytes(range(32))
SALT = bytes(range(16))
CHALLENGE = bytes(range(15))
TEAM = "FAKE123456"
FIXTURE_MID = bytes(range(60))


def fixture_otp(sequence=1, platform=2, version=5):
    return (version.to_bytes(4,"big") + (16).to_bytes(4,"big") +
            sequence.to_bytes(16,"big") + platform.to_bytes(4,"big"))
URLS = {
    "midStartProvisioning": "https://gsa.apple.com/mock/start",
    "midFinishProvisioning": "https://gsd.apple.com/mock/finish",
    "gsService": "https://gsa.apple.com/mock/account",
    "trustedDeviceSecondaryAuth": "https://gsa.apple.com/mock/tfa",
    "validateCode": "https://gsa.apple.com/mock/verify",
}


# Independent server-side SRP computation; does NOT call Srp.proof or use
# client private exponent. Uses verifier and server private exponent.
def hash_parts(*v):
    return hashlib.sha256(b"".join(v)).digest()


def pb(value):
    return value.to_bytes(256, "big")


def unpadint(value):
    return value.to_bytes((value.bit_length()+7)//8 or 1, "big")


def encrypt_spd(session, fields, fmt="xml"):
    key = hmac.new(session, b"extra data key:", hashlib.sha256).digest()
    iv = hmac.new(session, b"extra data iv:", hashlib.sha256).digest()[:16]
    padder = PKCS7(128).padder()
    if fmt == "binary":
        clear = plistlib.dumps(fields, fmt=plistlib.FMT_BINARY)
    else:
        clear = plistlib.dumps(fields)
        if fmt == "fragment":
            clear = b" \n" + clear[clear.index(b"<dict>"):clear.rindex(b"</dict>")+7] + b"\n"
        elif fmt == "malformed":
            clear = b"<dict><key>adsid</key>"
    data = padder.update(clear)+padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data)+enc.finalize()


class FakeWorker:
    def __init__(self):
        self.stage = 0
        self.sequence = 0
        self.ops = []
    def call(self, op, **kw):
        self.ops.append(op)
        if op == "start":
            assert self.stage == 0 and kw["spim"] == a.b64(b"fixture-spim")
            self.stage = 1
            return {"ok": True, "cpim": a.b64(b"fixture-cpim")}
        if op == "finish":
            assert self.stage == 1 and kw == {"ptm": a.b64(b"fixture-ptm"),
                "tk": a.b64(b"fixture-tk"), "routing": 12345}
            self.stage = 2
            return {"ok": True, "stage": "ready"}
        assert op == "otp" and self.stage == 2
        self.sequence += 1
        return {"ok": True, "mid": a.b64(FIXTURE_MID),
                "otp": a.b64(fixture_otp(self.sequence)), "routing": 12345}


class FakeApple:
    def __init__(self, *, tfa=False, explicit=True, protocol="s2k", bad_proof=False,
                 token_error=0, tamper_token=False, quota=10, invalid_bag=False,
                 wrong_code=False, repeated_tfa=False, init_error=0,
                 invalid_challenge=False, preflight_ec=None, spd_format="xml",
                 tfa_status="outer", verify_nested=False, conflicting_status=False,
                 compatibility=False):
        self.tfa, self.explicit, self.protocol = tfa, explicit, protocol
        self.bad_proof, self.token_error, self.tamper_token = bad_proof, token_error, tamper_token
        self.quota, self.invalid_bag, self.wrong_code = quota, invalid_bag, wrong_code
        self.repeated_tfa = repeated_tfa
        self.init_error, self.invalid_challenge = init_error, invalid_challenge
        self.preflight_ec = preflight_ec
        self.spd_format, self.tfa_status = spd_format, tfa_status
        self.verify_nested, self.conflicting_status = verify_nested, conflicting_status
        self.grants = {}
        self.pet_grant = {"token": PET, "expiry": 4102444800000}
        self.token_challenge = CHALLENGE
        self.reply_hsc = 200
        self.changed_account = False
        self.fragment_token = False
        self.verified = False
        self.paths = []
        self.seen_otp = set()
        self.srp_snapshot = None
        self.token_hsc = None
        self.compatibility = compatibility
        self.compat_token_seen = False
        self.original = None
    def _fresh(self, h):
        otp = h["X-Apple-I-MD"]
        assert otp not in self.seen_otp
        self.seen_otp.add(otp)
    def call(self, url, headers, data=None, *, developer=False, stage="Apple", expect_plist=True):
        self.paths.append(stage)
        a.endpoint(url, a.DEV_HOSTS if developer else a.GSA_HOSTS)
        if url == a.LOOKUP:
            assert headers["X-Mme-Client-Info"].startswith("<PC> <Windows;")
            self.original = {k: headers[k] for k in ("X-Mme-Client-Info",
                "User-Agent", "X-Mme-Device-Id", "X-Apple-I-MD-LU")}
        if self.original is not None:
            compat = self.compatibility and (stage == "DeveloperToken" or
                                               developer and self.compat_token_seen)
            # Independently verify that only developer metadata changes, not the
            # local machine/OTP, and that the chosen descriptor stays consistent.
            assert headers["X-Mme-Client-Info"] == (
                "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                if compat else self.original["X-Mme-Client-Info"])
            assert headers["User-Agent"] == ("akd/1.0 CFNetwork/808.1.4"
                if compat else self.original["User-Agent"])
            assert headers["X-Mme-Device-Id"] == self.original["X-Mme-Device-Id"]
            assert headers["X-Apple-I-MD-LU"] == self.original["X-Apple-I-MD-LU"]
            if "X-Apple-I-MD" in headers:
                otp = base64.b64decode(headers["X-Apple-I-MD"], validate=True)
                assert otp[:8] == bytes.fromhex("0000000500000010") and otp[-4:] == bytes.fromhex("00000002")
                assert base64.b64decode(headers["X-Apple-I-MD-M"], validate=True) == FIXTURE_MID
                assert headers["X-Apple-I-MD-RINFO"] == "12345"
            if stage == "DeveloperToken":
                self.compat_token_seen = compat
        if url == a.LOOKUP:
            assert headers["X-Apple-Client-App-Name"] == "Setup"
            assert "X-Apple-I-Client-Bundle-Id" not in headers
            assert headers["X-Apple-I-SRL-NO"] == "0"
            urls = URLS.copy()
            if self.invalid_bag: urls["midFinishProvisioning"] = "https://evil.invalid/finish"
            return {"urls": urls}
        if url == URLS["midStartProvisioning"]:
            assert headers["X-Apple-Client-App-Name"] == "Setup"
            assert "X-Apple-I-Client-Bundle-Id" not in headers
            assert headers["X-Apple-I-SRL-NO"] == "0"
            assert plistlib.loads(data)["Request"] == {}
            return {"Response": {"Status": {"ec": 0}, "spim": a.b64(b"fixture-spim")}}
        if url == URLS["midFinishProvisioning"]:
            assert headers["X-Apple-Client-App-Name"] == "Setup"
            assert "X-Apple-I-Client-Bundle-Id" not in headers
            assert headers["X-Apple-I-SRL-NO"] == "0"
            assert plistlib.loads(data)["Request"]["cpim"] == a.b64(b"fixture-cpim")
            return {"Response": {"Status": {"ec": 0}, "ptm": a.b64(b"fixture-ptm"),
                   "tk": a.b64(b"fixture-tk"), "X-Apple-I-MD-RINFO": "12345"}}
        if url == URLS["trustedDeviceSecondaryAuth"]:
            assert headers["X-Apple-Client-App-Name"] == "LocalSideload"
            assert headers["X-Apple-I-Client-Bundle-Id"] == "io.github.weweb12.localsideload"
            assert "X-Apple-I-SRL-NO" not in headers
            assert not expect_plist
            self._fresh(headers)
            return None
        if url == URLS["validateCode"]:
            assert headers["X-Apple-Client-App-Name"] == "LocalSideload"
            assert headers["X-Apple-I-Client-Bundle-Id"] == "io.github.weweb12.localsideload"
            self._fresh(headers)
            assert headers["security-code"] == "123456"
            assert headers["X-Apple-Identity-Token"] == a.b64(f"{ADS}:{IDMS}".encode())
            self.verified = not self.wrong_code
            ec = 0 if self.verified else -21669
            if self.conflicting_status:
                return {"ec": -1, "Status": {"ec": ec}}
            return {"Status": {"ec": ec}} if self.verify_nested else {"ec": ec}
        if developer:
            assert headers["X-Apple-Client-App-Name"] == "LocalSideload"
            assert "X-Apple-I-SRL-NO" not in headers
            self._fresh(headers)
            assert headers["X-Apple-GS-Token"] == TOKEN
            assert headers["X-Apple-I-Identity-Id"] == ADS
            body = plistlib.loads(data)
            if "listTeams.action" in url:
                assert set(body) == {"clientId","protocolVersion","requestId","userLocale"}
                return {"resultCode": 0, "teams": [{"teamId": TEAM}]}
            assert "ios/listAppIds.action" in url and body["teamId"] == TEAM
            return {"resultCode": 0, "maxQuantity": self.quota, "availableQuantity": 5}
        assert url == (a.DEVELOPER_TOKEN_URL if stage == "DeveloperToken" else URLS["gsService"])
        assert headers["X-Apple-Client-App-Name"] == "LocalSideload"
        assert headers["X-Apple-I-Client-Bundle-Id"] == "io.github.weweb12.localsideload"
        assert headers["X-Apple-App-Info"] == a.APP
        assert "X-Apple-I-SRL-NO" not in headers
        request = plistlib.loads(data)["Request"]
        cpd = request["cpd"]
        op = request["o"]
        if op == "apptokens":
            # Exact independently transcribed developer-envelope schema from
            # the pinned upstream reference; not the account-init schema.
            assert stage == "DeveloperToken" and headers["Accept"] == "*/*"
            assert set(cpd) == {"bootstrap", "icscrec", "loc", "pbe", "prkgen", "svct",
                "X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-LU",
                "X-Apple-I-MD-RINFO", "X-Mme-Device-Id", "X-MMe-Client-Info",
                "X-Apple-I-Client-Time", "X-Apple-I-TimeZone", "X-Apple-Locale"}
            assert type(cpd["X-Apple-I-MD-RINFO"]) is str
            assert cpd["X-Apple-I-MD-RINFO"] == headers["X-Apple-I-MD-RINFO"] == "12345"
            assert "X-Xcode-Version" not in headers
            assert set(request) == {"o", "u", "app", "c", "t", "checksum", "cpd"}
            assert request["c"] == self.token_challenge
            assert PET not in repr(request) and PET not in repr(headers)
        else:
            assert headers["Accept"] == "text/x-xml-plist"
            assert cpd["capp"] == "LocalSideload"
            assert cpd["cbid"] == "io.github.weweb12.localsideload"
            assert cpd["X-Apple-Client-App-Name"] == headers["X-Apple-Client-App-Name"]
            assert cpd["X-Apple-I-Client-Bundle-Id"] == headers["X-Apple-I-Client-Bundle-Id"]
            assert type(cpd["X-Apple-I-MD-RINFO"]) is int
            assert cpd["X-Apple-I-MD-RINFO"] == int(headers["X-Apple-I-MD-RINFO"]) == 12345
        assert "X-Apple-I-SRL-NO" not in cpd
        assert cpd["X-MMe-Client-Info"] == headers["X-Mme-Client-Info"]
        for key in ("X-Apple-I-MD","X-Apple-I-MD-M","X-Apple-I-MD-LU",
                    "X-Mme-Device-Id","X-Apple-I-Client-Time","X-Apple-I-TimeZone",
                    "X-Apple-Locale"):
            assert cpd[key] == headers[key]
        assert "X-Apple-GS-Token" not in cpd
        assert "User-Agent" not in cpd
        if op == "init":
            self._fresh(cpd)
            assert self.srp_snapshot is None
            self.srp_snapshot = (dict(headers), dict(cpd))
            assert set(request) == {"A2k", "o", "ps", "u", "cpd"}
            if stage == "AccountFreeInit":
                assert request["u"] == ""
                return {"Response": {"Status": {"ec": self.preflight_ec}}}
            assert request["u"] == USER
            if self.init_error:
                return {"Response": {"Status": {"ec": self.init_error}}}
            if self.invalid_challenge:
                return {"Response": {"Status": {"ec": 0}, "sp": "s2k",
                                     "s": SALT, "B": b"\0", "i": 1000, "c": "fixture"}}
            self.Araw = request["A2k"]
            self.A = int.from_bytes(self.Araw, "big")
            pw_hash = hash_parts(PASSWORD.encode())
            pw_material = pw_hash.hex().encode() if self.protocol == "s2k_fo" else pw_hash
            derived = hashlib.pbkdf2_hmac("sha256", pw_material, SALT, 1000, dklen=32)
            x = int.from_bytes(hash_parts(SALT, hash_parts(b":", derived)), "big")
            verifier = pow(2, x, a.N)
            b = 0x123abc456789abcdef
            k = int.from_bytes(hash_parts(pb(a.N), pb(2)), "big")
            self.B = (k*verifier + pow(2,b,a.N)) % a.N
            self.Braw = unpadint(self.B)
            u = int.from_bytes(hash_parts(pb(self.A), pb(self.B)), "big")
            self.K = hash_parts(unpadint(pow(self.A*pow(verifier,u,a.N)%a.N,b,a.N)))
            xor = bytes(x^y for x,y in zip(hash_parts(pb(a.N)), hash_parts(pb(2))))
            self.M1 = hash_parts(xor, hash_parts(USER.encode()), SALT,
                                 self.Araw, self.Braw, self.K)
            return {"Response": {"Status": {"ec": 0}, "sp": self.protocol,
                                  "s": SALT, "B": self.Braw, "i": 1000, "c": "fixture"}}
        if op == "complete":
            assert self.srp_snapshot == (headers, cpd)
            self.srp_snapshot = None
            assert hmac.compare_digest(request["M1"], self.M1)
            status = {"ec": 0, "hsc": 200}
            session = {"adsid": ADS, "GsIdmsToken": IDMS, "sk": KEY, "c": self.token_challenge}
            session["t"] = dict(self.grants)
            if self.pet_grant is not None and (not self.tfa or self.verified):
                session["t"][a.ACCOUNT_GRANT] = self.pet_grant
            if self.verified and self.changed_account:
                session["adsid"] = "other"
            if self.tfa and (not self.verified or self.repeated_tfa):
                if self.tfa_status == "outer":
                    status["hsc"] = 409
                elif self.tfa_status == "session":
                    session["status-code"] = 409
                elif self.tfa_status == "sms":
                    status["au"] = "secondaryAuth"
                elif self.tfa_status == "rejected":
                    session["status-code"] = 403
                if self.explicit and self.tfa_status not in ("sms", "rejected"):
                    status["au"] = "trustedDeviceSecondaryAuth"
            return {"Response": {"Status": status,
                "M2": b"x"*32 if self.bad_proof else hash_parts(self.Araw,self.M1,self.K),
                "spd": encrypt_spd(self.K, session, self.spd_format)}}
        assert op == "apptokens"
        assert self.srp_snapshot is None
        self._fresh(cpd)
        assert request["checksum"] == hmac.digest(KEY, b"apptokens"+ADS.encode()+a.APP.encode(), "sha256")
        assert request["t"] == IDMS and request["app"] == [a.APP]
        if self.token_error:
            status = {"ec": self.token_error, "em": "sensitive-fixture-response"}
            if self.token_hsc is not None:
                status["hsc"] = self.token_hsc
            return {"Response": {"Status": status}}
        nonce = b"N"*16
        payload = plistlib.dumps({"t": {a.APP: {"token": TOKEN}}})
        if self.fragment_token:
            payload = payload[payload.index(b"<dict>"):payload.rindex(b"</dict>")+7]
        enc = b"XYZ"+nonce+AESGCM(KEY).encrypt(nonce, payload, b"XYZ")
        if self.tamper_token: enc = enc[:-1]+bytes([enc[-1]^1])
        return {"Response": {"Status": {"ec": 0, "hsc": self.reply_hsc}, "et": enc}}


def fixture(**kw):
    t, w = FakeApple(**kw), FakeWorker()
    m = a.Machine(t,w,"<PC> <Windows;10.0(0,0);TEST> <fixture>","fixture/1")
    m.provision()
    return t,w,m


class ProtocolTests(unittest.TestCase):
    def test_compatibility_only_changes_developer_metadata(self):
        t,w,m = fixture(tfa=True, compatibility=True)
        original = (m.client_info, m.user_agent, m.device, m.local_user, m.mid, m.routing)
        gs = a.GrandSlam(m, developer_compatibility=True)
        messages = []
        s = gs.login(USER, lambda: PASSWORD, lambda: "123456", messages.append)
        self.assertEqual(s.check_teams(), (1,1))
        self.assertEqual(t.paths.count("DeveloperToken"), 1)
        self.assertEqual(t.paths.count("TwoFactorVerify"), 1)
        self.assertTrue(t.compat_token_seen)
        self.assertEqual((m.client_info, m.user_agent, m.device, m.local_user, m.mid, m.routing), original)
        self.assertIn("compatibility descriptor", " ".join(messages))
        self.assertNotIn(TOKEN, " ".join(messages))

    def test_compatibility_refusal_does_not_retry_or_fallback(self):
        t,w,m = fixture(tfa=True, compatibility=True, token_error=-80046)
        t.token_hsc = 400
        gs = a.GrandSlam(m, developer_compatibility=True)
        with self.assertRaisesRegex(a.AuthError, "DeveloperToken.ec=-80046"):
            gs.login(USER, lambda: PASSWORD, lambda: "123456")
        with self.assertRaisesRegex(a.AuthError, "DeveloperToken.AlreadyAttempted"):
            gs._request({"o":"apptokens","u":ADS,"app":[a.APP],"c":CHALLENGE,
                         "t":IDMS,"checksum":b"x"*32}, "DeveloperToken")
        self.assertEqual(t.paths.count("DeveloperToken"), 1)
        self.assertNotIn("DeveloperRead", t.paths)
        self.assertEqual(w.ops.count("start"), 1)

    def test_compatibility_requires_valid_account_grant_and_proof(self):
        for bad_proof, pet, stage in ((True, True, "SrpServerProof"),
                                      (False, False, "DeveloperToken.AccountGrantUnavailable")):
            with self.subTest(stage=stage):
                t,w,m = fixture(compatibility=True, bad_proof=bad_proof)
                if not pet:
                    t.pet_grant = None
                with self.assertRaisesRegex(a.AuthError, stage):
                    a.GrandSlam(m, developer_compatibility=True).login(USER,lambda: PASSWORD,lambda: self.fail())
                self.assertNotIn("DeveloperToken", t.paths)

    def test_compatibility_does_not_relabel_inline_developer_grant(self):
        t,w,m = fixture(compatibility=True)
        t.grants[a.APP] = {"token": TOKEN}
        s = a.GrandSlam(m, developer_compatibility=True).login(USER,lambda: PASSWORD,lambda: self.fail())
        self.assertEqual(s.check_teams(), (1,1))
        self.assertFalse(t.compat_token_seen)
        self.assertNotIn("DeveloperToken", t.paths)

    def test_compatibility_cli_requires_distinct_confirmation_before_worker(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        for answer in ("YES", "compat", ""):
            with self.subTest(answer=answer), patch.object(a,"is_windows_x64",return_value=True), \
                 patch.object(a.sys.stdin, "isatty", return_value=True), \
                 patch("builtins.input", return_value=answer), \
                 patch.object(a,"PipeWorker",side_effect=AssertionError("worker")) as worker, \
                 patch.object(a,"DirectApple",side_effect=AssertionError("network")) as network, \
                 patch.object(a.sys,"argv",["auth","--worker","worker","--worker-sha256","0"*64,
                         "--coreadi","dll","--root","root","--live-developer-compatibility"]), \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(a.main(),1)
                self.assertIn("generic macOS client descriptor",output.getvalue())
                self.assertIn("Canceled", errors.getvalue())
                worker.assert_not_called()
                network.assert_not_called()

    def test_compatibility_cli_affirmative_runs_one_read_only_session(self):
        import io
        from contextlib import redirect_stdout
        t = FakeApple(tfa=True, compatibility=True)
        class Worker(FakeWorker):
            def __init__(self,*args): super().__init__()
            def __enter__(self): return self
            def __exit__(self,*args): pass
        with patch.object(a,"PipeWorker",Worker), patch.object(a,"is_windows_x64",return_value=True), \
             patch.object(a,"DirectApple",return_value=t), \
             patch.object(a.platform,"version",return_value="10.0.12345"), \
             patch.object(a.sys.stdin,"isatty",return_value=True), \
             patch("builtins.input",side_effect=["COMPAT",USER]), \
             patch.object(a,"secret",side_effect=[PASSWORD,"123456"]), \
             patch.object(a.sys,"argv",["auth","--worker","worker","--worker-sha256","0"*64,
                        "--coreadi","dll","--root","root","--live-developer-compatibility"]), \
             redirect_stdout(io.StringIO()) as out:
            self.assertEqual(a.main(),0)
        self.assertEqual(t.paths.count("DeveloperToken"),1)
        self.assertEqual(t.paths[-2:],["DeveloperRead","DeveloperRead"])
        for private in (PASSWORD, TOKEN, PET, IDMS, USER, "123456"):
            self.assertNotIn(private,out.getvalue())
        self.assertIn("First-team free-quota match: yes",out.getvalue())

    def test_compatibility_wrong_code_cannot_request_token(self):
        t,w,m = fixture(tfa=True, wrong_code=True, compatibility=True)
        with self.assertRaisesRegex(a.AuthError,"TwoFactorVerify.ec"):
            a.GrandSlam(m,developer_compatibility=True).login(USER,lambda: PASSWORD,lambda: "123456")
        self.assertNotIn("DeveloperToken",t.paths)

    def test_compatibility_preflight_is_still_native(self):
        t,w,m = fixture(compatibility=True, preflight_ec=-80002)
        gs = a.GrandSlam(m, developer_compatibility=True)
        self.assertEqual(gs.preflight(), -80002)
        self.assertFalse(t.compat_token_seen)
        self.assertNotIn("DeveloperToken", t.paths)

    def test_machine_and_full_srp_developer(self):
        for mode in ("s2k","s2k_fo"):
            with self.subTest(mode=mode):
                t,w,m = fixture(protocol=mode)
                self.assertEqual(w.ops[:3], ["start","finish","otp"])
                s = a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: self.fail("unexpected code"))
                self.assertEqual(s.check_teams(),(1,1))
                self.assertEqual(t.paths[-2:],["DeveloperRead","DeveloperRead"])

    def test_trusted_device_relogin_and_token(self):
        for explicit in (True,False):
            with self.subTest(explicit=explicit):
                t,w,m = fixture(tfa=True,explicit=explicit)
                s = a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
                self.assertTrue(t.verified)
                self.assertEqual(t.paths.count("SignInInit"),2)
                self.assertEqual(t.paths.count("TwoFactorRequest"),0)
                self.assertEqual(s.check_teams(),(1,1))

    def test_authenticated_fragment_and_binary_sessions(self):
        for fmt in ("fragment", "binary"):
            for tfa_status, explicit in (("outer", False), ("session", False), ("action", True)):
                with self.subTest(fmt=fmt, tfa_status=tfa_status, explicit=explicit):
                    t,w,m = fixture(tfa=True, explicit=explicit, spd_format=fmt,
                                    tfa_status=tfa_status, verify_nested=True)
                    prompts = []
                    def enter():
                        prompts.append(t.paths[-1])
                        return "123456"
                    s = a.GrandSlam(m).login(USER, lambda: PASSWORD, enter)
                    self.assertEqual(prompts, ["SignInProof"])
                    self.assertEqual(t.paths.count("TwoFactorRequest"), 0)
                    self.assertEqual(t.paths.count("TwoFactorVerify"), 1)
                    self.assertEqual(s.check_teams(), (1,1))

    def test_dict_fragment_validation_and_stage(self):
        fields = {"adsid": ADS, "GsIdmsToken": IDMS}
        fragment = b"<dict><key>adsid</key><string>123456789</string><key>GsIdmsToken</key><string>fake-idms-token</string></dict>"
        self.assertEqual(a.parse_session(fragment), fields)
        for bad in (b"<dict><key>adsid</key></dict>",
                    fragment + b"<dict/>",
                    b"<dict><!DOCTYPE dict><key>adsid</key><string>test</string></dict>",
                    b"<dict><key>adsid</key><string>first</string><key>adsid</key><string>second</string></dict>"):
            with self.subTest(bad=bad), self.assertRaisesRegex(a.AuthError, "SignInSession"):
                a.parse_session(bad)
        t,w,m = fixture(tfa=True, spd_format="malformed")
        with self.assertRaisesRegex(a.AuthError, "SignInSession.InvalidApplePlist"):
            a.GrandSlam(m).login(USER, lambda: PASSWORD, lambda: self.fail("unexpected prompt"))
        self.assertNotIn("TwoFactorVerify",t.paths)

    def test_explicit_request_only_once_if_needed(self):
        for answers, accepted in ((["REQUEST", "123456"], True),
                                  (["REQUEST", "REQUEST"], False)):
            with self.subTest(accepted=accepted):
                t,w,m = fixture(tfa=True, explicit=True)
                values = iter(answers)
                if accepted:
                    a.GrandSlam(m).login(USER, lambda: PASSWORD, lambda: next(values))
                else:
                    with self.assertRaisesRegex(a.AuthError,"VerificationCodeFormat"):
                        a.GrandSlam(m).login(USER, lambda: PASSWORD, lambda: next(values))
                self.assertEqual(t.paths.count("TwoFactorRequest"),1)
                self.assertEqual(t.paths.count("TwoFactorVerify"),int(accepted))
        t,w,m = fixture(tfa=True, explicit=False)
        with self.assertRaisesRegex(a.AuthError,"VerificationAlreadyRequested"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "REQUEST")
        self.assertNotIn("TwoFactorRequest",t.paths)

    def test_verification_rejects_conflicting_sms_unknown_and_bad_proof(self):
        for opts, error in (({"conflicting_status": True}, "TwoFactorVerify.ConflictingStatus"),
                            ({"tfa_status": "sms"}, "UnsupportedVerification"),
                            ({"tfa_status": "rejected"}, "UnsupportedAppleNextStep"),
                            ({"bad_proof": True}, "SrpServerProof")):
            with self.subTest(opts=opts):
                t,w,m = fixture(tfa=True, spd_format="fragment", **opts)
                with self.assertRaisesRegex(a.AuthError,error):
                    a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456" if "conflicting_status" in opts else self.fail("unexpected code"))
                self.assertNotIn("DeveloperToken",t.paths)
                self.assertEqual(t.paths.count("SignInInit"),1)

    def test_response_parse_stage_no_body_leak(self):
        class Response:
            status=200
            def read(self,n): return b"not-a-plist-sensitive-fixture"
        class Connection:
            def __init__(self,*args,**kw): pass
            def request(self,*args,**kw): pass
            def getresponse(self): return Response()
            def close(self): pass
        root = Path(__file__).resolve().parents[1]/"engine/sideloader/resources/AppleIncRootCertificate.cer"
        t = a.DirectApple(root)
        with patch.object(a.http.client,"HTTPSConnection",Connection):
            with self.assertRaisesRegex(a.AuthError,"^SignInProof.InvalidApplePlist$"):
                t.call(a.LOOKUP,{},stage="SignInProof")

    def test_init_20970_stops_before_password_no_retry(self):
        t,w,m = fixture(init_error=-20970)
        with self.assertRaisesRegex(a.AuthError,"SignInInit.ec=-20970"):
            a.GrandSlam(m).login(USER,lambda: self.fail("password requested prematurely"),
                                lambda: self.fail("unexpected code"))
        self.assertEqual(t.paths, ["Lookup","MachineStart","MachineFinish","SignInInit"])

    def test_preflight_only_one_empty_account_init_even_if_accepted(self):
        for result in (-20970,-80002,-1,0):
            with self.subTest(result=result):
                t,w,m = fixture(preflight_ec=result)
                gs = a.GrandSlam(m)
                self.assertEqual(gs.preflight(), result)
                with self.assertRaisesRegex(a.AuthError,"PreflightAlreadyAttempted"):
                    gs.preflight()
                self.assertEqual(t.paths, ["Lookup","MachineStart","MachineFinish","AccountFreeInit"])
                self.assertEqual(w.ops, ["start","finish","otp","otp"])

    def test_preflight_invalid_status_stops_without_other_requests(self):
        t,w,m = fixture(preflight_ec="not a numeric status")
        gs = a.GrandSlam(m)
        with self.assertRaisesRegex(a.AuthError,"InvalidAppleInteger"):
            gs.preflight()
        with self.assertRaisesRegex(a.AuthError,"PreflightAlreadyAttempted"):
            gs.preflight()
        self.assertEqual(t.paths[-1], "AccountFreeInit")
        self.assertEqual(t.paths.count("AccountFreeInit"), 1)

    def test_preflight_cli_never_prompts_for_account_or_password(self):
        import io
        from contextlib import redirect_stdout
        t = FakeApple(preflight_ec=-20970)
        class Worker(FakeWorker):
            def __init__(self,*args): super().__init__()
            def __enter__(self): return self
            def __exit__(self,*args): pass
        output = io.StringIO()
        with patch.object(a,"PipeWorker",Worker), patch.object(a,"is_windows_x64",return_value=True), \
             patch.object(a,"DirectApple",return_value=t), \
             patch.object(a.platform,"version",return_value="10.0.12345"), \
             patch.object(a.sys.stdin,"isatty",return_value=True), \
             patch("builtins.input",side_effect=["YES"]) as prompt, \
             patch.object(a,"secret",side_effect=AssertionError("secret prompt")), \
             patch.object(a.sys,"argv",["auth","--worker","worker","--worker-sha256","0"*64,
                                     "--coreadi","dll","--root","root","--live-preflight"]), redirect_stdout(output):
            self.assertEqual(a.main(),0)
        self.assertEqual(prompt.call_count,1)
        self.assertIn("Account-free initialization: ec=-20970",output.getvalue())
        self.assertNotIn(USER,output.getvalue())
        self.assertEqual(t.paths,["Lookup","MachineStart","MachineFinish","AccountFreeInit"])

    def test_invalid_init_challenge_stops_before_password(self):
        t,w,m = fixture(invalid_challenge=True)
        with self.assertRaisesRegex(a.AuthError,"SrpServerPublicKey"):
            a.GrandSlam(m).login(USER,lambda: self.fail("password requested prematurely"),
                                lambda: self.fail("unexpected code"))
        self.assertEqual(t.paths[-1], "SignInInit")

    def test_password_prompt_after_init_once_even_with_2fa(self):
        t,w,m = fixture(tfa=True)
        prompts = []
        def password():
            prompts.append(t.paths[-1])
            return PASSWORD
        a.GrandSlam(m).login(USER,password,lambda: "123456")
        self.assertEqual(prompts, ["SignInInit"])
        self.assertEqual(t.paths.count("SignInInit"),2)
        self.assertEqual(t.paths.count("SignInProof"),2)

    def test_bad_server_proof_stops_before_token(self):
        t,w,m = fixture(bad_proof=True)
        with self.assertRaisesRegex(a.AuthError,"SrpServerProof"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: self.fail("must not ask code"))
        self.assertNotIn("DeveloperToken",t.paths)

    def test_inline_developer_grant_after_2fa_only(self):
        t,w,m = fixture(tfa=True, spd_format="fragment")
        t.grants = {a.APP: {"token": TOKEN, "expiry": 4102444800000}}
        messages = []
        session = a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456",messages.append)
        self.assertTrue(t.verified)
        self.assertEqual(t.paths.count("SignInProof"), 2)
        self.assertNotIn("DeveloperToken", t.paths)
        self.assertEqual(session.check_teams(), (1,1))
        for secret in (TOKEN, USER, PASSWORD, ADS, IDMS, "123456"):
            self.assertNotIn(secret, " ".join(messages))

    def test_other_grant_and_developer_refusal_after_2fa(self):
        t,w,m = fixture(tfa=True,token_error=-80046)
        t.grants = {"com.apple.gs.appleid.auth": {"token": "other"}}
        with self.assertRaisesRegex(a.AuthError, "DeveloperToken.ec=-80046"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
        self.assertTrue(t.verified)
        self.assertEqual(t.paths.count("DeveloperToken"),1)
        self.assertNotIn("DeveloperRead",t.paths)

    def test_grant_requires_same_account_and_accepted_verification(self):
        for changed, error in ((True,"VerificationAccountChanged"),(False,"TwoFactorVerify.ec")):
            t,w,m = fixture(tfa=True,wrong_code=not changed)
            t.changed_account = changed
            t.grants = {a.APP: {"token": TOKEN}}
            with self.assertRaisesRegex(a.AuthError,error):
                a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
            self.assertNotIn("DeveloperToken",t.paths)
            self.assertNotIn("DeveloperRead",t.paths)

    def test_bad_developer_grants_rejected(self):
        for grant in ({"token":TOKEN,"expiry":1},{"token":TOKEN,"expiry":True},
                      {"token":""},{"token":"bad\r\nheader"},None):
            with self.assertRaises(a.AuthError):
                a.developer_grant({"t":{a.APP:grant}})

    def test_authenticated_developer_fragment(self):
        t,w,m = fixture()
        t.fragment_token = True
        session = a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: self.fail())
        self.assertEqual(session.check_teams(), (1,1))
        self.assertEqual(t.paths.count("DeveloperToken"),1)

    def test_final_account_grant_required_before_token_exchange(self):
        for grant in (None, {}, {"token": ""}, {"token": "bad\r\nheader"},
                      {"token": PET, "expiry": 1}, {"token": PET, "expiry": True}):
            with self.subTest(grant_present=grant is not None):
                t,w,m = fixture(tfa=True)
                t.pet_grant = grant
                messages = []
                with self.assertRaisesRegex(a.AuthError,"^DeveloperToken.AccountGrantUnavailable$"):
                    a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456",messages.append)
                self.assertTrue(t.verified)
                self.assertEqual(t.paths.count("SignInProof"),2)
                self.assertNotIn("DeveloperToken",t.paths)
                self.assertNotIn("DeveloperRead",t.paths)
                for secret in (PET,USER,PASSWORD,ADS,IDMS,"123456"):
                    self.assertNotIn(secret," ".join(messages))

    def test_fully_authenticated_inline_developer_grant_needs_no_extra_exchange(self):
        t,w,m = fixture(tfa=True)
        t.pet_grant = None
        t.grants = {a.APP: {"token": TOKEN}}
        session = a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
        self.assertEqual(session.check_teams(),(1,1))
        self.assertNotIn("DeveloperToken",t.paths)

    def test_token_challenge_bounds_checked_before_request(self):
        for challenge in (b"", b"x"*4097, "not-binary"):
            t,w,m = fixture()
            t.token_challenge = challenge
            with self.assertRaisesRegex(a.AuthError,"InvalidAppleField"):
                a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: self.fail())
            self.assertNotIn("DeveloperToken",t.paths)

    def test_developer_status_conflict_cannot_reach_team_lookup(self):
        for hsc in (400,434,409,True,"200"):
            t,w,m = fixture()
            t.reply_hsc = hsc
            with self.assertRaises(a.AuthError):
                a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: self.fail())
            self.assertEqual(t.paths.count("DeveloperToken"),1)
            self.assertNotIn("DeveloperRead",t.paths)

    def test_token_exchange_guard_blocks_repeat_and_alternate_scope(self):
        t,w,m = fixture(token_error=-80046)
        gs = a.GrandSlam(m)
        with self.assertRaisesRegex(a.AuthError,"DeveloperToken.RequestScope"):
            gs._request({"o":"apptokens","u":ADS,"app":["another-service"],"c":CHALLENGE,
                         "t":IDMS,"checksum":b"x"*32},"DeveloperToken")
        self.assertNotIn("DeveloperToken",t.paths)
        with self.assertRaisesRegex(a.AuthError,"DeveloperToken.ec=-80046"):
            gs.login(USER,lambda: PASSWORD,lambda: self.fail())
        with self.assertRaisesRegex(a.AuthError,"DeveloperToken.AlreadyAttempted"):
            gs._request({"o":"apptokens","u":ADS,"app":[a.APP],"c":CHALLENGE,
                         "t":IDMS,"checksum":b"x"*32},"DeveloperToken")
        self.assertEqual(t.paths.count("DeveloperToken"),1)

    def test_apple_resync_refusal_is_not_retried_or_reprovisioned(self):
        t,w,m = fixture(token_error=-22421)
        t.token_hsc = 434
        with self.assertRaisesRegex(a.AuthError,"DeveloperToken.ec=-22421"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: self.fail())
        self.assertEqual(t.paths.count("DeveloperToken"),1)
        self.assertEqual(w.ops.count("start"),1)
        self.assertEqual(w.ops.count("finish"),1)
        self.assertNotIn("DeveloperRead",t.paths)

    def test_srp_snapshot_is_challenge_bound_with_fresh_2fa_and_token(self):
        for tfa in (False, True):
            with self.subTest(tfa=tfa):
                t,w,m = fixture(tfa=tfa)
                clock = iter(f"2027-01-02T00:00:{n:02}Z" for n in range(20))
                with patch.object(a,"utc",side_effect=lambda: next(clock)):
                    a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
                # FakeApple independently asserts exact header and CPD identity
                # within each SRP pair and unique proofs for other transactions.
                self.assertEqual(t.paths.count("SignInInit"),1+int(tfa))
                self.assertEqual(t.paths.count("SignInProof"),1+int(tfa))
                self.assertEqual(t.paths.count("DeveloperToken"),1)
                self.assertEqual(w.ops.count("otp"),3+2*int(tfa))
                self.assertEqual(len(t.seen_otp),2+2*int(tfa))

    def test_srp_snapshot_not_accepted_for_developer_exchange(self):
        t,w,m = fixture()
        gs = a.GrandSlam(m)
        with self.assertRaisesRegex(a.AuthError,"SrpSnapshotScope"):
            gs._request({"o": "apptokens"}, "DeveloperToken", snapshot=m.account_headers())
        with self.assertRaisesRegex(a.AuthError,"SrpSnapshotScope"):
            gs._request({"o": "apptokens"}, "SignInProof", snapshot=m.account_headers())
        self.assertEqual(t.paths,["Lookup","MachineStart","MachineFinish"])

    def test_developer_refusal_only_reports_safe_numeric_class(self):
        for hsc in (400, None, "sensitive-fixture-header", True, -1):
            with self.subTest(hsc=hsc):
                t,w,m = fixture(tfa=True,token_error=-80046)
                t.token_hsc = hsc
                messages = []
                with self.assertRaisesRegex(a.AuthError,"^DeveloperToken.ec=-80046$"):
                    a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456",messages.append)
                self.assertEqual(t.paths.count("DeveloperToken"),1)
                self.assertNotIn("DeveloperRead", t.paths)
                log = " ".join(messages)
                self.assertNotIn("sensitive-fixture",log)
                self.assertEqual("hsc=400" in log,hsc == 400)

    def test_developer_rejection_not_retried(self):
        t,w,m = fixture(token_error=-80046)
        with self.assertRaisesRegex(a.AuthError,"DeveloperToken.ec=-80046"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "")
        self.assertEqual(t.paths.count("DeveloperToken"),1)
        self.assertNotIn("DeveloperRead",t.paths)

    def test_wrong_code_stops(self):
        t,w,m = fixture(tfa=True,wrong_code=True)
        with self.assertRaisesRegex(a.AuthError,"TwoFactorVerify.ec=-21669"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
        self.assertEqual(t.paths.count("SignInInit"),1)

    def test_repeated_code_request_stops(self):
        t,w,m = fixture(tfa=True,repeated_tfa=True)
        with self.assertRaisesRegex(a.AuthError,"RepeatedVerificationRequired"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "123456")
        self.assertEqual(t.paths.count("TwoFactorVerify"),1)

    def test_tampered_gcm_token_rejected(self):
        t,w,m = fixture(tamper_token=True)
        with self.assertRaisesRegex(a.AuthError,"DeveloperTokenAuthentication"):
            a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "")

    def test_paid_or_unknown_quota_not_accepted(self):
        t,w,m = fixture(quota=100)
        self.assertEqual(a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "").check_teams(),(1,0))

    def test_no_account_mutation_methods(self):
        t,w,m = fixture()
        s = a.GrandSlam(m).login(USER,lambda: PASSWORD,lambda: "")
        for op in ("ios/addDevice","ios/submitDevelopmentCSR","ios/addAppId","ios/downloadTeamProvisioningProfile"):
            with self.assertRaisesRegex(a.AuthError,"DeveloperReadOnly"): s.developer(op)
        with self.assertRaises(a.AuthError): s.developer("listTeams",clientId="wrong")

    def test_untrusted_url_bag_never_contacted(self):
        t,w = FakeApple(invalid_bag=True), FakeWorker()
        m = a.Machine(t,w,"<PC> <Windows;10.0(0,0);TEST> <fixture>","fixture/1")
        with self.assertRaisesRegex(a.AuthError,"UnexpectedAppleEndpoint"): m.provision()
        self.assertEqual(t.paths,["Lookup"])
        self.assertEqual(w.ops,[])

    def test_unsafe_endpoint_and_fields(self):
        for u in ("http://gsa.apple.com/a","https://gsa.apple.com.evil.invalid/a",
                  "https://gsa.apple.com:999/a","https://someone@gsa.apple.com/a",
                  "https://gsd.apple.com//evil.invalid/a","https://gsa.apple.com/a#x"):
            with self.subTest(u=u), self.assertRaises(a.AuthError): a.endpoint(u,a.GSA_HOSTS)
        with self.assertRaises(a.AuthError): a.decode("!")
        with self.assertRaises(a.AuthError): a.decode("")
        with self.assertRaises(a.AuthError): a.decode("A"*a.MAX_FRAME)
        raw = b"<plist><dict><key>ec</key><integer>0</integer><key>ec</key><integer>1</integer></dict></plist>"
        with self.assertRaises(a.AuthError): a.parse(raw)
        srp = a.Srp(exponent=19)
        with self.assertRaises(a.AuthError): srp.proof(USER,PASSWORD,"s2k",SALT,b"\0",1000)
        with self.assertRaises(a.AuthError): srp.proof(USER,PASSWORD,"s2k",SALT,b"\x01",2_000_001)

    def test_pin_rejected_before_worker(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"CoreADI.dll"
            p.write_bytes(b"wrong")
            with self.assertRaisesRegex(a.AuthError,"CoreADIPinMismatch"): a.verify_binary(p)

    def test_tls_context_accepts_only_verified_root_file(self):
        root = Path(__file__).resolve().parents[1]/"engine/sideloader/resources/AppleIncRootCertificate.cer"
        transport = a.DirectApple(root)
        self.assertTrue(transport.gsa_tls.check_hostname)
        self.assertEqual(transport.gsa_tls.verify_mode,a.ssl.CERT_REQUIRED)
        self.assertTrue(transport.dev_tls.check_hostname)
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"untrusted.cer"; p.write_bytes(b"wrong")
            with self.assertRaisesRegex(a.AuthError,"AppleRootPinMismatch"): a.DirectApple(p)

    def test_tls_key_logging_not_enabled_from_environment(self):
        root = Path(__file__).resolve().parents[1]/"engine/sideloader/resources/AppleIncRootCertificate.cer"
        with tempfile.TemporaryDirectory() as td:
            keylog = Path(td)/"must-not-be-created.log"
            with patch.dict(os.environ, {"SSLKEYLOGFILE": str(keylog)}):
                transport = a.DirectApple(root)
            for context in (transport.gsa_tls, transport.dev_tls):
                self.assertIsNone(context.keylog_filename)
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, a.ssl.CERT_REQUIRED)
            self.assertFalse(keylog.exists())

    def test_http_redirect_is_not_followed_and_secrets_not_reported(self):
        class Response:
            status=302
        class Connection:
            instances=[]
            def __init__(self,*args,**kw): self.instances.append(self)
            def request(self,*args,**kw): pass
            def getresponse(self): return Response()
            def close(self): pass
        root = Path(__file__).resolve().parents[1]/"engine/sideloader/resources/AppleIncRootCertificate.cer"
        t=a.DirectApple(root)
        with patch.object(a.http.client,"HTTPSConnection",Connection):
            with self.assertRaisesRegex(a.AuthError,"Apple.HTTP302"):
                t.call(a.LOOKUP,{"X-Apple-GS-Token":"not-printed"})
        self.assertEqual(len(Connection.instances),1)

    @unittest.skipIf(os.name=="nt","Synthetic shebang helper for offline Linux; Windows worker not compiled")
    def test_private_child_pipes(self):
        script = """#!/usr/bin/env python3
import json,sys
print(json.dumps({'ok':True,'stage':'fresh'}),flush=True)
for line in sys.stdin:
    val=json.loads(line)
    print(json.dumps({'ok':True,'op':val['op']}),flush=True)
"""
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"localsideload-adi-worker";p.write_text(script);p.chmod(0o700)
            with patch.object(a,"verify_binary"):
                with a.PipeWorker(p,Path(td)/"CoreADI.dll",hashlib.sha256(p.read_bytes()).hexdigest()) as w:
                    self.assertEqual(w.call("otp"),{"ok":True,"op":"otp"})
            self.assertIsNotNone(w.child.poll())

    @unittest.skipIf(os.name=="nt","Synthetic Linux helper")
    def test_wrong_worker_pin_and_bad_response_stop(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"localsideload-adi-worker"
            p.write_text("#!/usr/bin/env python3\nprint('not-json',flush=True)\n")
            p.chmod(0o700)
            with patch.object(a,"verify_binary"):
                with self.assertRaisesRegex(a.AuthError,"WorkerHashMismatch"):
                    a.PipeWorker(p,Path(td)/"CoreADI.dll","0"*64)
                with self.assertRaises(a.AuthError):
                    a.PipeWorker(p,Path(td)/"CoreADI.dll",hashlib.sha256(p.read_bytes()).hexdigest())

    def test_otp_and_routing_change_rejected(self):
        _,w,m=fixture()
        with patch.object(w,"call",return_value={"ok":True,"routing":999,"mid":a.b64(FIXTURE_MID),"otp":a.b64(fixture_otp())}):
            with self.assertRaisesRegex(a.AuthError,"MachineRoutingChanged"): m.headers()
        with patch.object(w,"call",return_value={"ok":True,"routing":12345,"mid":a.b64(b"x"*60),"otp":a.b64(fixture_otp())}):
            with self.assertRaisesRegex(a.AuthError,"MachineIdChanged"): m.headers()

    def test_invalid_native_windows_envelopes_never_sent(self):
        for mid, otp, code in (
            (b"m"*59, fixture_otp(), "MachineIdLength"),
            (FIXTURE_MID, b"x"*16, "WindowsOtpEnvelopeFormat"),
            (FIXTURE_MID, fixture_otp(platform=1), "WindowsOtpEnvelopeFormat"),
            (FIXTURE_MID, fixture_otp(platform=4), "WindowsOtpEnvelopeFormat"),
            (FIXTURE_MID, fixture_otp(version=4), "WindowsOtpEnvelopeFormat"),
            (FIXTURE_MID, fixture_otp()[:4]+b"\0"*4+fixture_otp()[8:], "WindowsOtpEnvelopeFormat"),
        ):
            with self.subTest(code=code, length=len(otp)):
                t,w,m=fixture(preflight_ec=-80002)
                with patch.object(w,"call",return_value={"ok":True,"routing":12345,
                             "mid":a.b64(mid),"otp":a.b64(otp)}):
                    with self.assertRaisesRegex(a.AuthError,code):
                        a.GrandSlam(m).preflight()
                self.assertEqual(t.paths,["Lookup","MachineStart","MachineFinish"])


    def test_offline_mode_does_not_start_any_network(self):
        import io
        from contextlib import redirect_stdout
        class Worker:
            def __init__(self,*args): pass
            def __enter__(self): return self
            def __exit__(self,*args): pass
        with patch.object(a,"PipeWorker",Worker), patch.object(a,"is_windows_x64",return_value=True), \
             patch.object(a,"DirectApple",side_effect=AssertionError("network")), \
             patch.object(a.sys,"argv",["auth","--worker","worker","--worker-sha256","0"*64,
                                     "--coreadi","dll","--root","root","--offline"]), redirect_stdout(io.StringIO()):
            self.assertEqual(a.main(),0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
