module sideload.certificateidentity;

import botan.cert.x509.x509cert;
import memutils.vector;
import std.base64 : Base64;
import std.exception : enforce;
import std.stdio : readln, writeln, stdout;
import std.string : chomp;

struct ProvisioningProfile {
    ubyte[] encodedProfile;
    ubyte[] content;
}

// A one-operation pipe to the parent. No Apple ID, PFX or password is received.
class CertificateIdentity {
    X509Certificate certificate = void;
    this(ubyte[] der) {
        certificate = X509Certificate(Vector!ubyte(der), false);
    }
    Vector!ubyte signAttributes(ubyte[] attributes) {
        writeln("SIGN|", Base64.encode(attributes));
        stdout.flush();
        auto result = Base64.decode(readln().chomp());
        enforce(result.length == 256, "Expected an RSA-2048 signature.");
        return Vector!ubyte(result);
    }
}
