module requests.local_policy;
import std.algorithm : endsWith;
import std.uni : toLower;

/// Runtime HTTP client policy. Does not claim to constrain arbitrary native libraries.
bool allowedAppleEndpoint(string scheme, string host, ushort port, string username, string password) pure {
    string h = host.toLower();
    return scheme == "https" && port == 443 &&
        username.length == 0 && password.length == 0 &&
        (h == "apple.com" || h.endsWith(".apple.com") ||
         h == "mzstatic.com" || h.endsWith(".mzstatic.com"));
}

// Also invoked by the release executable's credential-free self-test.
// Unlike assert, enforce retains these checks in release builds.
void testLocalEndpointPolicy() {
    import std.exception : enforce;
    enforce(allowedAppleEndpoint("https", "gsa.apple.com", 443, "", ""));
    enforce(allowedAppleEndpoint("https", "developerservices2.apple.com", 443, "", ""));
    enforce(allowedAppleEndpoint("https", "apps.mzstatic.com", 443, "", ""));
    enforce(allowedAppleEndpoint("https", "APPLE.COM", 443, "", ""));
    enforce(!allowedAppleEndpoint("http", "gsa.apple.com", 80, "", ""));
    enforce(!allowedAppleEndpoint("https", "apple.com.evil.test", 443, "", ""));
    enforce(!allowedAppleEndpoint("https", "fakeapple.com", 443, "", ""));
    enforce(!allowedAppleEndpoint("https", "relay.example", 443, "", ""));
    enforce(!allowedAppleEndpoint("https", "gsa.apple.com", 444, "", ""));
    enforce(!allowedAppleEndpoint("https", "gsa.apple.com", 443, "fake", ""));
    enforce(!allowedAppleEndpoint("https", "gsa.apple.com", 443, "", "fake"));
    enforce(!allowedAppleEndpoint("https", "127.0.0.1", 443, "", ""));
}

unittest { testLocalEndpointPolicy(); }
