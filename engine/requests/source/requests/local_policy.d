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

unittest {
    assert(allowedAppleEndpoint("https", "gsa.apple.com", 443, "", ""));
    assert(allowedAppleEndpoint("https", "developerservices2.apple.com", 443, "", ""));
    assert(allowedAppleEndpoint("https", "apps.mzstatic.com", 443, "", ""));
    assert(allowedAppleEndpoint("https", "APPLE.COM", 443, "", ""));
    assert(!allowedAppleEndpoint("http", "gsa.apple.com", 80, "", ""));
    assert(!allowedAppleEndpoint("https", "apple.com.evil.test", 443, "", ""));
    assert(!allowedAppleEndpoint("https", "fakeapple.com", 443, "", ""));
    assert(!allowedAppleEndpoint("https", "relay.example", 443, "", ""));
    assert(!allowedAppleEndpoint("https", "gsa.apple.com", 444, "", ""));
    assert(!allowedAppleEndpoint("https", "gsa.apple.com", 443, "fake", ""));
    assert(!allowedAppleEndpoint("https", "gsa.apple.com", 443, "", "fake"));
    assert(!allowedAppleEndpoint("https", "127.0.0.1", 443, "", ""));
}
