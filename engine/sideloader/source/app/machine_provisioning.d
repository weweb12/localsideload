// Based on the pinned Dadoum/Provision machine-provisioning flow.
// LocalSideload: explicit HTTP/response checks, safe stage diagnostics, no relay.
module app.machine_provisioning;

import std.base64 : Base64;
import std.conv : to;
import std.datetime : dur;
import std.datetime.systime : Clock;
import std.stdio : writeln, stdout;

import plist;
import provision;
import requests;

class LocalProvisionFailure : Exception {
    immutable string diagnostic;
    this(string diagnostic) {
        super(diagnostic);
        this.diagnostic = diagnostic;
    }
}

private void requireField(bool condition, string stage, string reason) {
    if (!condition) throw new LocalProvisionFailure(stage ~ "." ~ reason);
}

private void phase(int percentage, string message) {
    writeln("LOCAL_PROGRESS|", percentage, "|", message);
    stdout.flush();
}

// The patched requests layer independently enforces Apple HTTPS endpoints,
// certificate/hostname validation, zero redirects and the pinned CA bundle.
private PlistDict checkedReply(Response response, string stage) {
    if (response.code != 200) {
        string suffix = ".Unreadable";
        try {
            auto errorBody = response.responseBody().data!string();
            if (!errorBody.length) suffix = ".Empty";
            else if (errorBody.length <= 1048576)
                suffix = failureCode(cast(PlistDict) Plist.fromXml(errorBody));
        } catch (Exception) {}
        throw new LocalProvisionFailure(stage ~ ".HTTP" ~ to!string(response.code) ~ suffix);
    }
    auto content = response.responseBody().data!string();
    requireField(content.length != 0 && content.length <= 1024 * 1024, stage, "BodySize");
    auto root = cast(PlistDict) Plist.fromXml(content);
    requireField(root !is null, stage, "InvalidPlist");
    return root;
}

private Plist optionalField(PlistDict dictionary, string name) {
    if (dictionary is null) return null;
    return name in dictionary;
}

private PlistDict requiredDict(PlistDict dictionary, string name, string stage) {
    auto value = cast(PlistDict) optionalField(dictionary, name);
    requireField(value !is null, stage, "MissingDict." ~ name);
    return value;
}

private string requiredString(PlistDict dictionary, string name, string stage) {
    auto value = cast(PlistString) optionalField(dictionary, name);
    requireField(value !is null, stage, "MissingString." ~ name);
    auto result = value.native();
    requireField(result.length != 0, stage, "EmptyString." ~ name);
    return result;
}

// Apple may omit a status dictionary on a success response. If it does
// include an error code, require zero; do not expose arbitrary error messages.
private void checkAppleStatus(PlistDict dictionary, string stage) {
    auto statusNode = optionalField(dictionary, "Status");
    auto status = dictionary;
    if (statusNode !is null) {
        status = cast(PlistDict) statusNode;
        requireField(status !is null, stage, "InvalidStatus");
    }
    auto code = optionalField(status, "ec");
    if (code is null) return;
    long numeric = 0;
    auto uintCode = cast(PlistUint) code;
    auto stringCode = cast(PlistString) code;
    if (uintCode !is null) numeric = cast(long) uintCode.native();
    else if (stringCode !is null) {
        try { numeric = to!long(stringCode.native()); }
        catch (Exception) { throw new LocalProvisionFailure(stage ~ ".InvalidStatusCode"); }
    } else throw new LocalProvisionFailure(stage ~ ".InvalidStatusCode");
    requireField(numeric == 0, stage, "AppleStatus" ~ to!string(numeric));
}

// Only fixed field names and parsed integers may leave this function.
private string failureCode(PlistDict root) {
    if (root is null) return ".NonPlist";
    auto reply = cast(PlistDict) optionalField(root, "Response");
    foreach (node; [cast(PlistDict) optionalField(reply, "Status"), reply,
                   cast(PlistDict) optionalField(root, "Status"), root]) {
        foreach (key; ["ec", "errorCode", "hsc"]) {
            auto field = optionalField(node, key);
            auto num = cast(PlistUint) field;
            auto str = cast(PlistString) field;
            long n;
            if (num !is null) n = cast(long) num.native();
            else if (str !is null) {
                try { n = to!long(str.native()); } catch (Exception) { continue; }
            } else continue;
            if (n != 0 && n >= -2147483648L && n <= 2147483647L)
                return "." ~ key ~ "." ~ to!string(n);
        }
    }
    return ".NoCode";
}

private string appleTime() {
    auto time = Clock.currTime();
    time.fracSecs = dur!"msecs"(0);
    return time.toISOExtString();
}

private enum emptyRequest = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Header</key><dict/><key>Request</key><dict/></dict></plist>`;

void provisionLocalMachine(ADI adi, Device device, ulong dsId) {
    string stage = "Lookup";
    try {
        phase(5, "Checking Apple provisioning endpoint");
        Request request = Request();
        request.sslSetVerifyPeer(true);
        request.maxContentLength = 1024 * 1024;
        request.timeout = dur!"seconds"(30);
        request.addHeaders([
            "User-Agent": "akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0",
            "Content-Type": "application/x-www-form-urlencoded",
            "Connection": "keep-alive",
            "X-Mme-Device-Id": device.uniqueDeviceIdentifier,
            "X-MMe-Client-Info": device.serverFriendlyDescription,
            "X-Apple-I-MD-LU": device.localUserUUID,
            "X-Apple-Client-App-Name": "Setup",
        ]);
        auto urlRoot = checkedReply(request.get("https://gsa.apple.com/grandslam/GsService2/lookup"), stage);
        checkAppleStatus(urlRoot, stage);
        auto urls = requiredDict(urlRoot, "urls", stage);
        auto startUrl = requiredString(urls, "midStartProvisioning", stage);
        auto finishUrl = requiredString(urls, "midFinishProvisioning", stage);

        stage = "Start";
        phase(10, "Requesting Apple machine-provisioning challenge");
        request.headers["X-Apple-I-Client-Time"] = appleTime();
        auto startRoot = checkedReply(request.post(startUrl, emptyRequest, "application/x-www-form-urlencoded"), stage);
        checkAppleStatus(startRoot, stage);
        auto startResponse = requiredDict(startRoot, "Response", stage);
        checkAppleStatus(startResponse, stage);
        auto challenge = Base64.decode(requiredString(startResponse, "spim", stage));
        requireField(challenge.length != 0, stage, "EmptyChallenge");

        stage = "ADIChallenge";
        phase(15, "Processing the challenge locally");
        scope cpim = adi.startProvisioning(dsId, challenge);
        scope (failure) try { adi.destroyProvisioning(cpim.session); } catch (Throwable) {}
        requireField(cpim.clientProvisioningIntermediateMetadata.length != 0, stage, "EmptyClientChallenge");

        stage = "Finish";
        phase(20, "Completing Apple machine provisioning");
        request.headers["X-Apple-I-Client-Time"] = appleTime();
        auto finishBody = dict("Header", dict(), "Request",
            dict("cpim", Base64.encode(cpim.clientProvisioningIntermediateMetadata))).toXml();
        auto finishRoot = checkedReply(request.post(finishUrl, finishBody, "application/x-www-form-urlencoded"), stage);
        checkAppleStatus(finishRoot, stage);
        auto finishResponse = requiredDict(finishRoot, "Response", stage);
        checkAppleStatus(finishResponse, stage);
        // RINFO was previously required even though the ADI finish API does
        // not take it. Do not fail solely because optional routing metadata is
        // absent or has changed type. Still require both Apple-issued values.
        auto ptm = Base64.decode(requiredString(finishResponse, "ptm", stage));
        auto tk = Base64.decode(requiredString(finishResponse, "tk", stage));
        requireField(ptm.length != 0 && tk.length != 0, stage, "EmptyTokenData");
        stage = "ADIFinish";
        adi.endProvisioning(cpim.session, ptm, tk);
        stage = "Verify";
        requireField(adi.isMachineProvisioned(dsId), stage, "NotProvisioned");
        phase(25, "Machine provisioned. Apple Account sign-in is next.");
    } catch (LocalProvisionFailure error) {
        throw error;
    } catch (Exception error) {
        // Exception messages may contain private response data. Class names
        // and fixed stage identifiers are the only information sent to the UI.
        throw new LocalProvisionFailure(stage ~ "." ~ typeid(error).name);
    }
}

// Local, synthetic plist tests. No Apple connection, account or iPhone.
int testLocalProvisioning() {
    // Exercise the exact endpoint policy linked into the release engine,
    // rather than separately invoking the compiler in debug mode.
    import requests.local_policy : testLocalEndpointPolicy;
    testLocalEndpointPolicy();
    writeln("LOCAL_CHECK|endpoint-policy-tests-ok"); stdout.flush();
    requireField(failureCode(dict("Response", dict("Status", dict("ec", "-123", "em", "private")))) == ".ec.-123", "Test", "NestedCode");
    requireField(failureCode(dict("ec", "private")) == ".NoCode", "Test", "UnsafeCode");
    requireField(failureCode(null) == ".NonPlist", "Test", "NonPlist");
    auto fixture = dict("urls", dict("midStartProvisioning", "https://gsa.apple.com/start",
        "midFinishProvisioning", "https://gsa.apple.com/finish"));
    auto root = cast(PlistDict) Plist.fromXml(fixture.toXml());
    auto urls = requiredDict(root, "urls", "Test");
    requireField(requiredString(urls, "midStartProvisioning", "Test") == "https://gsa.apple.com/start", "Test", "UnexpectedURL");
    bool rejected = false;
    try { requiredString(urls, "missing", "Test"); }
    catch (LocalProvisionFailure error) { rejected = error.diagnostic == "Test.MissingString.missing"; }
    requireField(rejected, "Test", "MissingFieldAccepted");
    auto response = dict("Response", dict("ptm", "cHRt", "tk", "dGs="));
    auto payload = requiredDict(response, "Response", "Test");
    requireField(Base64.decode(requiredString(payload, "ptm", "Test")).length == 3, "Test", "BadTokenFixture");
    requireField(Base64.decode(requiredString(payload, "tk", "Test")).length == 2, "Test", "BadKeyFixture");
    checkAppleStatus(dict("Status", dict("ec", "0")), "Test");
    rejected = false;
    try { checkAppleStatus(dict("Status", dict("ec", "-123")), "Test"); }
    catch (LocalProvisionFailure error) { rejected = error.diagnostic == "Test.AppleStatus-123"; }
    requireField(rejected, "Test", "AppleFailureAccepted");
    writeln("LOCAL_CHECK|provisioning-tests-ok"); stdout.flush();
    return 0;
}
