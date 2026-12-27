module sideload;

import std.algorithm.iteration;
import std.algorithm.searching;
import std.array;
import std.uuid : randomUUID;
import std.stdio : File;
import std.algorithm.comparison : min;
import std.conv;
import std.datetime;
import file = std.file;
import std.format;
import std.path;
import std.uni;
import std.stdio : writeln, stdout;
import std.process : environment;
import std.exception : enforce;

import slf4d;

import plist;

import imobiledevice;

import server.developersession;

public import sideload.application;
public import sideload.bundle;
import sideload.certificateidentity;
import sideload.sign;

import utils;

void sideloadFull(
    string configurationPath,
    iDevice device,
    DeveloperSession developer,
    Application app,
    void delegate(double progress, string action) progressCallback,
    bool isMultithreaded = false,
) {
    enum STEP_COUNT = 9.0;
    auto log = getLogger();


    // select the first development team
    progressCallback(0 / STEP_COUNT, "Fetching development teams");
    auto teams = developer.listTeams().unwrap();
    enforce(teams.length == 1, "Only an account with one development team is supported for safe identity preservation.");
    auto team = teams[0];
    auto expectedTeam = environment.get("LOCAL_SIDELOAD_EXPECTED_TEAM", "");
    if (expectedTeam.length)
        enforce(expectedTeam == team.teamId, "Signing team mismatch; refresh refused.");

    string mainAppBundleId = app.bundleIdentifier();
    string mainAppIdStr = mainAppBundleId ~ "." ~ team.teamId;
    auto expectedBundle = environment.get("LOCAL_SIDELOAD_EXPECTED_BUNDLE", "");
    bool refreshing = expectedBundle.length != 0;
    enforce(refreshing == (expectedTeam.length != 0), "Incomplete refresh identity.");
    if (refreshing)
        enforce(expectedBundle == mainAppIdStr, "App bundle identity mismatch; refresh refused.");
    // Check before any certificate/App ID mutations. Never replace an unrecorded app.
    scope lockdownClient = new LockdowndClient(device, "localsideload.app_install");
    scope installationProxyService = lockdownClient.startService("com.apple.mobile.installation_proxy");
    scope installationProxyClient = new InstallationProxyClient(device, installationProxyService);
    enforce(installationProxyClient.hasApplication(mainAppIdStr) == refreshing,
        "Installation state differs from requested operation. Use recorded refresh for an existing app.");

    // list development devices from the account
    progressCallback(1 / STEP_COUNT, "List account's development devices");
    auto devices = developer.listDevices!iOS(team).unwrap();
    auto deviceUdid = device.udid();

    // if the current device is not registered as a development device for this account, do it!
    if (!devices.any!((device) => device.deviceNumber == deviceUdid)) {
        progressCallback(2 / STEP_COUNT, "Register the current device as a development device");
        scope lockdown = new LockdowndClient(device, "sideloader.developer");
        auto deviceName = lockdown.deviceName();
        developer.addDevice!iOS(team, deviceName, deviceUdid).unwrap();
    }

    // create a certificate for the developer
    progressCallback(3 / STEP_COUNT, "Generating a certificate for Sideloader");
    auto certIdentity = new CertificateIdentity(configurationPath, developer);

    // check if we registered an app id for it (if not create it)
    progressCallback(4 / STEP_COUNT, "Creating App IDs for the application");
    app.bundleIdentifier = mainAppIdStr;
    string mainAppName = app.bundleName();

    auto listAppIdResponse = developer.listAppIds!iOS(team).unwrap();

    auto appExtensions = app.appExtensions();

    foreach (ref plugin; appExtensions) {
        string pluginBundleIdentifier = plugin.bundleIdentifier();
        assertBundle(
            pluginBundleIdentifier.startsWith(mainAppBundleId) &&
            pluginBundleIdentifier.length > mainAppBundleId.length,
            "Plug-ins are not formed with the main app bundle identifier"
        );
        plugin.bundleIdentifier = mainAppIdStr ~ pluginBundleIdentifier[mainAppBundleId.length..$];
    }

    auto bundlesWithAppID = app ~ appExtensions;

    log.debugF!"App IDs needed: %-(%s, %)"(bundlesWithAppID.map!((b) => b.bundleIdentifier()).array());

    // Search which App IDs have to be registered (we don't want to start registering App IDs if we don't
    // have enough of them to register them all!! otherwise we will waste their precious App IDs)
    auto appIdsToRegister = bundlesWithAppID.filter!((bundle) => !listAppIdResponse.appIds.canFind!((a) => a.identifier == bundle.bundleIdentifier())).array();

    if (appIdsToRegister.length > listAppIdResponse.availableQuantity) {
        auto minDate = listAppIdResponse.appIds.map!((appId) => appId.expirationDate).minElement();
        throw new NoAppIdRemainingException(minDate);
    }

    foreach (bundle; appIdsToRegister) {
        auto appIdName = bundle.bundleName.filter!((dchar c) => c.isAlphaNum).array().to!string();
        if (appIdName.length == 0) {
            appIdName = bundle.bundleIdentifier;
        }
        log.infoF!"Creating App ID `%s` for the bundle `%s`..."(appIdName, bundle.bundleIdentifier);
        developer.addAppId!iOS(team, bundle.bundleIdentifier, appIdName).unwrap();
        log.info("OK.");
    }
    listAppIdResponse = developer.listAppIds!iOS(team).unwrap();
    auto appIds = listAppIdResponse.appIds.filter!((appId) => bundlesWithAppID.canFind!((bundle) => appId.identifier == bundle.bundleIdentifier())).array();

    // Ordinary personal-team provisioning: do not request app-group capability for every IPA.
    // Apps that require unsupported special entitlements are not supported.
    progressCallback(5 / STEP_COUNT, "Requesting development profiles");
    ProvisioningProfile[string] provisioningProfiles;
    foreach (appId; appIds) {
        provisioningProfiles[appId.identifier] = developer.downloadTeamProvisioningProfile!iOS(team, appId).unwrap();
    }
    enforce(provisioningProfiles.length == bundlesWithAppID.length, "Missing provisioning profiles.");

    // sign the app with all the retrieved material!
    progressCallback(7 / STEP_COUNT, "Signing the application bundle");
    double accumulator = 0;
    sign(app, certIdentity, provisioningProfiles, (progress) => progressCallback((7 + (accumulator += progress)) / STEP_COUNT, "Signing the application bundle"));

    // connect to the device's installation daemon and send to it the signed app
    double progress = 8 / STEP_COUNT;
    progressCallback(progress, "Installing the application on the device");

    scope misagentService = lockdownClient.startService("com.apple.misagent");
    scope misagentClient = new MisagentClient(device, misagentService);

    scope afcService = lockdownClient.startService(AFC_SERVICE_NAME);
    scope afcClient = new AFCClient(device, afcService);

    // Do not erase shared PublicStaging. Own exactly one randomly named directory.
    string baseStaging = "PublicStaging";
    string[] props;
    if (afcClient.getFileInfo(baseStaging, props) != AFCError.AFC_E_SUCCESS)
        afcClient.makeDirectory(baseStaging).assertSuccess();
    string stagingDir = baseStaging ~ "/LocalSideload-" ~ randomUUID().toString();
    afcClient.makeDirectory(stagingDir).assertSuccess();
    bool installStarted = false;
    bool installConfirmed = false;
    void cleanupStaging() {
        try { afcClient.removePathAndContents(stagingDir); } catch (Exception) {}
    }
    scope(exit) { if (!installStarted || installConfirmed) cleanupStaging(); }
    auto options = dict("PackageType", "Developer");
    auto remoteAppFolder = stagingDir.buildPath(baseName(app.bundleDir)).toForwardSlashes();
    afcClient.makeDirectory(remoteAppFolder).assertSuccess();

    auto files = file.dirEntries(app.bundleDir, file.SpanMode.breadth).array();
    // 75% of the last step is sending the files.
    auto transferStep = 3 / (STEP_COUNT * files.length * 4);

    foreach (f; files) {
        auto remotePath = remoteAppFolder.buildPath(f.asRelativePath(app.bundleDir).array()).toForwardSlashes();
        if (f.isDir()) {
            afcClient.makeDirectory(remotePath).assertSuccess();
        } else {
            auto remoteFile = afcClient.open(remotePath, AFCFileMode.AFC_FOPEN_WRONLY);
            scope(exit) afcClient.close(remoteFile);

            auto localFile = File(f.name, "rb");
            ubyte[] buffer = new ubyte[1024 * 1024];
            while (true) {
                auto chunk = localFile.rawRead(buffer);
                if (chunk.empty) break;
                size_t offset = 0;
                while (offset < chunk.length) {
                    auto written = afcClient.write(remoteFile, chunk[offset .. $]);
                    enforce(written > 0 && written <= chunk.length - offset, "Invalid USB write result.");
                    offset += written;
                }
            }
        }
        progress += transferStep;
        progressCallback(progress, "Installing the application on the device (Transfer)");
    }

    // This is negligible in terms of time
    foreach (profile; provisioningProfiles.values()) {
        misagentClient.install(new PlistData(profile.encodedProfile));
    }

    // Re-check just before invoking the device operation.
    enforce(installationProxyClient.hasApplication(mainAppIdStr) == refreshing,
        "App installation state changed.");
    installStarted = true;
    installationProxyClient.installOrUpgrade(remoteAppFolder, options, refreshing);
    enforce(installationProxyClient.hasApplication(mainAppIdStr), "Device did not report the installed app.");
    installConfirmed = true;

    progressCallback(1.0, "Done!");
    writeln("LOCAL_RESULT|", team.teamId, "|", mainAppIdStr, "|", deviceUdid); stdout.flush();
}

class NoAppIdRemainingException: Exception {
    this(DateTime minExpirationDate, string file = __FILE__, int line = __LINE__) {
        super(format!"Cannot make any more app ID, you have to wait until %s to get a new app ID"(minExpirationDate.toSimpleString()), file, line);
    }
}

class AppInstallationException: Exception {
    this(string error, string description, long detail, string file = __FILE__, int line = __LINE__) {
        super(format!"Cannot install the application on the device! %s: %s (%d)"(error, description, detail), file, line);
    }
}
