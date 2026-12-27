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

public import sideload.application;
public import sideload.bundle;
import sideload.certificateidentity;
import sideload.sign;

import utils;

void deploy(iDevice device, Application app, bool refreshing) {
    string mainAppIdStr = app.bundleIdentifier();
    scope lockdownClient = new LockdowndClient(device, "localsideload.app_install");
    scope installationProxyService = lockdownClient.startService("com.apple.mobile.installation_proxy");
    scope installationProxyClient = new InstallationProxyClient(device, installationProxyService);
    enforce(installationProxyClient.hasApplication(mainAppIdStr) == refreshing,
        "Installation state differs from requested operation.");
    writeln("STAGING"); stdout.flush();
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
    }

    // Re-check just before invoking the device operation.
    enforce(installationProxyClient.hasApplication(mainAppIdStr) == refreshing,
        "App installation state changed.");
    installStarted = true;
    installationProxyClient.installOrUpgrade(remoteAppFolder, options, refreshing);
    enforce(installationProxyClient.hasApplication(mainAppIdStr), "Device did not report the installed app.");
    installConfirmed = true;

}
