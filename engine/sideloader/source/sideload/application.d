module sideload.application;

import std.algorithm.iteration;
import std.algorithm.searching;
import std.array;
import file = std.file;
import std.parallelism;
import std.path;
import std.string;
import std.zip;
import std.uuid : randomUUID;
import std.exception : enforce;

import slf4d;

import plist;

import server.developersession;
import sideload.bundle;
import sideload.plugin;

class Application: Bundle {
    string tempPath;

    this(string path) {
        if (file.isFile(path)) {
            // Never reuse or recursively remove a predictable temp directory.
            tempPath = file.tempDir().buildPath("LocalSideload-" ~ randomUUID().toString());
            file.mkdir(tempPath);
            scope(failure) { if (file.exists(tempPath)) file.rmdirRecurse(tempPath); }
            enforce(file.getSize(path) <= 2L * 1024 * 1024 * 1024, "IPA too large for the current engine.");
            auto ipa = new ZipArchive(file.read(path));
            ulong expandedSize = 0;
            bool[string] paths;
            foreach (kv; ipa.directory().byKeyValue()) {
                auto k = kv.key;
                auto v = kv.value;
                expandedSize += v.expandedSize;
                enforce(expandedSize <= 12UL * 1024 * 1024 * 1024, "IPA exceeds expanded size limit.");
                auto normalized = k.toLower();
                enforce(normalized !in paths, "Duplicate Windows archive path.");
                paths[normalized] = true;
                enforce(k.length && !k.startsWith("/") && !k.canFind('\\') && !k.canFind(':'),
                    "Unsafe archive path.");
                foreach (segment; k.split("/")) {
                    if (!segment.length) continue;
                    enforce(segment != "." && segment != ".." &&
                        !segment.endsWith(".") && !segment.endsWith(" "), "Unsafe archive path.");
                    auto stem = segment.split(".")[0].toUpper();
                    enforce(!["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4",
                        "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
                        "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"].canFind(stem), "Reserved archive filename.");
                }
                auto entryPath = tempPath.buildPath(k);
                if (!k.endsWith("/")) {
                    auto dirname = dirName(entryPath);
                    if (!file.exists(dirname)) file.mkdirRecurse(dirname);
                    file.write(entryPath, ipa.expand(v));
                }
            }

            auto payloadFolder = tempPath.buildPath("Payload");
            assertBundle(file.exists(payloadFolder), "No Payload folder!");

            auto apps = file.dirEntries(payloadFolder, file.SpanMode.shallow)
                .filter!(
                    folder =>
                        folder.name.endsWith(".app") ||
                        folder.name.endsWith(".app/") // It should not happen, but just in case
                ).array;
            assertBundle(apps.length == 1 && apps[0].isDir, "No or too many application folders!");
            enforce(!file.exists(apps[0].name.buildPath("SC_Info")), "App Store protected IPA is unsupported.");

            path = apps[0];
        }

        super(path);
    }

    void cleanup() {
        if (tempPath.length && file.exists(tempPath)) file.rmdirRecurse(tempPath);
    }

    /// Fetches a mobileprovision file for the app
    void provisionApplication(DeveloperSession account, DeveloperTeam team) {
        auto appBundleIdentifier = appInfo["CFBundleIdentifier"].str().native();
        getLogger().infoF!"AppID: %s.%s"(appBundleIdentifier, team.teamId);
    }
}
