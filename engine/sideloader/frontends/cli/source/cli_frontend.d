module cli_frontend;

import std.stdio;
import std.string : chomp;
import std.base64 : Base64;
import std.exception : enforce;
import std.algorithm : all;
import std.ascii : isAlphaNum;
import std.file : isFile;
import slf4d;
import slf4d.default_provider;
import slf4d.provider;
import imobiledevice;
import plist;
import sideload;
import sideload.certificateidentity;
import sideload.sign;

ubyte[] receive() {
    auto line = readln().chomp();
    enforce(line.length && line.length < 6000000, "Invalid input size.");
    return Base64.decode(line);
}

int main(string[] args) {
    configureLoggingProvider(new shared DefaultProvider(true, Levels.INFO));
    try {
        if (args.length == 2 && args[1] == "version") {
            auto test = dict("protocol", "031");
            enforce(Plist.fromMemory(cast(ubyte[])test.toBin())["protocol"].str().native() == "031");
            writeln("LOCAL|0.3.1");
            return 0;
        }
        if (args.length == 2 && args[1] == "devices") {
            foreach (d; iDevice.deviceList()) {
                if (d.connType == iDeviceConnectionType.usbmuxd) writeln("USB|", d.udid);
            }
            writeln("DONE");
            return 0;
        }
        enforce(args.length == 3 && args[1] == "prepare" && isFile(args[2]));
        auto app = new Application(args[2]);
        scope(exit) app.cleanup();
        auto id = app.bundleIdentifier();
        enforce(id.length && id.length <= 255 && id.all!(c => isAlphaNum(c) || c == '-' || c == '.'));
        enforce(app.appExtensions().length == 0);
        writeln("BUNDLE|", id); stdout.flush();
        auto command = readln().chomp();
        if (command == "SIGN") {
            auto identity = new CertificateIdentity(receive());
            auto encoded = receive();
            auto xml = receive();
            sign(app, identity, [id: ProvisioningProfile(encoded, xml)], (double p) {}, false);
        } else enforce(command == "PRESIGNED");
        writeln("READY"); stdout.flush();
        auto action = readln().chomp();
        if (action == "CHECK") {
            writeln("CHECKED");
            return 0;
        }
        enforce(action == "NEW" || action == "UPDATE");
        auto target = readln().chomp();
        enforce(target.length >= 24 && target.length <= 50 && target.all!(c => isAlphaNum(c) || c == '-'));
        scope device = new iDevice(target);
        deploy(device, app, action == "UPDATE");
        writeln("DONE");
        return 0;
    } catch (Exception e) {
        writeln("FAILED");
        return 1;
    }
}
