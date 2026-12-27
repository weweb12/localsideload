module install;

import slf4d;
import slf4d.default_provider;

import argparse;
import std.algorithm.searching : any;
import std.algorithm.iteration : filter;
import std.array : array;
import std.exception : enforce;
import std.stdio : writeln, stdout;
import std.process : environment;

import imobiledevice;

import sideload;
import sideload.application;

import cli_frontend;

@(Command("install").Description("Install an application on the device (renames the app, register the identifier, sign and install automatically)."))
struct InstallCommand
{
    mixin LoginCommand;

    @(PositionalArgument(0, "app path").Description("The path of the IPA file to sideload."))
    string appPath;

    @(NamedArgument("udid").Description("UDID of the device (if multiple are available)."))
    string udid = null;

    @(NamedArgument("singlethread").Description("Run the signature process on a single thread. Sacrifices speed for more consistency."))
    bool singlethreaded;

    int opCall()
    {
        // The GUI proves the redirected pipe works (using no account data)
        // before downloading libraries or talking to Apple. CLI use is unchanged.
        if (interactive && environment.get("LOCAL_SIDELOAD_GUI_PIPE", "") == "1"
            && !confirmLocalInputPipe()) return 1;
        Application app = openApp(appPath);
        scope(exit) app.cleanup();

        auto log = getLogger();

        auto devices = iDevice.deviceList().filter!(d => d.connType == iDeviceConnectionType.usbmuxd).array;
        string target = udid;
        if (!target && devices.length == 1) target = devices[0].udid;
        enforce(target.length && devices.any!(d => d.udid == target), "Select a connected USB iPhone.");
        scope device = new iDevice(target);
        { scope trusted = new LockdowndClient(device, "localsideload.preflight"); }
        string configurationPath = systemConfigurationPath();
        scope provisioningData = initializeADI(configurationPath);
        scope adi = provisioningData.adi;
        scope akDevice = provisioningData.device;
        auto appleAccount = login(akDevice, adi);
        if (!appleAccount) return 1;
        sideloadFull(configurationPath, device, appleAccount, app, (progress, action) {
            writeln("LOCAL_PROGRESS|", cast(int)(progress*100), "|", action); stdout.flush();
        }, false);
        // No terminal animation in graphical mode.

        return 0;
    }
}
