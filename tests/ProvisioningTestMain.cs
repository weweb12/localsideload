// A console-only, no-account test. Windows CNG persistence and the actual
// production Apple sign-in path are intentionally outside this fixture.
await LocalProvisioning.PortalTests.Run();
Console.WriteLine("PASS simulated Personal Team certificate, device, app and profile flow; rejection and renewal");
