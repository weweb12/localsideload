using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// Test mode has no USB operation and no path for importing a real key.
static class SelfTest {
    public static int Stage = 10;
    public static async Task Run(string fixture) {
        Stage = 19;
        await LocalProvisioning.PortalTests.Run();
        Stage = 10;
        await Engine.Version();
        Stage = 11;
        using var stream = File.OpenRead(fixture);
        using var zip = new ZipArchive(stream,ZipArchiveMode.Read,true);
        Problem.Require(Profile.Inspect(zip)==null,"Expected unsigned fixture.");
        const string device = "00000000-0000000000000000";
        const string bundle = "test.local.Demo";
        Stage = 12;
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test only",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddDays(1));
        var fake = Encoding.UTF8.GetBytes($"""
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
            <key>TeamIdentifier</key><array><string>TESTTEAM01</string></array>
            <key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date>
            <key>Entitlements</key><dict><key>application-identifier</key><string>TESTTEAM01.{bundle}</string></dict>
            <key>ProvisionedDevices</key><array><string>{device}</string></array>
            <key>DeveloperCertificates</key><array><data>{Convert.ToBase64String(cert.RawData)}</data></array>
            </dict></plist>
            """);
        static void Reject(Action action) {
            try { action(); } catch (Problem) { return; } catch (CryptographicException) { return; }
            throw new Exception("Invalid fixture accepted.");
        }
        Stage = 13;
        Reject(()=>Profile.Verify(fake,bundle,device));
        Reject(()=>Profile.Parse(fake,fake,bundle,"other"));
        Reject(()=>Profile.Parse(fake,fake,"other",device));
        Reject(()=>Profile.Parse(fake,Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(fake).Replace("2099-","2000-")),bundle,device));
        Stage = 14;
        var profile = Profile.Parse(fake,fake,bundle,device);
        Stage = 15;
        using var engine = new Engine("prepare",fixture);
        Problem.Require(await engine.Bundle()==bundle,"Bundle mismatch.");
        Stage = 16;
        Problem.Require(await engine.Prepare(profile,cert)==2,"Expected one framework and one app signature.");
        Stage = 17;
        await engine.CheckOnly();
        Stage = 18;
        using var second = new Engine("prepare",fixture);
        Problem.Require(await second.Bundle()==bundle,"Fixture was modified.");
        Problem.Require(await second.Prepare(profile,null)==0,"Unexpected re-sign.");
        await second.CheckOnly();
    }
}
