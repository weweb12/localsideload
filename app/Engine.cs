using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

sealed class Engine : IDisposable {
    readonly Process child = new();
    readonly CancellationTokenSource limit = new(TimeSpan.FromMinutes(12));
    string error = "Engine failed. Check the runtime and the IPA.";
    public Engine(params string[] args) {
        var path = AppContext.BaseDirectory;
        var start = new ProcessStartInfo(Path.Combine(path,"sideloader.exe")) {
            WorkingDirectory=path, UseShellExecute=false, CreateNoWindow=true,
            RedirectStandardInput=true, RedirectStandardOutput=true, RedirectStandardError=true,
            StandardInputEncoding=new UTF8Encoding(false), StandardOutputEncoding=Encoding.UTF8
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        child.StartInfo=start;
        child.Start();
        _ = child.StandardError.BaseStream.CopyToAsync(Stream.Null);
        child.StandardInput.AutoFlush=true;
        limit.Token.Register(Stop);
    }
    void Stop() { try { if (!child.HasExited) child.Kill(true); } catch {} }
    public void Dispose() {
        limit.Dispose();
        Stop();
        child.Dispose();
    }
    async Task<string> Next() {
        while (await child.StandardOutput.ReadLineAsync(limit.Token) is string line) {
            if (line=="FAILED") break;
            if (line is "DONE" or "READY" or "STAGING" or "CHECKED" or "LOCAL|0.3.1" ||
                line.StartsWith("USB|",StringComparison.Ordinal) || line.StartsWith("BUNDLE|",StringComparison.Ordinal) ||
                line.StartsWith("SIGN|",StringComparison.Ordinal)) return line;
        }
        throw new Problem(error);
    }
    async Task Finish() {
        await child.WaitForExitAsync(limit.Token);
        Problem.Require(child.ExitCode==0,error);
    }
    public static async Task Version() {
        using var engine = new Engine("version");
        Problem.Require(await engine.Next()=="LOCAL|0.3.1","Wrong engine version.");
        await engine.Finish();
    }
    public static async Task<List<string>> Scan() {
        using var engine = new Engine("devices");
        engine.error = "USB service unavailable. Open Apple Devices, connect and trust your iPhone, then scan again.";
        List<string> result = [];
        while (await engine.Next() is string line && line!="DONE") {
            Problem.Require(Regex.IsMatch(line,@"^USB\|[A-Fa-f0-9-]{24,50}\z"),engine.error);
            result.Add(line[4..]);
        }
        await engine.Finish();
        return result;
    }

    public async Task<string> Bundle() {
        error = "Cannot open this IPA. Check its app structure, executable and frameworks.";
        var line = await Next();
        Problem.Require(Regex.IsMatch(line,@"^BUNDLE\|[A-Za-z0-9.-]{1,255}\z"),error);
        return line[7..];
    }
    public async Task<int> Prepare(Profile profile, X509Certificate2? cert) {
        error = "Signing failed. Check for an unsupported executable, signature or framework.";
        int count = 0;
        using var key = cert?.GetRSAPrivateKey();
        using var pub = cert?.GetRSAPublicKey();
        var input = child.StandardInput;
        if (cert == null) await input.WriteLineAsync("PRESIGNED");
        else {
            Problem.Require(key?.KeySize==2048 && pub != null, "A 2048-bit RSA signing identity is required.");
            await input.WriteLineAsync("SIGN");
            foreach (var blob in new[]{cert.RawData, profile.Raw, profile.Xml})
                await input.WriteLineAsync(Convert.ToBase64String(blob));
        }
        while (true) {
            var line = await Next();
            if (line=="READY") break;
            Problem.Require(key!=null && line.StartsWith("SIGN|",StringComparison.Ordinal) &&
                line.Length < 32768 && ++count <= 512, error);
            var attrs = Convert.FromBase64String(line[5..]);
            Problem.Require(attrs.Length>32 && attrs[0]==0x31, error);
            var sig = key!.SignData(attrs,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            Problem.Require(pub!.VerifyData(attrs,sig,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1),error);
            await input.WriteLineAsync(Convert.ToBase64String(sig));
        }
        Problem.Require(cert==null || count>0,error);
        return count;
    }
    public async Task CheckOnly() {
        await child.StandardInput.WriteLineAsync("CHECK");
        Problem.Require(await Next()=="CHECKED",error);
        await Finish();
    }
    public async Task Install(string device,bool update,Action<string> status) {
        error = "Check USB trust and app state. A new install requires the app to be absent. Update requires it to be installed.";
        await child.StandardInput.WriteLineAsync(update?"UPDATE":"NEW");
        await child.StandardInput.WriteLineAsync(device);
        Problem.Require(await Next()=="STAGING",error);
        status("Transferring over USB. Keep your phone connected and unlocked.");
        error = "Install was not confirmed. Check the iPhone, signing eligibility, Developer Mode and storage before retrying.";
        Problem.Require(await Next()=="DONE",error);
        await Finish();
    }
}
