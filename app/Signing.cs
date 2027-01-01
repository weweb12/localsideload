using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Pkcs;
using System.Xml;
using System.Xml.Linq;
using System.Text.RegularExpressions;
using System.Reflection;
using System.Globalization;
using System.IO.Compression;

sealed class Problem(string reason) : Exception(reason) {
    public static void Require(bool ok, string reason) { if (!ok) throw new Problem(reason); }
}

sealed record Profile(byte[] Raw, byte[] Xml, string Team, DateTimeOffset Expires, byte[][] Certificates) {
    static X509Certificate2 Resource(string name, string pin) {
        using var src = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)!;
        using var buf = new MemoryStream();
        src.CopyTo(buf);
        var cert = X509CertificateLoader.LoadCertificate(buf.ToArray());
        Problem.Require(cert.GetCertHashString(HashAlgorithmName.SHA256).Equals(pin, StringComparison.OrdinalIgnoreCase), "Certificate resource mismatch.");
        return cert;
    }
    static readonly X509Certificate2 Root = Resource("root.cer","b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024");
    static readonly X509Certificate2 Intermediate = Resource("wwdr.cer","dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f");

    internal static void CheckDevelopmentChain(X509Certificate2 leaf) => Chain(leaf,null);

    static void Chain(X509Certificate2 leaf, X509Certificate2Collection? extra) {
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.Add(Root);
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.DisableCertificateDownloads = true;
        policy.ExtraStore.Add(Intermediate);
        if (extra != null) policy.ExtraStore.AddRange(extra);
        Problem.Require(chain.Build(leaf), "The certificate chain could not be verified offline against the included Apple root.");
        if (extra == null) Problem.Require(chain.ChainElements.Count == 3 &&
            chain.ChainElements[1].Certificate.RawData.SequenceEqual(Intermediate.RawData), "This signer requires an Apple WWDR G3 development identity.");
    }

    public static byte[] ReadFile(string path, int limit) {
        using var input = File.OpenRead(path);
        Problem.Require(input.Length > 0 && input.Length <= limit, "Empty or oversized signing file.");
        var bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        return bytes;
    }

    public static byte[]? Inspect(ZipArchive zip) {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        Problem.Require(zip.Entries.Count <= 60000, "Too many archive entries.");
        foreach (var entry in zip.Entries) {
            string name = entry.FullName;
            Problem.Require(seen.Add(name.TrimEnd('/')) && !name.StartsWith('/') && !name.Contains('\\') &&
                !name.Contains(':') && !name.Contains("//") && !name.Any(char.IsControl) &&
                !name.Split('/').Any(p => p.EndsWith('.') || p.EndsWith(' ')) &&
                ((entry.ExternalAttributes >> 16) & 0xf000) != 0xa000, "Unsafe or repeated IPA path.");
            total = checked(total + entry.Length);
            Problem.Require(total <= 2L*1024*1024*1024, "Expanded app exceeds 2 GiB.");
            Problem.Require(!Regex.IsMatch(name, @"/(PlugIns|Watch|AppClips|SC_Info)/|\.appex/", RegexOptions.IgnoreCase),
                "Extensions, companion apps and protected apps are unsupported.");
        }
        var infos = zip.Entries.Where(e => Regex.IsMatch(e.FullName, @"^Payload/[^/]+\.app/Info\.plist\z")).ToArray();
        Problem.Require(infos.Length == 1, "Expected one iOS app inside Payload.");
        var prefix = infos[0].FullName[..^10];
        var embedded = zip.GetEntry(prefix+"embedded.mobileprovision");
        if (embedded == null || zip.GetEntry(prefix+"_CodeSignature/CodeResources") == null) return null;
        Problem.Require(embedded.Length is > 0 and <= 4194304, "Invalid embedded profile size.");
        using var input = embedded.Open();
        var data = new byte[(int)embedded.Length];
        input.ReadExactly(data);
        return data;
    }

    public static Profile Verify(byte[] bytes, string bundle, string device, bool requireFreeDevelopment=false) {
        var cms = new SignedCms();
        cms.Decode(bytes);
        Problem.Require(cms.SignerInfos.Count == 1 && !cms.Detached && cms.ContentInfo.ContentType.Value == "1.2.840.113549.1.7.1", "Invalid profile envelope.");
        var signer = cms.SignerInfos[0].Certificate ?? throw new Problem("Missing profile signer.");
        Problem.Require(cms.Certificates.Cast<X509Certificate2>().Any(c => c.RawData.SequenceEqual(signer.RawData)), "Missing embedded signer.");
        cms.CheckSignature(true);
        Chain(signer, cms.Certificates);
        Problem.Require(Regex.IsMatch(signer.GetNameInfo(X509NameType.SimpleName,false),
            @"^Apple (iPhone OS |iOS )?Provisioning Profile Signing( \([^)]+\))?\z"), "Unrecognized Apple profile signer.");
        return Parse(bytes, cms.ContentInfo.Content, bundle, device, requireFreeDevelopment);
    }

    internal static Profile Parse(byte[] raw, byte[] content, string bundle, string device, bool requireFreeDevelopment=false) {
        using var reader = XmlReader.Create(new MemoryStream(content),new XmlReaderSettings {
            DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument=4194304
        });
        var plist = XDocument.Load(reader).Root!;
        Problem.Require(plist.Name == "plist" && plist.Elements().Count() == 1, "Invalid profile plist.");
        XElement Field(XElement dict, string key, string type) {
            var a = dict.Elements().ToArray();
            Problem.Require(dict.Name=="dict" && a.Length%2==0,"Invalid profile dictionary.");
            var keys = new Dictionary<string,XElement>();
            for (int i=0;i<a.Length;i+=2)
                Problem.Require(a[i].Name=="key" && keys.TryAdd(a[i].Value,a[i+1]), "Malformed or duplicate profile field.");
            if (!keys.TryGetValue(key,out var val) || val.Name!=type) throw new Problem("Missing or invalid profile field "+key+".");
            return val;
        }
        var map = plist.Elements().Single();
        var team = Field(map,"TeamIdentifier","array").Elements().Single().Value;
        var expires = DateTimeOffset.Parse(Field(map,"ExpirationDate","date").Value,CultureInfo.InvariantCulture);
        Problem.Require(expires > DateTimeOffset.UtcNow,"Profile expired. Supply a renewed profile.");
        Problem.Require(Regex.IsMatch(team,@"^[A-Z0-9]{10}\z") &&
            Field(Field(map,"Entitlements","dict"),"application-identifier","string").Value==team+"."+bundle,
            "Profile must match the exact team and app ID for "+bundle+". Wildcards are unsupported.");
        var profileDevices=Field(map,"ProvisionedDevices","array").Elements("string").ToArray();
        Problem.Require(profileDevices.Any(d =>
            string.Equals(d.Value, device, StringComparison.OrdinalIgnoreCase)), "This profile does not include the selected iPhone.");
        if (requireFreeDevelopment) {
            var created=DateTimeOffset.Parse(Field(map,"CreationDate","date").Value,CultureInfo.InvariantCulture);
            Problem.Require(created<=DateTimeOffset.UtcNow.AddMinutes(5) &&
                expires>created && expires-created<=TimeSpan.FromDays(7),
                "Profile does not have the expected free Personal Team lifetime.");
            var debug=Field(Field(map,"Entitlements","dict"),"get-task-allow","true");
            Problem.Require(!debug.HasElements && debug.Value.Length==0 && profileDevices.Length is >=1 and <=3,
                "Expected a free development profile with at most three devices.");
        }
        var certs = Field(map,"DeveloperCertificates","array").Elements("data").Select(x=>Convert.FromBase64String(x.Value)).ToArray();
        Problem.Require(certs.Length > 0, "No signing certificates in profile.");
        return new Profile(raw,content,team,expires,certs);
    }

    public X509Certificate2 Identity(string file, string? password) {
        bool Match(X509Certificate2 c) => c.HasPrivateKey && Certificates.Any(b => b.SequenceEqual(c.RawData)) &&
            c.NotBefore <= DateTime.Now && DateTime.Now < c.NotAfter;
        X509Certificate2 selected;
        if (file.Length == 0) {
            using var store = new X509Store(StoreName.My,StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            selected = store.Certificates.Cast<X509Certificate2>().FirstOrDefault(Match)
                ?? throw new Problem("No matching private key in Windows Personal. Select a matching .p12 or .pfx.");
        } else {
            byte[] bytes = ReadFile(file, 4194304);
            try {
                selected = X509CertificateLoader.LoadPkcs12(bytes,password,X509KeyStorageFlags.EphemeralKeySet);
            } finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        try {
            Problem.Require(Match(selected), "Signing certificate is expired, missing its private key, or absent from the profile.");
            Chain(selected,null);
            return selected;
        } catch { selected.Dispose(); throw; }
    }
}
