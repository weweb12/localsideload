using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using static LocalProvisioning.Plists;

namespace LocalProvisioning;

internal sealed record Plan(string Team,string Bundle,string Device,bool AddDevice,bool AddApp,bool CreateCertificate);
internal sealed record SigningMaterial(Profile Profile,X509Certificate2 Identity) : IDisposable {
    public void Dispose() => Identity.Dispose();
}

// User-scoped CNG key. The signing key is never exported or written as a PEM.
// Reuse the same name after a failed connection or interrupted profile request.
internal static class TeamKeys {
    internal static RSA? Open(string team,bool create) {
        Problem.Require(Regex.IsMatch(team,@"^[A-Z0-9]{10}\z"),"Invalid team identifier.");
        string name="LocalSideload.Personal."+team;
        var provider=CngProvider.MicrosoftSoftwareKeyStorageProvider;
        CngKey k;
        if (CngKey.Exists(name,provider)) k=CngKey.Open(name,provider);
        else {
            if (!create) return null;
            var options=new CngKeyCreationParameters {
                Provider=provider,ExportPolicy=CngExportPolicies.None,KeyUsage=CngKeyUsages.Signing
            };
            options.Parameters.Add(new CngProperty("Length",BitConverter.GetBytes(2048),CngPropertyOptions.None));
            k=CngKey.Create(CngAlgorithm.Rsa,name,options);
        }
        using (k) {
            Problem.Require(k.ExportPolicy==CngExportPolicies.None && k.KeySize==2048 &&
                k.AlgorithmGroup==CngAlgorithmGroup.Rsa,"Unexpected Windows key properties.");
            return new RSACng(k);
        }
    }
}

internal static class PersonalTeam {
    internal static async Task<SigningMaterial> Request(IPersonalSession session,string bundle,string device,
            Func<Plan,bool> confirm,CancellationToken ct) {
        string team=session.PersonalTeam;
        using var portal=new ApplePortal(session);
        var (profileData,certData)=await Enroll(portal,team,bundle,device,confirm,TeamKeys.Open,Profile.CheckDevelopmentChain,ct);
        var profile=Profile.Verify(profileData,bundle,device,requireFreeDevelopment:true);
        Problem.Require(profile.Team==team && profile.Certificates.Any(c=>c.SequenceEqual(certData)),
            "Apple returned an unrelated profile or certificate.");
        using var key=TeamKeys.Open(team,false) ?? throw new Problem("Local signing key missing.");
        using var leaf=X509CertificateLoader.LoadCertificate(certData);
        Profile.CheckDevelopmentChain(leaf);
        return new SigningMaterial(profile,leaf.CopyWithPrivateKey(key));
    }

    internal static async Task<(byte[] profile,byte[] certificate)> Enroll(IPortal portal,string team,
            string bundle,string device,Func<Plan,bool> confirm,Func<string,bool,RSA?> keys,
            Action<X509Certificate2> checkCertificate,CancellationToken ct) {
        Problem.Require(Regex.IsMatch(team,@"^[A-Z0-9]{10}\z") &&
            Regex.IsMatch(bundle,@"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\z") && bundle.Length<=255 &&
            Regex.IsMatch(device,@"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{8}-[a-fA-F0-9]{16})\z"),
            "Invalid team, app identifier or iPhone identifier.");
        Task<XElement> Call(Operation op,Dictionary<string,string>? fields=null) {
            ct.ThrowIfCancellationRequested();
            fields ??= new();
            if (op!=Operation.Teams) fields.Add("teamId",team);
            return portal.Send(op,fields,ct);
        }
        var teams=List(await Call(Operation.Teams),"teams");
        Problem.Require(teams.Count(t=>Text(t,"teamId")==team)==1,"The selected Personal Team is unavailable.");
        var devices=List(await Call(Operation.Devices),"devices");
        bool addDevice=!devices.Any(d=>Text(d,"deviceNumber").Equals(device,StringComparison.OrdinalIgnoreCase));
        Problem.Require(devices.Length<=3 && (!addDevice || devices.Length<3),
            "Free Personal Team device limit cannot be satisfied. No registration attempted.");
        string? FindApp(XElement result) {
            var matches=List(result,"appIds").Where(a=>Text(a,"identifier")==bundle).ToArray();
            Problem.Require(matches.Length<=1,"Ambiguous App ID.");
            return matches.Length==1?Text(matches[0],"appIdId"):null;
        }
        var apps=await Call(Operation.Apps);
        var appId=FindApp(apps);
        int freeSlots=RequirePersonalAppQuota(apps);
        Problem.Require(appId!=null || freeSlots>0,"No free App ID slot confirmed. No registration attempted.");
        using var existing=keys(team,false);
        async Task<byte[]?> Lookup(RSA? local) {
            var entries=List(await Call(Operation.Certificates),"certificates");
            if (local==null) return null;
            var pub=local.ExportSubjectPublicKeyInfo();
            foreach (var item in entries) {
                using var c=X509CertificateLoader.LoadCertificate(Data(item,"certContent"));
                if (c.NotBefore>DateTime.Now || c.NotAfter<=DateTime.Now) continue;
                using var rsa=c.GetRSAPublicKey();
                if (rsa!=null && rsa.ExportSubjectPublicKeyInfo().SequenceEqual(pub)) {
                    checkCertificate(c);
                    return c.RawData;
                }
            }
            return null;
        }
        var certificate=await Lookup(existing);
        var plan=new Plan(team,bundle,device,addDevice,appId==null,certificate==null);
        ct.ThrowIfCancellationRequested();
        Problem.Require(confirm(plan),"Registration cancelled. No changes submitted.");
        ct.ThrowIfCancellationRequested();
        if (certificate==null) {
            using var fresh=existing==null?keys(team,true):null;
            var signingKey=existing??fresh??throw new Problem("Windows key creation failed.");
            var csr=new CertificateRequest("CN=LocalSideload Development",signingKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            var submitted=await Call(Operation.CertificateRequest,new() {
                ["machineName"]="LocalSideload",["machineId"]=Guid.NewGuid().ToString("D").ToUpperInvariant(),
                ["csrContent"]=csr.CreateSigningRequestPem()
            });
            _=Text(Field(submitted,"certRequest","dict"),"certRequestId");
            certificate=await Lookup(signingKey);
            Problem.Require(certificate!=null,"No matching certificate returned. Check Apple before retrying.");
        }
        if (addDevice) {
            var result=await Call(Operation.AddDevice,new() {["deviceNumber"]=device,["name"]="iPhone"});
            Problem.Require(Text(Field(result,"device","dict"),"deviceNumber").Equals(device,StringComparison.OrdinalIgnoreCase),
                "Unexpected iPhone registration response.");
        }
        if (appId==null) {
            await Call(Operation.AddApp,new() {["identifier"]=bundle,["name"]="LocalSideload "+bundle.Replace('.',' ')});
            var updatedApps=await Call(Operation.Apps);
            _=RequirePersonalAppQuota(updatedApps);
            appId=FindApp(updatedApps)??throw new Problem("App ID was not confirmed.");
        }
        var resultProfile=await Call(Operation.Profile,new() {["appIdId"]=appId});
        var raw=Data(Field(resultProfile,"provisioningProfile","dict"),"encodedProfile");
        Problem.Require(raw.Length is >0 and <=4194304,"Unexpected profile size.");
        return (raw,certificate!);
    }
}
