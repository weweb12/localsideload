using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;

namespace LocalProvisioning;

// No actual network access or persistent user key creation in these tests.
// The mock can exercise the request and certificate matching sequence. It cannot
// simulate an Apple signature or prove that Apple's private service accepts it.
internal static class PortalTests {
    const string Team="TESTTEAM01", Bundle="test.local.Demo", Device="00000000-0000000000000000";
    sealed class Fixture : IPersonalSession {
        public string PersonalTeam => Team;
        public string ClientId => "TEST";
        public Task AuthorizeAsync(HttpRequestHeaders headers,CancellationToken ct) => Task.CompletedTask;
    }
    static void Check(bool ok) { if (!ok) throw new InvalidOperationException("Unexpected provisioning result."); }
    static async Task Reject(Func<Task> run) {
        try { await run(); } catch (Problem) {return;}
        throw new InvalidOperationException("An invalid operation was accepted.");
    }
    sealed class MockApple : HttpMessageHandler {
        public bool Full,Redirect,WrongTeam,Registered,WrongKey,Failure,UnknownQuota,OtherQuota,InvalidAvailability,DeviceLimit;
        public int Requests,Changes,KeyCreates;
        public RSA? LocalKey;
        public byte[]? Issued;
        public RSA? Keys(string team,bool create) {
            Check(team==Team);
            if (create) { Check(LocalKey==null); LocalKey=RSA.Create(2048); KeyCreates++; }
            return LocalKey;
        }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken ct) {
            Requests++;
            var uri=req.RequestUri!;
            Check(uri.Scheme=="https" && uri.Host=="developerservices2.apple.com" && uri.IsDefaultPort &&
                  req.Method==HttpMethod.Post && uri.Query=="?clientId=TEST");
            if (Redirect) {
                var redirect=new HttpResponseMessage(HttpStatusCode.Redirect);
                redirect.Headers.Location=new Uri("https://example.invalid/");
                return redirect;
            }
            if (Failure) return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            var body=await req.Content!.ReadAsStringAsync(ct);
            Check(!body.Contains("PRIVATE KEY"));
            var doc=XElement.Parse(body).Element("dict")!.Elements().ToArray();
            var values=Enumerable.Range(0,doc.Length/2).ToDictionary(i=>doc[2*i].Value,i=>doc[2*i+1].Value);
            string op=uri.Segments.Last();
            if (op!="listTeams.action") Check(values["teamId"]==Team);
            string fields;
            switch(op) {
                case "listTeams.action":
                    fields="<key>teams</key><array><dict><key>teamId</key><string>"+(WrongTeam?"OTHER":Team)+"</string></dict></array>";
                    break;
                case "listDevices.action":
                    fields="<key>devices</key><array>"+(Registered?DeviceDict:"")+
                        (DeviceLimit?string.Concat(Enumerable.Range(1,3).Select(i=>
                        "<dict><key>deviceNumber</key><string>"+i.ToString().PadLeft(40,'0')+"</string></dict>")):"")+"</array>";
                    break;
                case "listAppIds.action":
                    fields="<key>appIds</key><array>"+(Registered?
                        "<dict><key>appIdId</key><string>ABC</string><key>identifier</key><string>"+Bundle+"</string></dict>":"")+
                        "</array>"+(UnknownQuota?"":"<key>maxQuantity</key><integer>"+(OtherQuota?100:10)+"</integer>")+
                        "<key>availableQuantity</key><integer>"+(InvalidAvailability?11:Full?0:1)+"</integer>";
                    break;
                case "listAllDevelopmentCerts.action":
                    fields="<key>certificates</key><array>"+(Issued==null?"":"<dict><key>certContent</key><data>"+
                        Convert.ToBase64String(Issued)+"</data></dict>")+"</array>";
                    break;
                case "submitDevelopmentCSR.action":
                    Changes++;
                    var csr=CertificateRequest.LoadSigningRequestPem(values["csrContent"],HashAlgorithmName.SHA256,
                        CertificateRequestLoadOptions.Default,RSASignaturePadding.Pkcs1);
                    Check(csr.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(LocalKey!.ExportSubjectPublicKeyInfo()));
                    using (var other=RSA.Create(2048)) Issue(WrongKey?other:LocalKey);
                    fields="<key>certRequest</key><dict><key>certRequestId</key><string>fixture</string></dict>";
                    break;
                case "addDevice.action":
                    Changes++;
                    Check(values["deviceNumber"]==Device);
                    fields="<key>device</key>"+DeviceDict;
                    break;
                case "addAppId.action":
                    Changes++;
                    Check(values["identifier"]==Bundle);
                    Registered=true;
                    fields="";
                    break;
                case "downloadTeamProvisioningProfile.action":
                    Check(values["appIdId"]=="ABC");
                    fields="<key>provisioningProfile</key><dict><key>encodedProfile</key><data>AQID</data></dict>";
                    break;
                default: throw new InvalidOperationException("Unexpected route.");
            }
            return new HttpResponseMessage(HttpStatusCode.OK) {
                Content=new StringContent("<plist><dict><key>resultCode</key><integer>0</integer>"+fields+"</dict></plist>",Encoding.UTF8)
            };
        }
        const string DeviceDict="<dict><key>deviceNumber</key><string>"+Device+"</string></dict>";
        public void Issue(RSA key) {
            var request=new CertificateRequest("CN=Test",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            using var cert=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1),DateTimeOffset.UtcNow.AddDays(2));
            Issued=cert.RawData;
        }
    }

    public static async Task Run() {
        static async Task Attempt(MockApple handler,bool consent,Action<X509Certificate2>? validate=null) {
            using var portal=new ApplePortal(new Fixture(),handler);
            var result=await PersonalTeam.Enroll(portal,Team,Bundle,Device,_=>consent,handler.Keys,
                validate??(_=>{}),CancellationToken.None);
            Check(result.profile.SequenceEqual(new byte[]{1,2,3}) && result.certificate.SequenceEqual(handler.Issued!));
        }
        foreach (var test in new[]{new MockApple {Full=true},new MockApple{WrongTeam=true},
                new MockApple{Redirect=true},new MockApple{Failure=true},
                new MockApple{UnknownQuota=true},new MockApple{OtherQuota=true},
                new MockApple{InvalidAvailability=true},new MockApple{DeviceLimit=true}}) {
            await Reject(()=>Attempt(test,true));
            Check(test.Changes==0 && test.KeyCreates==0 && (!(test.Redirect||test.Failure) || test.Requests==1));
        }
        var cancel=new MockApple();
        await Reject(()=>Attempt(cancel,false));
        Check(cancel.Changes==0 && cancel.KeyCreates==0);
        var mismatch=new MockApple{WrongKey=true};
        await Reject(()=>Attempt(mismatch,true));
        Check(mismatch.Changes==1 && !mismatch.Registered);
        var untrusted=new MockApple();
        await Reject(()=>Attempt(untrusted,true,_=>throw new Problem("Synthetic untrusted issuer.")));
        Check(untrusted.Changes==1 && !untrusted.Registered);
        var first=new MockApple();
        await Attempt(first,true);
        Check(first.Changes==3 && first.KeyCreates==1 && first.Registered);
        var renewal=new MockApple{Full=true,Registered=true,LocalKey=RSA.Create(2048)};
        renewal.Issue(renewal.LocalKey);
        await Attempt(renewal,true);
        Check(renewal.Changes==0 && renewal.KeyCreates==0);
        foreach (var invalid in new[]{"","<key>resultCode</key><integer>-1</integer>",
             "<key>resultCode</key><integer>0</integer><key>resultCode</key><integer>0</integer>"})
            await Reject(()=>Task.FromResult(Plists.Parse(Encoding.UTF8.GetBytes("<plist><dict>"+invalid+"</dict></plist>"))));
        // Parse-only tests isolate lifetime and entitlement policy. Production
        // always calls Verify (signed CMS) before accepting any parsed profile.
        byte[] FreeProfile(TimeSpan lifetime,bool debug,int phones=1) {
            var created=DateTimeOffset.UtcNow.AddHours(-1);
            var dates=(created.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                (created+lifetime).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"));
            var devices="<string>"+Device+"</string>"+string.Concat(
                Enumerable.Range(1,phones-1).Select(i=>"<string>"+i.ToString().PadLeft(40,'0')+"</string>"));
            return Encoding.UTF8.GetBytes($"""
                <plist><dict>
                <key>TeamIdentifier</key><array><string>{Team}</string></array>
                <key>CreationDate</key><date>{dates.Item1}</date>
                <key>ExpirationDate</key><date>{dates.Item2}</date>
                <key>Entitlements</key><dict><key>application-identifier</key><string>{Team}.{Bundle}</string>
                <key>get-task-allow</key>{(debug?"<true/>":"<false/>")}</dict>
                <key>ProvisionedDevices</key><array>{devices}</array>
                <key>DeveloperCertificates</key><array><data>AQID</data></array>
                </dict></plist>
                """);
        }
        var valid=FreeProfile(TimeSpan.FromDays(7),true);
        Check(Profile.Parse(valid,valid,Bundle,Device,requireFreeDevelopment:true).Team==Team);
        foreach (var invalid in new[]{FreeProfile(TimeSpan.FromDays(8),true),
                FreeProfile(TimeSpan.FromDays(7),false),FreeProfile(TimeSpan.FromDays(7),true,4)}) {
            await Reject(()=>Task.FromResult(Profile.Parse(invalid,invalid,Bundle,Device,requireFreeDevelopment:true)));
        }
        // The mock profile is never valid signing material.
        try { _=Profile.Verify(new byte[]{1,2,3},Bundle,Device); }
        catch (CryptographicException) { return; }
        catch (Problem) { return; }
        throw new InvalidOperationException("Invalid profile accepted.");
    }
}
