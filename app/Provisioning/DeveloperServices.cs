using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace LocalProvisioning;

// Production sign-in provider is deliberately absent until verified on Windows.
// An implementation must authenticate directly with Apple, establish the selected
// Personal Team, and supply fresh authorization for each request. No pasted tokens.
internal interface IPersonalSession {
    string PersonalTeam { get; }
    string ClientId { get; }
    Task AuthorizeAsync(HttpRequestHeaders headers, CancellationToken ct);
}

internal enum Operation { Teams, Devices, AddDevice, Certificates, CertificateRequest, Apps, AddApp, Profile }

internal interface IPortal {
    Task<XElement> Send(Operation op, Dictionary<string,string> fields, CancellationToken ct);
}

// Historical Sideloader protocol. Apple's private developer API is not a supported
// Windows SDK. These routes remain experimental until tested with a real provider.
internal sealed class ApplePortal : IPortal, IDisposable {
    readonly IPersonalSession session;
    readonly HttpClient client;
    readonly string clientId;
    internal ApplePortal(IPersonalSession identity) : this(identity, new HttpClientHandler {
        AllowAutoRedirect=false, UseCookies=false, UseProxy=false, UseDefaultCredentials=false,
        AutomaticDecompression=DecompressionMethods.None
    }) {}
    internal ApplePortal(IPersonalSession identity, HttpMessageHandler transport) {
        session=identity;
        clientId=identity.ClientId;
        Problem.Require(Regex.IsMatch(clientId,@"^[A-Za-z0-9-]{1,64}\z"),"Invalid service client.");
        client=new HttpClient(transport) {Timeout=TimeSpan.FromSeconds(30), MaxResponseContentBufferSize=8*1024*1024};
    }
    public void Dispose() => client.Dispose();
    static string PathFor(Operation op) => op switch {
        Operation.Teams => "listTeams",
        Operation.Devices => "ios/listDevices",
        Operation.AddDevice => "ios/addDevice",
        Operation.Certificates => "ios/listAllDevelopmentCerts",
        Operation.CertificateRequest => "ios/submitDevelopmentCSR",
        Operation.Apps => "ios/listAppIds",
        Operation.AddApp => "ios/addAppId",
        Operation.Profile => "ios/downloadTeamProvisioningProfile",
        _ => throw new Problem("Unsupported developer operation.")
    };
    public async Task<XElement> Send(Operation op, Dictionary<string,string> fields, CancellationToken ct) {
        ct.ThrowIfCancellationRequested();
        const string version="QH65B2";
        var uri=new Uri($"https://developerservices2.apple.com/services/{version}/{PathFor(op)}.action?clientId={clientId}");
        var map=new XElement("dict");
        void Add(string k,string v) => map.Add(new XElement("key",k),new XElement("string",v));
        Add("clientId",clientId);
        Add("protocolVersion",version);
        Add("requestId",Guid.NewGuid().ToString("D").ToUpperInvariant());
        map.Add(new XElement("key","userLocale"),new XElement("array",new XElement("string","en_US")));
        foreach (var pair in fields) {
            Problem.Require(pair.Key is not ("clientId" or "protocolVersion" or "requestId" or "userLocale"),
                "Unexpected reserved request field.");
            Add(pair.Key,pair.Value);
        }
        var plist=new XElement("plist",new XAttribute("version","1.0"),map);
        using var request=new HttpRequestMessage(HttpMethod.Post,uri);
        request.Content=new StringContent(plist.ToString(SaveOptions.DisableFormatting),Encoding.UTF8,"text/x-xml-plist");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/x-xml-plist"));
        await session.AuthorizeAsync(request.Headers,ct);
        Problem.Require(request.Headers.Host==null && !request.Headers.Contains("Cookie") &&
            !request.Headers.Contains("Proxy-Authorization"),"Unsupported authentication routing.");
        using var response=await client.SendAsync(request,HttpCompletionOption.ResponseContentRead,ct);
        Problem.Require(response.StatusCode==HttpStatusCode.OK,$"Apple {op} returned HTTP {(int)response.StatusCode}. No retry.");
        return Plists.Parse(await response.Content.ReadAsByteArrayAsync(ct));
    }
}

internal static class Plists {
    internal static XElement Parse(byte[] data) {
        Problem.Require(data.Length is >0 and <=8388608,"Unexpected response size.");
        using var input=new MemoryStream(data);
        using var reader=XmlReader.Create(input,new XmlReaderSettings {
            DtdProcessing=DtdProcessing.Ignore,XmlResolver=null,MaxCharactersInDocument=8*1024*1024
        });
        var root=XDocument.Load(reader).Root;
        Problem.Require(root?.Name=="plist" && root.Elements().Count()==1,"Expected an Apple plist.");
        var map=root!.Elements().Single();
        var status=Field(map,"resultCode","integer");
        Problem.Require(int.TryParse(status.Value,NumberStyles.Integer,CultureInfo.InvariantCulture,out int code),
            "Missing Apple result code.");
        Problem.Require(code==0,$"Apple developer service returned code {code}. No retry.");
        return map;
    }
    static XElement? Find(XElement map,string key) {
        var nodes=map.Elements().ToArray();
        Problem.Require(map.Name=="dict" && nodes.Length%2==0,"Invalid Apple dictionary.");
        var names=new HashSet<string>(StringComparer.Ordinal);
        XElement? result=null;
        for (int i=0;i<nodes.Length;i+=2) {
            Problem.Require(nodes[i].Name=="key" && !nodes[i].HasElements && names.Add(nodes[i].Value),
                "Malformed or repeated Apple response field.");
            if (nodes[i].Value==key) result=nodes[i+1];
        }
        return result;
    }
    internal static XElement Field(XElement map,string key,string kind) {
        var v=Find(map,key);
        Problem.Require(v?.Name==kind,"Missing or invalid Apple response field "+key+".");
        return v!;
    }
    internal static string Text(XElement map,string key) {
        var v=Field(map,key,"string");
        Problem.Require(!v.HasElements && v.Value.Length is >0 and <=512,"Invalid service identifier.");
        return v.Value;
    }
    internal static byte[] Data(XElement map,string key) {
        var v=Field(map,key,"data");
        Problem.Require(!v.HasElements,"Malformed service data.");
        return Convert.FromBase64String(v.Value);
    }
    internal static XElement[] List(XElement map,string key) {
        var items=Field(map,key,"array").Elements().ToArray();
        Problem.Require(items.Length<=1024 && items.All(i=>i.Name=="dict"),"Invalid list from Apple.");
        return items;
    }
    // Historical listAppIds exposes maxQuantity / availableQuantity. The
    // documented free Personal Team limit is ten App IDs; absent or different
    // limits are deliberately inconclusive, not permission to proceed.
    internal static int RequirePersonalAppQuota(XElement map) {
        var max=Find(map,"maxQuantity");
        var qty=Find(map,"availableQuantity");
        Problem.Require(max?.Name=="integer" && int.TryParse(max.Value,out int cap) && cap==10,
            "Free Personal Team App ID limit not confirmed. No registration attempted.");
        int count=-1;
        Problem.Require(qty?.Name=="integer" && int.TryParse(qty.Value,out count) && count is >=0 and <=10,
            "Free App ID availability not confirmed. No registration attempted.");
        return count;
    }
}
