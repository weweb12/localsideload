"""Validate the manual build inputs and generate a non-runnable test IPA."""
import hashlib, json, pathlib, plistlib, struct, zipfile, sys
root = pathlib.Path(__file__).resolve().parents[1]
engine = root/'engine/sideloader'
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def verify():
    records = json.loads((root/'runtime-manifest.json').read_text())
    assert {r['File'] for r in records} == {f.name for f in (root/'runtime').iterdir()}
    for r in records:
        assert digest(root/'runtime'/r['File'])==r['Hash'].lower()
    for name, pin in [('AppleIncRootCertificate','b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024'),
                      ('AppleWWDRCAG3','dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f')]:
        assert digest(engine/'resources'/(name+'.cer'))==pin
        assert pin in (root/'app/Signing.cs').read_text()
    assert not {'requests','provision','argparse'} & json.loads((engine/'dub.json').read_text())['dependencies'].keys()
    for folder in [engine/'source',engine/'frontends/cli/source',root/'app']:
        for path in folder.rglob('*'):
            if path.suffix not in ('.cs','.d','.ps1'): continue
            src = path.read_text().lower()
            for forbidden in ['import requests','import server.', 'import provision;', 'apple-identity.exe',
                              'icloud_main','authkitwin.dll','coreadi.dll','httpclient','invoke-webrequest',
                              'invoke-restmethod','instproxy_uninstall(handle', 'exportparameters(true)']:
                if path in {root/'app/Check-PC.ps1', root/'app/Inspect-AppleDevicesAuth.ps1'} and forbidden in {'icloud_main','authkitwin.dll','coreadi.dll'}:
                    continue
                if path == root/'app/Provisioning/DeveloperServices.cs' and forbidden == 'httpclient':
                    continue
                assert forbidden not in src, (path,forbidden)
    verify_provisioning_source()
    verify_static_diagnostics()
    verify_connection_diagnostic()
    workflow = (root/'.github/workflows/windows.yml').read_text()
    assert 'on:\n  workflow_dispatch:\npermissions:\n  contents: read' in workflow
    assert 'push:' not in workflow and 'pull_request:' not in workflow
    print('PASS runtime digests, signing resources, source and workflow guardrails')

def verify_static_diagnostics():
    # File names are permitted for inventory only. Do not permit DLL invocation,
    # dynamic code evaluation, process spawning, network, credential access or
    # permission changes in either of the static diagnostics.
    app = root/'app'
    for name in ('Check-PC.ps1', 'Inspect-AppleDevicesAuth.ps1'):
        src = (app/name).read_text().lower()
        for forbidden in ('add-type','dllimport','loadlibrary','getprocaddress',
                          'nativeLibrary.load'.lower(),'invoke-expression','[scriptblock]',
                          'start-process','invoke-webrequest','invoke-restmethod','curl.exe',
                          'httpclient','https://','http://','get-credential','read-host',
                          'set-acl','takeown','icacls','set-executionpolicy','set-itemproperty',
                          'remove-item','new-item','set-content','out-file'):
            assert forbidden not in src, (name,forbidden)
    probe = (app/'Inspect-AppleDevicesAuth.ps1').read_text()
    for expected in ('AppleInc.AppleDevices','AppleInc.iTunes','nzyj5cx40ttqa',
                     'ReparsePoint','SelfTestOnly','Test-PeParser','ReadAllBytes'):
        assert expected in probe, expected
    print('PASS static Apple package inventory source guardrails')

def verify_connection_diagnostic():
    # This separate script is the only opt-in live read-only connection probe.
    # Pin must be the same verified repository root used by the signer.
    import re
    probe = (root/'app/Test-AppleConnection.ps1').read_text()
    lower = probe.lower()
    assert set(re.findall(r'https?://[^\'\s]+',probe)) == {
        'https://gsa.apple.com/grandslam/GsService2/lookup',
        'https://developerservices2.apple.com/'}
    for required in ('B0B1730ECBC7FF4505142C49F1295E6EDA6BCAED7E2C68C5BE91B5A11001F024',
                     'Test-RootPin $der', "if ($SelfTestOnly) { return }", "'--cacert'",
                     "'-q'", "'--noproxy'", "'--proto'", "GetTempFileName()"):
        assert required in probe, required
    for forbidden in ('--insecure','--ssl-no-revoke','--location','--user','--header','--data',
                      'import-certificate','certutil','get-credential','read-host','invoke-expression',
                      'start-process','invoke-webrequest','invoke-restmethod','add-type'):
        assert forbidden not in lower, forbidden
    assert 'Test-AppleConnection.ps1' in (root/'Check-Apple-Connection.cmd').read_text()
    print('PASS scoped Apple connection diagnostic source guardrails')

def verify_provisioning_source():
    import re
    app = root/'app'
    transport = (app/'Provisioning/DeveloperServices.cs').read_text()
    urls = set(re.findall(r'https?://[^/\"\s]+',transport))
    assert urls == {'https://developerservices2.apple.com'}, urls
    for option in ('AllowAutoRedirect=false','UseCookies=false','UseProxy=false','UseDefaultCredentials=false'):
        assert option in transport, option
    assert 'ServerCertificateCustomValidationCallback' not in transport
    assert 'Application.Run(new Window());' in (app/'Program.cs').read_text()
    assert 'public Window(IPersonalSession? authorizedSession=null)' in (app/'Program.cs').read_text()
    providers = [p for p in app.rglob('*.cs') if re.search(r'class\s+\w+\s*:\s*IPersonalSession',p.read_text())]
    assert providers == [app/'Provisioning/PortalTests.cs'], providers
    assert 'LocalProvisioning.PortalTests.Run()' in (app/'SelfTest.cs').read_text()
    enroll = (app/'Provisioning/PersonalTeam.cs').read_text()
    assert 'CngExportPolicies.None' in enroll
    assert 'RequirePersonalAppQuota(apps)' in enroll and 'requireFreeDevelopment:true' in enroll
    assert 'devices.Length<=3' in enroll
    for op in ('revokeDevelopmentCert','deleteDevice','deleteAppId'):
        assert op not in enroll and op not in transport
    print('PASS Apple-only experimental route, no live provider, no automatic revocation')

def macho(kind):
    def segment(name,offset,size):
        return struct.pack('<II16sQQQQIIII',0x19,72,name,offset,4096,offset,size,7,5,0,0)
    cmds = segment(b'__TEXT',0,4096) + segment(b'__LINKEDIT',4096,256)
    if kind == 2:
        # Existing small signature in the app, unsigned framework in a one-slice container.
        cmds += struct.pack('<IIII',29,16,4224,128)
    head = struct.pack('<IIIIIIII',0xfeedfacf,0x100000c,0,kind,3 if kind==2 else 2,len(cmds),0,0)
    image = (head+cmds).ljust(4352,b'\0')
    if kind == 2: return image
    return struct.pack('>7I',0xcafebabe,1,0x100000c,0,16384,len(image),14).ljust(16384,b'\0')+image

def fixture(dest):
    with zipfile.ZipFile(dest,'w',zipfile.ZIP_DEFLATED) as z:
        for sub,name,kind in [('', 'Demo',2), ('Frameworks/Voice.framework/','Voice',6)]:
            path = 'Payload/Demo.app/'+sub
            z.writestr(path+'Info.plist',plistlib.dumps(dict(CFBundleIdentifier='test.local.'+name,
                        CFBundleName=name,CFBundleExecutable=name,CFBundleVersion='1',
                        CFBundlePackageType='APPL' if kind==2 else 'FMWK'),fmt=plistlib.FMT_BINARY))
            z.writestr(path+name,macho(kind))
        z.writestr('Payload/Demo.app/sample.txt',b'fixture')
    print('PASS generated app and embedded framework fixture')

if __name__=='__main__':
    verify()
    if len(sys.argv)>1: fixture(sys.argv[1])
