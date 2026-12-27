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
                assert forbidden not in src, (path,forbidden)
    workflow = (root/'.github/workflows/windows.yml').read_text()
    assert 'on:\n  workflow_dispatch:\npermissions:\n  contents: read' in workflow
    assert 'push:' not in workflow and 'pull_request:' not in workflow
    print('PASS runtime digests, signing resources, source and workflow guardrails')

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
