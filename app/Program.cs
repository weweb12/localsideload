using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using LocalProvisioning;

sealed class Window : Form {
    readonly ComboBox phones = new() {DropDownStyle=ComboBoxStyle.DropDownList};
    readonly TextBox ipa = new(), profile = new(), key = new();
    readonly Label status = new() {ForeColor=Color.LightCyan};
    readonly Panel controls = new();
    bool busy;
    readonly IPersonalSession? personal;
    public Window(IPersonalSession? authorizedSession=null) {
        personal=authorizedSession;
        Text="LocalSideload 0.3.1 research   |   Windows to iPhone";
        Font = new Font("Segoe UI",10);
        BackColor=Color.FromArgb(18,27,40);
        ForeColor=Color.White;
        AutoScaleMode=AutoScaleMode.Dpi;
        AutoScroll=true;
        ClientSize=new Size(770,540);
        StartPosition=FormStartPosition.CenterScreen;
        controls.SetBounds(0,0,760,440);
        Controls.Add(controls);
        void Add(Control c,int x,int y,int w,int h=32) {
            c.SetBounds(x,y,w,h);
            controls.Controls.Add(c);
        }
        void ButtonAt(string text,int x,int y,int w,Func<Task> work) {
            var b = new Button { Text=text, BackColor=Color.FromArgb(28,86,184),FlatStyle=FlatStyle.Flat };
            b.Click+=async (_,_)=>await Run(work);
            Add(b,x,y,w,37);
        }
        void FileRow(TextBox field,string label,string filter,int y) {
            Add(new Label{Text=label},24,y,710,25);
            field.ReadOnly=true;
            Add(field,24,y+28,518);
            ButtonAt("Browse",550,y+23,104,()=>{
                using var picker = new OpenFileDialog {Filter=filter,RestoreDirectory=true};
                if (picker.ShowDialog(this)==DialogResult.OK) field.Text=picker.FileName;
                return Task.CompletedTask;
            });
            ButtonAt("Clear",661,y+23,77,()=>{field.Clear(); return Task.CompletedTask;});
        }
        Add(new Label{Text="LocalSideload",Font=new Font("Segoe UI Semibold",18)},24,12,390,42);
        Add(new Label{Text="Apple Devices   "+(Environment.GetEnvironmentVariable("LS_APPLE_VERSION")??"not reported"),TextAlign=ContentAlignment.MiddleRight},400,16,338);
        Add(new Label{Text="Local USB installation. Windows Personal Team sign-in is unavailable in this build."},24,60,714);
        Add(phones,24,98,518);
        ButtonAt("Detect iPhone",550,93,188,Scan);
        FileRow(ipa,"1   Select your iOS app","iOS app|*.ipa",145);
        FileRow(profile,"2   For an unsigned IPA, supply a matching profile. Leave blank for a signed IPA.","Apple profile|*.mobileprovision",220);
        FileRow(key,"3   Signing key (optional if installed in Windows Personal)","Personal certificate|*.pfx;*.p12",295);
        ButtonAt("Check IPA only",24,384,225,()=>ProcessApp("CHECK"));
        ButtonAt("Install new app",266,384,225,()=>ProcessApp("NEW"));
        ButtonAt("Update recorded app",508,384,230,()=>ProcessApp("UPDATE"));
        status.SetBounds(24,444,715,90);
        Controls.Add(status);
        FormClosing+=(_,e)=>{ if (busy) e.Cancel=true; };
        Shown+=async (_,_)=>await Run(Scan);
    }

    async Task Run(Func<Task> task) {
        if (busy) return;
        busy=true;
        controls.Enabled=false;
        try { await task(); }
        catch (Problem ex) { status.Text=ex.Message; }
        catch (OperationCanceledException) { status.Text="Canceled or timed out. Check device state before retrying."; }
        catch (CryptographicException) { status.Text="Certificate, profile signature or local key could not be verified. Check the selected files and PFX password."; }
        catch (Exception) { status.Text="Cannot complete the operation. Check the build, file formats, permissions and USB connection."; }
        finally { busy=false; controls.Enabled=true; }
    }
    async Task Scan() {
        phones.Items.Clear();
        status.Text="Checking engine and USB devices...";
        await Engine.Version();
        foreach (var d in await Engine.Scan()) phones.Items.Add(d);
        if (phones.Items.Count>0) phones.SelectedIndex=0;
        status.Text=phones.Items.Count==0 ? "No USB iPhone found. Unlock it and confirm Trust in Apple Devices. You can still inspect an IPA." :
            "USB device detected. Select the IPA and choose Check IPA only.";
    }
    string Password() {
        using var prompt = new Form {Text="Local file password",ClientSize=new Size(450,145),StartPosition=FormStartPosition.CenterParent};
        var label = new Label { Text="Enter the .p12 or .pfx password only. Never enter your Apple ID password.", Bounds=new Rectangle(15,10,420,45)};
        var box = new TextBox {UseSystemPasswordChar=true,Bounds=new Rectangle(15,57,420,30)};
        var ok = new Button {Text="Continue",DialogResult=DialogResult.OK,Bounds=new Rectangle(310,98,125,32)};
        prompt.Controls.AddRange([label,box,ok]);
        prompt.AcceptButton=ok;
        if (prompt.ShowDialog(this)!=DialogResult.OK) throw new OperationCanceledException();
        string value=box.Text;
        box.Clear();
        return value;
    }
    async Task ProcessApp(string mode) {
        Problem.Require(File.Exists(ipa.Text),"Choose a local .ipa first.");
        string device = phones.SelectedItem as string ?? "";
        bool sign = profile.Text.Length!=0;
        Problem.Require(sign || key.Text.Length==0,"Select the matching profile or clear the signing key for a pre-signed app.");
        status.Text="Reading IPA and checking package structure...";
        using var stream = File.OpenRead(ipa.Text);
        Problem.Require(stream.Length is > 0 and <= 2147483648L, "IPA must be under 2 GiB.");
        using var zip = new ZipArchive(stream,ZipArchiveMode.Read,true);
        var embedded = Profile.Inspect(zip);
        using var engine = new Engine("prepare",ipa.Text);
        var bundle = await engine.Bundle();
        bool needsProfile = !sign && embedded==null;
        if (needsProfile && personal==null)
            throw new Problem(bundle+" needs an Apple development profile. Personal Team sign-in from Windows is unavailable in this build.");
        Problem.Require(device.Length!=0,"Connect the target phone to check profile eligibility for "+bundle+".");
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"LocalSideload","receipts-031");
        string Receipt(string team) => Path.Combine(folder,Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(device+"|"+team+"|"+bundle)))+".txt");
        bool update=mode=="UPDATE";
        bool Consent(Plan change) {
            if (update && !File.Exists(Receipt(change.Team))) return false;
            var changes = new List<string>();
            if (change.CreateCertificate) changes.Add("Request a new development certificate");
            if (change.AddDevice) changes.Add("Register this iPhone");
            if (change.AddApp) changes.Add("Register this app ID");
            changes.Add("Request a signed profile");
            return MessageBox.Show(this,
                "Personal Team "+change.Team+" / "+change.Bundle+" / phone ending "+change.Device[^4..]+"\n\n"+
                string.Join("\n",changes)+"\n\nThis can consume free slots. Registrations may remain if installation fails. Continue?",
                Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
        }
        // Inspection must not reach account services or create a persistent key.
        if (needsProfile && mode=="CHECK") throw new Problem("Unsigned IPA. Check only does not request an Apple profile.");
        using var deadline=new CancellationTokenSource(TimeSpan.FromMinutes(3));
        using var obtained=needsProfile
            ? await PersonalTeam.Request(personal!,bundle,device,Consent,deadline.Token) : null;
        var p=obtained?.Profile ?? Profile.Verify(sign?Profile.ReadFile(profile.Text,4194304):embedded!,bundle,device);
        var info = bundle+"   /   "+p.Team+"   /   profile expires "+p.Expires.ToLocalTime().ToString("g");
        var receipt=Receipt(p.Team);
        Problem.Require(!update || File.Exists(receipt), "Missing a matching device, team and bundle receipt from 0.3.1. Update blocked.");
        if (mode!="CHECK" && MessageBox.Show(this, info+"\n\n"+(update?"Update in place? Back up important app data first.":"Install as a new app?")+
            "\nOnly proceed with an IPA you trust.",Text,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)
            throw new OperationCanceledException();
        status.Text=(sign || obtained!=null)?"Signing a temporary copy with the local identity...":"Checking the embedded profile...";
        using (var cert = sign?p.Identity(key.Text,key.Text.Length>0?Password():null):null)
            await engine.Prepare(p,obtained?.Identity ?? cert);
        if (mode=="CHECK") {
            await engine.CheckOnly();
            status.Text=info+"\n"+(sign?"Local signing completed on a temporary copy.":"Embedded profile verified. iOS still needs to validate the app signature.")+" Nothing installed.";
            return;
        }
        Directory.CreateDirectory(folder);
        await engine.Install(device,update,text=>status.Text=text);
        try { File.WriteAllText(receipt,p.Expires.ToString("O")); }
        catch { status.Text="Install confirmed, but the update receipt could not be saved."; return; }
        status.Text="iPhone confirmed installation. Open the app to verify it launches.\n"+info;
    }
    [STAThread]
    static int Main(string[] args) {
        if (args.Length>0) {
            try { SelfTest.Run(args.Single()).GetAwaiter().GetResult(); return 0; }
            catch { return SelfTest.Stage; }
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new Window());
        return 0;
    }
}
