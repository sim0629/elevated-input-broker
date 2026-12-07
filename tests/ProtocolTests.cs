using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading.Tasks;
using ElevatedInputBroker;
using Microsoft.Win32;
internal static class ProtocolTests {
  static int checks;
  static void Check(bool condition,string message){checks++;if(!condition)throw new Exception(message);}
  static void Reject(Action action,string code){try{action();throw new Exception("Expected "+code);}catch(BrokerError e){Check(e.Code==code,"Wrong rejection: "+e.Code);}}
  static string EncryptFixture(byte[] bytes) {
    return BitConverter.ToString(System.Security.Cryptography.ProtectedData.Protect(
      bytes,null,System.Security.Cryptography.DataProtectionScope.CurrentUser)).Replace("-","");
  }
  static void TestRememberedApps() {
    string name="ElevatedInputBrokerTests-"+Guid.NewGuid().ToString("N");
    string registryPath=@"Software\"+name;
    string directory=Path.Combine(Path.GetTempPath(),name);
    Directory.CreateDirectory(directory);
    string approvedPath=Path.Combine(directory,"approved.exe");
    string otherPath=Path.Combine(directory,"other.exe");
    try {
      File.WriteAllText(approvedPath,"original executable");
      File.Copy(approvedPath,otherPath);
      var approvals=new RememberedApps(Registry.CurrentUser,registryPath);
      Check(!approvals.Matches(approvedPath),"An executable requires an explicit approval");
      approvals.Add(approvedPath);
      var reopened=new RememberedApps(Registry.CurrentUser,registryPath);
      Check(reopened.Paths().SequenceEqual(new[]{approvedPath}),"The approval persists across store instances");
      Check(reopened.Matches(approvedPath),"The approved path and fingerprint match");
      Check(!reopened.Matches(otherPath),"The same bytes at another path are not approved");
      File.WriteAllText(approvedPath,"new executable version");
      Check(!reopened.Matches(approvedPath),"Changed executable bytes require a new approval");
      reopened.Add(approvedPath);
      Check(approvals.Matches(approvedPath),"Re-approval records the new fingerprint");
      reopened.Remove(approvedPath);
      Check(!approvals.Matches(approvedPath) && approvals.Paths().Length==0,"Revocation applies to every store instance");
    } finally {
      Registry.CurrentUser.DeleteSubKeyTree(registryPath,false);
      File.Delete(approvedPath);
      File.Delete(otherPath);
      Directory.Delete(directory);
    }
  }
  static void TestPipeTimeoutRecovery() {
    string name="ElevatedInputBrokerTests-"+Guid.NewGuid().ToString("N");
    string sid=WindowsIdentity.GetCurrent().User.Value;
    using(var abandoned=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous)) {
      using(var pipe=Native.CreateLocalPipe(name,sid)) {
        var accepted=pipe.WaitForConnectionAsync();
        abandoned.Connect(2000);
        Check(accepted.Wait(2000),"First test client connected");
        var connection=PipeConnection.Run(pipe,async cancellation=>{
          var one=new byte[1];
          await pipe.ReadAsync(one,0,one.Length,cancellation);
        },150);
        Check(connection.Wait(3000) && !connection.Result,"An incomplete request must time out and release the pipe");
      }

      // Keep the first client open while a fresh connection uses the same name.
      using(var pipe=Native.CreateLocalPipe(name,sid))
      using(var healthy=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous)) {
        var accepted=pipe.WaitForConnectionAsync();
        healthy.Connect(2000);
        Check(accepted.Wait(2000),"Second client connected without restarting");
        var connection=PipeConnection.Run(pipe,async cancellation=>{
          var one=new byte[1];
          int length=await pipe.ReadAsync(one,0,one.Length,cancellation);
          if(length!=1)throw new IOException("Missing test request");
          await pipe.WriteAsync(one,0,one.Length,cancellation);
          await pipe.ReadAsync(one,0,one.Length,cancellation);
        },3000);
        healthy.WriteByte(72);
        var reply=new byte[1];
        var read=healthy.ReadAsync(reply,0,reply.Length);
        Check(read.Wait(2000) && read.Result==1 && reply[0]==72,"The second client received its reply");
        healthy.Dispose();
        Check(connection.Wait(2000) && connection.Result,"Closing a normal client completes its request");
      }
    }
  }
  static void Main() {
    TestPipeTimeoutRecovery();
    TestRememberedApps();
    Check(Protocol.AppVersion==typeof(Protocol).Assembly.GetName().Version.ToString(3),"Reported app version follows the binary version");
    Check(Protocol.TokenEquals("abc","abc"),"Matching token");
    Check(!Protocol.TokenEquals("abc","abd"),"Different token");
    Check(!Protocol.TokenEquals(null,"abc"),"Missing token");
    Check(!Protocol.TokenEquals("abc","abcd"),"Different length");
    Check(Protocol.RandomToken().Length==64,"Token entropy length");
    Protocol.ValidateText("Test 한글 \U0001f642");checks++;
    Reject(()=>Protocol.ValidateText("line\nnext"),"INVALID_TEXT");
    Reject(()=>Protocol.ValidateText("\ud800"),"INVALID_TEXT");
    Reject(()=>Protocol.ValidateText(new string('a',513)),"INVALID_TEXT");
    Check(Protocol.KeyChord("Ctrl+A").Length==2,"Chord");
    Check(Protocol.KeyChord("F12")[0]==0x7b,"F12");
    Check(Protocol.KeyChord("Ctrl+NumPad0")[1]==0x60,"Numpad keys with modifiers");
    var sequence=Protocol.KeySequence(new Dictionary<string,object>{{"keys",new object[]{"F2","Tab"}}});
    Check(sequence.Length==2 && sequence[0][0].data.keyboard.vk==0x71 &&
      sequence[1][1].data.keyboard.flags==2,"A sequence validates each chord before it is sent");
    Reject(()=>Protocol.KeySequence(new Dictionary<string,object>{{"keys",new object[]{"F2",null}}}),"INVALID_KEY_SEQUENCE");
    Check(Protocol.KeySequenceInterval(new Dictionary<string,object>(),12)==80,"The default interval is 80 ms");
    Check(Protocol.KeySequenceInterval(new Dictionary<string,object>{{"intervalMs",100}},4)==100,"A 100 ms interval is accepted");
    Check(Protocol.KeySequenceInterval(new Dictionary<string,object>{{"intervalMs",1500}},4)==1500,"4500 ms of total delay is accepted");
    Reject(()=>Protocol.KeySequenceInterval(new Dictionary<string,object>{{"intervalMs",49}},2),"INVALID_KEY_INTERVAL");
    Reject(()=>Protocol.KeySequenceInterval(new Dictionary<string,object>{{"intervalMs",1501}},2),"INVALID_KEY_INTERVAL");
    Reject(()=>Protocol.KeySequenceInterval(new Dictionary<string,object>{{"intervalMs",1500}},5),"INVALID_KEY_INTERVAL");
    Check(Protocol.ScrollDelta(-3)==-360,"Signed scroll steps preserve direction");
    Reject(()=>Protocol.ScrollDelta(13),"INVALID_SCROLL");
    Reject(()=>Protocol.KeyChord("Win+R"),"INVALID_KEY");
    Reject(()=>Protocol.KeyChord("Ctrl+Ctrl+A"),"INVALID_KEY");
    Reject(()=>Protocol.KeyChord("A+B"),"INVALID_KEY");
    Reject(()=>Protocol.KeyChord("Alt"),"INVALID_KEY");
    Reject(()=>Protocol.Integer(new Dictionary<string,object>{{"x","2"}},"x"),"INVALID_REQUEST");
    Check(Marshal.SizeOf(typeof(Native.Input))==(IntPtr.Size==8?40:28),"SendInput ABI layout");
    Check(Protocol.Extended(0x25) && !Protocol.Extended(0x41),"Extended navigation keys");
    Check(Protocol.MouseButtonFlags("left")[0]==2 && Protocol.MouseButtonFlags("left")[1]==4,"Left mouse press and release");
    Check(Protocol.MouseButtonFlags("right")[0]==8 && Protocol.MouseButtonFlags("right")[1]==16,"Right mouse press and release");
    Check(Protocol.MouseButtonFlags("middle")[0]==32 && Protocol.MouseButtonFlags("middle")[1]==64,"Middle mouse press and release");
    Reject(()=>Protocol.MouseButtonFlags("unknown"),"INVALID_BUTTON");
    var now=new DateTime(2025,1,1,0,0,0,DateTimeKind.Utc);
    Check(!Protocol.SessionExpiry(0,now).HasValue,"Zero lifetime means until Exit");
    Check(!Protocol.SessionExpired(Protocol.SessionExpiry(0,now),now.AddYears(10)),"Non-expiring session survives elapsed time");
    Check(Protocol.SessionExpiry(30,now)==now.AddMinutes(30),"Timed lifetime retained");
    Check(!Protocol.SessionExpired(now.AddMinutes(30),now),"Timed session before expiry");
    Check(Protocol.SessionExpired(now,now),"Timed session expires at deadline");
    Reject(()=>Protocol.SessionExpiry(-1,now),"INVALID_CONFIG");
    Reject(()=>Protocol.SessionExpiry(121,now),"INVALID_CONFIG");
    Check(Protocol.CredentialInterval(100)==100,"A 100 ms digit input interval is accepted");
    Reject(()=>Protocol.CredentialInterval(49),"INVALID_KEY_INTERVAL");
    Reject(()=>Protocol.CredentialInterval(1501),"INVALID_KEY_INTERVAL");
    const string testDigits="0198";
    byte[] fake=System.Text.Encoding.Unicode.GetBytes(testDigits);
    byte[] protectedFake=System.Security.Cryptography.ProtectedData.Protect(fake,null,System.Security.Cryptography.DataProtectionScope.CurrentUser);
    var secretInputs=Protocol.CredentialInputs(protectedFake);
    Check(secretInputs.Length==8,"One key press and release for each credential digit");
    for(int i=0;i<testDigits.Length;i++) {
      var down=secretInputs[i*2].data.keyboard;
      var up=secretInputs[i*2+1].data.keyboard;
      Check(secretInputs[i*2].type==1 && secretInputs[i*2+1].type==1 &&
        down.vk==testDigits[i] && up.vk==testDigits[i] &&
        down.scan==0 && up.scan==0 && down.flags==0 && up.flags==2,
        "Credential digit emits top-row keyboard events, including leading zero");
    }
    var prefix=Protocol.CredentialInputs(protectedFake,0,3);
    Check(prefix.Length==6 && prefix[0].data.keyboard.vk=='0' && prefix[4].data.keyboard.vk=='9' &&
      prefix[5].data.keyboard.flags==2,"Prefix sends exactly three digits with no extra keys");
    var tail=Protocol.CredentialInputs(protectedFake,3,1);
    Check(tail.Length==2 && tail[0].data.keyboard.vk=='8',"Offset selects the requested digit");
    Reject(()=>Protocol.CredentialInputs(protectedFake,3,2),"INVALID_DIGIT_RANGE");
    string fixtureDirectory=Path.Combine(Path.GetTempPath(),"broker-credentials-"+Guid.NewGuid().ToString("N"));
    string mappingFile=Path.Combine(fixtureDirectory,"mapping.json");
    string credentialFile=Path.Combine(fixtureDirectory,"fixture.env");
    Directory.CreateDirectory(fixtureDirectory);
    try {
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example"),"CREDENTIAL_UNAVAILABLE");
      File.WriteAllText(credentialFile,"OTHER_PIN=00\nFIXTURE_PIN="+BitConverter.ToString(protectedFake).Replace("-",""));
      File.WriteAllText(mappingFile,"{\"example-pin\":\"FIXTURE_PIN\",\"example\":\"not-an-env-key\"}");
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example"),"CREDENTIAL_INVALID");
      var simplePin=Protocol.ReadCredentialBinding(mappingFile,"example-pin");
      Check(simplePin.PasswordControl==null,"A plain alias uses the default password control validation");
      var simpleDigits=Protocol.ReadCredentialInputs(credentialFile,simplePin,0,4);
      Check(simpleDigits.Length==8 && simpleDigits[0].data.keyboard.vk=='0' && simpleDigits[6].data.keyboard.vk=='8',
        "Digit entry resolves a plain alias to its own stored value");
      Array.Clear(simpleDigits,0,simpleDigits.Length);
      File.WriteAllText(mappingFile,"{\"example-pin\":{\"environmentKey\":\"FIXTURE_PIN\",\"digitScope\":\"rememberedApps\"}}");
      var rememberedPin=Protocol.ReadCredentialBinding(mappingFile,"example-pin");
      Check(rememberedPin.RememberedAppDigits && !simplePin.RememberedAppDigits,"The remembered-app digit scope is explicit");
      rememberedPin.RequireWindow(new Target {Path=@"C:\App1\App.exe",Title="First window"});
      rememberedPin.RequireWindow(new Target {Path=@"C:\App2\App.exe",Title="Second window"});
      var rememberedDigits=Protocol.ReadCredentialInputs(credentialFile,rememberedPin,1,2);
      Check(rememberedDigits.Length==4 && rememberedDigits[0].data.keyboard.vk=='1',"Remembered-app scope retains digit slicing");
      Array.Clear(rememberedDigits,0,rememberedDigits.Length);
      File.WriteAllText(mappingFile,"{\"example-pin\":{\"environmentKey\":\"FIXTURE_PIN\",\"digitScope\":\"allApps\"}}");
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example-pin"),"CREDENTIAL_INVALID");
      File.WriteAllText(mappingFile,"{\"example-pin\":{\"environmentKey\":\"FIXTURE_PIN\",\"digitScope\":\"rememberedApps\",\"windowTitle\":\"Example\"}}");
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example-pin"),"CREDENTIAL_INVALID");
      File.WriteAllText(mappingFile,"{");
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example"),"CREDENTIAL_INVALID");

      const string testKey="01-한\U0001f642!";
      var target=new Target {Path=@"C:\Program Files\Example\Example.exe",Title="Example App"};
      var keyEntry=new Dictionary<string,object> {
        {"environmentKey","FIXTURE_KEY"},{"executablePath",target.Path.ToUpperInvariant()},{"windowTitle",target.Title}
      };
      var ancestor=new Dictionary<string,object> {
        {"className","ExamplePanel"},{"titlePrefixes",new[]{"Unlock ","Connect "}}
      };
      var pinEntry=new Dictionary<string,object>(keyEntry) {
        {"ancestorWindow",ancestor}
      };
      pinEntry["environmentKey"]="FIXTURE_PIN";
      var namedKeys=new Dictionary<string,object>{{"example-key","FIXTURE_KEY"},{"scoped-key",keyEntry},{"example-pin",pinEntry}};
      File.WriteAllText(mappingFile,Protocol.Json().Serialize(namedKeys));
      File.AppendAllText(credentialFile,"\nFIXTURE_KEY="+EncryptFixture(System.Text.Encoding.Unicode.GetBytes(testKey)));
      var keyBinding=Protocol.ReadCredentialBinding(mappingFile,"example-key");
      keyBinding.RequireWindow(target);
      var otherTarget=new Target {Path=@"C:\Another\Example.exe",Title="Another Window"};
      keyBinding.RequireWindow(otherTarget);
      Check(keyBinding.ExecutablePath==null && keyBinding.WindowTitle==null && keyBinding.AncestorClass==null,
        "A plain alias leaves window selection to the caller");
      var keyInputs=Protocol.ReadSavedKeyInputs(credentialFile,keyBinding);
      Check(keyInputs.Length==testKey.Length*2,"Named keys emit the full Unicode value from their own mapping");
      for(int i=0;i<testKey.Length;i++) {
        var down=keyInputs[i*2].data.keyboard;
        var up=keyInputs[i*2+1].data.keyboard;
        Check(down.vk==0 && up.vk==0 && down.scan==testKey[i] && up.scan==testKey[i] &&
          down.flags==4 && up.flags==6,"Named keys emit Unicode press and release without submission");
      }
      Array.Clear(keyInputs,0,keyInputs.Length);
      var pinBinding=Protocol.ReadCredentialBinding(mappingFile,"example-pin");
      pinBinding.RequireWindow(target);
      var digits=Protocol.ReadCredentialInputs(credentialFile,pinBinding,0,4);
      Check(digits.Length==8 && digits[0].data.keyboard.vk=='0' && digits[6].data.keyboard.vk=='8',
        "Digit entry reads its own value using the same binding format");
      Array.Clear(digits,0,digits.Length);
      Check(pinBinding.MatchesAncestor("ExamplePanel","Unlock session"),"First registered child title prefix");
      Check(pinBinding.MatchesAncestor("ExamplePanel","Connect session"),"Second registered child title prefix");
      Check(!pinBinding.MatchesAncestor("ExamplePanel","Unrelated screen"),"Unregistered child title");
      Check(!pinBinding.MatchesAncestor("OtherPanel","Unlock session"),"Unregistered child class");
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"missing-key"),"CREDENTIAL_DENIED");
      var scopedKey=Protocol.ReadCredentialBinding(mappingFile,"scoped-key");
      scopedKey.RequireWindow(target);
      Reject(()=>scopedKey.RequireWindow(otherTarget),"CREDENTIAL_TARGET_DENIED");
      Reject(()=>pinBinding.RequireWindow(
        new Target {Path=target.Path,Title="Example App (other screen)"}),"CREDENTIAL_TARGET_DENIED");
      var customControl=new Dictionary<string,object> {
        {"className","ExampleCustomInput"},{"controlId",123},{"parentControlId",45},{"ancestorTitle","Account Lookup"}
      };
      pinEntry.Add("passwordControl",customControl);
      File.WriteAllText(mappingFile,Protocol.Json().Serialize(namedKeys));
      var customPin=Protocol.ReadCredentialBinding(mappingFile,"example-pin");
      customPin.RequireWindow(target);
      Reject(()=>customPin.RequireWindow(otherTarget),"CREDENTIAL_TARGET_DENIED");
      Check(customPin.PasswordControl.AncestorTitle=="Account Lookup" &&
        customPin.PasswordControl.Matches("ExampleCustomInput",123,45),"An explicit password control is scoped to its account screen and IDs");
      Check(!customPin.PasswordControl.Matches("OtherInput",123,45),"Another input class is denied");
      Check(!customPin.PasswordControl.Matches("ExampleCustomInput",124,45),"Another input control is denied");
      Check(!customPin.PasswordControl.Matches("ExampleCustomInput",123,46),"The same control ID under another parent is denied");
      customControl["parentControlId"]=0;
      File.WriteAllText(mappingFile,Protocol.Json().Serialize(namedKeys));
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example-pin"),"CREDENTIAL_INVALID");
      pinEntry.Remove("passwordControl");
      ancestor["titlePrefixes"]=new[]{""};
      File.WriteAllText(mappingFile,Protocol.Json().Serialize(namedKeys));
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example-pin"),"CREDENTIAL_INVALID");
      namedKeys.Remove("example-key");
      File.WriteAllText(mappingFile,Protocol.Json().Serialize(namedKeys));
      Reject(()=>Protocol.ReadCredentialBinding(mappingFile,"example-key"),"CREDENTIAL_DENIED");
      File.WriteAllText(credentialFile,"FIXTURE_KEY="+EncryptFixture(System.Text.Encoding.Unicode.GetBytes("text\n")));
      Reject(()=>Protocol.ReadSavedKeyInputs(credentialFile,keyBinding),"CREDENTIAL_INVALID");
      File.WriteAllText(credentialFile,"FIXTURE_KEY="+EncryptFixture(new byte[]{0x00,0xd8}));
      Reject(()=>Protocol.ReadSavedKeyInputs(credentialFile,keyBinding),"CREDENTIAL_INVALID");
    } finally {
      File.Delete(credentialFile);
      File.Delete(mappingFile);
      Directory.Delete(fixtureDirectory);
    }
    Array.Clear(prefix,0,prefix.Length);Array.Clear(tail,0,tail.Length);
    Array.Clear(fake,0,fake.Length);Array.Clear(secretInputs,0,secretInputs.Length);
    byte[] wrongLength=System.Security.Cryptography.ProtectedData.Protect(new byte[2],null,System.Security.Cryptography.DataProtectionScope.CurrentUser);
    Reject(()=>Protocol.CredentialInputs(wrongLength),"CREDENTIAL_INVALID");
    byte[] wideDigits=System.Security.Cryptography.ProtectedData.Protect(
      System.Text.Encoding.Unicode.GetBytes("01\uff198"),null,System.Security.Cryptography.DataProtectionScope.CurrentUser);
    Reject(()=>Protocol.CredentialInputs(wideDigits),"CREDENTIAL_INVALID");
    using(var edit=new System.Windows.Forms.TextBox()) {
      Check(!Native.HasPasswordMask(edit.Handle),"An unmasked edit does not accept a saved credential");
      Check(!Native.IsProtectedInput(edit.Handle),"An ordinary text box must not accept stored credentials");
      edit.PasswordChar='*';
      Check(Native.HasPasswordMask(edit.Handle),"A masked edit reports its password character");
    }
    Console.WriteLine("PASS: "+checks+" protocol and ABI checks; process pointer size "+IntPtr.Size);
  }
}
