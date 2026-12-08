using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

[assembly: System.Reflection.AssemblyVersion("1.5.7.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.5.7.0")]

namespace ElevatedInputBroker {
  internal sealed class BrokerError : Exception {
    public readonly string Code;
    public BrokerError(string code, string message) : base(message) { Code=code; }
  }

  internal sealed class CredentialControl {
    public string ClassName,AncestorTitle;
    public int ControlId,ParentControlId;

    public bool Matches(string className,int controlId,int parentControlId) {
      return string.Equals(ClassName,className,StringComparison.Ordinal) &&
        ControlId==controlId && ParentControlId==parentControlId;
    }
  }

  internal sealed class CredentialBinding {
    public string EnvironmentKey,ExecutablePath,WindowTitle,AncestorClass;
    public string[] AncestorTitlePrefixes;
    public CredentialControl PasswordControl;
    public bool RememberedAppDigits;

    public void RequireWindow(Target target) {
      if(ExecutablePath!=null && (!string.Equals(ExecutablePath,target.Path,StringComparison.OrdinalIgnoreCase) ||
         !string.Equals(WindowTitle,target.Title,StringComparison.Ordinal)))
        throw new BrokerError("CREDENTIAL_TARGET_DENIED","This credential is registered to a different executable or window title.");
    }
    public bool MatchesAncestor(string className,string title) {
      return AncestorTitlePrefixes!=null && string.Equals(AncestorClass,className,StringComparison.Ordinal) && title.Length<511 &&
        AncestorTitlePrefixes.Any(prefix=>title.StartsWith(prefix,StringComparison.Ordinal));
    }
  }

  internal static class Protocol {
    public const int MaximumFrame=65536;
    public static string AppVersion { get { return typeof(Protocol).Assembly.GetName().Version.ToString(3); } }
    public static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength=MaximumFrame, RecursionLimit=16 }; }
    public static string String(Dictionary<string,object> o,string name) {
      object v;
      if(!o.TryGetValue(name,out v) || !(v is string)) throw new BrokerError("INVALID_REQUEST", "Expected string: "+name);
      return (string)v;
    }
    public static int Integer(Dictionary<string,object> o,string name) {
      object v;
      if(!o.TryGetValue(name,out v) || !(v is int)) throw new BrokerError("INVALID_REQUEST","Expected integer: "+name);
      return (int)v;
    }
    public static bool TokenEquals(string a,string b) {
      if(a==null || b==null || a.Length!=b.Length) return false;
      int mismatch=0;
      for(int i=0;i<a.Length;i++) mismatch|=a[i]^b[i];
      return mismatch==0;
    }
    public static string RandomToken() {
      byte[] b=new byte[32];
      using(var rng=RandomNumberGenerator.Create()) rng.GetBytes(b);
      return BitConverter.ToString(b).Replace("-","").ToLowerInvariant();
    }
    public static DateTime? SessionExpiry(int minutes,DateTime now) {
      if(minutes<0 || minutes>120)throw new BrokerError("INVALID_CONFIG","Session lifetime must be 0 (until Exit) or 1-120 minutes.");
      return minutes==0 ? (DateTime?)null : now.AddMinutes(minutes);
    }
    public static bool SessionExpired(DateTime? expires,DateTime now) { return expires.HasValue && now>=expires.Value; }
    public static int CredentialInterval(int milliseconds) {
      if(milliseconds<50 || milliseconds>1500)
        throw new BrokerError("INVALID_KEY_INTERVAL","Select a key interval of 50–1500 milliseconds.");
      return milliseconds;
    }
    public static Native.Input[] CredentialInputs(byte[] encrypted,int offset=0,int count=4) {
      if(offset<0 || offset>3 || count<1 || count>4-offset)
        throw new BrokerError("INVALID_DIGIT_RANGE","Select one to four digits inside the stored credential.");
      byte[] plain=ProtectedData.Unprotect(encrypted,null,DataProtectionScope.CurrentUser);
      try {
        if(plain.Length!=8)throw new BrokerError("CREDENTIAL_INVALID","Expected a four-digit credential.");
        for(int i=0;i<4;i++)if(plain[i*2]<'0' || plain[i*2]>'9' || plain[i*2+1]!=0)
          throw new BrokerError("CREDENTIAL_INVALID","Expected a four-digit credential.");
        var inputs=new Native.Input[count*2];
        for(int i=0;i<count;i++) {
          // ASCII digit values are also the virtual-key codes for the top number row.
          ushort key=plain[(offset+i)*2];
          inputs[i*2]=Native.Keyboard(key,0,0);
          inputs[i*2+1]=Native.Keyboard(key,0,2);
        }
        return inputs;
      } finally {Array.Clear(plain,0,plain.Length);}
    }
    public static CredentialBinding ReadCredentialBinding(string mappingFile,string name) {
      if(mappingFile==null || !File.Exists(mappingFile) || new FileInfo(mappingFile).Length>MaximumFrame)
        throw new BrokerError("CREDENTIAL_UNAVAILABLE","Configured local credential mapping is unavailable.");

      Dictionary<string,object> mapping;
      try {
        mapping=Json().Deserialize<Dictionary<string,object>>(File.ReadAllText(mappingFile));
      } catch(ArgumentException) {
        mapping=null;
      } catch(InvalidOperationException) {
        mapping=null;
      }
      if(mapping==null)throw new BrokerError("CREDENTIAL_INVALID","Expected a JSON object in the local credential mapping.");

      object configuredKey;
      if(!mapping.TryGetValue(name,out configuredKey))
        throw new BrokerError("CREDENTIAL_DENIED","Unknown configured credential.");
      var entry=configuredKey as Dictionary<string,object>;
      string environmentKey=entry==null?configuredKey as string:CredentialSetting(entry,"environmentKey");
      if(!System.Text.RegularExpressions.Regex.IsMatch(environmentKey??"",@"\A[A-Za-z_][A-Za-z0-9_]*\z"))
        throw new BrokerError("CREDENTIAL_INVALID","Expected an environment key for the configured credential.");
      var binding=new CredentialBinding {EnvironmentKey=environmentKey};
      if(entry==null)return binding;

      if(entry.ContainsKey("digitScope")) {
        if(CredentialSetting(entry,"digitScope")!="rememberedApps" || entry.Count!=2)
          throw new BrokerError("CREDENTIAL_INVALID","Use digitScope 'rememberedApps' with environmentKey as the only other setting.");
        binding.RememberedAppDigits=true;
        return binding;
      }

      binding.ExecutablePath=CredentialSetting(entry,"executablePath");
      binding.WindowTitle=CredentialSetting(entry,"windowTitle");
      if(binding.WindowTitle.Length>=511)
        throw new BrokerError("CREDENTIAL_INVALID","The exact window title must be shorter than 511 characters.");

      object scope;
      if(entry.TryGetValue("ancestorWindow",out scope)) {
        var ancestor=scope as Dictionary<string,object>;
        if(ancestor==null)
          throw new BrokerError("CREDENTIAL_INVALID","Expected an object for ancestorWindow.");
        binding.AncestorClass=CredentialSetting(ancestor,"className");
        object values;
        var prefixes=ancestor.TryGetValue("titlePrefixes",out values)?values as System.Collections.IList:null;
        if(prefixes==null || prefixes.Count==0)
          throw new BrokerError("CREDENTIAL_INVALID","Expected a nonempty list of ancestor window title prefixes.");
        binding.AncestorTitlePrefixes=prefixes.Cast<object>().Select(value=>value as string).ToArray();
        if(binding.AncestorTitlePrefixes.Any(prefix=>string.IsNullOrWhiteSpace(prefix) || prefix.Length>=511))
          throw new BrokerError("CREDENTIAL_INVALID","Ancestor window title prefixes must be nonblank strings shorter than 511 characters.");
      }
      if(entry.TryGetValue("passwordControl",out scope)) {
        var control=scope as Dictionary<string,object>;
        if(control==null)
          throw new BrokerError("CREDENTIAL_INVALID","Expected an object for passwordControl.");
        string ancestorTitle=CredentialSetting(control,"ancestorTitle");
        if(ancestorTitle.Length>=511)
          throw new BrokerError("CREDENTIAL_INVALID","The password control's ancestor title must be shorter than 511 characters.");
        binding.PasswordControl=new CredentialControl {
          ClassName=CredentialSetting(control,"className"),
          AncestorTitle=ancestorTitle,
          ControlId=CredentialControlId(control,"controlId"),
          ParentControlId=CredentialControlId(control,"parentControlId")
        };
      }
      return binding;
    }
    static int CredentialControlId(Dictionary<string,object> entry,string name) {
      object value;
      if(!entry.TryGetValue(name,out value) || !(value is int) || (int)value<=0)
        throw new BrokerError("CREDENTIAL_INVALID","Expected a positive integer password control ID: "+name);
      return (int)value;
    }
    static string CredentialSetting(Dictionary<string,object> entry,string name) {
      object value;
      string text=entry.TryGetValue(name,out value)?value as string:null;
      if(string.IsNullOrWhiteSpace(text))
        throw new BrokerError("CREDENTIAL_INVALID","Expected a nonblank credential setting: "+name);
      return text;
    }
    public static Native.Input[] ReadCredentialInputs(string credentialFile,CredentialBinding binding,int offset,int count) {
      return ReadProtectedCredential(credentialFile,binding.EnvironmentKey,encrypted=>CredentialInputs(encrypted,offset,count));
    }
    public static Native.Input[] ReadSavedKeyInputs(string credentialFile,CredentialBinding binding) {
      return ReadProtectedCredential(credentialFile,binding.EnvironmentKey,SavedKeyInputs);
    }
    static Native.Input[] ReadProtectedCredential(string credentialFile,string environmentKey,Func<byte[],Native.Input[]> createInputs) {
      if(credentialFile==null || !File.Exists(credentialFile) || new FileInfo(credentialFile).Length>MaximumFrame)
        throw new BrokerError("CREDENTIAL_UNAVAILABLE","Configured local credential is unavailable.");
      string prefix=environmentKey+"=";
      string[] lines=File.ReadAllLines(credentialFile).Where(line=>line.StartsWith(prefix,StringComparison.Ordinal)).ToArray();
      if(lines.Length!=1)throw new BrokerError("CREDENTIAL_INVALID","Expected one configured encrypted credential.");
      string hex=lines[0].Substring(prefix.Length).Trim();
      if(hex.Length<2 || hex.Length>8192 || hex.Length%2!=0 || !System.Text.RegularExpressions.Regex.IsMatch(hex,@"\A[0-9a-fA-F]+\z"))
        throw new BrokerError("CREDENTIAL_INVALID","Configured encrypted credential format is invalid.");
      byte[] encrypted=new byte[hex.Length/2];
      for(int i=0;i<encrypted.Length;i++)encrypted[i]=Convert.ToByte(hex.Substring(i*2,2),16);
      try{return createInputs(encrypted);}
      catch(CryptographicException){throw new BrokerError("CREDENTIAL_UNAVAILABLE","Credential could not be decrypted for this Windows user.");}
      finally{Array.Clear(encrypted,0,encrypted.Length);}
    }
    static Native.Input[] SavedKeyInputs(byte[] encrypted) {
      byte[] plain=ProtectedData.Unprotect(encrypted,null,DataProtectionScope.CurrentUser);
      char[] characters=null;
      try {
        if(plain.Length<2 || plain.Length>1024 || plain.Length%2!=0)
          throw new BrokerError("CREDENTIAL_INVALID","Expected 1–512 UTF-16 code units in the saved key.");
        try {characters=new UnicodeEncoding(false,false,true).GetChars(plain);}
        catch(DecoderFallbackException){throw new BrokerError("CREDENTIAL_INVALID","The saved key contains invalid UTF-16.");}
        if(characters.Any(char.IsControl))
          throw new BrokerError("CREDENTIAL_INVALID","Control characters are unsupported in saved keys.");
        var inputs=new Native.Input[characters.Length*2];
        for(int i=0;i<characters.Length;i++) {
          inputs[i*2]=Native.Keyboard(0,characters[i],4);
          inputs[i*2+1]=Native.Keyboard(0,characters[i],6);
        }
        return inputs;
      } finally {
        Array.Clear(plain,0,plain.Length);
        if(characters!=null)Array.Clear(characters,0,characters.Length);
      }
    }
    public static void ValidateText(string text) {
      if(text.Length<1 || text.Length>512 || text.Any(c=>char.IsControl(c)))
        throw new BrokerError("INVALID_TEXT","Use 1-512 printable characters; send control keys with the key command.");
      for(int i=0;i<text.Length;i++) {
        if(char.IsHighSurrogate(text[i])) {
          if(++i>=text.Length || !char.IsLowSurrogate(text[i])) throw new BrokerError("INVALID_TEXT","Unpaired Unicode surrogate.");
        } else if(char.IsLowSurrogate(text[i])) throw new BrokerError("INVALID_TEXT","Unpaired Unicode surrogate.");
      }
    }
    public static ushort[] KeyChord(string chord) {
      var map=new Dictionary<string,ushort>(StringComparer.OrdinalIgnoreCase) {
        {"CTRL",0x11},{"CONTROL",0x11},{"ALT",0x12},{"SHIFT",0x10},
        {"ENTER",0x0d},{"TAB",9},{"ESCAPE",0x1b},{"ESC",0x1b},{"SPACE",0x20},
        {"BACKSPACE",8},{"DELETE",0x2e},{"HOME",0x24},{"END",0x23},
        {"LEFT",0x25},{"UP",0x26},{"RIGHT",0x27},{"DOWN",0x28},{"PAGEUP",0x21},{"PAGEDOWN",0x22}
      };
      for(int i=1;i<=12;i++) map["F"+i]=(ushort)(0x6f+i);
      for(int i=13;i<=24;i++) map["F"+i]=(ushort)(0x6f+i);
      for(int i=0;i<=9;i++) map["NUMPAD"+i]=(ushort)(0x60+i);
      map["INSERT"]=0x2d;map["APPS"]=0x5d;map["PRINTSCREEN"]=0x2c;
      map["OEM_COMMA"]=0xbc;map["OEM_PERIOD"]=0xbe;map["OEM_MINUS"]=0xbd;map["OEM_PLUS"]=0xbb;
      map["OEM_SLASH"]=0xbf;map["OEM_BACKSLASH"]=0xdc;map["OEM_QUOTE"]=0xde;
      map["OEM_LEFTBRACKET"]=0xdb;map["OEM_RIGHTBRACKET"]=0xdd;map["OEM_SEMICOLON"]=0xba;
      map["OEM_BACKTICK"]=0xc0;map["NUMPAD_ADD"]=0x6b;map["NUMPAD_SUBTRACT"]=0x6d;
      map["NUMPAD_MULTIPLY"]=0x6a;map["NUMPAD_DIVIDE"]=0x6f;map["NUMPAD_DECIMAL"]=0x6e;
      string[] parts=chord.Split('+');
      if(parts.Length<1 || parts.Length>4) throw new BrokerError("INVALID_KEY","Invalid key chord.");
      var result=new List<ushort>();
      for(int i=0;i<parts.Length;i++) {
        string part=parts[i].Trim(); ushort vk;
        if(!map.TryGetValue(part,out vk)) {
          if(part.Length==1 && char.IsLetterOrDigit(part[0]) && part[0]<=127) vk=char.ToUpperInvariant(part[0]);
          else throw new BrokerError("INVALID_KEY","Unsupported key; Windows/Meta keys are not exposed.");
        }
        bool modifier=vk==0x10 || vk==0x11 || vk==0x12;
        if((i<parts.Length-1 && !modifier) || (i==parts.Length-1 && modifier) || result.Contains(vk))
          throw new BrokerError("INVALID_KEY","Use distinct modifiers followed by one key.");
        result.Add(vk);
      }
      return result.ToArray();
    }
    public static bool Extended(ushort vk) { return (vk>=0x21 && vk<=0x2e) || vk==0x5d || vk==0x6f; }
    public static Native.Input[] KeyInputs(string chord) {
      ushort[] keys=KeyChord(chord);
      return keys.Select(key=>Native.Keyboard(key,0,Extended(key)?1u:0u))
        .Concat(keys.Reverse().Select(key=>Native.Keyboard(key,0,(Extended(key)?1u:0u)|2u))).ToArray();
    }
    public static int KeySequenceInterval(Dictionary<string,object> request,int chordCount) {
      int interval=request.ContainsKey("intervalMs")?Integer(request,"intervalMs"):80;
      if(interval<50 || interval>1500 || interval*(chordCount-1)>4500)
        throw new BrokerError("INVALID_KEY_INTERVAL","Use 50-1500 ms between chords and no more than 4500 ms of total delay.");
      return interval;
    }
    public static Native.Input[][] KeySequence(Dictionary<string,object> request) {
      object value;
      var keys=request.TryGetValue("keys",out value)?value as System.Collections.IList:null;
      if(keys==null || keys.Count<1 || keys.Count>12)
        throw new BrokerError("INVALID_KEY_SEQUENCE","Use a list of one to twelve key chords.");
      var result=new Native.Input[keys.Count][];
      for(int i=0;i<keys.Count;i++) {
        string key=keys[i] as string;
        if(string.IsNullOrEmpty(key))throw new BrokerError("INVALID_KEY_SEQUENCE","Every key chord must be a nonempty string.");
        result[i]=KeyInputs(key);
      }
      return result;
    }
    public static int ScrollDelta(int steps) {
      if(steps==0 || steps < -12 || steps > 12)
        throw new BrokerError("INVALID_SCROLL","Choose one to twelve wheel steps in either direction.");
      return 120*steps;
    }
    public static uint[] MouseButtonFlags(string button) {
      switch(button) {
        case "left":return new uint[]{2,4};
        case "right":return new uint[]{8,16};
        case "middle":return new uint[]{32,64};
        default:throw new BrokerError("INVALID_BUTTON","Use left, right, or middle.");
      }
    }
  }

  internal static class Native {
    internal const int ShowMaximized=3, ShowRestored=9;
    [StructLayout(LayoutKind.Sequential)] internal struct Rect { public int Left,Top,Right,Bottom; }
    [StructLayout(LayoutKind.Sequential)] internal struct Point { public int X,Y; public Point(int x,int y){X=x;Y=y;} }
    [StructLayout(LayoutKind.Sequential)] internal struct MouseInput { public int dx,dy; public uint mouseData,flags,time; public UIntPtr extra; }
    [StructLayout(LayoutKind.Sequential)] internal struct KeyboardInput { public ushort vk,scan; public uint flags,time; public UIntPtr extra; }
    [StructLayout(LayoutKind.Explicit)] internal struct InputUnion { [FieldOffset(0)] public MouseInput mouse; [FieldOffset(0)] public KeyboardInput keyboard; }
    [StructLayout(LayoutKind.Sequential)] internal struct Input { public uint type; public InputUnion data; }
    [StructLayout(LayoutKind.Sequential)] internal struct SecurityAttributes { public int length; public IntPtr descriptor; [MarshalAs(UnmanagedType.Bool)] public bool inherit; }
    [StructLayout(LayoutKind.Sequential)] internal struct GuiThreadInfo { public int size; public uint flags; public IntPtr active,focus,capture,menuOwner,moveSize,caret; public Rect caretRect; }
    internal delegate bool EnumWindowsCallback(IntPtr hwnd,IntPtr data);
    [DllImport("user32.dll")] internal static extern bool EnumWindows(EnumWindowsCallback callback,IntPtr data);
    [DllImport("user32.dll")] internal static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool IsWindow(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr SendMessageTimeout(IntPtr window,uint message,UIntPtr wparam,IntPtr lparam,uint flags,uint timeout,out UIntPtr result);
    [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
    [DllImport("user32.dll")] internal static extern IntPtr GetAncestor(IntPtr hwnd,uint flags);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] internal static extern int GetWindowText(IntPtr hwnd,StringBuilder text,int length);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] internal static extern int GetClassName(IntPtr hwnd,StringBuilder text,int length);
    [DllImport("user32.dll",EntryPoint="GetWindowLongW")] internal static extern int GetWindowLong(IntPtr hwnd,int index);
    [DllImport("user32.dll")] internal static extern bool GetClientRect(IntPtr hwnd,out Rect rect);
    [DllImport("user32.dll")] internal static extern bool ClientToScreen(IntPtr hwnd,ref Point point);
    [DllImport("user32.dll")] internal static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] internal static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] internal static extern bool ShowWindow(IntPtr hwnd,int command);
    [DllImport("user32.dll")] internal static extern bool ShowWindowAsync(IntPtr hwnd,int command);
    [DllImport("user32.dll")] internal static extern IntPtr WindowFromPoint(Point point);
    [DllImport("user32.dll")] internal static extern bool GetGUIThreadInfo(uint thread,out GuiThreadInfo info);
    [DllImport("user32.dll")] internal static extern short GetAsyncKeyState(int key);
    [DllImport("user32.dll",SetLastError=true)] internal static extern uint SendInput(uint count,Input[] inputs,int size);
    [DllImport("user32.dll",SetLastError=true)] internal static extern bool RegisterHotKey(IntPtr hwnd,int id,uint modifiers,uint key);
    [DllImport("user32.dll")] internal static extern bool UnregisterHotKey(IntPtr hwnd,int id);
    [DllImport("user32.dll")] internal static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern bool GetUserObjectInformation(IntPtr handle,int index,StringBuilder result,int length,out int required);
    [DllImport("user32.dll")] internal static extern bool CloseDesktop(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
    [DllImport("user32.dll")] internal static extern int GetDlgCtrlID(IntPtr window);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
    internal static bool ProcessBelongsToUser(IntPtr process,string sid) {
      const uint tokenQuery=0x0008;
      IntPtr token;
      if(!OpenProcessToken(process,tokenQuery,out token))return false;
      try {
        using(var identity=new WindowsIdentity(token))
          return identity.User!=null && string.Equals(identity.User.Value,sid,StringComparison.Ordinal);
      } finally {CloseHandle(token);}
    }
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool ProcessIdToSessionId(uint pid,out uint sessionId);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern bool QueryFullProcessImageName(IntPtr process,uint flags,StringBuilder path,ref uint length);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetProcessTimes(IntPtr process,out long created,out long exited,out long kernel,out long user);
    [DllImport("kernel32.dll")] internal static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe,out uint session);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl,uint revision,out IntPtr descriptor,out uint size);
    [DllImport("kernel32.dll")] internal static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern SafePipeHandle CreateNamedPipe(string name,uint openMode,uint pipeMode,uint instances,uint outBuffer,uint inBuffer,uint timeout,ref SecurityAttributes security);

    public static NamedPipeServerStream CreateLocalPipe(string name,string sid) {
      IntPtr descriptor; uint size;
      if(!ConvertStringSecurityDescriptorToSecurityDescriptor("D:P(A;;GA;;;SY)(A;;GA;;;"+sid+")S:(ML;;NW;;;ME)",1,out descriptor,out size))
        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
      try {
        var security=new SecurityAttributes {length=Marshal.SizeOf(typeof(SecurityAttributes)),descriptor=descriptor,inherit=false};
        // Duplex, overlapped, first-instance; byte stream, PIPE_REJECT_REMOTE_CLIENTS.
        SafePipeHandle handle=CreateNamedPipe(@"\\.\pipe\"+name,0x40080003,8,1,65536,65536,0,ref security);
        if(handle.IsInvalid) { int error=Marshal.GetLastWin32Error(); handle.Dispose(); throw new System.ComponentModel.Win32Exception(error); }
        try { return new NamedPipeServerStream(PipeDirection.InOut,true,false,handle); }
        catch { handle.Dispose(); throw; }
      } finally { LocalFree(descriptor); }
    }
    public static void RequireDesktop() {
      IntPtr desktop=OpenInputDesktop(0,false,1);
      if(desktop==IntPtr.Zero) throw new BrokerError("DESKTOP_UNAVAILABLE","Unlock the desktop and finish any UAC prompt manually.");
      try {
        var name=new StringBuilder(128); int required;
        if(!GetUserObjectInformation(desktop,2,name,256,out required) || !string.Equals(name.ToString(),"Default",StringComparison.OrdinalIgnoreCase))
          throw new BrokerError("DESKTOP_UNAVAILABLE","Only the unlocked Default desktop is supported.");
      } finally { CloseDesktop(desktop); }
    }
    public static void RequireReleasedInputs() {
      foreach(int key in new[]{1,2,4,0x10,0x11,0x12,0x5b,0x5c})
        if((GetAsyncKeyState(key)&0x8000)!=0) throw new BrokerError("INPUT_BUSY","Release mouse buttons and modifier keys before an action.");
    }
    public static Input Keyboard(ushort vk,ushort scan,uint flags) {
      return new Input { type=1, data=new InputUnion {keyboard=new KeyboardInput {vk=vk,scan=scan,flags=flags}}};
    }
    public static Input Mouse(uint flags,uint data=0,int x=0,int y=0) {
      return new Input {type=0,data=new InputUnion {mouse=new MouseInput {dx=x,dy=y,mouseData=data,flags=flags}}};
    }
    public static bool HasPasswordMask(IntPtr edit) {
      UIntPtr result;
      // EM_GETPASSWORDCHAR returns the masking character, never the field contents.
      return SendMessageTimeout(edit,0x00d2,UIntPtr.Zero,IntPtr.Zero,3,500,out result)!=IntPtr.Zero &&
        result!=UIntPtr.Zero;
    }
    public static bool IsProtectedInput(IntPtr control) {
      if(HasPasswordMask(control))return true;
      try {
        var element=System.Windows.Automation.AutomationElement.FromHandle(control);
        return element!=null && element.Current.IsPassword;
      } catch(System.Windows.Automation.ElementNotAvailableException) {
        return false;
      } catch(InvalidOperationException) {
        return false;
      } catch(COMException) {
        return false;
      }
    }
    public static void RequirePasswordLength(IntPtr edit,int expectedLength) {
      UIntPtr result;
      // WM_GETTEXTLENGTH checks the count without reading the password contents.
      if(SendMessageTimeout(edit,0x000e,UIntPtr.Zero,IntPtr.Zero,3,500,out result)==IntPtr.Zero)
        throw new BrokerError("PASSWORD_LENGTH_UNVERIFIED","The password edit did not report its text length.");
      if(result.ToUInt64()!=(ulong)expectedLength)
        throw new BrokerError("PASSWORD_LENGTH_CHANGED","The password field must contain "+expectedLength+" characters before input.");
    }
    public static void Send(Input[] inputs) {
      uint sent=SendInput((uint)inputs.Length,inputs,Marshal.SizeOf(typeof(Input)));
      if(sent!=inputs.Length) {
        // Release any keys/buttons that a partial submission might have left down.
        var release=new Input[sent+1];
        try {
          int count=0;
          for(int i=0;i<sent;i++) {
            var input=inputs[i];
            if(input.type==1 && (input.data.keyboard.flags&2)==0)
              release[count++]=Keyboard(input.data.keyboard.vk,input.data.keyboard.scan,input.data.keyboard.flags|2);
          }
          release[count++]=new Input {type=0,data=new InputUnion {mouse=new MouseInput {flags=4|0x10|0x40}}};
          SendInput((uint)count,release,Marshal.SizeOf(typeof(Input)));
        } finally {Array.Clear(release,0,release.Length);}
        throw new BrokerError("INPUT_PARTIAL","SendInput submitted "+sent+" of "+inputs.Length+" events. Outcome is unknown; observe before retrying.");
      }
    }
  }

  internal sealed class RememberedApps {
    readonly RegistryKey registry;
    readonly string registryPath;

    public RememberedApps(RegistryKey registry,string registryPath) {
      this.registry=registry;
      this.registryPath=registryPath;
    }

    static string Fingerprint(string path) {
      using(var file=File.OpenRead(path))
      using(var sha=SHA256.Create())
        return Convert.ToBase64String(sha.ComputeHash(file));
    }

    public void Add(string path) {
      string hash=Fingerprint(path);
      using(var key=registry.CreateSubKey(registryPath))
        key.SetValue(path,hash,RegistryValueKind.String);
    }

    public string[] Paths() {
      using(var key=registry.OpenSubKey(registryPath))
        return key==null ? new string[0] : key.GetValueNames().OrderBy(path=>path,StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public void Remove(string path) {
      using(var key=registry.OpenSubKey(registryPath,true)) {
        if(key!=null)key.DeleteValue(path,false);
      }
    }

    public bool Matches(string path) {
      try {
        using(var key=registry.OpenSubKey(registryPath)) {
          string approved=key==null ? null : key.GetValue(path,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
          return approved!=null && string.Equals(approved,Fingerprint(path),StringComparison.Ordinal);
        }
      } catch(Exception error) {
        if(!IsStorageError(error))throw;
        return false;
      }
    }

    public static bool IsStorageError(Exception error) {
      return error is IOException || error is UnauthorizedAccessException || error is System.Security.SecurityException ||
        error is ArgumentException || error is NotSupportedException;
    }
  }

  internal sealed class Target {
    public IntPtr Handle;
    public int Pid;
    public string Path,Created,Title;
    public Rectangle Bounds;
    public object Describe() { return new {hwnd=Handle.ToInt64().ToString("x"),pid=Pid,path=Path,processCreated=Created,title=Title,client=new{x=Bounds.X,y=Bounds.Y,width=Bounds.Width,height=Bounds.Height},foreground=Native.GetForegroundWindow()==Handle}; }
  }
  internal sealed class Observation {
    public string Token;
    public string FocusedWindow;
    public Target Target;
    public DateTime Expires;
  }

  internal sealed class TestWindow : Form {
    public readonly TextBox Entry=new TextBox();
    public readonly Button CounterButton=new Button();
    public int Clicks;
    public TestWindow() {
      Text="Elevated Input Broker - Test Window"; ClientSize=new Size(600,220); StartPosition=FormStartPosition.CenterScreen;
      var label=new Label {Text="Local elevated test only. Enter text, then click the counter.",Left=20,Top=20,Width=560,Height=30};
      Entry.SetBounds(20,65,550,30);
      CounterButton.SetBounds(20,120,220,45); CounterButton.Text="Click counter: 0";
      CounterButton.Click+=(s,e)=>{Clicks++;CounterButton.Text="Click counter: "+Clicks;};
      Controls.AddRange(new Control[]{label,Entry,CounterButton});
    }
    public object State() {
      Rectangle entry=RectangleToClient(Entry.RectangleToScreen(Entry.ClientRectangle));
      Rectangle button=RectangleToClient(CounterButton.RectangleToScreen(CounterButton.ClientRectangle));
      return new {hwnd=Handle.ToInt64().ToString("x"),text=Entry.Text,clicks=Clicks,entry=new{x=entry.X+entry.Width/2,y=entry.Y+entry.Height/2},button=new{x=button.X+button.Width/2,y=button.Y+button.Height/2}};
    }
  }

  internal static class PipeConnection {
    public static async Task<bool> Run(NamedPipeServerStream pipe,Func<CancellationToken,Task> process,int timeoutMilliseconds) {
      using(var cancellation=new CancellationTokenSource()) {
        Task work=process(cancellation.Token);
        bool completed=await Task.WhenAny(work,Task.Delay(timeoutMilliseconds,cancellation.Token)).ConfigureAwait(false)==work;
        cancellation.Cancel();
        if(!completed)pipe.Dispose();
        try { await work.ConfigureAwait(false); }
        catch(IOException) {}
        catch(ObjectDisposedException) {}
        catch(OperationCanceledException) { if(completed)throw; }
        return completed;
      }
    }
  }

  internal sealed class BrokerForm : Form {
    readonly string userSid,pipeName,token,root,statePath,credentialFile,credentialMapFile;
    readonly int sessionId,lifetime,observationSeconds;
    readonly Dictionary<int,Target> selectedApps=new Dictionary<int,Target>();
    readonly RememberedApps rememberedApps;
    readonly DateTime? expires;
    readonly Label statusLabel=new Label();
    readonly ListBox recent=new ListBox();
    readonly Button pauseButton=new Button();
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer();
    readonly List<string> screenshots=new List<string>();
    readonly object pipeLock=new object();
    NamedPipeServerStream activePipe;
    volatile bool stopping;
    bool paused;
    Observation observation;
    TestWindow test;
    public BrokerForm(Icon appIcon) {
      userSid=WindowsIdentity.GetCurrent().User.Value;
      // The machine registry keeps approval writes behind administrator access.
      rememberedApps=new RememberedApps(Registry.LocalMachine,@"SOFTWARE\ElevatedInputBroker\ApprovedExecutables\"+userSid);
      sessionId=Process.GetCurrentProcess().SessionId;
      pipeName="ElevatedInputBroker-"+sessionId+"-"+Guid.NewGuid().ToString("N"); token=Protocol.RandomToken();
      root=System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ElevatedInputBroker");
      statePath=System.IO.Path.Combine(root,"session-"+sessionId+".json");
      var config=Protocol.Json().Deserialize<Dictionary<string,object>>(File.ReadAllText(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"broker-settings.json")));
      credentialFile=LocalConfigPath(config,"credentialFile");
      credentialMapFile=LocalConfigPath(config,"credentialMapFile");
      lifetime=Protocol.Integer(config,"lifetimeMinutes"); observationSeconds=Protocol.Integer(config,"observationSeconds");
      if(observationSeconds<5 || observationSeconds>60) throw new Exception("Invalid observation bounds.");
      expires=Protocol.SessionExpiry(lifetime,DateTime.UtcNow);
      Directory.CreateDirectory(root);
      for(var directory=new DirectoryInfo(root);directory!=null;directory=directory.Parent)
        if((directory.Attributes&FileAttributes.ReparsePoint)!=0)throw new Exception("Runtime directory ancestors must not be reparse points.");
      var security=new DirectorySecurity(); security.SetAccessRuleProtection(true,false);
      security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(userSid),FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
      security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
      Directory.SetAccessControl(root,security);
      Text="Elevated Input Broker"; Icon=appIcon; ClientSize=new Size(620,315); StartPosition=FormStartPosition.Manual;
      Location=new Point(Screen.PrimaryScreen.WorkingArea.Left+24,Screen.PrimaryScreen.WorkingArea.Bottom-ClientSize.Height-70);
      statusLabel.SetBounds(15,15,585,42);
      var scope=new Label {Left=15,Top=60,Width=585,Height=35,Text="Choose an app.  Stop: Ctrl+Alt+Pause"};
      pauseButton.SetBounds(15,100,175,36); pauseButton.Text="Pause input";
      pauseButton.Click+=(s,e)=>{paused=!paused;observation=null;pauseButton.Text=paused?"Resume input":"Pause input";UpdateStatus();};
      var testButton=new Button {Left=205,Top=100,Width=175,Height=36,Text="Open test window"};
      testButton.Click+=(s,e)=>OpenTest();
      var exitButton=new Button {Left=395,Top=100,Width=175,Height=36,Text="Exit broker"}; exitButton.Click+=(s,e)=>Close();
      var addAppButton=new Button {Left=15,Top=145,Width=175,Height=36,Text="Add an app"};
      addAppButton.Click+=(s,e)=>SelectApp();
      var clearAppsButton=new Button {Left=205,Top=145,Width=175,Height=36,Text="Clear session"};
      clearAppsButton.Click+=(s,e)=>{selectedApps.Clear();observation=null;Log("Cleared session app approvals.");};
      var rememberedButton=new Button {Left=395,Top=145,Width=175,Height=36,Text="Saved apps"};
      rememberedButton.Click+=(s,e)=>ManageRememberedApps();
      recent.SetBounds(15,195,585,103);
      Controls.AddRange(new Control[]{statusLabel,scope,pauseButton,testButton,exitButton,addAppButton,clearAppsButton,rememberedButton,recent});
      timer.Interval=1000; timer.Tick+=(s,e)=>{if(Protocol.SessionExpired(expires,DateTime.UtcNow))Close();else UpdateStatus();};
      Shown+=(s,e)=> {
        if(!Native.RegisterHotKey(Handle,1,0x4003,0x13)) Log("Emergency hotkey unavailable; use Pause/Exit buttons.");
        UpdateStatus(); timer.Start(); Task.Run((Func<Task>)Serve);
      };
      FormClosing+=(s,e)=>Shutdown();
    }
    protected override void WndProc(ref Message m) {
      if(m.Msg==0x0312) {paused=true;observation=null;pauseButton.Text="Resume input";UpdateStatus();Log("Paused by hotkey.");}
      base.WndProc(ref m);
    }
    string ExpirationText() { return expires.HasValue?expires.Value.ToString("o"):null; }
    void UpdateStatus() {
      string duration=expires.HasValue?"Expires in "+Math.Max(0,(int)(expires.Value-DateTime.UtcNow).TotalMinutes)+" min":"Runs until Exit";
      statusLabel.Text=(paused?"PAUSED":"READY")+" | Administrator | PID "+Process.GetCurrentProcess().Id+" | "+duration;
    }
    void Log(string message) {
      recent.Items.Insert(0,DateTime.Now.ToString("HH:mm:ss")+" "+message);
      while(recent.Items.Count>30) recent.Items.RemoveAt(recent.Items.Count-1);
    }
    void WriteState() {
      string json=Protocol.Json().Serialize(new {version=1,appVersion=Protocol.AppVersion,brokerPid=Process.GetCurrentProcess().Id,sessionId=sessionId,elevated=true,pipeName=pipeName,token=token,neverExpires=!expires.HasValue,expiresAt=ExpirationText()});
      File.WriteAllText(statePath,json,new UTF8Encoding(false));
    }
    void OpenTest() { if(test==null || test.IsDisposed){test=new TestWindow {Icon=this.Icon};test.Show();} else {test.Show();test.Activate();} }
    void SelectApp() {
      Native.RequireDesktop();
      observation=null;
      using(var dialog=new Form {Text="Select an app to control",Icon=this.Icon,ClientSize=new Size(790,410),StartPosition=FormStartPosition.CenterParent})
      using(var windows=new ListView {View=View.Details,FullRowSelect=true,MultiSelect=false,Left=12,Top=14,Width=765,Height=275}) {
        windows.Columns.Add("Window",245);
        windows.Columns.Add("Executable",508);
        Native.EnumWindows((handle,data)=>{
          if(!Native.IsWindowVisible(handle))return true;
          try {
            Target target=ReadTarget(handle,false);
            if(target.Pid!=Process.GetCurrentProcess().Id && target.Title.Length!=0) {
              var row=new ListViewItem(new[]{target.Title,target.Path}) {Tag=target};
              windows.Items.Add(row);
            }
          } catch(BrokerError) {}
          return true;
        },IntPtr.Zero);
        var remember=new CheckBox {Text="Remember this executable",Left=12,Top=294,Width=765,Height=32};
        var updateHint=new Label {Text="Approve again after an executable update.",Left=40,Top=327,Width=737,Height=26};
        var add=new Button {Text="Allow app",Left=12,Top=365,Width=170,Height=32,DialogResult=DialogResult.OK,Enabled=false};
        var cancel=new Button {Text="Cancel",Left=200,Top=365,Width=100,Height=32,DialogResult=DialogResult.Cancel};
        windows.SelectedIndexChanged+=(s,e)=>{add.Enabled=windows.SelectedItems.Count==1;};
        dialog.AcceptButton=add;dialog.CancelButton=cancel;
        dialog.Controls.AddRange(new Control[]{windows,remember,updateHint,add,cancel});
        if(dialog.ShowDialog(this)!=DialogResult.OK || windows.SelectedItems.Count!=1)return;
        var selected=(Target)windows.SelectedItems[0].Tag;
        try {
          Target current=ReadTarget(selected.Handle,false,remember.Checked);
          if(!SameProcess(selected,current))throw new BrokerError("STALE_TARGET","The app changed before it was selected.");
          if(remember.Checked) {
            rememberedApps.Add(current.Path);
            ClearSessionApprovals(current.Path);
            Log("Remembered "+System.IO.Path.GetFileName(current.Path)+" for future launches.");
          } else {
            selectedApps[current.Pid]=current;
            Log("Added "+System.IO.Path.GetFileName(current.Path)+" for this session.");
          }
        } catch(BrokerError error) {
          MessageBox.Show(this,error.Message,"App could not be added");
        } catch(Exception error) {
          if(!RememberedApps.IsStorageError(error))throw;
          MessageBox.Show(this,error.Message,"Executable approval could not be saved");
        }
      }
    }
    void ClearSessionApprovals(string path) {
      var matching=selectedApps.Values.Where(app=>string.Equals(app.Path,path,StringComparison.OrdinalIgnoreCase));
      foreach(int pid in matching.Select(app=>app.Pid).ToArray())selectedApps.Remove(pid);
      observation=null;
    }
    void ManageRememberedApps() {
      using(var dialog=new Form {Text="Remembered executables",Icon=this.Icon,ClientSize=new Size(790,310),StartPosition=FormStartPosition.CenterParent})
      using(var paths=new ListBox {Left=12,Top=14,Width=765,Height=223,HorizontalScrollbar=true}) {
        try {
          paths.Items.AddRange(rememberedApps.Paths());
        } catch(Exception error) {
          if(!RememberedApps.IsStorageError(error))throw;
          MessageBox.Show(this,error.Message,"Executable approvals could not be read");
          return;
        }
        var remove=new Button {Text="Revoke",Left=12,Top=255,Width=190,Height=32,Enabled=false};
        var close=new Button {Text="Close",Left=220,Top=255,Width=100,Height=32,DialogResult=DialogResult.Cancel};
        paths.SelectedIndexChanged+=(s,e)=>{remove.Enabled=paths.SelectedItem!=null;};
        remove.Click+=(s,e)=>{
          var path=paths.SelectedItem as string;
          if(path==null)return;
          try {
            rememberedApps.Remove(path);
            ClearSessionApprovals(path);
            paths.Items.Remove(path);
            Log("Revoked approval for "+System.IO.Path.GetFileName(path)+".");
          } catch(Exception error) {
            if(!RememberedApps.IsStorageError(error))throw;
            MessageBox.Show(dialog,error.Message,"Executable approval could not be revoked");
          }
        };
        dialog.CancelButton=close;
        dialog.Controls.AddRange(new Control[]{paths,remove,close});
        dialog.ShowDialog(this);
      }
    }
    static bool SameProcess(Target left,Target right) {
      return left.Pid==right.Pid && left.Created==right.Created && string.Equals(left.Path,right.Path,StringComparison.OrdinalIgnoreCase);
    }
    void Shutdown() {
      if(stopping)return; stopping=true;timer.Stop(); observation=null;
      Native.UnregisterHotKey(Handle,1);
      lock(pipeLock) {if(activePipe!=null)activePipe.Dispose();}
      if(test!=null && !test.IsDisposed)test.Close();
      foreach(string file in screenshots) {try{File.Delete(file);}catch(IOException){}}
      try {File.Delete(statePath);}catch(IOException){}
    }
    async Task Serve() {
      try {
        bool published=false;
        while(!stopping) {
          using(var pipe=Native.CreateLocalPipe(pipeName,userSid)) {
            lock(pipeLock) {
              if(stopping)return;
              activePipe=pipe;
              if(!published) { WriteState();published=true; }
            }
            await pipe.WaitForConnectionAsync().ConfigureAwait(false);
            bool completed=await PipeConnection.Run(pipe,cancellation=>ProcessConnection(pipe,cancellation),8000).ConfigureAwait(false);
            if(!completed && !stopping)
              BeginInvoke((Action)(()=>Log("Client connection timed out and was reset. Observe before retrying.")));
          }
        }
      } catch(Exception error) {
        if(!stopping) {
          try{File.Delete(statePath);}catch(IOException){}
          var brokerError=error as BrokerError;
          var nativeError=error as System.ComponentModel.Win32Exception;
          string detail=brokerError!=null?brokerError.Code:nativeError!=null?"Win32 "+nativeError.NativeErrorCode:error.GetType().Name;
          BeginInvoke((Action)(()=>{Log("Server stopped ("+detail+"). Exit and restart.");paused=true;UpdateStatus();}));
        }
      } finally {
        lock(pipeLock){activePipe=null;}
      }
    }
    async Task ProcessConnection(NamedPipeServerStream pipe,CancellationToken cancellation) {
      object response;
      string requestId="";
      try {
        uint clientPid,clientSession;
        if(!Native.GetNamedPipeClientProcessId(pipe.SafePipeHandle,out clientPid) || !Native.GetNamedPipeClientSessionId(pipe.SafePipeHandle,out clientSession) || clientPid==0 || clientSession!=sessionId)
          throw new BrokerError("CLIENT_DENIED","A local client in the same session is required.");
        string clientSid=null;
        pipe.RunAsClient(()=>{using(var identity=WindowsIdentity.GetCurrent(true))clientSid=identity.User.Value;});
        if(clientSid!=userSid)throw new BrokerError("CLIENT_DENIED","The client must use the same Windows account.");
        var bytes=new List<byte>(); var one=new byte[1];
        while(true) {
          if(await pipe.ReadAsync(one,0,1,cancellation).ConfigureAwait(false)==0) throw new BrokerError("INVALID_FRAME","Request ended before its newline.");
          if(one[0]==10)break;
          if(bytes.Count>=Protocol.MaximumFrame) throw new BrokerError("FRAME_TOO_LARGE","Request exceeds 64 KiB.");
          bytes.Add(one[0]);
        }
        var utf8=new UTF8Encoding(false,true);
        var request=Protocol.Json().Deserialize<Dictionary<string,object>>(utf8.GetString(bytes.ToArray()));
        if(request==null)throw new BrokerError("INVALID_REQUEST","Expected a JSON object.");
        requestId=Protocol.String(request,"id");
        if(requestId.Length<1 || requestId.Length>80)throw new BrokerError("INVALID_REQUEST","Invalid request ID.");
        if(!Protocol.TokenEquals(token,Protocol.String(request,"token"))) throw new BrokerError("AUTH_FAILED","Invalid session token.");
        string command=Protocol.String(request,"command");
        object result=await DispatchOnUi(command,request,cancellation).ConfigureAwait(false);
        response=new {id=requestId,ok=true,result=result};
      } catch(Exception e) {
        while(e is System.Reflection.TargetInvocationException && e.InnerException!=null)e=e.InnerException;
        var known=e as BrokerError;
        response=new {id=requestId,ok=false,error=new {code=known==null?"REQUEST_FAILED":known.Code,message=known==null?"Request failed without submitting another action.":known.Message}};
      }
      cancellation.ThrowIfCancellationRequested();
      byte[] output=Encoding.UTF8.GetBytes(Protocol.Json().Serialize(response)+"\n");
      await pipe.WriteAsync(output,0,output.Length,cancellation).ConfigureAwait(false);
      // The client closes after reading its reply. An async read lets us
      // bound that wait without blocking in WaitForPipeDrain.
      var endOfConnection=new byte[1];
      await pipe.ReadAsync(endOfConnection,0,1,cancellation).ConfigureAwait(false);
    }
    async Task<object> DispatchOnUi(string command,Dictionary<string,object> request,CancellationToken cancellation) {
      var completion=new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);
      using(cancellation.Register(()=>completion.TrySetCanceled())) {
        cancellation.ThrowIfCancellationRequested();
        BeginInvoke((Action)(()=>{
          if(cancellation.IsCancellationRequested)return;
          try { completion.TrySetResult(Dispatch(command,request)); }
          catch(Exception error) { completion.TrySetException(error); }
        }));
        return await completion.Task.ConfigureAwait(false);
      }
    }
    object Dispatch(string command,Dictionary<string,object> request) {
      if(stopping || Protocol.SessionExpired(expires,DateTime.UtcNow))throw new BrokerError("EXPIRED","Broker expired.");
      if(command=="status")return new {appVersion=Protocol.AppVersion,elevated=true,pid=Process.GetCurrentProcess().Id,sessionId=sessionId,paused=paused,neverExpires=!expires.HasValue,expiresAt=ExpirationText(),pointerSize=IntPtr.Size,inputStructSize=Marshal.SizeOf(typeof(Native.Input)),selectedApps=selectedApps.Values.Select(app=>new{app.Pid,app.Path}).ToArray()};
      if(command=="pause") {paused=true;observation=null;pauseButton.Text="Resume input";UpdateStatus();return new{paused=true};}
      if(command=="shutdown") {
        var shutdownTimer=new System.Windows.Forms.Timer {Interval=500};
        shutdownTimer.Tick+=(s,e)=>{shutdownTimer.Stop();shutdownTimer.Dispose();Close();};shutdownTimer.Start();
        return new{shuttingDown=true};
      }
      if(command=="open_test_window") {OpenTest();return test.State();}
      if(command=="test_state") {if(test==null || test.IsDisposed)throw new BrokerError("NO_TEST_WINDOW","Open the test window first.");return test.State();}
      Native.RequireDesktop();
      if(command=="windows") {
        var windows=new List<object>();
        Native.EnumWindows((hwnd,data)=>{if(Native.IsWindowVisible(hwnd)){try{windows.Add(ReadTarget(hwnd).Describe());}catch(BrokerError){}}return true;},IntPtr.Zero);
        return new{windows=windows};
      }
      Target target=ReadTarget(ParseHandle(Protocol.String(request,"hwnd")));
      if(command=="focus") {
        observation=null;
        if(Native.IsIconic(target.Handle))Native.ShowWindow(target.Handle,Native.ShowRestored);
        Native.SetForegroundWindow(target.Handle);
        if(Native.GetForegroundWindow()!=target.Handle)throw new BrokerError("FOREGROUND_DENIED","Click the target window manually, then observe again.");
        return ReadTarget(target.Handle).Describe();
      }
      if(command=="maximize" || command=="restore")return ChangeWindowState(target,command);
      if(command=="observe")return Observe(target);
      bool pointer=command=="click" || command=="move" || command=="scroll" || command=="drag";
      bool pacedDigits=command=="type_saved_digits_paced";
      bool savedDigits=pacedDigits || command=="type_saved_digits";
      bool savedKey=command=="type_saved_key";
      if(!pointer && !savedDigits && !savedKey && command!="type_text" && command!="key" && command!="key_sequence")
        throw new BrokerError("UNKNOWN_COMMAND","Unsupported command.");
      if(paused)throw new BrokerError("PAUSED","Resume input with the broker's own button.");
      Observation previous=observation;observation=null;
      if(previous==null || !Protocol.TokenEquals(previous.Token,Protocol.String(request,"observation")))throw new BrokerError("OBSERVATION_REQUIRED","Observe the target before each input; observations are single-use.");
      if(previous.Expires<DateTime.UtcNow || previous.Target.Handle!=target.Handle || previous.Target.Pid!=target.Pid || previous.Target.Created!=target.Created || previous.Target.Bounds!=target.Bounds)
        throw new BrokerError("STALE_OBSERVATION","The target changed or observation expired. Observe again.");
      RequireForeground(target);Native.RequireReleasedInputs();
      if(savedKey || savedDigits)return SendCredential(command,request,previous,target,savedKey,pacedDigits);
      if(pointer) {
        Native.Input[] inputs=PointerInputs(target,command,request);
        RequireForeground(target);Native.Send(inputs);
      } else if(command=="key_sequence") {
        Native.Input[][] sequence=Protocol.KeySequence(request);
        int interval=Protocol.KeySequenceInterval(request,sequence.Length);
        IntPtr focus=RequireFocusedControl(target);
        if(focus.ToInt64().ToString("x")!=previous.FocusedWindow)
          throw new BrokerError("FOCUS_CHANGED","Observe the intended control again.");
        int submitted=0;
        var actualIntervals=new long[sequence.Length-1];
        var clock=Stopwatch.StartNew();
        long previousSubmission=0;
        foreach(var chord in sequence) {
          try {
            if(submitted>0) {
              long remaining;
              while((remaining=previousSubmission+interval-clock.ElapsedMilliseconds)>0) {
                if(remaining>12)Thread.Sleep((int)remaining-10);
                else Thread.SpinWait(24);
              }
            }
            RequireForeground(target);
            if(RequireFocusedControl(target)!=focus)throw new BrokerError("FOCUS_CHANGED","The focused control changed.");
            Native.RequireReleasedInputs();
            long submittedAt=clock.ElapsedMilliseconds;
            Native.Send(chord);
            if(submitted>0)actualIntervals[submitted-1]=submittedAt-previousSubmission;
            previousSubmission=submittedAt;
            submitted++;
          } catch(BrokerError error) {
            throw new BrokerError(error.Code,"Key sequence stopped after "+submitted+" completed chords: "+error.Message);
          }
        }
        Log("Key sequence submitted to PID "+target.Pid+"; verify the result.");
        return new {submitted=true,submittedChords=submitted,intervalsMs=actualIntervals,target=target.Describe(),verificationRequired=true};
      } else {
        IntPtr focus=RequireFocusedControl(target);
        if(focus.ToInt64().ToString("x")!=previous.FocusedWindow)
          throw new BrokerError("FOCUS_CHANGED","Observe the intended control again.");
        var inputs=new List<Native.Input>();
        if(command=="type_text") {
          string text=Protocol.String(request,"text");Protocol.ValidateText(text);
          foreach(char c in text){inputs.Add(Native.Keyboard(0,c,4));inputs.Add(Native.Keyboard(0,c,6));}
        } else {
          inputs.AddRange(Protocol.KeyInputs(Protocol.String(request,"key")));
        }
        RequireForeground(target);
        if(RequireFocusedControl(target)!=focus)throw new BrokerError("FOCUS_CHANGED","The focused control changed.");
        Native.Send(inputs.ToArray());
      }
      Log(command+" submitted to PID "+target.Pid+"; verify the result.");
      return new {submitted=true,target=target.Describe(),verificationRequired=true};
    }
    object ChangeWindowState(Target target,string command) {
      if(paused)throw new BrokerError("PAUSED","Resume input with the broker's own button.");
      if(!Native.IsWindowVisible(target.Handle))throw new BrokerError("TARGET_NOT_VISIBLE","Select a visible window returned by windows.");
      RequireForeground(target);
      Native.RequireReleasedInputs();
      observation=null;
      int state=command=="maximize"?Native.ShowMaximized:Native.ShowRestored;
      if(!Native.ShowWindowAsync(target.Handle,state))throw new BrokerError("WINDOW_STATE_DENIED","Windows did not accept the window state request.");
      Log(command+" submitted to PID "+target.Pid+"; verify the result.");
      return new {submitted=true,verificationRequired=true};
    }
    object SendCredential(string command,Dictionary<string,object> request,Observation previous,Target target,bool savedKey,bool pacedDigits) {
      if(!string.Equals(previous.Target.Title,target.Title,StringComparison.Ordinal))
        throw new BrokerError("STALE_OBSERVATION","The window title changed. Observe again.");
      var binding=Protocol.ReadCredentialBinding(credentialMapFile,Protocol.String(request,"credential"));
      if(savedKey && (binding.PasswordControl!=null || binding.RememberedAppDigits))
        throw new BrokerError("CREDENTIAL_TARGET_DENIED","This credential binding supports saved digit input.");
      IntPtr focus=RequireCredentialControl(target,binding);
      string focusText=focus.ToInt64().ToString("x");
      if(previous.FocusedWindow!=focusText || Protocol.String(request,"focusedWindow")!=focusText)
        throw new BrokerError("FOCUS_CHANGED","Observe the intended password field again.");
      int offset=savedKey?0:Protocol.Integer(request,"offset");
      int count=savedKey?0:Protocol.Integer(request,"count");
      int interval=pacedDigits?Protocol.CredentialInterval(Protocol.Integer(request,"intervalMs")):0;
      if(binding.RememberedAppDigits)RequireCredentialFocus(target,binding,focus);
      else Native.RequirePasswordLength(focus,offset);
      Native.Input[] inputs=savedKey?Protocol.ReadSavedKeyInputs(credentialFile,binding):
        Protocol.ReadCredentialInputs(credentialFile,binding,offset,count);
      try {
        if(pacedDigits) {
          long[] intervals=SendPacedCredential(target,binding,focus,inputs,offset,interval);
          Log("Paced digit input submitted to PID "+target.Pid+"; verify the result.");
          return new {submitted=true,submittedDigits=count,intervalsMs=intervals,target=target.Describe(),verificationRequired=true};
        }
        if(!binding.RememberedAppDigits)Native.RequirePasswordLength(focus,offset);
        RequireCredentialFocus(target,binding,focus);
        Native.RequireReleasedInputs();
        Native.Send(inputs);
      } finally {Array.Clear(inputs,0,inputs.Length);}
      Log(command+" submitted to PID "+target.Pid+"; verify the result.");
      return new {submitted=true,target=target.Describe(),verificationRequired=true};
    }
    long[] SendPacedCredential(Target target,CredentialBinding binding,IntPtr focus,Native.Input[] inputs,int offset,int interval) {
      int digitCount=inputs.Length/2;
      var intervals=new long[digitCount-1];
      var digitInputs=new Native.Input[2];
      var clock=Stopwatch.StartNew();
      long previous=0;
      int submitted=0;
      try {
        for(int digit=0;digit<digitCount;digit++) {
          if(digit>0) {
            long remaining;
            while((remaining=previous+interval-clock.ElapsedMilliseconds)>0) {
              if(remaining>12)Thread.Sleep((int)remaining-10);
              else Thread.SpinWait(24);
            }
          }
          if(!binding.RememberedAppDigits)Native.RequirePasswordLength(focus,offset+digit);
          RequireCredentialFocus(target,binding,focus);
          Native.RequireReleasedInputs();
          digitInputs[0]=inputs[2*digit];
          digitInputs[1]=inputs[2*digit+1];
          long now=clock.ElapsedMilliseconds;
          Native.Send(digitInputs);
          if(digit>0)intervals[digit-1]=now-previous;
          previous=now;
          submitted++;
        }
        return intervals;
      } catch(BrokerError error) {
        throw new BrokerError(error.Code,"Paced input stopped after "+submitted+" completed key submissions: "+error.Message);
      } finally {Array.Clear(digitInputs,0,digitInputs.Length);}
    }
    Native.Input[] PointerInputs(Target target,string command,Dictionary<string,object> request) {
      int x=Protocol.Integer(request,"x"),y=Protocol.Integer(request,"y");
      var inputs=new List<Native.Input> {MoveInput(target,x,y)};
      if(command=="move")return inputs.ToArray();
      if(command=="scroll") {
        int delta=Protocol.ScrollDelta(Protocol.Integer(request,"steps"));
        string axis=request.ContainsKey("axis")?Protocol.String(request,"axis"):"vertical";
        if(axis!="vertical" && axis!="horizontal")throw new BrokerError("INVALID_SCROLL","Select vertical or horizontal.");
        inputs.Add(Native.Mouse(axis=="vertical"?0x800u:0x1000u,unchecked((uint)delta)));
        return inputs.ToArray();
      }
      uint[] flags=Protocol.MouseButtonFlags(request.ContainsKey("button")?Protocol.String(request,"button"):"left");
      if(command=="drag") {
        int toX=Protocol.Integer(request,"toX"),toY=Protocol.Integer(request,"toY");
        inputs.Add(Native.Mouse(flags[0]));
        const int steps=16;
        for(int step=1;step<=steps;step++) {
          int nextX=(int)(x+((long)toX-x)*step/steps),nextY=(int)(y+((long)toY-y)*step/steps);
          inputs.Add(MoveInput(target,nextX,nextY));
        }
        inputs.Add(Native.Mouse(flags[1]));
      } else {
        int count=request.ContainsKey("count")?Protocol.Integer(request,"count"):1;
        if(count<1 || count>2)throw new BrokerError("INVALID_CLICK_COUNT","Use one or two clicks.");
        for(int i=0;i<count;i++) {
          inputs.Add(Native.Mouse(flags[0]));
          inputs.Add(Native.Mouse(flags[1]));
        }
      }
      return inputs.ToArray();
    }
    Native.Input MoveInput(Target target,int x,int y) {
      if(x<0 || y<0 || x>=target.Bounds.Width || y>=target.Bounds.Height)
        throw new BrokerError("OUT_OF_BOUNDS","Pointer actions must stay inside the observed client area.");
      var point=new Native.Point(target.Bounds.X+x,target.Bounds.Y+y);
      IntPtr hit=Native.WindowFromPoint(point);
      if(hit==IntPtr.Zero)throw new BrokerError("TARGET_OCCLUDED","No visible target at the pointer position.");
      IntPtr root=Native.GetAncestor(hit,2);
      if(root!=target.Handle) {
        Target popup=ReadTarget(root,false);
        // Some non-activating menus use a separate untitled popup in the same process.
        bool sameWindowGroup=Native.GetAncestor(root,3)==target.Handle;
        bool isUntitledPopup=popup.Title.Length==0 && (Native.GetWindowLong(root,-16)&unchecked((int)0x80000000))!=0;
        if(!SameProcess(target,popup) || (!sameWindowGroup && !isUntitledPopup))
          throw new BrokerError("TARGET_OCCLUDED","The point is covered by another window.");
      }
      Rectangle desktop=SystemInformation.VirtualScreen;
      if(!desktop.Contains(point.X,point.Y))
        throw new BrokerError("OUT_OF_BOUNDS","The point is outside the virtual screen.");
      int ax=(int)Math.Round((point.X-desktop.X)*65535.0/Math.Max(1,desktop.Width-1));
      int ay=(int)Math.Round((point.Y-desktop.Y)*65535.0/Math.Max(1,desktop.Height-1));
      return Native.Mouse(0xc001,0,ax,ay);
    }
    object Observe(Target target) {
      RequireForeground(target);
      Rectangle screen=SystemInformation.VirtualScreen;
      if(target.Bounds.Width<1 || target.Bounds.Height<1 || (long)target.Bounds.Width*target.Bounds.Height>32000000 || !screen.Contains(target.Bounds))throw new BrokerError("TARGET_NOT_VISIBLE","The complete client area must be on screen and at most 32 megapixels.");
      string file=System.IO.Path.Combine(root,"frame-"+Guid.NewGuid().ToString("N")+".png");
      using(var bitmap=new Bitmap(target.Bounds.Width,target.Bounds.Height)) {
        using(Graphics graphics=Graphics.FromImage(bitmap))graphics.CopyFromScreen(target.Bounds.Location,Point.Empty,target.Bounds.Size,CopyPixelOperation.SourceCopy);
        bitmap.Save(file,ImageFormat.Png);
      }
      screenshots.Add(file);
      while(screenshots.Count>20){try{File.Delete(screenshots[0]);}catch(IOException){}screenshots.RemoveAt(0);}
      RequireForeground(target);
      string focused=FocusedWindow(target);
      observation=new Observation {Token=Protocol.RandomToken(),Target=target,Expires=DateTime.UtcNow.AddSeconds(observationSeconds),FocusedWindow=focused};
      return new {target=target.Describe(),observation=observation.Token,expiresAt=observation.Expires.ToString("o"),screenshotPath=file,screenshotKind="visible client area; may include overlays",coordinates="client physical pixels",focusedWindow=focused};
    }
    static string FocusedWindow(Target target) {
      uint pid; uint thread=Native.GetWindowThreadProcessId(target.Handle,out pid);
      var info=new Native.GuiThreadInfo {size=Marshal.SizeOf(typeof(Native.GuiThreadInfo))};
      return Native.GetGUIThreadInfo(thread,out info)?info.focus.ToInt64().ToString("x"):null;
    }
    static void RequireForeground(Target target) {
      Native.RequireDesktop();
      if(Native.GetForegroundWindow()!=target.Handle || Native.IsIconic(target.Handle))throw new BrokerError("FOREGROUND_CHANGED","Target must remain the foreground window. Observe again.");
    }
    static IntPtr ReadFocusedControl(Target target) {
      uint pid;uint thread=Native.GetWindowThreadProcessId(target.Handle,out pid);
      var info=new Native.GuiThreadInfo {size=Marshal.SizeOf(typeof(Native.GuiThreadInfo))};
      if(!Native.GetGUIThreadInfo(thread,out info) || info.focus==IntPtr.Zero || Native.GetAncestor(info.focus,2)!=target.Handle)
        throw new BrokerError("FOCUS_UNVERIFIED","Click the intended control, observe its focus, then type.");
      return info.focus;
    }
    static string ControlClass(IntPtr control) {
      var className=new StringBuilder(256);
      Native.GetClassName(control,className,className.Capacity);
      return className.ToString();
    }
    static IntPtr RequireFocusedControl(Target target) {
      IntPtr focus=ReadFocusedControl(target);
      if(ControlClass(focus).IndexOf("EDIT",StringComparison.OrdinalIgnoreCase)>=0 && (Native.GetWindowLong(focus,-16)&0x20)!=0)
        throw new BrokerError("PASSWORD_FIELD","Enter passwords manually in the target app.");
      return focus;
    }
    static string LocalConfigPath(Dictionary<string,object> config,string key) {
      object setting;
      if(!config.TryGetValue(key,out setting) || !(setting is string))return null;
      return System.IO.Path.GetFullPath(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory,(string)setting));
    }
    static IntPtr RequireCredentialControl(Target target,CredentialBinding binding) {
      binding.RequireWindow(target);
      IntPtr focus=ReadFocusedControl(target);
      uint pid;
      Native.GetWindowThreadProcessId(focus,out pid);
      if(pid!=(uint)target.Pid)
        throw new BrokerError("FOCUS_UNVERIFIED","The password field must belong to the selected process.");
      if(binding.RememberedAppDigits)return focus;
      if(binding.AncestorClass!=null && !MatchesCredentialAncestor(target,focus,binding.MatchesAncestor))
        throw new BrokerError("CREDENTIAL_TARGET_DENIED","The password field is outside the registered child window.");
      var registered=binding.PasswordControl;
      if(registered!=null) {
        IntPtr parent=Native.GetAncestor(focus,1);
        if(parent==IntPtr.Zero || !registered.Matches(ControlClass(focus),Native.GetDlgCtrlID(focus),Native.GetDlgCtrlID(parent)) ||
           !MatchesCredentialAncestor(target,focus,(ancestorClass,title)=>string.Equals(registered.AncestorTitle,title,StringComparison.Ordinal)))
          throw new BrokerError("CREDENTIAL_TARGET_DENIED","Focus the registered password control on its approved screen.");
      } else if(!Native.IsProtectedInput(focus)) {
        throw new BrokerError("PASSWORD_FIELD_REQUIRED","Focus a protected password control in the selected window.");
      }
      return focus;
    }
    void RequireCredentialFocus(Target target,CredentialBinding binding,IntPtr focus) {
      RequireForeground(target);
      Target current=ReadTarget(target.Handle,requireRemembered:binding.RememberedAppDigits);
      if(!SameProcess(target,current) || RequireCredentialControl(current,binding)!=focus)
        throw new BrokerError("FOCUS_CHANGED","Password field focus changed.");
      RequireForeground(current);
    }
    static bool MatchesCredentialAncestor(Target target,IntPtr focus,Func<string,string,bool> matches) {
      const uint getParent=1;
      var className=new StringBuilder(256);
      var title=new StringBuilder(512);
      IntPtr parent=Native.GetAncestor(focus,getParent);
      for(int depth=0;depth<32 && parent!=IntPtr.Zero && parent!=target.Handle;depth++,parent=Native.GetAncestor(parent,getParent)) {
        uint pid;
        Native.GetWindowThreadProcessId(parent,out pid);
        if(pid!=(uint)target.Pid)return false;
        className.Clear();title.Clear();
        Native.GetClassName(parent,className,className.Capacity);
        Native.GetWindowText(parent,title,title.Capacity);
        if(matches(className.ToString(),title.ToString()))return true;
      }
      return false;
    }
    static IntPtr ParseHandle(string text) {
      long value;
      if(text.Length>16 || !long.TryParse(text,System.Globalization.NumberStyles.HexNumber,System.Globalization.CultureInfo.InvariantCulture,out value) || value==0)
        throw new BrokerError("INVALID_TARGET","Invalid window handle.");
      return new IntPtr(value);
    }
    Target ReadTarget(IntPtr hwnd,bool requireAllowed=true,bool requireSameUser=false,bool requireRemembered=false) {
      if(!Native.IsWindow(hwnd) || Native.GetAncestor(hwnd,2)!=hwnd)throw new BrokerError("INVALID_TARGET","Select a current top-level window returned by windows.");
      uint pid;Native.GetWindowThreadProcessId(hwnd,out pid);
      uint targetSession;
      if(!Native.ProcessIdToSessionId(pid,out targetSession) || targetSession!=(uint)sessionId)
        throw new BrokerError("TARGET_DENIED","The target must be in this Windows session.");
      var target=new Target {Handle=hwnd,Pid=(int)pid};
      bool brokerProcess=pid==Process.GetCurrentProcess().Id;
      IntPtr process=Native.OpenProcess(0x1000,false,(int)pid);
      if(process==IntPtr.Zero)throw new BrokerError("TARGET_UNREADABLE","Cannot read target identity.");
      try {
        var buffer=new StringBuilder(32768);uint length=32768;
        long birth,exit,kernel,user;
        if(!Native.QueryFullProcessImageName(process,0,buffer,ref length) || !Native.GetProcessTimes(process,out birth,out exit,out kernel,out user))
          throw new BrokerError("TARGET_UNREADABLE","Cannot verify the executable and process creation time.");
        target.Path=System.IO.Path.GetFullPath(buffer.ToString());
        target.Created=birth.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if(requireSameUser && !Native.ProcessBelongsToUser(process,userSid))
          throw new BrokerError("TARGET_DENIED","Only an executable running under your Windows account can be remembered.");
        if(requireAllowed || requireRemembered) {
          bool ownTest=brokerProcess && test!=null && !test.IsDisposed && test.Handle==hwnd;
          Target selected;
          bool picked=selectedApps.TryGetValue(target.Pid,out selected) && SameProcess(selected,target);
          if((requireRemembered || (!ownTest && !picked)) &&
             (brokerProcess || !rememberedApps.Matches(target.Path) || !Native.ProcessBelongsToUser(process,userSid))) {
            string message=requireRemembered?"Remember this executable in the broker before using this saved digit scope.":
              "Allow the app in the broker first. An executable update requires a new approval.";
            throw new BrokerError("TARGET_DENIED",message);
          }
        }
      } finally {Native.CloseHandle(process);}
      var title=new StringBuilder(512);Native.GetWindowText(hwnd,title,512);
      Native.Rect rect;var origin=new Native.Point(0,0);
      if(!Native.GetClientRect(hwnd,out rect) || !Native.ClientToScreen(hwnd,ref origin))throw new BrokerError("TARGET_UNREADABLE","Cannot read target geometry.");
      target.Title=title.ToString();
      target.Bounds=new Rectangle(origin.X,origin.Y,rect.Right-rect.Left,rect.Bottom-rect.Top);
      return target;
    }
  }

  internal static class Program {
    [STAThread] static void Main() {
      try {
        var principal=new WindowsPrincipal(WindowsIdentity.GetCurrent());
        if(!principal.IsInRole(WindowsBuiltInRole.Administrator))throw new Exception("Launch with Start-Broker.ps1 and approve the Windows UAC prompt.");
        string name="Local\\ElevatedInputBroker-"+WindowsIdentity.GetCurrent().User.Value+"-"+Process.GetCurrentProcess().SessionId;
        bool created;
        using(var mutex=new Mutex(true,name,out created)) {
          if(!created)throw new Exception("A broker is already running in this session.");
          try {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using(Stream iconResource=typeof(Program).Assembly.GetManifestResourceStream("ElevatedInputBroker.AppIcon"))
            using(var appIcon=new Icon(iconResource))
            using(var form=new BrokerForm(appIcon))
              Application.Run(form);
          }
          finally {mutex.ReleaseMutex();}
        }
      } catch(Exception e) {MessageBox.Show(e.Message,"Elevated Input Broker",MessageBoxButtons.OK,MessageBoxIcon.Error);}
    }
  }
}
