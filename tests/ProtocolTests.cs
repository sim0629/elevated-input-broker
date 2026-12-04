using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using ElevatedInputBroker;
internal static class ProtocolTests {
  static int checks;
  static void Check(bool condition,string message){checks++;if(!condition)throw new Exception(message);}
  static void Reject(Action action,string code){try{action();throw new Exception("Expected "+code);}catch(BrokerError e){Check(e.Code==code,"Wrong rejection: "+e.Code);}}
  static void Main() {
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
    Console.WriteLine("PASS: "+checks+" protocol and ABI checks; process pointer size "+IntPtr.Size);
  }
}
