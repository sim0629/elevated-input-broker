$ErrorActionPreference='Stop'
if(-not ('ElevatedBrokerClientNative' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ElevatedBrokerClientNative {
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint processId);
  [DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(uint processId);
}
'@
}

function Send-BrokerRequest {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][hashtable]$Request)
  $clientSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
  $sessionPath=Join-Path $env:LOCALAPPDATA ('ElevatedInputBroker\session-'+$clientSession+'.json')
  if(-not (Test-Path -LiteralPath $sessionPath)){throw 'Broker is not running. Use Start-Broker.ps1 and approve UAC.'}
  $session=Get-Content -LiteralPath $sessionPath -Raw | ConvertFrom-Json
  # PowerShell 7 can deserialize ISO timestamps as DateTime. Cast that value
  # directly so UTC Kind is preserved instead of reparsing a zone-less string.
  if($session.neverExpires -ne $true) {
    $expires=[DateTimeOffset]$session.expiresAt
    if($expires -le [DateTimeOffset]::UtcNow){throw 'Broker session expired.'}
  }
  if($session.sessionId -ne $clientSession -or $session.pipeName -notmatch '^ElevatedInputBroker-[0-9]+-[a-f0-9]{32}$'){throw 'Invalid broker session metadata.'}
  $wire=@{}
  foreach($entry in $Request.GetEnumerator()){$wire[$entry.Key]=$entry.Value}
  $wire.id=[Guid]::NewGuid().ToString('N')
  $wire.token=$session.token
  $json=ConvertTo-Json -InputObject $wire -Depth 8 -Compress
  if([Text.Encoding]::UTF8.GetByteCount($json) -gt 65536){throw 'Request exceeds 64 KiB.'}
  $pipe=[IO.Pipes.NamedPipeClientStream]::new('.', $session.pipeName,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
  $reader=$null
  $writer=$null
  try {
    $pipe.Connect(3000)
    [uint32]$serverProcess=0
    if(-not [ElevatedBrokerClientNative]::GetNamedPipeServerProcessId($pipe.SafePipeHandle,[ref]$serverProcess) -or $serverProcess -ne $session.brokerPid){throw 'Named pipe server PID does not match the approved broker.'}
    if($wire.command -eq 'focus'){[void][ElevatedBrokerClientNative]::AllowSetForegroundWindow($serverProcess)}
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $writer=[IO.StreamWriter]::new($pipe,$utf8,4096,$true)
    $reader=[IO.StreamReader]::new($pipe,$utf8,$false,4096,$true)
    $writer.AutoFlush=$true
    $writer.WriteLine($json)
    $pending=$reader.ReadLineAsync()
    if(-not $pending.Wait(10000)){throw 'Broker response timed out; action outcome is unknown. Observe before retrying.'}
    $line=$pending.GetAwaiter().GetResult()
    if($null -eq $line -or $line.Length -gt 65536){throw 'Invalid broker response; observe before retrying.'}
    $response=$line | ConvertFrom-Json
    if($response.id -ne $wire.id){throw 'Broker response ID mismatch.'}
    if(-not $response.ok){throw ('Broker '+$response.error.code+': '+$response.error.message)}
    $response.result
  } finally {
    # The server disconnects after its one response. A late writer flush can
    # report a broken pipe during cleanup even though the response succeeded.
    foreach($stream in @($writer,$reader)) {
      if($null -ne $stream) {
        try{$stream.Dispose()}catch{
          $cleanupError=$_.Exception.GetBaseException()
          if($cleanupError -isnot [IO.IOException] -and $cleanupError -isnot [ObjectDisposedException]){throw}
        }
      }
    }
    $pipe.Dispose()
  }
}

function Invoke-BrokerRequest {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)][hashtable]$Request)
  try {
    Send-BrokerRequest -Request $Request
  } catch {
    # Observe asynchronous activation; do not submit focus or input twice.
    if($Request.command -ne 'focus' -or $_.Exception.Message -notmatch 'Broker FOREGROUND_DENIED:'){throw}
    $focusFailure=$_
    for($attempt=0;$attempt -lt 10;$attempt++) {
      Start-Sleep -Milliseconds 50
      $current=Send-BrokerRequest -Request @{command='windows'}
      $matched=@($current.windows | Where-Object {$_.hwnd -eq $Request.hwnd -and $_.foreground})
      if($matched.Count -eq 1){return $matched[0]}
    }
    throw $focusFailure
  }
}
Export-ModuleMember -Function Invoke-BrokerRequest
