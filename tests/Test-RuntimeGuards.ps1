param([string]$TargetHwnd,[switch]$CheckConnectionRecovery)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'BrokerClient.psm1') -Force
$checks=[Collections.Generic.List[string]]::new()
$sessionPath=Join-Path $env:LOCALAPPDATA ('ElevatedInputBroker\session-'+[Diagnostics.Process]::GetCurrentProcess().SessionId+'.json')
$session=Get-Content -LiteralPath $sessionPath -Raw | ConvertFrom-Json
$pipe=[IO.Pipes.NamedPipeClientStream]::new('.', $session.pipeName,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
$reader=$null;$writer=$null
try {
  $pipe.Connect(3000)
  $encoding=[Text.UTF8Encoding]::new($false)
  $writer=[IO.StreamWriter]::new($pipe,$encoding,4096,$true)
  $reader=[IO.StreamReader]::new($pipe,$encoding,$false,4096,$true)
  $writer.AutoFlush=$true
  $writer.WriteLine('{"id":"runtime-auth-negative","token":"deliberately-incorrect-token","command":"status"}')
  $pending=$reader.ReadLineAsync()
  if(-not $pending.Wait(5000)){throw 'Negative authentication test timed out.'}
  $reply=$pending.GetAwaiter().GetResult() | ConvertFrom-Json
  if($reply.ok -or $reply.error.code -ne 'AUTH_FAILED'){throw 'Invalid authentication was not rejected.'}
  $checks.Add('bad_authentication_rejected')
} finally {
  if($null -ne $writer){$writer.Dispose()};if($null -ne $reader){$reader.Dispose()};$pipe.Dispose()
}
try {
  Invoke-BrokerRequest -Request @{command='observe';hwnd='0'} | Out-Null
  throw 'Invalid window was accepted.'
} catch {
  if($_.Exception.Message -notmatch 'Broker INVALID_TARGET:'){throw}
  $checks.Add('invalid_window_rejected')
}
$testState=$null
try { $testState=Invoke-BrokerRequest -Request @{command='test_state'} }
catch { if($_.Exception.Message -notmatch 'Broker NO_TEST_WINDOW:'){throw} }
$mainWindow=(Get-Process -Id $session.brokerPid).MainWindowHandle.ToInt64().ToString('x')
if($mainWindow -ne '0' -and ($null -eq $testState -or $mainWindow -ne $testState.hwnd)) {
  try {
    Invoke-BrokerRequest -Request @{command='observe';hwnd=$mainWindow} | Out-Null
    throw 'Unlisted broker control window was accepted.'
  } catch {
    if($_.Exception.Message -notmatch 'Broker TARGET_DENIED:'){throw}
    $checks.Add('non_allowlisted_window_rejected')
  }
}
if($TargetHwnd) {
  $frame=Invoke-BrokerRequest -Request @{command='observe';hwnd=$TargetHwnd}
  try {
    Invoke-BrokerRequest -Request @{command='click';hwnd=$TargetHwnd;observation=$frame.observation;x=-1;y=0} | Out-Null
    throw 'Out-of-bounds click was accepted.'
  } catch {
    if($_.Exception.Message -notmatch 'Broker OUT_OF_BOUNDS:'){throw}
    $checks.Add('out_of_bounds_click_rejected')
  }
  try {
    Invoke-BrokerRequest -Request @{command='click';hwnd=$TargetHwnd;observation=$frame.observation;x=0;y=0} | Out-Null
    throw 'Consumed observation was accepted.'
  } catch {
    if($_.Exception.Message -notmatch 'Broker OBSERVATION_REQUIRED:'){throw}
    $checks.Add('consumed_observation_rejected')
  }
}
if($CheckConnectionRecovery) {
  $before=Invoke-BrokerRequest -Request @{command='status'}
  $stalled=[IO.Pipes.NamedPipeClientStream]::new('.', $session.pipeName,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
  try {
    $stalled.Connect(3000)
    $stalled.WriteByte(123)
    $byte=[byte[]]::new(1)
    $closed=$stalled.ReadAsync($byte,0,1)
    try {
      if(!$closed.Wait(12000)){throw 'The broker did not close the incomplete connection.'}
      if($closed.GetAwaiter().GetResult() -ne 0){throw 'The incomplete request unexpectedly returned data.'}
    } catch {
      if($_.Exception.GetBaseException() -isnot [IO.IOException]){throw}
    }
    $after=Invoke-BrokerRequest -Request @{command='status'}
    if($after.pid -ne $before.pid -or $after.paused -ne $before.paused){throw 'The connection timeout changed the broker instance or its pause state.'}
    $checks.Add('client_timeout_recovered_in_same_session')
    for($index=0;$index -lt 30;$index++) {
      $next=Invoke-BrokerRequest -Request @{command='status'}
      if($next.pid -ne $before.pid -or $next.paused -ne $before.paused){throw 'A short client session changed the broker state.'}
    }
    $checks.Add('consecutive_connections_recovered')
  } finally { $stalled.Dispose() }
}
[PSCustomObject]@{passed=$checks.ToArray();realInputSubmitted=$false}
