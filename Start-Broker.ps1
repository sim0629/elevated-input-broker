param()
$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'bin\ElevatedInputBroker.exe'
if(-not (Test-Path -LiteralPath $exe)){throw 'Run Build.ps1 first.'}
# This is the interactive stop/status window the user needs to control.
$helper=Start-Process -FilePath $exe -Verb RunAs -WindowStyle Normal -PassThru
[PSCustomObject]@{BrokerProcessId=$helper.Id;StateDirectory=(Join-Path $env:LOCALAPPDATA 'ElevatedInputBroker')}
