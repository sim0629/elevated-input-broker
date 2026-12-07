$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$testExe=Join-Path $PSScriptRoot 'ProtocolTests.exe'
$automation=Join-Path (Split-Path -Parent $compiler) 'WPF'
$automationClient='/reference:'+(Join-Path $automation 'UIAutomationClient.dll')
$automationTypes='/reference:'+(Join-Path $automation 'UIAutomationTypes.dll')
& $compiler $automationClient $automationTypes /nologo /target:exe /platform:anycpu /main:ProtocolTests /warn:4 /warnaserror+ ('/out:'+$testExe) /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll (Join-Path $root 'src\Broker.cs') (Join-Path $PSScriptRoot 'ProtocolTests.cs')
if($LASTEXITCODE -ne 0){throw 'Test compilation failed.'}
& $testExe
if($LASTEXITCODE -ne 0){throw 'Protocol tests failed.'}
