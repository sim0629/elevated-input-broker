param([ValidatePattern('^ElevatedInputBroker(?:\.[A-Za-z0-9_-]+)?\.exe$')][string]$OutputName='ElevatedInputBroker.exe')
$ErrorActionPreference='Stop'
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if(-not (Test-Path -LiteralPath $compiler)) { throw 'The Windows .NET Framework C# compiler was not found.' }
$output=Join-Path (Join-Path $PSScriptRoot 'bin') $OutputName
$icon=Join-Path $PSScriptRoot 'src\broker.ico'
New-Item -ItemType Directory -Path (Split-Path -Parent $output) -Force | Out-Null
$automation=Join-Path (Split-Path -Parent $compiler) 'WPF'
$automationClient='/reference:'+(Join-Path $automation 'UIAutomationClient.dll')
$automationTypes='/reference:'+(Join-Path $automation 'UIAutomationTypes.dll')
& $compiler $automationClient $automationTypes /nologo /target:winexe /platform:anycpu /optimize+ /warn:4 /warnaserror+ ('/out:'+$output) ('/win32manifest:'+(Join-Path $PSScriptRoot 'src\broker.manifest')) ('/win32icon:'+$icon) ('/resource:'+$icon+',ElevatedInputBroker.AppIcon') /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll (Join-Path $PSScriptRoot 'src\Broker.cs')
if($LASTEXITCODE -ne 0){throw 'C# compilation failed.'}
$settings=Join-Path $PSScriptRoot 'broker-settings.json'
$localSettings=Join-Path $PSScriptRoot 'broker-settings.local.json'
if(Test-Path -LiteralPath $localSettings -PathType Leaf){$settings=$localSettings}
Copy-Item -LiteralPath $settings -Destination (Join-Path $PSScriptRoot 'bin\broker-settings.json') -Force
Get-Item -LiteralPath $output | Select-Object FullName,Length,LastWriteTime
