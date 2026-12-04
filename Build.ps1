param([ValidatePattern('^ElevatedInputBroker(?:\.[A-Za-z0-9_-]+)?\.exe$')][string]$OutputName='ElevatedInputBroker.exe')
$ErrorActionPreference='Stop'
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if(-not (Test-Path -LiteralPath $compiler)) { throw 'The Windows .NET Framework C# compiler was not found.' }
$output=Join-Path (Join-Path $PSScriptRoot 'bin') $OutputName
New-Item -ItemType Directory -Path (Split-Path -Parent $output) -Force | Out-Null
& $compiler /nologo /target:winexe /platform:anycpu /optimize+ /warn:4 /warnaserror+ ('/out:'+$output) ('/win32manifest:'+(Join-Path $PSScriptRoot 'src\broker.manifest')) /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll (Join-Path $PSScriptRoot 'src\Broker.cs')
if($LASTEXITCODE -ne 0){throw 'C# compilation failed.'}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'broker-settings.json') -Destination (Join-Path $PSScriptRoot 'bin\broker-settings.json') -Force
Get-Item -LiteralPath $output | Select-Object FullName,Length,LastWriteTime
