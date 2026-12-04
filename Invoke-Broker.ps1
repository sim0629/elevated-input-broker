[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [ValidateSet('status','windows','focus','observe','click','move','scroll','drag','type_text','key','key_sequence','pause','shutdown','open_test_window','test_state')]
  [string]$Command,
  [string]$Hwnd,
  [string]$Observation,
  [int]$X,
  [int]$Y,
  [int]$ToX,
  [int]$ToY,
  [int]$Steps,
  [ValidateSet('vertical','horizontal')][string]$Axis,
  [ValidateSet('left','right','middle')][string]$Button,
  [ValidateRange(1,2)][int]$Count,
  [ValidateRange(50,1500)][int]$IntervalMs,
  [string]$Text,
  [string]$Key,
  [string[]]$Keys
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'BrokerClient.psm1')
$request=@{command=$Command}
foreach($name in @('Hwnd','Observation','X','Y','ToX','ToY','Steps','Axis','Button','Count','IntervalMs','Text','Key','Keys')){
  if($PSBoundParameters.ContainsKey($name)){
    $wireName=switch($name){
      'ToX' {'toX'}
      'ToY' {'toY'}
      'IntervalMs' {'intervalMs'}
      default {$name.ToLowerInvariant()}
    }
    $request[$wireName]=$PSBoundParameters[$name]
  }
}
$result=Invoke-BrokerRequest -Request $request
$result | ConvertTo-Json -Depth 12
