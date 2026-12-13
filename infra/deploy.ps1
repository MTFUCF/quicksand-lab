<#
.SYNOPSIS
  Provision the Quicksand lab and deploy the app.
.DESCRIPTION
  Creates (or updates) the resource group, deploys infra/main.bicep, zip-deploys
  ./app, and writes local lab settings to .lab/config.json (git-ignored; holds
  the admin key and endpoints — never commit it).
#>
param(
  # Defaults to the Azure CLI's current subscription (az account show).
  [string]$SubscriptionId,
  [string]$ResourceGroup = 'rg-quicksand-lab',
  [string]$Location = 'eastus2',
  # Existing Sentinel workspace (required on the first full deploy; remembered in .lab/config.json).
  [string]$WorkspaceResourceGroup,
  [string]$WorkspaceName,
  [string[]]$LabCidrs,
  [switch]$AppOnly,
  [switch]$SkipApp
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$cfgDir = Join-Path $root '.lab'
$cfgPath = Join-Path $cfgDir 'config.json'
New-Item -ItemType Directory -Force $cfgDir | Out-Null

if ($SubscriptionId) { az account set --subscription $SubscriptionId | Out-Null }
else { $SubscriptionId = az account show --query id -o tsv }
if (-not $SubscriptionId) { throw 'Sign in with az login, or pass -SubscriptionId.' }

$cfg = if (Test-Path $cfgPath) { Get-Content $cfgPath -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
if (-not $cfg.suffix) { $cfg.suffix = -join ((97..122) + (48..57) | Get-Random -Count 5 | ForEach-Object { [char]$_ }) }
if (-not $cfg.adminKey) { $cfg.adminKey = [Convert]::ToBase64String((1..32 | ForEach-Object { [byte](Get-Random -Max 256) })) -replace '[^A-Za-z0-9]', '' }
if (-not $LabCidrs) { $LabCidrs = @("$((Invoke-RestMethod https://api.ipify.org).Trim())/32") }
$cfg.labCidrs = $LabCidrs
$cfg.resourceGroup = $ResourceGroup

if (-not $AppOnly) {
  az group create -n $ResourceGroup -l $Location --tags project=quicksand-lab purpose=lab -o none
  if ($WorkspaceResourceGroup -and $WorkspaceName) {
    $wsId = az monitor log-analytics workspace show -g $WorkspaceResourceGroup -n $WorkspaceName --query id -o tsv
    $cfg.workspaceId = $wsId
    $cfg.workspaceCustomerId = az monitor log-analytics workspace show -g $WorkspaceResourceGroup -n $WorkspaceName --query customerId -o tsv
  }
  elseif ($cfg.workspaceId) { $wsId = $cfg.workspaceId }
  else { throw 'Pass -WorkspaceResourceGroup and -WorkspaceName (the existing Sentinel workspace).' }
  $pobj = [ordered]@{
    '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
    contentVersion = '1.0.0.0'
    parameters = [ordered]@{
      suffix      = @{ value = $cfg.suffix }
      workspaceId = @{ value = $wsId }
      labCidrs    = @{ value = @($LabCidrs) }
      adminKey    = @{ value = $cfg.adminKey }
    }
  }
  $pfile = Join-Path $cfgDir 'params.json'
  $pobj | ConvertTo-Json -Depth 6 | Set-Content $pfile
  $raw = az deployment group create -g $ResourceGroup -n qslab --template-file (Join-Path $PSScriptRoot 'main.bicep') --parameters "@$pfile" --query properties.outputs -o json
  Remove-Item $pfile
  if ($LASTEXITCODE -ne 0) { throw "Infra deployment failed" }
  $out = $raw | ConvertFrom-Json
  $cfg.siteName = $out.siteName.value
  $cfg.siteHost = $out.siteHost.value
  $cfg.appInsightsName = $out.appInsightsName.value
  $cfg.openAiEndpoint = $out.openAiEndpoint.value
  $cfg.openAiName = $out.openAiName.value
  $cfg.openAiDeployment = $out.openAiDeployment.value
  $cfg.openAiStrongDeployment = $out.openAiStrongDeployment.value
  $cfg.archiveAccount = $out.archiveAccount.value
  $cfg.openAiKey = az cognitiveservices account keys list -g $ResourceGroup -n $cfg.openAiName --query key1 -o tsv
}
$cfg | ConvertTo-Json -Depth 5 | Set-Content $cfgPath
# The Bicep deployment rewrites app settings, so re-apply the planted credentials every time.
if (-not $AppOnly) { & (Join-Path $PSScriptRoot 'decoys.ps1') }

# Zip-deploy the app (Oryx builds requirements.txt on the server).
if ($SkipApp -or -not (Test-Path (Join-Path $root 'app\requirements.txt'))) { Write-Host 'No app yet; infra only.'; return }
$zip = Join-Path $env:TEMP "qslab-app.zip"
if (Test-Path $zip) { Remove-Item $zip }
$appDir = Join-Path $root 'app'
Get-ChildItem $appDir -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
Compress-Archive -Path (Join-Path $appDir '*') -DestinationPath $zip
az webapp deploy -g $ResourceGroup -n $cfg.siteName --src-path $zip --type zip --async false -o none
Remove-Item $zip
Write-Host "Deployed https://$($cfg.siteHost)"

