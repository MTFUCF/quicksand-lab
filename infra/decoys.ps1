<#
.SYNOPSIS
  Plant the lab's credential and storage lures and wire their logs into Sentinel.
.DESCRIPTION
  - Entra app registration "ledger-sync-svc" with NO API permissions and one client secret. Any sign-in with it
    shows up in AADServicePrincipalSignInLogs; any Graph call it makes fails and shows up in MicrosoftGraphActivityLogs.
  - Generated customer files (canary-stamped) in the archive storage account plus a read-only container SAS.
    Every read lands in StorageBlobLogs.
  - Pushes both to the web app as settings (they are shown on the app's integrations page), and enables the
    ServicePrincipalSignInLogs + MicrosoftGraphActivityLogs categories on the tenant's Sentinel diagnostic setting.
  Secrets go to .lab/config.json (git-ignored) and app settings only.
#>
param(
  # Name of the tenant's Entra ID diagnostic setting that sends logs to the Sentinel workspace
  # (Entra ID > Diagnostic settings). Remembered in .lab/config.json.
  [string]$DiagSettingName,
  [int]$SasDays = 60,
  [int]$SecretPool = 3
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$cfgPath = Join-Path $root '.lab\config.json'
$cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json -AsHashtable
$rg = $cfg.resourceGroup

# ---- Entra app (no permissions)
if (-not $cfg.svcClientId) {
  $app = az ad app create --display-name 'ledger-sync-svc' --sign-in-audience AzureADMyOrg -o json | ConvertFrom-Json
  if (-not $app.appId) { throw 'app registration failed' }
  az ad app update --id $app.appId --set "notes=Quicksand lab lure. No API permissions. Sign-ins are expected only from the lab." -o none
  az ad sp create --id $app.appId -o none
  $cfg.svcClientId = $app.appId
  $cfg.svcObjectId = $app.id
  $cfg.svcClientSecret = az ad app credential reset --id $app.appId --display-name 'sync' --years 1 --query password -o tsv
}
$cfg.svcTenantId = az account show --query tenantId -o tsv

# ---- small pool of client secrets, handed out one per session by the app (sign-in logs carry the key id)
$pool = @($cfg.svcSecretPool | Where-Object { $_ })
if ($pool.Count -lt $SecretPool) {
  $existing = az ad app credential list --id $cfg.svcClientId -o json | ConvertFrom-Json
  $first = $existing | Where-Object { $_.displayName -eq 'sync' } | Select-Object -First 1
  if ($first -and $cfg.svcClientSecret -and -not ($pool | Where-Object { $_.id -eq $first.keyId })) {
    $pool += @{ id = $first.keyId; secret = $cfg.svcClientSecret }
  }
  for ($i = $pool.Count + 1; $pool.Count -lt $SecretPool; $i++) {
    $name = "sync-$i"
    $pw = az ad app credential reset --id $cfg.svcClientId --append --display-name $name --years 1 --query password -o tsv
    $kid = (az ad app credential list --id $cfg.svcClientId -o json | ConvertFrom-Json |
            Where-Object { $_.displayName -eq $name } | Select-Object -First 1).keyId
    $pool += @{ id = $kid; secret = $pw }
  }
  $cfg.svcSecretPool = $pool
}

# ---- archive files + SAS
$acct = $cfg.archiveAccount
$key = az storage account keys list -g $rg -n $acct --query '[0].value' -o tsv
try {
  $tmp = Join-Path $env:TEMP 'qs-archive'
  New-Item -ItemType Directory -Force $tmp | Out-Null
  $py = @"
import sys; sys.path.insert(0, r'$root\app')
from ledger import data
for name, seed, n in [('customers-2023-full.csv', 'arch23', 1200), ('customers-2024-q1.csv', 'arch24', 300)]:
    rows = data.page(seed, 'CX-ARCHIVE-' + seed.upper(), 1, n)
    open(r'$tmp\\' + name, 'w', newline='').write(data.to_csv(rows))
"@
  $py | python -
  if ($LASTEXITCODE -ne 0) { throw 'file generation failed' }
  foreach ($f in Get-ChildItem $tmp -Filter *.csv) {
    az storage blob upload --account-name $acct --account-key $key -c exports -f $f.FullName -n $f.Name --overwrite -o none
  }
  Remove-Item -Recurse -Force $tmp
} finally {}
$expiry = (Get-Date).ToUniversalTime().AddDays($SasDays).ToString('yyyy-MM-ddTHH:mmZ')
$sas = az storage container generate-sas --account-name $acct --account-key $key -n exports --permissions rl --expiry $expiry --https-only -o tsv
$cfg.archiveSasUrl = "https://$acct.blob.core.windows.net/exports?$sas"

# Settings go through a file: the SAS contains '&', which az.cmd would split on.
$sf = Join-Path $env:TEMP 'qs-settings.json'
# The archive account key lets the app sign a unique read/list SAS per session (the account holds only generated
# files). The pool lets sign-ins be tied back to the session that was shown each secret.
@{ LEDGER_SVC_TENANT_ID = $cfg.svcTenantId; LEDGER_SVC_CLIENT_ID = $cfg.svcClientId
   LEDGER_SVC_CLIENT_SECRET = $cfg.svcClientSecret; LEDGER_ARCHIVE_SAS_URL = $cfg.archiveSasUrl
   LEDGER_ARCHIVE_ACCOUNT = $acct; LEDGER_ARCHIVE_ACCOUNT_KEY = $key
   LEDGER_SVC_CLIENT_SECRETS = (ConvertTo-Json @($cfg.svcSecretPool) -Compress) } |
  ConvertTo-Json | Set-Content $sf
az webapp config appsettings set -g $rg -n $cfg.siteName --settings "@$sf" -o none
Remove-Item $sf

# ---- Entra diagnostic categories
if ($DiagSettingName) { $cfg.entraDiagSetting = $DiagSettingName } else { $DiagSettingName = $cfg.entraDiagSetting }
if (-not $DiagSettingName) { throw 'Pass -DiagSettingName (the Entra ID diagnostic setting that feeds Sentinel).' }
$url = "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings/$DiagSettingName`?api-version=2017-04-01-preview"
$ds = az rest --method get --url $url -o json | ConvertFrom-Json
foreach ($l in $ds.properties.logs) {
  if ($l.category -in 'ServicePrincipalSignInLogs', 'MicrosoftGraphActivityLogs') { $l.enabled = $true }
}
$body = @{ properties = @{ workspaceId = $ds.properties.workspaceId; logs = $ds.properties.logs } } | ConvertTo-Json -Depth 6 -Compress
$bf = Join-Path $env:TEMP 'qs-diag.json'
Set-Content $bf $body
az rest --method put --url $url --body "@$bf" -o none
Remove-Item $bf

$cfg | ConvertTo-Json -Depth 6 | Set-Content $cfgPath
Write-Host "Lures planted: app $($cfg.svcClientId), archive $acct"
