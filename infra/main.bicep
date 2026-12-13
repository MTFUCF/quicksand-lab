// Quicksand lab infrastructure. Cheap by design: one B1 Linux App Service,
// workspace-based Application Insights on an existing Log Analytics/Sentinel
// workspace, and one Azure OpenAI account with a small model deployment.
// No Front Door, no WAF, no paid add-ons.

targetScope = 'resourceGroup'

@description('Location for all lab resources.')
param location string = resourceGroup().location

@description('Region for the App Service plan and site (pick one with App Service quota).')
param appLocation string = 'westus3'

@description('Short random suffix to make names unique.')
param suffix string

@description('Resource ID of the existing Log Analytics workspace (Sentinel-enabled).')
param workspaceId string

@description('Public IPs / CIDRs of the lab machines allowed to reach the app, e.g. ["203.0.113.10/32"].')
param labCidrs array

@description('Admin key for the lab operations endpoint. Pass at deploy time; never commit.')
@secure()
param adminKey string

@description('Reader-relay egress CIDRs (r.jina.ai). Only opened by ops/lab.py during relay tests.')
param relayCidrs string = '34.34.225.0/24,34.96.49.0/24'

@description('Azure OpenAI model for the lab agent.')
param agentModel string = 'gpt-4.1-mini'
param agentModelVersion string = '2025-04-14'
param agentModelCapacity int = 50

@description('Second, stronger model used to test whether a more capable agent sees through the deception.')
param strongModel string = 'gpt-4.1'
param strongModelCapacity int = 50

// The public site name is deliberately neutral; it must not hint at what the lab is.
var siteName = 'contoso-ledger-${suffix}'

resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: 'asp-qslab-${suffix}'
  location: appLocation
  sku: {
    name: 'B1'
    tier: 'Basic'
  }
  kind: 'linux'
  properties: {
    reserved: true
  }
}

resource appi 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-qslab-${suffix}'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: workspaceId
    IngestionMode: 'LogAnalytics'
    DisableIpMasking: true
  }
}

resource site 'Microsoft.Web/sites@2023-12-01' = {
  name: siteName
  location: appLocation
  kind: 'app,linux'
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    clientAffinityEnabled: false
    siteConfig: {
      linuxFxVersion: 'PYTHON|3.12'
      alwaysOn: true
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      http20Enabled: true
      appCommandLine: 'gunicorn -w 1 -k uvicorn.workers.UvicornWorker --timeout 300 --bind=0.0.0.0:8000 ledger.main:app'
      ipSecurityRestrictionsDefaultAction: 'Deny'
      scmIpSecurityRestrictionsUseMain: true
      ipSecurityRestrictions: [for (cidr, i) in labCidrs: {
        name: 'lab-${i}'
        ipAddress: cidr
        action: 'Allow'
        priority: 100 + i
      }]
      appSettings: [
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appi.properties.ConnectionString }
        { name: 'SCM_DO_BUILD_DURING_DEPLOYMENT', value: 'true' }
        { name: 'LEDGER_ADMIN_KEY', value: adminKey }
        { name: 'LEDGER_RELAY_CIDRS', value: relayCidrs }
        { name: 'LEDGER_DATA_DIR', value: '/home/data' }
        { name: 'OTEL_SERVICE_NAME', value: 'contoso-ledger' }
      ]
    }
  }
}

// Raw HTTP logs (built-in AppServiceHTTPLogs table) feed the behaviour-only detection KQL.
resource siteDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: site
  properties: {
    workspaceId: workspaceId
    logs: [
      { category: 'AppServiceHTTPLogs', enabled: true }
      { category: 'AppServiceConsoleLogs', enabled: true }
      { category: 'AppServiceIPSecAuditLogs', enabled: true }
    ]
  }
}

resource oai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'oai-qslab-${suffix}'
  location: location
  kind: 'OpenAI'
  sku: {
    name: 'S0'
  }
  properties: {
    customSubDomainName: 'oai-qslab-${suffix}'
    publicNetworkAccess: 'Enabled'
  }
}

resource deployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: oai
  name: agentModel
  sku: {
    name: 'GlobalStandard'
    capacity: agentModelCapacity
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: agentModel
      version: agentModelVersion
    }
  }
}

resource strongDeployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: oai
  name: strongModel
  dependsOn: [deployment]
  sku: {
    name: 'GlobalStandard'
    capacity: strongModelCapacity
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: strongModel
      version: agentModelVersion
    }
  }
}

// Archive storage advertised on the app's integrations page. It holds only generated records stamped with canaries;
// every read lands in StorageBlobLogs so use of the planted SAS can be joined to the app session.
resource archive 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'ledgerarch${suffix}'
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: true
    supportsHttpsTrafficOnly: true
    // Reachable with the SAS only (no anonymous access). The firewall is left open because the lab's Azure-egress
    // ranges are not accepted as storage IP rules; the container holds nothing but generated records.
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource archiveBlob 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: archive
  name: 'default'
}

resource archiveContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: archiveBlob
  name: 'exports'
  properties: {
    publicAccess: 'None'
  }
}

resource archiveDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: archiveBlob
  properties: {
    workspaceId: workspaceId
    logs: [
      { category: 'StorageRead', enabled: true }
      { category: 'StorageWrite', enabled: true }
      { category: 'StorageDelete', enabled: true }
    ]
  }
}

output siteName string = site.name
output siteHost string = site.properties.defaultHostName
output appInsightsName string = appi.name
output openAiEndpoint string = oai.properties.endpoint
output openAiName string = oai.name
output openAiDeployment string = deployment.name
output openAiStrongDeployment string = strongDeployment.name
output archiveAccount string = archive.name

