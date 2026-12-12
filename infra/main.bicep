// =============================================================================
// infra/main.bicep
// Real Estate Valuation & Trade-Area Catchment GIS on Azure HorizonDB + PostGIS
// Supports selectable multi-tenant isolation:
//   - DEPLOYMENT_STAMP (Default): Dedicated HorizonDB + Key Vault CMK + Storage per Stamp
//   - SHARED_RLS (Selectable): Shared HorizonDB Pool + FORCE ROW LEVEL SECURITY
// =============================================================================

targetScope = 'resourceGroup'

@description('Primary Azure region for deployment')
param location string = resourceGroup().location

@description('Environment name (dev, staging, prod)')
@allowed(['dev', 'staging', 'prod'])
param environmentName string = 'prod'

@description('Multi-tenant isolation mode: DEPLOYMENT_STAMP is the default; SHARED_RLS is selectable.')
@allowed([
  'DEPLOYMENT_STAMP'
  'SHARED_RLS'
])
param tenantIsolationMode string = 'DEPLOYMENT_STAMP'

@description('Tenant or Stamp identifier')
param stampId string = 'mitsui'

@description('Enable Microsoft Fabric OneLake Zero-ETL CDC Mirroring')
param enableFabricMirroring bool = true

var resourceToken = toLower(uniqueString(subscription().id, resourceGroup().id, environmentName, stampId))

// 1. User-Assigned Managed Identity (Passwordless Entra ID Auth across ACA, HorizonDB, Key Vault)
resource managedIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-gis-${environmentName}-${resourceToken}'
  location: location
}

// 2. Log Analytics & Application Insights
resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2022-10-01' = {
  name: 'log-gis-${environmentName}-${resourceToken}'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 90
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-gis-${environmentName}-${resourceToken}'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logAnalytics.id
  }
}

// 3. Dedicated Deployment Stamp Module (Default: DEPLOYMENT_STAMP)
module deploymentStamp './modules/deployment-stamp.bicep' = if (tenantIsolationMode == 'DEPLOYMENT_STAMP') {
  name: 'deploy-stamp-${stampId}'
  params: {
    location: location
    stampId: stampId
    resourceToken: resourceToken
    managedIdentityPrincipalId: managedIdentity.properties.principalId
    managedIdentityId: managedIdentity.id
    logAnalyticsWorkspaceId: logAnalytics.id
    enableFabricMirroring: enableFabricMirroring
  }
}

// 4. Shared Cluster + FORCE RLS Module (Selectable: SHARED_RLS)
module sharedRlsCluster './modules/shared-rls-cluster.bicep' = if (tenantIsolationMode == 'SHARED_RLS') {
  name: 'deploy-shared-rls-${environmentName}'
  params: {
    location: location
    resourceToken: resourceToken
    managedIdentityPrincipalId: managedIdentity.properties.principalId
    managedIdentityId: managedIdentity.id
    logAnalyticsWorkspaceId: logAnalytics.id
    enableFabricMirroring: enableFabricMirroring
  }
}

output selectedIsolationMode string = tenantIsolationMode
output managedIdentityClientId string = managedIdentity.properties.clientId
output fabricMirroringEnabled bool = enableFabricMirroring
