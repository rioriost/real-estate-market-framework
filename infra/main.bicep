// =============================================================================
// infra/main.bicep
// Real Estate Valuation & Trade-Area Catchment GIS on Azure HorizonDB + PostGIS
// Supports selectable multi-tenant isolation:
//   - DEPLOYMENT_STAMP (Default): Dedicated HorizonDB + Key Vault CMK + Storage per Stamp
//   - SHARED_RLS (Selectable): Shared HorizonDB Pool + FORCE ROW LEVEL SECURITY
// =============================================================================

targetScope = 'subscription'

@description('Environment name for azd and resource naming')
param environmentName string = 'prod'

@description('Primary Azure region for deployment')
param location string = 'japaneast'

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

@description('Provision dedicated PostgreSQL 17 Flexible Server instance')
param deployPostgresFlexibleServer bool = false

var resourceToken = take(toLower(uniqueString(subscription().id, environmentName, location, stampId)), 12)
var commonTags = {
  'azd-env-name': environmentName
  workload: 'real-estate-gis-framework'
  isolationDefault: 'DEPLOYMENT_STAMP'
  SecurityControl: 'Ignore'
  CostControl: 'Ignore'
}

resource rg 'Microsoft.Resources/resourceGroups@2023-07-01' = {
  name: 'rg-gis-${environmentName}'
  location: location
  tags: commonTags
}

// 1. Dedicated Deployment Stamp Module (Default: DEPLOYMENT_STAMP)
module deploymentStamp './modules/deployment-stamp.bicep' = if (tenantIsolationMode == 'DEPLOYMENT_STAMP') {
  name: 'deploy-stamp-${stampId}'
  scope: rg
  params: {
    name: stampId
    location: location
    tags: commonTags
    stampId: stampId
    resourceToken: resourceToken
    enableFabricMirroring: enableFabricMirroring
    deployPostgresFlexibleServer: deployPostgresFlexibleServer
  }
}

// 2. Shared Cluster + FORCE RLS Module (Selectable: SHARED_RLS)
module sharedRlsCluster './modules/shared-rls-cluster.bicep' = if (tenantIsolationMode == 'SHARED_RLS') {
  name: 'deploy-shared-rls-${environmentName}'
  scope: rg
  params: {
    name: environmentName
    location: location
    tags: commonTags
    resourceToken: resourceToken
    enableFabricMirroring: enableFabricMirroring
    deployPostgresFlexibleServer: deployPostgresFlexibleServer
  }
}

output AZURE_RESOURCE_GROUP string = rg.name
output AZURE_LOCATION string = location
output AZURE_CONTAINER_REGISTRY_NAME string = 'crgis${resourceToken}'
output AZURE_CONTAINER_REGISTRY_ENDPOINT string = 'crgis${resourceToken}.azurecr.io'
output AZURE_KEY_VAULT_NAME string = take('kv-st-${stampId}-${resourceToken}', 24)
output SERVICE_GIS_API_NAME string = 'ca-gis-api-${resourceToken}'
output SERVICE_GIS_WEB_NAME string = 'ca-gis-web-${resourceToken}'
output selectedIsolationMode string = tenantIsolationMode
output fabricMirroringEnabled bool = enableFabricMirroring

