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

@description('Record a request for separately configured Fabric mirroring on a dedicated stamp. This template does not enable mirroring.')
param enableFabricMirroring bool = false

@description('Provision dedicated PostgreSQL 17 Flexible Server instance')
param deployPostgresFlexibleServer bool = false

@description('Whether the target stamp API app exists, detected by azd before provisioning.')
param stampApiExists bool = false

@description('Whether the target stamp Web app exists, detected by azd before provisioning.')
param stampWebExists bool = false

@description('Short name of the existing Azure public-cloud PostgreSQL server for the stamp API.')
@maxLength(63)
param stampPostgresServerName string = ''

@description('Database on the existing stamp PostgreSQL server.')
param stampPostgresDatabase string = ''

@description('Raw PostgreSQL login role already mapped to the stamp API database identity.')
param stampPostgresUser string = ''

@description('Resource group of the existing dedicated stamp API database identity, in this subscription.')
param stampPostgresIdentityResourceGroup string = ''

@description('Name of the existing user-assigned stamp API database identity.')
param stampPostgresIdentityName string = ''

@description('Exact issuer of the API bearer tokens, independent of the database identity.')
param stampJwtIssuer string = ''

@description('Exact audience of the API bearer tokens, independent of the database identity.')
param stampJwtAudience string = ''

@description('Base64-encoded RSA public PEM used to verify the stamp API bearer tokens. Never supply a private key.')
@secure()
param stampJwtPublicKeyBase64 string = ''

var resourceToken = take(toLower(uniqueString(subscription().id, environmentName, location, stampId)), 12)
var resourceGroupName = 'rg-gis-${environmentName}'

// All blank omits runtime settings; any nonblank input requires a complete configuration.
var stampApiRuntimeConfigured = tenantIsolationMode == 'DEPLOYMENT_STAMP' && !empty(join([
  stampPostgresServerName
  stampPostgresDatabase
  stampPostgresUser
  stampPostgresIdentityResourceGroup
  stampPostgresIdentityName
  stampJwtIssuer
  stampJwtAudience
  stampJwtPublicKeyBase64
], ''))
var postgresServerLabel = toLower(stampPostgresServerName)
var validPostgresServerLabel = !startsWith(postgresServerLabel, '-') && !endsWith(postgresServerLabel, '-') && empty(filter(
  range(0, length(postgresServerLabel)),
  i => !contains('abcdefghijklmnopqrstuvwxyz0123456789-', substring(postgresServerLabel, i, 1))
))
var usesSharedStampIdentity = toLower(trim(stampPostgresIdentityResourceGroup)) == toLower(resourceGroupName) && toLower(trim(stampPostgresIdentityName)) == 'id-gis-${resourceToken}'
var jwtPublicKeyPem = replace(trim(base64ToString(stampJwtPublicKeyBase64)), '\r\n', '\n')
var jwtPemLines = split(jwtPublicKeyPem, '\n')
var jwtPemBody = join(skip(take(jwtPemLines, length(jwtPemLines) - 1), 1), '')
var hasPublicKeyEnvelope = first(jwtPemLines) == '-----BEGIN PUBLIC KEY-----' && last(jwtPemLines) == '-----END PUBLIC KEY-----'
var hasRsaPublicKeyEnvelope = first(jwtPemLines) == '-----BEGIN RSA PUBLIC KEY-----' && last(jwtPemLines) == '-----END RSA PUBLIC KEY-----'
var isJwtPublicPem = !empty(jwtPemBody) && !contains(jwtPemBody, '-') && (hasPublicKeyEnvelope || hasRsaPublicKeyEnvelope)

// Invalid fields are rejected by the module's nonempty parameter constraints.
var stampApiRuntimeConfig = stampApiRuntimeConfigured ? {
  postgresServerName: validPostgresServerLabel ? postgresServerLabel : ''
  postgresDatabase: empty(trim(stampPostgresDatabase)) ? '' : stampPostgresDatabase
  postgresUser: empty(trim(stampPostgresUser)) ? '' : stampPostgresUser
  postgresIdentityResourceGroup: trim(stampPostgresIdentityResourceGroup)
  postgresIdentityName: usesSharedStampIdentity ? '' : trim(stampPostgresIdentityName)
  jwtIssuer: trim(stampJwtIssuer) == stampJwtIssuer ? stampJwtIssuer : ''
  jwtAudience: trim(stampJwtAudience) == stampJwtAudience ? stampJwtAudience : ''
  jwtPublicKeyPem: isJwtPublicPem ? jwtPublicKeyPem : ''
} : null

var commonTags = {
  'azd-env-name': environmentName
  workload: 'real-estate-gis-framework'
  isolationDefault: 'DEPLOYMENT_STAMP'
  SecurityControl: 'Ignore'
  CostControl: 'Ignore'
}

resource rg 'Microsoft.Resources/resourceGroups@2023-07-01' = {
  name: resourceGroupName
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
    deployPostgresFlexibleServer: deployPostgresFlexibleServer
    apiExists: stampApiExists
    webExists: stampWebExists
    apiRuntimeConfig: stampApiRuntimeConfig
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
@description('Whether the stamp API runtime configuration was applied, not whether the API is ready.')
output GIS_STAMP_API_RUNTIME_CONFIGURED bool = tenantIsolationMode == 'DEPLOYMENT_STAMP' ? deploymentStamp!.outputs.apiRuntimeConfigured : false
output selectedIsolationMode string = tenantIsolationMode
@description('Whether this deployment enables mirroring, not the status of any external connector.')
output fabricMirroringEnabled bool = false
@description('Whether external mirroring was requested for a dedicated stamp. No Fabric resources are deployed.')
output fabricMirroringRequested bool = tenantIsolationMode == 'DEPLOYMENT_STAMP' && enableFabricMirroring

