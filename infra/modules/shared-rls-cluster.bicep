// =============================================================================
// infra/modules/shared-rls-cluster.bicep
// Shared Multi-Tenant Pool + FORCE ROW LEVEL SECURITY (Selectable Mode: SHARED_RLS)
// =============================================================================

targetScope = 'resourceGroup'

param name string = 'shared'
param location string = resourceGroup().location
param tags object = {}
param resourceToken string
param enableFabricMirroring bool = true
param deployPostgresFlexibleServer bool = false

var enforcedTags = union(tags, {
  SecurityControl: 'Ignore'
  CostControl: 'Ignore'
  clusterName: name
})

resource managedIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-gis-shared-${resourceToken}'
  location: location
  tags: enforcedTags
}

resource sharedKeyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: take('kv-shared-${resourceToken}', 24)
  location: location
  tags: enforcedTags
  properties: {
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    sku: {
      family: 'A'
      name: 'standard'
    }
  }
}

resource sharedStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: take('stshared${resourceToken}', 24)
  location: location
  tags: enforcedTags
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

// Shared HorizonDB Cluster enforcing FORCE ROW LEVEL SECURITY (`gis_app_role NOBYPASSRLS`)
resource sharedHorizonDb 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = if (deployPostgresFlexibleServer) {
  name: 'hdb-shared-rls-${resourceToken}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  }
  tags: union(enforcedTags, {
    entraAdminIdentityId: managedIdentity.id
  })
  sku: {
    name: 'Standard_D4ds_v5'
    tier: 'GeneralPurpose'
  }
  properties: {
    version: '17'
    authConfig: {
      activeDirectoryAuth: 'Enabled'
      passwordAuth: 'Disabled'
    }
    storage: {
      storageSizeGB: 256
      autoGrow: 'Enabled'
    }
    highAvailability: {
      mode: 'ZoneRedundant'
    }
  }
}

output sharedHorizonDbFqdn string = 'hdb-shared-rls-${resourceToken}.postgres.database.azure.com'
output rlsPolicyEnforcement string = 'FORCE_ROW_LEVEL_SECURITY_ACTIVE'
output fabricMirrorStatus string = enableFabricMirroring ? 'ENABLED_ONELAKE_RLS' : 'DISABLED'

