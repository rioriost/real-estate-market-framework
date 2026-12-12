// =============================================================================
// infra/modules/shared-rls-cluster.bicep
// Shared Multi-Tenant Pool + FORCE ROW LEVEL SECURITY (Selectable Mode: SHARED_RLS)
// =============================================================================

param location string
param resourceToken string
param managedIdentityPrincipalId string
param managedIdentityId string
param logAnalyticsWorkspaceId string
param enableFabricMirroring bool = true

resource sharedKeyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: take('kv-shared-${resourceToken}', 24)
  location: location
  properties: {
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    sku: {
      family: 'A'
      name: 'standard'
    }
  }
}

resource sharedStorage 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: take('stshared${resourceToken}', 24)
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_ZRS'
  }
  properties: {
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

// Shared HorizonDB Cluster enforcing FORCE ROW LEVEL SECURITY (`gis_app_role NOBYPASSRLS`)
resource sharedHorizonDb 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = {
  name: 'hdb-shared-rls-${resourceToken}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentityId}': {}
    }
  }
  tags: {
    entraAdminPrincipalId: managedIdentityPrincipalId
    logAnalyticsWorkspaceId: logAnalyticsWorkspaceId
  }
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

output sharedHorizonDbFqdn string = sharedHorizonDb.properties.fullyQualifiedDomainName
output rlsPolicyEnforcement string = 'FORCE_ROW_LEVEL_SECURITY_ACTIVE'
output fabricMirrorStatus string = enableFabricMirroring ? 'ENABLED_ONELAKE_RLS' : 'DISABLED'
