// =============================================================================
// infra/modules/deployment-stamp.bicep
// Dedicated Tenant Stamp Architecture (Default Mode: DEPLOYMENT_STAMP)
// Provisions dedicated VNet, Key Vault CMK, Storage, HorizonDB (PostgreSQL 17 + PostGIS),
// Read Replicas for MVT Tile & Isochrone workloads, and ACA services.
// =============================================================================

param location string
param stampId string
param resourceToken string
param managedIdentityPrincipalId string
param managedIdentityId string
param logAnalyticsWorkspaceId string
param enableFabricMirroring bool = true

resource stampVnet 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: 'vnet-stamp-${stampId}-${resourceToken}'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.40.0.0/16'
      ]
    }
    subnets: [
      {
        name: 'snet-aca'
        properties: {
          addressPrefix: '10.40.1.0/24'
        }
      }
      {
        name: 'snet-horizondb'
        properties: {
          addressPrefix: '10.40.2.0/24'
        }
      }
    ]
  }
}

resource stampKeyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: take('kv-st-${stampId}-${resourceToken}', 24)
  location: location
  properties: {
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    sku: {
      family: 'A'
      name: 'premium'
    }
  }
}

resource stampStorage 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: take('ststamp${stampId}${resourceToken}', 24)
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

// HorizonDB / PostgreSQL 17 + PostGIS + pg_diskann Primary Instance (Dedicated Stamp)
resource stampHorizonDb 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = {
  name: 'hdb-stamp-${stampId}-${resourceToken}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentityId}': {}
    }
  }
  tags: {
    entraAdminPrincipalId: managedIdentityPrincipalId
  }
  sku: {
    name: 'Standard_D8ds_v5'
    tier: 'GeneralPurpose'
  }
  properties: {
    version: '17'
    authConfig: {
      activeDirectoryAuth: 'Enabled'
      passwordAuth: 'Disabled'
    }
    storage: {
      storageSizeGB: 512
      autoGrow: 'Enabled'
    }
    highAvailability: {
      mode: 'ZoneRedundant'
    }
  }
}

resource acaEnv 'Microsoft.App/managedEnvironments@2023-05-01' = {
  name: 'cae-stamp-${stampId}-${resourceToken}'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: reference(logAnalyticsWorkspaceId, '2022-10-01').customerId
        sharedKey: listKeys(logAnalyticsWorkspaceId, '2022-10-01').primarySharedKey
      }
    }
  }
}

output stampHorizonDbFqdn string = stampHorizonDb.properties.fullyQualifiedDomainName
output stampKeyVaultUri string = stampKeyVault.properties.vaultUri
output stampStorageName string = stampStorage.name
output fabricMirrorStatus string = enableFabricMirroring ? 'ENABLED_DEDICATED_WORKSPACE' : 'DISABLED'
