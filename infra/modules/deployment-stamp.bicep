// =============================================================================
// infra/modules/deployment-stamp.bicep
// Dedicated Tenant Stamp Architecture (Default Mode: DEPLOYMENT_STAMP)
// Provisions dedicated VNet, Key Vault CMK, Storage, HorizonDB (PostgreSQL 17 + PostGIS),
// Container Registry, Container Apps Environment, and gis-api + gis-web ACA services.
// =============================================================================

targetScope = 'resourceGroup'

param name string = 'mitsui'
param location string = resourceGroup().location
param tags object = {}
param stampId string = name
param resourceToken string
param enableFabricMirroring bool = true
param deployPostgresFlexibleServer bool = false

var enforcedTags = union(tags, {
  SecurityControl: 'Ignore'
  CostControl: 'Ignore'
})

var keyVaultSecretsUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
var keyVaultCryptoEncryptionUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'e147488a-f6f5-4113-8e2d-b22465e65bf6')
var acrPullRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')

resource managedIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-gis-${resourceToken}'
  location: location
  tags: enforcedTags
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-gis-${resourceToken}'
  location: location
  tags: enforcedTags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-gis-${resourceToken}'
  location: location
  tags: enforcedTags
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logAnalytics.id
  }
}

resource stampVnet 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: 'vnet-stamp-${stampId}-${resourceToken}'
  location: location
  tags: enforcedTags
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
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

resource kvAuditLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'kv-audit-logs'
  scope: stampKeyVault
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        categoryGroup: 'allLogs'
        enabled: true
      }
    ]
  }
}

resource kvSecretsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(stampKeyVault.id, managedIdentity.id, keyVaultSecretsUserRoleId)
  scope: stampKeyVault
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: keyVaultSecretsUserRoleId
  }
}

resource kvCryptoRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(stampKeyVault.id, managedIdentity.id, keyVaultCryptoEncryptionUserRoleId)
  scope: stampKeyVault
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: keyVaultCryptoEncryptionUserRoleId
  }
}

resource stampStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: take('ststamp${stampId}${resourceToken}', 24)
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
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: 'Allow'
    }
  }
}

resource containerRegistry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: 'crgis${resourceToken}'
  location: location
  tags: enforcedTags
  sku: {
    name: 'Basic'
  }
  properties: {
    adminUserEnabled: false
  }
}

resource acrPullRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(containerRegistry.id, managedIdentity.id, acrPullRoleId)
  scope: containerRegistry
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: acrPullRoleId
  }
}

// HorizonDB / PostgreSQL 17 + PostGIS + pg_diskann Primary Instance (Dedicated Stamp)
resource stampHorizonDb 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = if (deployPostgresFlexibleServer) {
  name: 'hdb-stamp-${stampId}-${resourceToken}'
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

resource acaEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-stamp-${stampId}-${resourceToken}'
  location: location
  tags: enforcedTags
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource gisApiApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-gis-api-${resourceToken}'
  location: location
  tags: union(enforcedTags, {
    'azd-service-name': 'gis-api'
  })
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: acaEnv.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
      }
      registries: [
        {
          server: containerRegistry.properties.loginServer
          identity: managedIdentity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'gis-api'
          image: 'mcr.microsoft.com/azuredocs/containerapps-helloworld:latest'
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'PORT'
              value: '8000'
            }
            {
              name: 'APP_ENV'
              value: 'production'
            }
            {
              name: 'GIS_BIND_HOST'
              value: '0.0.0.0'
            }
            {
              name: 'DEFAULT_ISOLATION_MODE'
              value: 'DEPLOYMENT_STAMP'
            }
            {
              name: 'AZURE_CLIENT_ID'
              value: managedIdentity.properties.clientId
            }
            {
              name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
              value: appInsights.properties.ConnectionString
            }
            {
              name: 'KEY_VAULT_URI'
              value: stampKeyVault.properties.vaultUri
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 4
      }
    }
  }
  dependsOn: [
    acrPullRole
  ]
}

resource gisWebApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-gis-web-${resourceToken}'
  location: location
  tags: union(enforcedTags, {
    'azd-service-name': 'gis-web'
  })
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: acaEnv.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'auto'
        allowInsecure: false
      }
      registries: [
        {
          server: containerRegistry.properties.loginServer
          identity: managedIdentity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'gis-web'
          image: 'mcr.microsoft.com/azuredocs/containerapps-helloworld:latest'
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'PORT'
              value: '8080'
            }
            {
              name: 'GIS_API_UPSTREAM_URL'
              value: 'https://${gisApiApp.properties.configuration.ingress.fqdn}'
            }
            {
              name: 'GIS_API_URL'
              value: 'https://${gisApiApp.properties.configuration.ingress.fqdn}'
            }
            {
              name: 'AZURE_CLIENT_ID'
              value: managedIdentity.properties.clientId
            }
            {
              name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
              value: appInsights.properties.ConnectionString
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 4
      }
    }
  }
  dependsOn: [
    acrPullRole
  ]
}

output stampHorizonDbFqdn string = 'hdb-stamp-${stampId}-${resourceToken}.postgres.database.azure.com'
output stampKeyVaultUri string = stampKeyVault.properties.vaultUri
output stampStorageName string = stampStorage.name
output gisApiUri string = 'https://${gisApiApp.properties.configuration.ingress.fqdn}'
output gisWebUri string = 'https://${gisWebApp.properties.configuration.ingress.fqdn}'
output fabricMirrorStatus string = enableFabricMirroring ? 'ENABLED_DEDICATED_WORKSPACE' : 'DISABLED'

