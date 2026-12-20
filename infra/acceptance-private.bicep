// Deploy directly to the existing resource group in Incremental mode, not through azd.
targetScope = 'resourceGroup'

@description('Name of the existing Japan East virtual network in this resource group.')
param vnetName string

@description('Pull from public Docker Hub repositories without Azure Container Registry or registry credentials.')
param useDockerHub bool = false

@description('Name of the existing Azure Container Registry in this resource group. Required unless useDockerHub is true.')
param registryName string = ''

@description('Name of the existing Log Analytics workspace in this resource group.')
param logAnalyticsWorkspaceName string

@description('Name of the existing user-assigned ACR pull identity. Required unless useDockerHub is true.')
param registryPullIdentityName string = ''

@description('Name of the existing, dedicated API PostgreSQL user-assigned identity.')
param apiDatabaseIdentityName string

@description('Name of the existing PostgreSQL 17 Flexible Server with public access disabled.')
param postgresServerName string

@description('Unique suffix for acceptance resources. Use lowercase letters, numbers and single hyphens; start and end with a letter or number.')
@minLength(1)
@maxLength(17)
param nameSuffix string

@description('Repository path of the API image without a host, tag or digest. Use namespace/name for Docker Hub.')
@minLength(1)
param apiImageRepository string

@description('Exact API image digest: sha256: followed by 64 hexadecimal characters. Also used by the migration job.')
@minLength(71)
@maxLength(71)
param apiImageDigest string

@description('Repository path of the BFF image without a host, tag or digest. Use namespace/name for Docker Hub.')
@minLength(1)
param bffImageRepository string

@description('Exact BFF image digest: sha256: followed by 64 hexadecimal characters.')
@minLength(71)
@maxLength(71)
param bffImageDigest string

@description('Base64-encoded RSA public PEM used to verify API bearer tokens. Never supply a private key.')
@secure()
@minLength(1)
param jwtPublicKeyBase64 string

@description('Exact issuer used to verify API bearer tokens.')
@minLength(1)
param jwtIssuer string

@description('Exact audience used to verify API bearer tokens.')
@minLength(1)
param jwtAudience string

@description('Set true only after the manually started migration job succeeds. False skips app deployment but does not remove any apps already deployed.')
param deployApps bool = false

@description('Set true when snet-aca already exists with the Microsoft.App/environments delegation. The deployment will not write to the subnet.')
param reuseAcaSubnet bool = false

var location = 'japaneast'
var dbSubnetCidr = '10.40.2.0/24'
var dbName = 'real_estate_gis'
var apiDbLogin = 'gis-api-login'
var workloadProfile = 'Consumption'

resource vnet 'Microsoft.Network/virtualNetworks@2023-09-01' existing = {
  name: vnetName
}

resource acaSubnet 'Microsoft.Network/virtualNetworks/subnets@2023-09-01' = if (!reuseAcaSubnet) {
  parent: vnet
  name: 'snet-aca'
  properties: {
    addressPrefix: '10.40.1.0/24'
    privateEndpointNetworkPolicies: 'Disabled'
    delegations: [
      {
        name: 'container-apps'
        properties: {
          serviceName: 'Microsoft.App/environments'
        }
      }
    ]
  }
}

resource dbSubnet 'Microsoft.Network/virtualNetworks/subnets@2023-09-01' existing = {
  parent: vnet
  name: 'snet-horizondb'
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = if (!useDockerHub) {
  name: registryName
}

resource logWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: logAnalyticsWorkspaceName
}

resource pullIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = if (!useDockerHub) {
  name: registryPullIdentityName
}

resource apiDbIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: apiDatabaseIdentityName
}

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' existing = {
  name: postgresServerName
}

resource postgresDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.postgres.database.azure.com'
  location: 'global'
}

resource postgresDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: postgresDnsZone
  name: 'link-gis-acc-${nameSuffix}'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource postgresPrivateEndpoint 'Microsoft.Network/privateEndpoints@2023-09-01' = {
  name: 'pep-gis-acc-pg-${nameSuffix}'
  location: location
  properties: {
    subnet: {
      id: dbSubnet.id
    }
    privateLinkServiceConnections: [
      {
        name: 'postgresql'
        properties: {
          privateLinkServiceId: postgres.id
          groupIds: [
            'postgresqlServer'
          ]
        }
      }
    ]
  }
}

resource postgresDnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2023-09-01' = {
  parent: postgresPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'postgresql'
        properties: {
          privateDnsZoneId: postgresDnsZone.id
        }
      }
    ]
  }
}

resource acaEnvironment 'Microsoft.App/managedEnvironments@2025-01-01' = {
  name: 'cae-gis-acc-${nameSuffix}'
  location: location
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: acaSubnet!.id
      internal: false
    }
    workloadProfiles: [
      {
        name: workloadProfile
        workloadProfileType: workloadProfile
      }
    ]
    appLogsConfiguration: {
      destination: 'azure-monitor'
    }
  }
}

resource acaDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: acaEnvironment
  name: 'acceptance-logs'
  properties: {
    workspaceId: logWorkspace.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      {
        category: 'ContainerAppConsoleLogs'
        enabled: true
      }
      {
        category: 'ContainerAppSystemLogs'
        enabled: true
      }
    ]
  }
}

resource migrationIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-gis-acc-migrate-${nameSuffix}'
  location: location
}

var registryHost = useDockerHub ? 'docker.io' : registry!.properties.loginServer
var registryCredentials = useDockerHub ? [] : [
  {
    server: registryHost
    identity: pullIdentity!.id
  }
]
var pullIdentitySettings = useDockerHub ? [] : [
  {
    identity: pullIdentity!.id
    lifecycle: 'None'
  }
]
var pullIdentities = useDockerHub ? {} : {
  '${pullIdentity!.id}': {}
}
var apiImage = '${registryHost}/${apiImageRepository}@${apiImageDigest}'
var bffImage = '${registryHost}/${bffImageRepository}@${bffImageDigest}'
// Use the canonical server hostname for certificate verification; the linked zone resolves it privately.
var postgresHost = postgres.properties.fullyQualifiedDomainName

resource migrationJob 'Microsoft.App/jobs@2025-01-01' = {
  name: 'caj-acc-migrate-${nameSuffix}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: union(pullIdentities, {
      '${migrationIdentity.id}': {}
    })
  }
  properties: {
    environmentId: acaEnvironment.id
    workloadProfileName: workloadProfile
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 1800
      replicaRetryLimit: 0
      manualTriggerConfig: {
        parallelism: 1
        replicaCompletionCount: 1
      }
      registries: registryCredentials
      identitySettings: pullIdentitySettings
    }
    template: {
      containers: [
        {
          name: 'migrate'
          image: apiImage
          command: [
            'python3'
            '-c'
          ]
          args: [
            loadTextContent('acceptance_migrate.py')
          ]
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'GIS_ACCEPTANCE_POSTGRES_HOST'
              value: postgresHost
            }
            {
              name: 'GIS_ACCEPTANCE_MIGRATION_USER'
              value: migrationIdentity.name
            }
            {
              name: 'GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID'
              value: migrationIdentity.properties.clientId
            }
            {
              name: 'GIS_ACCEPTANCE_API_PRINCIPAL_ID'
              value: apiDbIdentity.properties.principalId
            }
            {
              name: 'GIS_ACCEPTANCE_DB_SUBNET'
              value: dbSubnetCidr
            }
          ]
        }
      ]
    }
  }
  dependsOn: [
    postgresDnsLink
    postgresDnsGroup
    acaDiagnostics
  ]
}

resource apiApp 'Microsoft.App/containerApps@2025-01-01' = if (deployApps) {
  name: 'ca-gis-acc-api-${nameSuffix}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: union(pullIdentities, {
      '${apiDbIdentity.id}': {}
    })
  }
  properties: {
    environmentId: acaEnvironment.id
    workloadProfileName: workloadProfile
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: false
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
      }
      registries: registryCredentials
      identitySettings: pullIdentitySettings
      secrets: [
        {
          name: 'jwt-public-key'
          // This decodes the secure public-key parameter; the linter does not track sensitivity through base64ToString.
          #disable-next-line use-secure-value-for-secure-inputs
          value: base64ToString(jwtPublicKeyBase64)
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'api'
          image: apiImage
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
              name: 'DATABASE_URL'
              value: 'postgresql://${apiDbLogin}@${postgresHost}:5432/${dbName}?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt'
            }
            {
              name: 'GIS_POSTGRES_MANAGED_IDENTITY_CLIENT_ID'
              value: apiDbIdentity.properties.clientId
            }
            {
              name: 'GIS_JWT_ISSUER'
              value: jwtIssuer
            }
            {
              name: 'GIS_JWT_AUDIENCE'
              value: jwtAudience
            }
            {
              name: 'GIS_JWT_RS256_PUBLIC_KEY'
              secretRef: 'jwt-public-key'
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
    }
  }
  dependsOn: [
    postgresDnsLink
    postgresDnsGroup
    acaDiagnostics
  ]
}

resource bffApp 'Microsoft.App/containerApps@2025-01-01' = if (deployApps) {
  name: 'ca-gis-acc-bff-${nameSuffix}'
  location: location
  identity: useDockerHub ? {
    type: 'None'
  } : {
    type: 'UserAssigned'
    userAssignedIdentities: pullIdentities
  }
  properties: {
    environmentId: acaEnvironment.id
    workloadProfileName: workloadProfile
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8080
        transport: 'auto'
        allowInsecure: false
      }
      registries: registryCredentials
      identitySettings: pullIdentitySettings
    }
    template: {
      containers: [
        {
          name: 'bff'
          image: bffImage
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
              value: 'https://${apiApp!.properties.configuration!.ingress!.fqdn}'
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
    }
  }
}

output acaEnvironmentName string = acaEnvironment.name
output acaDiagnosticSettingName string = acaDiagnostics.name
output postgresPrivateEndpointName string = postgresPrivateEndpoint.name
output postgresPrivateDnsZoneName string = postgresDnsZone.name
output postgresPrivateDnsLinkName string = postgresDnsLink.name
output postgresPrivateDnsZoneGroupName string = postgresDnsGroup.name
output migrationJobName string = migrationJob.name
output migrationIdentityName string = migrationIdentity.name
output migrationIdentityResourceId string = migrationIdentity.id
output migrationIdentityClientId string = migrationIdentity.properties.clientId
output migrationIdentityPrincipalId string = migrationIdentity.properties.principalId
output migrationIdentityTenantId string = migrationIdentity.properties.tenantId
output apiAppName string = deployApps ? apiApp!.name : ''
output bffAppName string = deployApps ? bffApp!.name : ''
output bffHttpsEndpoint string = deployApps ? 'https://${bffApp!.properties.configuration!.ingress!.fqdn}' : ''
