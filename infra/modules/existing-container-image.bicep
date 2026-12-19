targetScope = 'resourceGroup'

param appName string
param containerName string

resource app 'Microsoft.App/containerApps@2024-03-01' existing = {
  name: appName
}

// Fail if the named container is missing instead of replacing the existing image.
output image string = first(filter(app.properties.template.containers, container => container.name == containerName))!.image
