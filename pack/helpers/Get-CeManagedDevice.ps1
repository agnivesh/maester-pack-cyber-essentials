function Get-CeManagedDevice {
    <#
    .SYNOPSIS
    Lists the devices managed by Intune with their operating system, platform family, last check-in and
    identities.

    .DESCRIPTION
    Reads v1.0 deviceManagement/managedDevices once, with the same request for every caller so that
    Maester's cache serves the later ones. Each device gets a Platform from its operatingSystem value:

    - Windows for any value that starts with Windows;
    - iOS for iOS and iPadOS;
    - macOS for any value that starts with mac;
    - Android for any value that starts with Android;
    - Other for anything else, such as Linux.

    Each row has Id, DeviceName, OperatingSystem, OsVersion, Platform, LastSyncDateTime, UserPrincipalName
    and AzureADDeviceId. Rows that come back without an ID are dropped. Throws when the request fails.

    .EXAMPLE
    Get-CeManagedDevice | Group-Object Platform
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $select = 'id', 'deviceName', 'operatingSystem', 'osVersion', 'lastSyncDateTime', 'userPrincipalName', 'azureADDeviceId'
    $devices = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/managedDevices' -Select $select -ApiVersion v1.0 -ErrorAction Stop)

    foreach ($device in ($devices | Where-Object { $_ -and $_.id })) {
        $os = [string]$device.operatingSystem
        $platform = switch -Regex ($os) {
            '^Windows' { 'Windows'; break }
            '^(iOS|iPadOS)$' { 'iOS'; break }
            '^mac' { 'macOS'; break }
            '^Android' { 'Android'; break }
            default { 'Other' }
        }
        [pscustomobject]@{
            Id                = $device.id
            DeviceName        = [string]$device.deviceName
            OperatingSystem   = $os
            OsVersion         = [string]$device.osVersion
            Platform          = $platform
            LastSyncDateTime  = $device.lastSyncDateTime
            UserPrincipalName = [string]$device.userPrincipalName
            AzureADDeviceId   = [string]$device.azureADDeviceId
        }
    }
}
