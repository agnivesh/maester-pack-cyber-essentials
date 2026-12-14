function Test-CeManagedDeviceCheckIn {
    <#
    .SYNOPSIS
    Checks that every Intune-managed device has checked in recently, and lists the devices by operating
    system and version as scope evidence.

    .DESCRIPTION
    Reads the Intune managed device inventory. A device that has not synchronised with Intune within
    StaleDays no longer receives its policies, and the inventory no longer shows its real state. Skips when
    Intune manages no device, so an empty inventory is never reported as a pass.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.1001',
        Title              = 'Every Intune-managed device has checked in within the last 30 days',
        Product            = 'intune',
        Feature            = 'device-enrollment',
        Area               = 'devices',
        ResourceType       = 'Device',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Control            = ('ncsc-cyber-essentials:A2.6', 'ncsc-cyber-essentials:A2.8'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = 'Graph:Scope:DeviceManagementManagedDevices.Read.All',
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days a device may go without checking in before it counts as stale.
        [ValidateRange(1, 365)]
        [int] $StaleDays = 30,

        # The most rows to show in each table of the result.
        [ValidateRange(1, 500)]
        [int] $MaximumRowsShown = 50
    )

    $devices = @(Get-CeManagedDevice)
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no device, so the device scope cannot be read. Enrol the devices that access organisational data in Intune, or record your device inventory from another tool.'
        return
    }

    $cutoff = [datetime]::UtcNow.AddDays(-$StaleDays)
    $stale = @($devices | Where-Object { -not $_.lastSyncDateTime -or ([datetime]$_.lastSyncDateTime).ToUniversalTime() -lt $cutoff } |
            Sort-Object { if ($_.lastSyncDateTime) { [datetime]$_.lastSyncDateTime } else { [datetime]::MinValue } })
    $staleIds = @($stale | ForEach-Object { $_.id })

    $groups = @($devices | Group-Object { "$($_.operatingSystem)|$($_.osVersion)" } | Sort-Object Name)
    $inventoryRows = foreach ($group in ($groups | Select-Object -First $MaximumRowsShown)) {
        $first = $group.Group[0]
        $staleCount = @($group.Group | Where-Object { $_.id -in $staleIds }).Count
        "| $(Get-MtSafeMarkdown -Text ([string]$first.operatingSystem)) | $(Get-MtSafeMarkdown -Text ([string]$first.osVersion)) | $($group.Count) | $staleCount |"
    }
    $inventory = "| Operating system | Version | Devices | Not checked in |`n| --- | --- | --- | --- |`n" + ($inventoryRows -join "`n")
    if ($groups.Count -gt $MaximumRowsShown) { $inventory += "`n`nShowing $MaximumRowsShown of $($groups.Count) operating system versions." }

    if ($stale.Count -eq 0) {
        Add-MtTestResultDetail -Result "Well done. All $($devices.Count) Intune-managed devices have checked in within the last $StaleDays days.`n`n$inventory"
        return $true
    }

    $staleRows = foreach ($device in ($stale | Select-Object -First $MaximumRowsShown)) {
        $lastSync = if ($device.lastSyncDateTime -and ([datetime]$device.lastSyncDateTime).Year -gt 1) { ([datetime]$device.lastSyncDateTime).ToString('yyyy-MM-dd') } else { 'Never' }
        "| $(Get-MtSafeMarkdown -Text ([string]$device.deviceName)) | $(Get-MtSafeMarkdown -Text ([string]$device.operatingSystem)) | $(Get-MtSafeMarkdown -Text ([string]$device.userPrincipalName)) | $lastSync |"
    }
    $more = if ($stale.Count -gt $MaximumRowsShown) { "`n`nShowing $MaximumRowsShown of $($stale.Count) devices." } else { '' }
    $result = "$($stale.Count) of $($devices.Count) Intune-managed devices have not checked in within the last $StaleDays days. Cyber Essentials has no fixed check-in window, so confirm whether these devices are still in scope, decommissioned, or away from the network.`n`n" +
        "| Device | Operating system | User | Last check-in |`n| --- | --- | --- | --- |`n" + ($staleRows -join "`n") + $more +
        "`n`n**Devices by operating system and version**`n`n$inventory"
    Add-MtTestResultDetail -Investigate -Result $result
    return $false
}
