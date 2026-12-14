function Test-CeDefenderOnboardedDevice {
    <#
    .SYNOPSIS
    Checks that every active Intune-managed Windows and macOS device is onboarded to Microsoft Defender for
    Endpoint.

    .DESCRIPTION
    Lists the Windows and macOS devices that checked in to Intune within ActiveWithinDays, then reads the
    onboarding status Defender reports for each device in the advanced hunting DeviceInfo table, matched on
    the Microsoft Entra device ID.

    - Investigate when any device is not onboarded or is not seen by Defender at all (another anti-malware
      product may protect it), when the advanced hunting query fails, when Defender reports no devices, or
      when an onboarded device is found by name only because its Entra device ID did not match.
    - Skips when Intune has no active Windows or macOS device.

    Advanced hunting needs Defender for Endpoint Plan 2; it is not part of Defender for Business.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6010',
        Title              = 'Every active Intune-managed Windows and macOS device is onboarded to Microsoft Defender',
        Product            = 'defender',
        RelatedProduct     = 'intune',
        Feature            = 'endpoint-antivirus',
        Area               = 'devices',
        ResourceType       = 'Device',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.1',
        Service            = 'Graph',
        License            = 'WINDEFATP',
        Permission         = ('Graph:Scope:DeviceManagementManagedDevices.Read.All', 'Graph:Scope:ThreatHunting.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days since a device last checked in to Intune for it to count as active. Advanced hunting keeps 30.
        [ValidateRange(1, 30)]
        [int] $ActiveWithinDays = 30,

        # The most devices to list in the result.
        [ValidateRange(1, 500)]
        [int] $MaximumDevicesShown = 50
    )

    $devices = @(Get-CeActiveDevice -ActiveWithinDays $ActiveWithinDays)
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Intune has no Windows or macOS device that checked in within $ActiveWithinDays days. Record how each in-scope device is protected against malware from the tool that manages it."
        return
    }

    $query = 'DeviceInfo | summarize arg_max(Timestamp, OnboardingStatus, AadDeviceId) by DeviceId, DeviceName'
    try {
        $defender = @(Invoke-MtGraphSecurityQuery -Query $query -Timespan "P$($ActiveWithinDays)D" -ErrorAction Stop)
    } catch {
        $reason = Get-MtSafeMarkdown -Text $_.Exception.Message
        Add-MtTestResultDetail -Investigate -Result "Defender onboarding could not be read from advanced hunting: $reason`n`n| Intune devices to confirm |`n| --- |`n| $($devices.Count) |`n`nCheck the Intune **EDR Onboarding Status** report instead."
        return $false
    }
    if ($defender.Count -eq 0) {
        Add-MtTestResultDetail -Investigate -Result "Defender advanced hunting reports no devices, so none of the $($devices.Count) active Intune devices could be confirmed as onboarded.`n`n| Intune devices to confirm |`n| --- |`n| $($devices.Count) |`n`nCheck the Intune **EDR Onboarding Status** report: either no device is onboarded or Defender has no device data."
        return $false
    }

    $rows = @($devices | ForEach-Object { Get-CeDefenderOnboardingRow -Device $_ -DefenderDevice $defender })
    $missing = @($rows | Where-Object State -EQ 'NotOnboarded')
    $byName = @($rows | Where-Object State -EQ 'MatchedByName')
    $listed = @($missing + $byName)

    if ($listed.Count -eq 0) {
        Add-MtTestResultDetail -Result "Well done. All $($rows.Count) active Intune-managed Windows and macOS devices are onboarded to Microsoft Defender for Endpoint.`n`n| Devices | Onboarded |`n| --- | --- |`n| $($rows.Count) | $($rows.Count) |"
        return $true
    }

    $table = "| Device | Platform | Defender status | Matched on |`n| --- | --- | --- | --- |`n" + (($listed | Select-Object -First $MaximumDevicesShown | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.DeviceName) | $($_.Platform) | $($_.Status) | $($_.MatchedOn) |"
            }) -join "`n")
    if ($listed.Count -gt $MaximumDevicesShown) { $table += "`n`nShowing $MaximumDevicesShown of $($listed.Count) devices." }

    if ($missing.Count -gt 0) {
        Add-MtTestResultDetail -Investigate -Result "$($missing.Count) of $($rows.Count) active Intune-managed Windows and macOS devices are not onboarded to Microsoft Defender for Endpoint. If another anti-malware product protects these devices, record evidence from that console instead.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Investigate -Result "$($byName.Count) of $($rows.Count) active Intune devices were matched to an onboarded Defender device by name only, because their Microsoft Entra device IDs did not match; confirm they are the same devices.`n`n$table"
    return $false
}

function Get-CeActiveDevice {
    <#
    .SYNOPSIS
    Lists the Intune-managed Windows and macOS devices that checked in within ActiveWithinDays.

    .DESCRIPTION
    Graph returns lastSyncDateTime in UTC. It is converted to UTC before the comparison, because a cast
    to datetime can give local time, which would move the cut-off by the machine's time zone offset.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [int] $ActiveWithinDays
    )

    $since = (Get-Date).ToUniversalTime().AddDays(-$ActiveWithinDays)
    Get-CeManagedDevice | Where-Object { $_.Platform -in 'Windows', 'macOS' -and $_.LastSyncDateTime } |
        Where-Object { ([datetime]$_.LastSyncDateTime).ToUniversalTime() -ge $since }
}

function Get-CeDefenderOnboardingRow {
    <#
    .SYNOPSIS
    Finds an Intune device among the Defender devices and returns its onboarding state.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Device,

        [Parameter(Mandatory)]
        [object[]] $DefenderDevice
    )

    $found = Find-CeDefenderDevice -Device $Device -DefenderDevice $DefenderDevice
    $match = $found.Match
    $onboarded = $match -and $match.OnboardingStatus -eq 'Onboarded'
    $state = if (-not $onboarded) { 'NotOnboarded' } elseif ($found.MatchedOn -eq 'Name') { 'MatchedByName' } else { 'Onboarded' }
    [pscustomobject]@{
        DeviceName = $Device.deviceName
        Platform   = $Device.operatingSystem
        Status     = if ($match) { [string]$match.OnboardingStatus } else { 'Not seen by Defender' }
        MatchedOn  = $found.MatchedOn
        State      = $state
    }
}

function Find-CeDefenderDevice {
    <#
    .SYNOPSIS
    Finds the Defender device of an Intune device, by Entra device ID first and then by name.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Device,

        [Parameter(Mandatory)]
        [object[]] $DefenderDevice
    )

    $entraId = [string]$Device.azureADDeviceId
    if ($entraId -and $entraId -ne '00000000-0000-0000-0000-000000000000') {
        $match = $DefenderDevice | Where-Object { [string]$_.AadDeviceId -eq $entraId } | Select-Object -First 1
        if ($match) { return [pscustomobject]@{ Match = $match; MatchedOn = 'Entra device ID' } }
    }
    $match = $DefenderDevice | Where-Object { ([string]$_.DeviceName -split '\.')[0] -eq $Device.deviceName } | Select-Object -First 1
    $matchedOn = if ($match) { 'Name' } else { 'None' }
    return [pscustomobject]@{ Match = $match; MatchedOn = $matchedOn }
}
