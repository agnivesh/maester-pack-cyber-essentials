function Test-CeSupportedOperatingSystem {
    <#
    .SYNOPSIS
    Checks that no Intune-managed device runs an operating system version its vendor no longer supports.

    .DESCRIPTION
    Reads every Intune-managed device with Get-CeManagedDevice and compares its operating system version
    with the oldest version the vendor still ships security updates for. The defaults were read from the
    vendors' lifecycle pages in December 2026:

    - Windows: 25H2 (build 26200) and later are supported for every edition. Windows 11 24H2 (26100) is
      supported only for Enterprise and Education, Windows 10 22H2 (19045) only with Extended Security
      Updates, and the LTSC and Windows Server builds 14393, 17763, 19044 and 20348 only for those
      editions. Graph shows neither the edition nor ESU enrolment, so these builds are Investigate.
    - macOS: Apple ships security updates for macOS 27, 26 and 15.
    - iOS and iPadOS: 27 and 26; iOS 18 only for iPhone XS, XS Max, XR and iPad 7th generation, so
      iOS 18 is Investigate.
    - Android: the Android Security Bulletin patches Android 14 to 17.

    Raise the defaults as vendors end support. A version that cannot be read, or an operating system with
    no rule here, is Investigate. No managed device at all is missing data, and the test skips.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4004',
        Title              = 'No Intune-managed device runs an unsupported operating system',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'devices',
        ResourceType       = 'Device',
        Severity           = 'High',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1203', 'T1068'),
        Control            = 'ncsc-cyber-essentials:A6.1',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = 'Graph:Scope:DeviceManagementManagedDevices.Read.All',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The oldest Windows build supported for every edition: 26200 is Windows 11 25H2.
        [ValidateRange(10240, 99999)]
        [int] $MinimumWindowsBuild = 26200,

        # Older Windows builds supported only for some editions or with ESU: Investigate, not Fail.
        [ValidatePattern('^\d{5}$')]
        [string[]] $WindowsInvestigateBuilds = @('14393', '17763', '19044', '19045', '20348', '26100'),

        # The oldest macOS major version Apple still ships security updates for.
        [ValidateRange(10, 99)]
        [int] $MinimumMacOSVersion = 15,

        # The oldest iOS and iPadOS major version Apple ships security updates for on every model it runs on.
        [ValidateRange(1, 99)]
        [int] $MinimumIosVersion = 26,

        # Older iOS major versions Apple still patches for some models only: Investigate, not Fail.
        [ValidatePattern('^\d{1,2}$')]
        [string[]] $IosInvestigateVersions = @('18'),

        # The oldest Android version the Android Security Bulletin still patches.
        [ValidateRange(1, 99)]
        [int] $MinimumAndroidVersion = 14,

        # The most rows to show in the result table.
        [ValidateRange(1, 500)]
        [int] $MaximumRowsShown = 50
    )

    $devices = @(Get-CeManagedDevice)
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no devices, so operating system versions cannot be read. Enrol the devices in scope, or record their versions from another inventory.'
        return
    }

    $rule = @{
        MinimumWindowsBuild      = $MinimumWindowsBuild
        WindowsInvestigateBuilds = [int[]]$WindowsInvestigateBuilds
        Minimum                  = @{ macOS = $MinimumMacOSVersion; iOS = $MinimumIosVersion; Android = $MinimumAndroidVersion }
        IosInvestigateVersions   = [int[]]$IosInvestigateVersions
    }
    $assessed = foreach ($device in $devices) {
        $verdict = Get-CeOperatingSystemStatus -Device $device -Rule $rule
        [pscustomobject]@{ Device = $device.DeviceName; OperatingSystem = $device.OperatingSystem; Version = $verdict.Version; Status = $verdict.Status; Reason = $verdict.Reason }
    }
    $order = @{ Unsupported = 0; Investigate = 1; Supported = 2 }
    $groups = @($assessed | Group-Object OperatingSystem, Version, Status, Reason |
            Sort-Object { $order[$_.Group[0].Status] }, { $_.Group[0].OperatingSystem }, { $_.Group[0].Version })
    $rows = foreach ($group in ($groups | Select-Object -First $MaximumRowsShown)) {
        $first = $group.Group[0]
        $names = Get-MtSafeMarkdown -Text ((@($group.Group.Device) | Select-Object -First 3) -join ', ')
        "| $(Get-MtSafeMarkdown -Text $first.OperatingSystem) | $(Get-MtSafeMarkdown -Text $first.Version) | $($first.Status) | $($group.Count) | $names | $($first.Reason) |"
    }
    $more = if ($groups.Count -gt $MaximumRowsShown) { "`n`nShowing $MaximumRowsShown of $($groups.Count) rows." } else { '' }
    $table = "| Operating system | Version | Status | Devices | Examples | Reason |`n| --- | --- | --- | --- | --- | --- |`n" + ($rows -join "`n") + $more

    $unsupported = @($assessed | Where-Object Status -EQ 'Unsupported').Count
    $investigate = @($assessed | Where-Object Status -EQ 'Investigate').Count
    if ($unsupported -gt 0) {
        Add-MtTestResultDetail -Result "$unsupported of $($devices.Count) Intune-managed devices run an operating system version that no longer gets security updates, and $investigate need checking.`n`n$table"
        return $false
    }
    if ($investigate -gt 0) {
        Add-MtTestResultDetail -Result "$investigate of $($devices.Count) Intune-managed devices run a version that is supported only for some editions, models or with Extended Security Updates; confirm each one.`n`n$table" -Investigate
        return $false
    }
    Add-MtTestResultDetail -Result "Well done. All $($devices.Count) Intune-managed devices run an operating system version that still gets security updates.`n`n$table"
    return $true
}

function Get-CeOperatingSystemStatus {
    <#
    .SYNOPSIS
    Decides whether one device's operating system version is Supported, Unsupported or Investigate.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [pscustomobject] $Device,
        [Parameter(Mandatory)] [hashtable] $Rule
    )

    $pattern = if ($Device.Platform -eq 'Windows') { '^10\.0\.(\d+)' } else { '^(\d+)' }
    if ($Device.Platform -eq 'Other') {
        return [pscustomobject]@{ Version = $Device.OsVersion; Status = 'Investigate'; Reason = 'This check has no lifecycle rule for this operating system: confirm the vendor still supports it' }
    }
    if ($Device.OsVersion -notmatch $pattern) {
        return [pscustomobject]@{ Version = $Device.OsVersion; Status = 'Investigate'; Reason = 'The version reported to Intune cannot be read' }
    }

    $number = [int]$Matches[1]
    if ($Device.Platform -eq 'Windows') {
        $version = "build $number"
        $minimum = $Rule.MinimumWindowsBuild
        $investigate = $number -in $Rule.WindowsInvestigateBuilds
        $reason = if ($number -eq 19045) {
            'Windows 10 22H2 is supported only with Extended Security Updates, which Graph does not show'
        } else {
            'Supported only for some editions (Enterprise, Education, LTSC or Windows Server), which Graph does not show'
        }
    } else {
        $version = "$number"
        $minimum = $Rule.Minimum[$Device.Platform]
        $investigate = $Device.Platform -eq 'iOS' -and $number -in $Rule.IosInvestigateVersions
        $reason = 'Apple still patches this version only for older models that cannot upgrade: confirm the model'
    }

    if ($number -ge $minimum) { return [pscustomobject]@{ Version = $version; Status = 'Supported'; Reason = '' } }
    if ($investigate) { return [pscustomobject]@{ Version = $version; Status = 'Investigate'; Reason = $reason } }
    [pscustomobject]@{ Version = $version; Status = 'Unsupported'; Reason = 'The vendor no longer ships security updates for this version' }
}