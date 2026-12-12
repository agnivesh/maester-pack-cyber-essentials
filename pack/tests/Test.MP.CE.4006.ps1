function Test-CeAppleSoftwareUpdateEnforcement {
    <#
    .SYNOPSIS
    Checks that an assigned Apple declarative software update policy installs the latest macOS and iOS
    updates within 14 days of release.

    .DESCRIPTION
    For each Apple platform with Intune-managed devices, looks for an assigned settings catalog policy
    with Declarative Device Management > Software Update Enforce Latest turned on and a Delay in Days of
    MaximumDelayDays or fewer. The delay counts from the day Apple posts the update, and the device installs
    it by that deadline.

    A pass needs that policy assigned to All devices or All users. A platform whose enforce-latest policy is
    assigned only to groups is Investigate, naming the groups. A platform with only a targeted version
    policy (Software Update: target OS version and date) is Investigate: such a policy enforces one release
    and has to be updated for every new one. A platform with neither fails. No macOS, iOS or iPadOS device in Intune is missing data, and the test skips.

    The setting definition IDs were read from Intune's settings catalog and Microsoft's sample policies.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4006',
        Title              = 'An assigned Apple software update policy installs macOS and iOS updates within 14 days',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Low',
        Mitre              = ('T1203', 'T1068'),
        Control            = ('ncsc-cyber-essentials:A6.4', 'ncsc-cyber-essentials:A6.4.1'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The most days from Apple's release to the enforced installation. Cyber Essentials allows 14.
        [ValidateRange(0, 14)]
        [int] $MaximumDelayDays = 14
    )

    $enforceLatest = 'ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion'
    $delayDays = 'ddm-latestsoftwareupdate_delayindays'
    $targetVersion = 'enforcement_targetosversion'

    $devices = @(Get-CeManagedDevice | Where-Object Platform -In 'macOS', 'iOS')
    if ($devices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no macOS, iOS or iPadOS device, so there is no Apple update policy to check. Record update evidence for any Apple device outside Intune.'
        return
    }

    $platforms = @($devices.Platform | Sort-Object -Unique | ForEach-Object {
            $platform = $_
            $policies = @(Get-CeApplePolicyValue -Platform $platform -SettingDefinitionId $enforceLatest, $delayDays, $targetVersion | ForEach-Object {
                    ConvertTo-CeAppleUpdatePolicy -Policy $_ -MaximumDelayDays $MaximumDelayDays
                })
            [pscustomobject]@{
                Platform = $platform
                Devices  = @($devices | Where-Object Platform -EQ $platform).Count
                Policies = $policies
                Verdict  = Get-CeAppleUpdateVerdict -Policy $policies
            }
        })
    Resolve-CeAssignmentScope -Scope @($platforms | ForEach-Object { $_.Policies } | ForEach-Object { $_.Assignment })
    $rows = foreach ($item in $platforms) {
        foreach ($policy in $item.Policies) {
            "| $($item.Platform) | $($item.Devices) | $(Get-MtSafeMarkdown -Text $policy.Name) | $(Get-MtSafeMarkdown -Text $policy.Setting) | $($policy.Assignment.Text) | $($item.Verdict) |"
        }
        if ($item.Policies.Count -eq 0) { "| $($item.Platform) | $($item.Devices) | None | | | $($item.Verdict) |" }
    }
    $table = "| Platform | Devices | Policy | Setting | Assignment | Platform result |`
| --- | --- | --- | --- | --- | --- |`
" + ($rows -join "`
")

    $verdicts = @($platforms.Verdict)
    if ($verdicts -contains 'Not met') {
        Add-MtTestResultDetail -Result "Not every Apple platform with managed devices has an assigned policy that enforces the latest update within $MaximumDelayDays days.`
`
$table"
        return $false
    }
    if ($verdicts -contains 'Groups only' -or $verdicts -contains 'Targeted only') {
        $result = "Confirm every Apple device is covered: a platform's enforce-latest policy is assigned only to groups (confirm the groups listed below cover every device), " +
            "or a platform is covered only by a targeted version policy (confirm it names the latest release with a deadline within $MaximumDelayDays days of its release).`
`
$table"
        Add-MtTestResultDetail -Result $result -Investigate
        return $false
    }
    Add-MtTestResultDetail -Result "Well done. Every Apple platform with managed devices has a policy assigned to all devices or users that enforces the latest update within $MaximumDelayDays days.`
`
$table"
    return $true
}

function ConvertTo-CeAppleUpdatePolicy {
    <#
    .SYNOPSIS
    Describes one Apple update policy: what it sets, whether it enforces the latest update in time, and
    whether it is a targeted version policy.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [int] $MaximumDelayDays
    )

    $isLatest = $Policy.Values['ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion'] -eq 'ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion_0'
    $delay = $Policy.Values['ddm-latestsoftwareupdate_delayindays']
    $delayText = if ($null -ne $delay) { "$delay days" } else { 'not set' }
    [pscustomobject]@{
        Name       = $Policy.Name
        Assignment = $Policy.Assignment
        Setting    = if ($isLatest) { "Enforce latest, delay $delayText" } else { "Target version $($Policy.Values['enforcement_targetosversion'])" }
        Meets      = $isLatest -and $null -ne $delay -and [int]$delay -le $MaximumDelayDays
        Targeted   = -not $isLatest -and $Policy.Values.ContainsKey('enforcement_targetosversion')
    }
}

function Get-CeAppleUpdateVerdict {
    <#
    .SYNOPSIS
    Gives one Apple platform's result: Met, Groups only, Targeted only or Not met.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [object[]] $Policy
    )

    $reach = Get-CeWidestReach -Scope @($Policy | Where-Object Meets | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') { return 'Met' }
    if ($reach -eq 'Limited') { return 'Groups only' }
    if ((Get-CeWidestReach -Scope @($Policy | Where-Object Targeted | ForEach-Object { $_.Assignment })) -ne 'None') { return 'Targeted only' }
    return 'Not met'
}

function Get-CeApplePolicyValue {
    <#
    .SYNOPSIS
    Lists the configuration policies of one Apple platform that set any of the given settings, with the
    values they set.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Platform,
        [Parameter(Mandatory)] [string[]] $SettingDefinitionId
    )

    foreach ($policy in @(Get-CeConfigurationPolicy -Platform $Platform)) {
        $values = @{}
        foreach ($setting in @($policy.Settings | Where-Object SettingDefinitionId -In $SettingDefinitionId)) {
            $values[$setting.SettingDefinitionId] = $setting.Value
        }
        if ($values.Count -eq 0) { continue }
        [pscustomobject]@{
            Name       = $policy.Name
            Assignment = $policy.Assignment
            Values     = $values
        }
    }
}
