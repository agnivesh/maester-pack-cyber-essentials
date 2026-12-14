function Test-CeWindowsFailedUnlockLimit {
    <#
    .SYNOPSIS
    Checks that an assigned Intune policy locks Windows devices after no more than 10 failed unlock attempts.

    .DESCRIPTION
    Any one of these, set to a value from 1 to MaximumFailedAttempts in a policy with an inclusion assignment,
    passes:

    - Settings catalog DeviceLock/MaxDevicePasswordFailedAttempts. On Windows the device restarts into
      BitLocker recovery when the limit is reached.
    - Settings catalog LocalPoliciesSecurityOptions/InteractiveLogon_MachineAccountLockoutThreshold, which
      also locks the device into BitLocker recovery. Windows treats 1 to 3 as 4.
    - The device restrictions template (windows10GeneralConfiguration), "Number of sign-in failures before
      wiping device" (passwordSignInFailureCountBeforeFactoryReset).

    0 turns each of these off and does not pass. A pass needs the setting in a policy assigned to All
    devices or All users; a policy assigned only to groups gives Investigate, naming the groups. The setting
    definition IDs are in $settingIds. The account lockout policy (DeviceLock/AccountLockoutPolicy) is a
    single string in the settings catalog and is not read. Skips, without reading the policies, when
    Intune manages no Windows device. With Windows devices but no Windows policy at all the result is
    Investigate.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3005',
        Title              = 'Windows devices lock after no more than 10 failed unlock attempts',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'T1110.001',
        Control            = 'ncsc-cyber-essentials:A5.10',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The most failed unlock attempts allowed before the device locks. Cyber Essentials allows 10.
        [ValidateRange(1, 10)]
        [int] $MaximumFailedAttempts = 10
    )

    $settingIds = @{
        'device_vendor_msft_policy_config_devicelock_maxdevicepasswordfailedattempts'                               = 'Max Device Password Failed Attempts'
        'device_vendor_msft_policy_config_localpoliciessecurityoptions_interactivelogon_machineaccountlockoutthreshold' = 'Machine Account Lockout Threshold'
    }

    $windowsDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($windowsDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so no Windows unlock-attempt limit is needed. If Windows devices access your data without Intune, record how they lock after 10 or fewer failed unlock attempts.'
        return
    }

    try {
        $catalog = @(Get-CeConfigurationPolicy -Platform windows10)
        $legacy = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -ApiVersion beta `
                -QueryParameters @{ '$expand' = 'assignments' } -ErrorAction Stop |
                Where-Object { $_.id -and $_.'@odata.type' -eq '#microsoft.graph.windows10GeneralConfiguration' })
    } catch {
        if (Test-CeGraphAccessDenied -ErrorRecord $_) {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized
            return
        }
        throw
    }

    if ($catalog.Count + $legacy.Count -eq 0) {
        $result = 'No Windows configuration policy was found in Intune. If Windows devices are in scope, set ' +
            "**Max Device Password Failed Attempts** to $MaximumFailedAttempts or fewer in an assigned settings catalog policy."
        Add-MtTestResultDetail -Result $result -Investigate
        return $false
    }

    $found = @(Get-CeFailedUnlockSetting -Catalog $catalog -Legacy $legacy -SettingName $settingIds -MaximumFailedAttempts $MaximumFailedAttempts)
    if ($found.Count -eq 0) {
        Add-MtTestResultDetail -Investigate -Result "None of the $($catalog.Count + $legacy.Count) Intune Windows configuration policies inspected configures a failed unlock limit. Confirm whether Group Policy, Windows 11's default local account lockout policy, or Entra smart lockout covers your devices."
        return $false
    }

    Resolve-CeAssignmentScope -Scope $found.Assignment
    $table = "| Policy | Setting | Value | Assignment | Meets the limit |`n| --- | --- | --- | --- | --- |`n" + (($found | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.Policy) | $($_.Setting) | $($_.Value) | $($_.Assignment.Text) | $($_.MeetsText) |"
            }) -join "`n")

    $reach = Get-CeWidestReach -Scope @($found | Where-Object Meets | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') {
        Add-MtTestResultDetail -Result "Well done. A policy assigned to all devices or users locks Windows devices after $MaximumFailedAttempts or fewer failed unlock attempts.`n`n$table"
        return $true
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "A policy locks Windows devices after $MaximumFailedAttempts or fewer failed unlock attempts, but it is assigned only to groups. Confirm the groups listed below cover every Windows device.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "No assigned Windows policy locks the device after $MaximumFailedAttempts or fewer failed unlock attempts.`n`n$table"
    return $false
}

function Get-CeFailedUnlockSetting {
    <#
    .SYNOPSIS
    Lists the failed-unlock settings that Windows settings catalog and device restrictions policies set,
    with each policy's assignment scope and whether the value is from 1 to MaximumFailedAttempts.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]] $Catalog,
        [AllowEmptyCollection()] [object[]] $Legacy,
        [Parameter(Mandatory)] [hashtable] $SettingName,
        [Parameter(Mandatory)] [int] $MaximumFailedAttempts
    )

    $entries = foreach ($policy in $Catalog) {
        foreach ($setting in ($policy.Settings | Where-Object { $SettingName.ContainsKey($_.SettingDefinitionId) })) {
            [pscustomobject]@{ Policy = $policy.Name; Setting = $SettingName[$setting.SettingDefinitionId]; Value = $setting.Value; Assignment = $policy.Assignment }
        }
    }
    $entries = @($entries) + @($Legacy | Where-Object { $null -ne $_.passwordSignInFailureCountBeforeFactoryReset } | ForEach-Object {
            $assignment = Get-CeAssignmentScope -Assignment $_.assignments
            [pscustomobject]@{ Policy = [string] $_.displayName; Setting = 'Sign-in failures before wiping device'; Value = $_.passwordSignInFailureCountBeforeFactoryReset; Assignment = $assignment }
        })
    foreach ($entry in $entries) {
        $count = 0
        $meets = [int]::TryParse([string] $entry.Value, [ref] $count) -and $count -ge 1 -and $count -le $MaximumFailedAttempts
        $entry | Add-Member -NotePropertyName Meets -NotePropertyValue $meets
        $entry | Add-Member -NotePropertyName MeetsText -NotePropertyValue $(if ($meets) { 'Yes' } else { 'No' })
        $entry
    }
}
