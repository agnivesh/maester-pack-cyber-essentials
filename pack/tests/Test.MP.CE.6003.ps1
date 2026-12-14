function Test-CeNetworkProtectionBlock {
    <#
    .SYNOPSIS
    Checks that assigned Intune policies turn on Microsoft Defender network protection in block mode.

    .DESCRIPTION
    Reads the network protection setting from every assigned Intune Windows configuration policy with
    Get-CeConfigurationPolicy. Passes when a policy assigned to All devices or All users sets Block and no
    assigned policy sets Audit or Off. When only policies assigned to groups set Block, the result is
    Investigate, naming the groups. Maester's built-in MT.1165 also accepts audit mode, which only logs, so this check replaces it.
    Skips when the tenant has no Intune-managed Windows devices.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6003',
        Title              = 'Microsoft Defender network protection blocks dangerous websites on Windows devices',
        Product            = 'defender',
        RelatedProduct     = 'intune',
        Feature            = 'endpoint-antivirus',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1204.001', 'T1189', 'T1071'),
        Control            = 'ncsc-cyber-essentials:A8.3',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $settingId = 'device_vendor_msft_policy_config_defender_enablenetworkprotection'
    $windowsDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($windowsDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The tenant has no Intune-managed Windows devices, so there is no Defender Antivirus policy to check. Record how malware protection is configured on your devices from the tool that manages them.'
        return
    }

    $modes = @{ "$($settingId)_0" = 'Off'; "$($settingId)_1" = 'Block'; "$($settingId)_2" = 'Audit' }
    $assigned = @(Get-CeConfigurationPolicy -Platform windows10 | Where-Object { $_.Assignment.Reach -ne 'None' })
    $rows = @($assigned | ForEach-Object {
            $policy = $_
            $policy.Settings | Where-Object SettingDefinitionId -EQ $settingId | ForEach-Object {
                $value = [string]$_.Value
                [pscustomobject]@{ PolicyName = $policy.Name; Mode = $(if ($modes.ContainsKey($value)) { $modes[$value] } else { $value }); Assignment = $policy.Assignment }
            }
        })
    if ($rows.Count -eq 0) {
        Add-MtTestResultDetail -Investigate -Result "None of the $($assigned.Count) assigned Intune Windows policies sets Defender network protection. Confirm whether another A8.3 control (such as SmartScreen, a third-party endpoint web filter, or a secure web gateway) blocks malicious websites instead."
        return $false
    }

    Resolve-CeAssignmentScope -Scope $rows.Assignment
    $table = "| Policy | Network protection | Assignment |`n| --- | --- | --- |`n" + (($rows | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.PolicyName) | $(Get-MtSafeMarkdown -Text $_.Mode) | $($_.Assignment.Text) |"
            }) -join "`n")
    $weaker = @($rows | Where-Object Mode -NE 'Block')
    $blocking = @($rows | Where-Object Mode -EQ 'Block')
    $reach = Get-CeWidestReach -Scope @($blocking | ForEach-Object { $_.Assignment })

    if ($weaker.Count -gt 0 -or $reach -eq 'None') {
        $reason = if ($reach -eq 'None') { 'no assigned policy sets it to Block' } else { "$($weaker.Count) assigned policies set it to Audit or Off, which conflicts with Block" }
        Add-MtTestResultDetail -Result "Network protection does not block dangerous websites on every Windows device: $reason.`n`n$table"
        return $false
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "Every assigned Intune Windows policy that sets network protection sets it to Block, but only policies assigned to groups do. Confirm the groups listed below cover every Windows device.`n`n$table"
        return $false
    }
    $unexcludedAll = @($blocking | Where-Object { $_.Assignment.Reach -eq 'All' -and $_.Assignment.ExcludedGroupIds.Count -eq 0 })
    if ($unexcludedAll.Count -eq 0) {
        Add-MtTestResultDetail -Investigate -Result "Every All-devices or All-users policy that sets network protection to Block excludes one or more groups. Confirm the excluded devices are covered by another policy or out of scope.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "Well done. A policy assigned to all devices or users sets network protection to Block, and no assigned policy sets a weaker mode.`n`n$table"
    return $true
}
