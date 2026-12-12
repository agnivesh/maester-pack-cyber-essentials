function Test-CePotentiallyUnwantedAppBlock {
    <#
    .SYNOPSIS
    Checks that assigned Intune policies set Microsoft Defender Antivirus to block potentially unwanted apps.

    .DESCRIPTION
    Reads the PUA protection setting from every assigned Intune Windows configuration policy with
    Get-CeConfigurationPolicy. Passes when a policy assigned to All devices or All users sets Block and no
    assigned policy sets Audit or Off. When only policies assigned to groups set Block, the result is
    Investigate, naming the groups. Maester's built-in MT.1164 also accepts audit mode, which only logs, so this check replaces it.
    Skips when the tenant has no Intune-managed Windows devices.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6004',
        Title              = 'Microsoft Defender blocks potentially unwanted apps on Windows devices',
        Product            = 'defender',
        RelatedProduct     = 'intune',
        Feature            = 'endpoint-antivirus',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1204.002'),
        Control            = 'ncsc-cyber-essentials:A8.2',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $settingId = 'device_vendor_msft_policy_config_defender_puaprotection'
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
        Add-MtTestResultDetail -Result "None of the $($assigned.Count) assigned Intune Windows policies sets PUA protection, so Microsoft Defender Antivirus leaves it off."
        return $false
    }

    Resolve-CeAssignmentScope -Scope $rows.Assignment
    $table = "| Policy | PUA protection | Assignment |`n| --- | --- | --- |`n" + (($rows | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.PolicyName) | $(Get-MtSafeMarkdown -Text $_.Mode) | $($_.Assignment.Text) |"
            }) -join "`n")
    $weaker = @($rows | Where-Object Mode -NE 'Block')
    $reach = Get-CeWidestReach -Scope @($rows | Where-Object Mode -EQ 'Block' | ForEach-Object { $_.Assignment })

    if ($weaker.Count -gt 0 -or $reach -eq 'None') {
        $reason = if ($reach -eq 'None') { 'no assigned policy sets it to Block' } else { "$($weaker.Count) assigned policies set it to Audit or Off, which conflicts with Block" }
        Add-MtTestResultDetail -Result "Potentially unwanted apps are not blocked on every Windows device: $reason.`n`n$table"
        return $false
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "Every assigned Intune Windows policy that sets PUA protection sets it to Block, but only policies assigned to groups do. Confirm the groups listed below cover every Windows device.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "Well done. A policy assigned to all devices or users sets PUA protection to Block, and no assigned policy sets a weaker mode.`n`n$table"
    return $true
}
