function Test-CeMicrosoft365AppsAutomaticUpdate {
    <#
    .SYNOPSIS
    Checks that an assigned Intune policy turns on automatic updates for Microsoft 365 Apps on Windows.

    .DESCRIPTION
    Looks for Windows settings catalog policies that set Microsoft Office 2016 (Machine) > Updates >
    Enable Automatic Updates. A policy assigned to All devices or All users that sets it to Enabled passes;
    one assigned only to groups gives Investigate, naming the groups. An assigned policy that sets it to
    Disabled fails, whatever else is assigned, because a device that receives both is not reliably updated.

    With no assigned policy for the setting the result is Investigate, not a failure: Microsoft 365 Apps
    update automatically unless something turns updates off, and the other places that can do so (Office
    cloud policy at config.office.com, Group Policy, the Office Deployment Tool, Windows Autopatch) cannot be
    read through Microsoft Graph. No Windows device in Intune is missing data, and the test skips.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.4007',
        Title              = 'An assigned Intune policy turns on automatic updates for Microsoft 365 Apps',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'applications',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1203'),
        Control            = 'ncsc-cyber-essentials:A6.5.1',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $setting = 'device_vendor_msft_policy_config_office16v2~policy~l_microsoftofficemachine~l_updates_l_enableautomaticupdates'

    $windows = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows').Count
    if ($windows -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so there is no Microsoft 365 Apps update policy to check. Record how Microsoft 365 Apps are updated on devices outside Intune, and Microsoft AutoUpdate settings on Macs.'
        return
    }

    $policies = @(Get-CeOfficeUpdatePolicy -SettingDefinitionId $setting)
    Resolve-CeAssignmentScope -Scope $policies.Assignment
    $table = "| Policy | Enable Automatic Updates | Assignment |`n| --- | --- | --- |`n" + (($policies | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.Name) | $(Get-MtSafeMarkdown -Text $_.Value) | $($_.Assignment.Text) |"
            }) -join "`n")

    if ((Get-CeWidestReach -Scope @($policies | Where-Object Value -EQ 'Disabled' | ForEach-Object { $_.Assignment })) -ne 'None') {
        Add-MtTestResultDetail -Result "An assigned Intune policy turns off automatic updates for Microsoft 365 Apps on $windows Windows devices.`n`n$table"
        return $false
    }
    $reach = Get-CeWidestReach -Scope @($policies | Where-Object Value -EQ 'Enabled' | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') {
        Add-MtTestResultDetail -Result "Well done. An Intune policy assigned to all devices or users turns on automatic updates for Microsoft 365 Apps on Windows.`n`n$table"
        return $true
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "An Intune policy turns on automatic updates for Microsoft 365 Apps, but it is assigned only to groups. Confirm the groups listed below cover all $windows Windows devices.`n`n$table"
        return $false
    }

    $found = if ($policies.Count -gt 0) { "`n`n$table" } else { '' }
    $result = "No assigned Intune settings catalog policy turns on automatic updates for Microsoft 365 Apps on the $windows Windows devices; " +
        'Microsoft 365 Apps update automatically unless turned off, but Office cloud policy, Group Policy and Windows Autopatch cannot be read through Microsoft Graph, so confirm how updates are set.' + $found
    Add-MtTestResultDetail -Result $result -Investigate
    return $false
}

function Get-CeOfficeUpdatePolicy {
    <#
    .SYNOPSIS
    Lists the Windows configuration policies that set Enable Automatic Updates, with the value they set
    (Enabled, Disabled or the raw value) and their assignment scope.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $SettingDefinitionId
    )

    foreach ($policy in @(Get-CeConfigurationPolicy -Platform windows10)) {
        $found = @($policy.Settings | Where-Object SettingDefinitionId -EQ $SettingDefinitionId)
        if ($found.Count -eq 0) { continue }
        $value = switch ([string] $found[-1].Value) {
            "$($SettingDefinitionId)_1" { 'Enabled' }
            "$($SettingDefinitionId)_0" { 'Disabled' }
            default { $_ }
        }
        [pscustomobject]@{ Name = $policy.Name; Assignment = $policy.Assignment; Value = $value }
    }
}
