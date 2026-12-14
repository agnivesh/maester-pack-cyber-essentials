function Test-CeWindowsAutoPlayOff {
    <#
    .SYNOPSIS
    Checks that an assigned Intune policy turns off AutoPlay on all drives and stops AutoRun commands on
    Windows.

    .DESCRIPTION
    Reads the Windows settings catalog, endpoint security and security baseline policies (beta
    deviceManagement/configurationPolicies). One assigned policy must set, at device
    scope, both:

    - Turn off Autoplay (Autoplay/TurnOffAutoPlay) Enabled, with Turn off Autoplay on: All drives;
    - Set the default behavior for AutoRun (Autoplay/SetDefaultAutoRunBehavior) Enabled, with Do not
      execute any autorun commands.

    These are the values of the Microsoft security baseline. The setting definition and option IDs are in
    $required. A pass needs that policy assigned to All devices or All users; a policy assigned only to
    groups gives Investigate, naming the groups. Administrative Templates profiles and Group Policy are not
    read. Skips, without reading the policies, when Intune manages no Windows device. With Windows devices
    but no Windows policy at all the result is Investigate.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3006',
        Title              = 'AutoPlay and AutoRun are turned off on Windows by an assigned Intune policy',
        Product            = 'intune',
        Feature            = 'device-configuration',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1091', 'T1204.002'),
        Control            = 'ncsc-cyber-essentials:A5.8',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $prefix = 'device_vendor_msft_policy_config_autoplay_'
    $required = [ordered]@{
        "$($prefix)turnoffautoplay"                            = "$($prefix)turnoffautoplay_1"
        "$($prefix)turnoffautoplay_autorun_box"                = "$($prefix)turnoffautoplay_autorun_box_255"
        "$($prefix)setdefaultautorunbehavior"                  = "$($prefix)setdefaultautorunbehavior_1"
        "$($prefix)setdefaultautorunbehavior_noautorun_dropdown" = "$($prefix)setdefaultautorunbehavior_noautorun_dropdown_1"
    }

    $windowsDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($windowsDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so no Windows AutoPlay policy is needed. If Windows devices access your data without Intune, record how AutoPlay and AutoRun are turned off on them.'
        return
    }

    try {
        $policies = @(Get-CeConfigurationPolicy -Platform windows10)
    } catch {
        if (Test-CeGraphAccessDenied -ErrorRecord $_) {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized
            return
        }
        throw
    }

    if ($policies.Count -eq 0) {
        $result = 'No Windows configuration policy was found in Intune. If Windows devices are in scope, turn off AutoPlay on all ' +
            'drives and set AutoRun to not execute any commands in an assigned settings catalog policy.'
        Add-MtTestResultDetail -Result $result -Investigate
        return $false
    }

    $rows = @($policies | ForEach-Object { Get-CeAutoPlayRow -Policy $_ -Required $required -Prefix $prefix })
    if ($rows.Count -eq 0) {
        Add-MtTestResultDetail -Investigate -Result "None of the $($policies.Count) Intune settings catalog Windows policies configures AutoPlay or AutoRun. Confirm whether Intune Administrative Templates, Group Policy, or another management tool turns them off."
        return $false
    }

    Resolve-CeAssignmentScope -Scope $rows.Assignment
    $table = "| Policy | AutoPlay | AutoRun | Assignment | Meets the requirement |`n| --- | --- | --- | --- | --- |`n" + (($rows | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.Name) | $($_.AutoPlay) | $($_.AutoRun) | $($_.Assignment.Text) | $($_.MeetsText) |"
            }) -join "`n")

    $reach = Get-CeWidestReach -Scope @($rows | Where-Object Meets | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') {
        Add-MtTestResultDetail -Result "Well done. A policy assigned to all devices or users turns off AutoPlay on all drives and stops AutoRun commands on Windows.`n`n$table"
        return $true
    }
    if ($reach -eq 'Limited') {
        Add-MtTestResultDetail -Investigate -Result "A policy turns off AutoPlay on all drives and stops AutoRun commands, but it is assigned only to groups. Confirm the groups listed below cover every Windows device.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "No assigned Windows policy both turns off AutoPlay on all drives and stops AutoRun commands.`n`n$table"
    return $false
}

function Get-CeAutoPlayRow {
    <#
    .SYNOPSIS
    Evaluates the AutoPlay and AutoRun settings of one Windows policy; returns nothing when it sets neither.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Required,
        [Parameter(Mandatory)] [string] $Prefix
    )

    $related = @($Policy.Settings | Where-Object { $_.SettingDefinitionId -match "^$([regex]::Escape($Prefix))(turnoffautoplay|setdefaultautorunbehavior)" })
    if ($related.Count -eq 0) { return }
    $met = @($Required.Keys | Where-Object {
            $id = $_
            @($related | Where-Object { $_.SettingDefinitionId -eq $id -and $_.Value -eq $Required[$id] }).Count -gt 0
        })
    $autoPlayMet = @($Required.Keys | Where-Object { $_ -like "$($Prefix)turnoffautoplay*" -and $_ -notin $met }).Count -eq 0
    $autoRunMet = @($Required.Keys | Where-Object { $_ -like "$($Prefix)setdefaultautorunbehavior*" -and $_ -notin $met }).Count -eq 0
    [pscustomobject]@{
        Name       = [string] $Policy.Name
        AutoPlay   = if ($autoPlayMet) { 'Off on all drives' } else { 'Not off on all drives' }
        AutoRun    = if ($autoRunMet) { 'Commands not run' } else { 'Not blocked' }
        Assignment = $Policy.Assignment
        Meets      = $met.Count -eq $Required.Count
        MeetsText  = if ($met.Count -eq $Required.Count) { 'Yes' } else { 'No' }
    }
}
