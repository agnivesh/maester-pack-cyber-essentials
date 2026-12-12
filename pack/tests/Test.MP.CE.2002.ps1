function Test-CeMacOSFirewallPolicy {
    <#
    .SYNOPSIS
    Checks that an assigned Intune configuration policy turns on the macOS firewall.

    .DESCRIPTION
    Passes when either of these turns the firewall on and is assigned to All devices or All users:

    - a macOS settings catalog or endpoint security policy that sets Enable Firewall to true;
    - a macOS endpoint protection device configuration profile that enables the firewall (firewallEnabled).

    The result is Investigate, never a pass, when such a policy is assigned only to groups (the groups are
    named), when only a macOS compliance policy requires the firewall (it marks a Mac non-compliant but
    does not turn the firewall on), or when an assigned macOS firewall policy still uses the older endpoint
    security template format, which this check cannot read. Otherwise the check fails. Skips when Intune
    manages no macOS device.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.2002',
        Title              = 'An assigned Intune policy turns on the macOS firewall',
        Product            = 'intune',
        Feature            = 'endpoint-security',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1021', 'T1210'),
        Control            = ('ncsc-cyber-essentials:A4.1.1'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    # The settings catalog setting of the com.apple.security.firewall payload that turns the firewall on.
    $enableFirewallId = 'com.apple.security.firewall_enablefirewall'

    $macDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'macOS')
    if ($macDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no macOS device, so no macOS firewall policy applies. Record how the firewall is set on your Macs from the tool that manages them.'
        return
    }

    $found = [System.Collections.Generic.List[pscustomobject]]::new()
    $compliance = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceCompliancePolicies' -QueryParameters @{ expand = 'assignments' } -ApiVersion beta -ErrorAction Stop)
    foreach ($policy in ($compliance | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.macOSCompliancePolicy' })) {
        $found.Add([pscustomobject]@{ Name = $policy.displayName; Kind = 'Compliance policy'; TurnsOn = $false; Firewall = ($policy.firewallEnabled -eq $true); Assignment = Get-CeAssignmentScope -Assignment $policy.assignments })
    }
    $catalog = @(Get-CeConfigurationPolicy -Platform macOS | Where-Object { $_.Assignment.Reach -ne 'None' })
    foreach ($policy in $catalog) {
        $values = @($policy.Settings | Where-Object SettingDefinitionId -EQ $enableFirewallId | ForEach-Object { [string]$_.Value } | Sort-Object -Unique)
        if ($values.Count -eq 0) { continue }
        $on = ($values.Count -eq 1 -and $values[0] -eq "$($enableFirewallId)_true")
        $found.Add([pscustomobject]@{ Name = $policy.Name; Kind = 'Settings catalog policy'; TurnsOn = $true; Firewall = $on; Assignment = $policy.Assignment })
    }
    $configurations = @(Invoke-MtGraphRequest -RelativeUri 'deviceManagement/deviceConfigurations' -QueryParameters @{ expand = 'assignments' } -ApiVersion beta -ErrorAction Stop)
    foreach ($policy in ($configurations | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.macOSEndpointProtectionConfiguration' })) {
        $found.Add([pscustomobject]@{ Name = $policy.displayName; Kind = 'Endpoint protection profile'; TurnsOn = $true; Firewall = ($policy.firewallEnabled -eq $true); Assignment = Get-CeAssignmentScope -Assignment $policy.assignments })
    }

    return Add-CeMacOSFirewallResult -Policy $found
}

function Add-CeMacOSFirewallResult {
    <#
    .SYNOPSIS
    Reports the macOS firewall result from the policies found: Pass, Investigate or Fail.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowEmptyCollection()] [object[]] $Policy
    )

    Resolve-CeAssignmentScope -Scope @($Policy | ForEach-Object { $_.Assignment })
    $tableRows = foreach ($item in $Policy) {
        $firewall = if (-not $item.Firewall) { 'Not set' } elseif ($item.TurnsOn) { 'Turned on' } else { 'Required for compliance' }
        "| $(Get-MtSafeMarkdown -Text ([string]$item.Name)) | $($item.Kind) | $firewall | $($item.Assignment.Text) |"
    }
    $table = "| Policy | Kind | Firewall | Assignment |`n| --- | --- | --- | --- |`n" + ($tableRows -join "`n")
    if (@($Policy).Count -eq 0) { $table = 'Intune has no macOS compliance policy, endpoint protection profile or settings catalog policy that sets the firewall.' }

    $setting = @($Policy | Where-Object { $_.Firewall })
    $reach = Get-CeWidestReach -Scope @($setting | Where-Object TurnsOn | ForEach-Object { $_.Assignment })
    if ($reach -eq 'All') {
        Add-MtTestResultDetail -Result "Well done. An Intune configuration policy assigned to all devices or users turns on the macOS firewall.`n`n$table"
        return $true
    }

    $reasons = @(Get-CeMacOSFirewallReason -Setting $setting -Reach $reach)
    if ($reasons.Count -gt 0) {
        Add-MtTestResultDetail -Investigate -Result "No Intune configuration policy assigned to all devices or users turns on the macOS firewall, but $($reasons -join '; and ').`n`n$table"
        return $false
    }

    Add-MtTestResultDetail -Result "No assigned Intune configuration policy turns on the macOS firewall.`n`n$table"
    return $false
}

function Get-CeMacOSFirewallReason {
    <#
    .SYNOPSIS
    Lists why the macOS firewall result is Investigate rather than a fail, if it is.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [object[]] $Setting,
        [Parameter(Mandatory)] [string] $Reach
    )

    if ($Reach -eq 'Limited') { 'the configuration policies that turn on the firewall are assigned only to groups; confirm the groups listed below cover every Mac' }
    if ((Get-CeWidestReach -Scope @($Setting | Where-Object { -not $_.TurnsOn } | ForEach-Object { $_.Assignment })) -ne 'None') {
        'an assigned compliance policy requires the firewall, which marks a Mac with it off as non-compliant but does not turn it on; add a configuration policy that turns it on'
    }
    $legacy = @(Get-CeAssignedFirewallIntent -Platform macOS)
    if ($legacy.Count -gt 0) {
        $names = ($legacy | ForEach-Object { Get-MtSafeMarkdown -Text ([string]$_.displayName) }) -join ', '
        "assigned macOS firewall policies in the older template format ($names) may turn it on; check their settings"
    }
}
