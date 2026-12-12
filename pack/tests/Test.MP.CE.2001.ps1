function Test-CeWindowsFirewallPolicy {
    <#
    .SYNOPSIS
    Checks that assigned Intune policies turn on the Windows firewall for the domain, private and public
    profiles and block unsolicited inbound connections by default.

    .DESCRIPTION
    Reads every assigned Windows policy of the configurationPolicies API (endpoint security firewall,
    settings catalog and security baseline policies) with Get-CeConfigurationPolicy, and looks up the
    Firewall CSP settings of each profile. Two policies that disagree are a conflict, which Intune does not
    apply. For each profile:

    - the firewall must be on, else the check fails;
    - a default inbound action of Allow, or a conflict, fails; Block meets it; Not configured is
      Investigate, because Windows blocks by default but nothing stops a local administrator changing it;
    - the policies that set these values must reach All devices or All users. Policies assigned only to
      groups make the result Investigate, naming the groups.

    Skips when Intune manages no Windows device. When a profile fails but an assigned firewall policy still
    uses the older template format, which this check cannot read, the result is Investigate.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.2001',
        Title              = 'Intune turns on the Windows firewall and blocks unsolicited inbound connections',
        Product            = 'intune',
        Feature            = 'endpoint-security',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1021', 'T1210'),
        Control            = ('ncsc-cyber-essentials:A4.1.1', 'ncsc-cyber-essentials:A4.7'),
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $windowsDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($windowsDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Intune manages no Windows device, so no Windows firewall policy applies. Record how the firewall is set on your Windows devices from the tool that manages them.'
        return
    }

    $assigned = @(Get-CeConfigurationPolicy -Platform windows10 | Where-Object { $_.Assignment.Reach -ne 'None' })
    $rows = @('domain', 'private', 'public' | ForEach-Object { Get-CeFirewallProfileRow -Policy $assigned -ProfileName $_ })
    Resolve-CeAssignmentScope -Scope @($rows | ForEach-Object { $_.Policies } | ForEach-Object { $_.Assignment })

    $tableRows = foreach ($row in $rows) {
        $policies = @($row.Policies | ForEach-Object { "$(Get-MtSafeMarkdown -Text $_.Name) ($($_.Assignment.Text))" })
        $policyText = if ($policies.Count -gt 0) { $policies -join ', ' } else { 'None' }
        "| $($row.Profile) | $($row.Firewall) | $($row.Inbound) | $($row.Verdict) | $policyText |"
    }
    $table = "| Profile | Firewall | Default inbound action | Met | Assigned policies |`n| --- | --- | --- | --- | --- |`n" + ($tableRows -join "`n")

    $failed = @($rows | Where-Object Verdict -EQ 'No')
    if ($failed.Count -gt 0) {
        return Add-CeFirewallFailure -FailedProfile $failed -Table $table
    }
    $unset = @($rows | Where-Object Inbound -EQ 'Not configured')
    $limited = @($rows | Where-Object Reach -EQ 'Limited')
    if ($unset.Count + $limited.Count -gt 0) {
        $reasons = @()
        if ($unset.Count -gt 0) { $reasons += "the default inbound action is not configured for the $(($unset.Profile -join ', ').ToLowerInvariant()) profile, so Windows blocks by default but nothing stops a local administrator allowing inbound connections; set it to Block" }
        if ($limited.Count -gt 0) { $reasons += "the policies for the $(($limited.Profile -join ', ').ToLowerInvariant()) profile are assigned only to groups; confirm the groups listed below cover every Windows device" }
        Add-MtTestResultDetail -Investigate -Result "Assigned Intune policies turn on the Windows firewall for every profile, but $($reasons -join '; and ').`n`n$table"
        return $false
    }

    Add-MtTestResultDetail -Result "Well done. Intune policies assigned to all devices or users turn on the Windows firewall and block inbound connections by default for the domain, private and public profiles.`n`n$table"
    return $true
}

function Add-CeFirewallFailure {
    <#
    .SYNOPSIS
    Reports the Windows firewall profiles that fail, as Investigate when an older-format firewall policy
    may set them.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [object[]] $FailedProfile,
        [Parameter(Mandatory)] [string] $Table
    )

    $profiles = ($FailedProfile.Profile -join ', ').ToLowerInvariant()
    $legacy = @(Get-CeAssignedFirewallIntent -Platform windows10AndLater)
    if ($legacy.Count -gt 0) {
        $names = ($legacy | ForEach-Object { Get-MtSafeMarkdown -Text ([string]$_.displayName) }) -join ', '
        Add-MtTestResultDetail -Investigate -Result "No assigned settings catalog policy turns on the firewall without allowing inbound connections for the $profiles profile, but assigned firewall policies in the older template format ($names) may do so. Check their settings, or recreate them as Windows Firewall policies.`n`n$Table"
        return $false
    }

    Add-MtTestResultDetail -Result "Assigned Intune policies do not turn on the Windows firewall, or allow inbound connections by default, for the $profiles profile.`n`n$Table"
    return $false
}

function Get-CeFirewallProfileRow {
    <#
    .SYNOPSIS
    Evaluates one Windows firewall profile across the assigned policies.

    .DESCRIPTION
    Verdict is No when the firewall is not on or the default inbound action is Allow or a conflict, Check
    when the inbound action is not configured or the policies that set the profile reach only groups, and
    Yes otherwise. Reach is the narrower of the widest reach of the policies that turn the firewall on and
    of those that set Block.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]] $Policy,
        [Parameter(Mandatory)] [string] $ProfileName
    )

    $enableId = "vendor_msft_firewall_mdmstore_$($ProfileName)profile_enablefirewall"
    $inboundId = "vendor_msft_firewall_mdmstore_$($ProfileName)profile_defaultinboundaction"
    $settings = @($Policy | ForEach-Object { $_.Settings })
    $enable = @($settings | Where-Object SettingDefinitionId -EQ $enableId)
    $inbound = @($settings | Where-Object SettingDefinitionId -EQ $inboundId)
    $firewall = Get-CeFirewallSettingState -Value @($enable.Value) -Expected "$($enableId)_true" -Met 'On' -NotMet 'Off'
    $inboundState = Get-CeFirewallSettingState -Value @($inbound.Value) -Expected "$($inboundId)_1" -Met 'Block' -NotMet 'Allow'

    $setting = @($Policy | Where-Object { $_.Id -in @(@($enable.PolicyId) + @($inbound.PolicyId)) } | Sort-Object Name)
    $enableReach = Get-CeWidestReach -Scope @($setting | Where-Object { $_.Id -in @($enable.PolicyId) } | ForEach-Object { $_.Assignment })
    $inboundReach = Get-CeWidestReach -Scope @($setting | Where-Object { $_.Id -in @($inbound.PolicyId) } | ForEach-Object { $_.Assignment })
    $reach = if ('Limited' -in @($enableReach, $inboundReach)) { 'Limited' } else { 'All' }

    $verdict = 'Yes'
    if ($firewall -ne 'On' -or $inboundState -in 'Allow', 'Conflict') { $verdict = 'No' }
    elseif ($inboundState -eq 'Not configured' -or $reach -eq 'Limited') { $verdict = 'Check' }

    [pscustomobject]@{
        Profile  = (Get-Culture).TextInfo.ToTitleCase($ProfileName)
        Firewall = $firewall
        Inbound  = $inboundState
        Reach    = $reach
        Verdict  = $verdict
        Policies = $setting
    }
}

function Get-CeFirewallSettingState {
    <#
    .SYNOPSIS
    Describes the values that assigned policies give one firewall setting.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [object[]] $Value,
        [string] $Expected,
        [string] $Met,
        [string] $NotMet
    )

    $distinct = @($Value | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    if ($distinct.Count -eq 0) { return 'Not configured' }
    if ($distinct.Count -gt 1) { return 'Conflict' }
    if ($distinct[0] -eq $Expected) { return $Met }
    return $NotMet
}
