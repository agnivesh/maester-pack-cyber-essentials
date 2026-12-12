function Test-CeAttackSurfaceReductionBlock {
    <#
    .SYNOPSIS
    Checks that assigned Intune policies set the attack surface reduction rules against malware delivered by
    email and the web to Block.

    .DESCRIPTION
    Reads the attack surface reduction rules from every assigned Intune Windows configuration policy with
    Get-CeConfigurationPolicy. A rule passes when a policy assigned to All devices or All users sets it to
    Block and no assigned policy sets it to Audit, Warn or Off. When only policies assigned to groups set
    it to Block, the result is Investigate, naming the groups. Maester's built-in MT.1178 accepts audit mode and checks rules against
    credential theft and persistence, so this check replaces it with the rules that stop a malicious
    attachment or download from running. Skips when the tenant has no Intune-managed Windows devices.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6006',
        Title              = 'Attack surface reduction rules block malware delivered by email and the web on Windows devices',
        Product            = 'intune',
        RelatedProduct     = 'defender',
        Feature            = 'endpoint-security',
        Area               = 'devices',
        ResourceType       = 'Policy',
        Severity           = 'Medium',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1566.001', 'T1204.002', 'T1059.005'),
        Control            = 'ncsc-cyber-essentials:A8.2',
        Service            = 'Graph',
        License            = 'INTUNE_A',
        Permission         = ('Graph:Scope:DeviceManagementConfiguration.Read.All', 'Graph:Scope:DeviceManagementManagedDevices.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Rules that must be in Block mode, named by their Intune setting ID suffix.
        [ValidateCount(1, 30)]
        [ValidatePattern('^[a-z]+$')]
        [string[]] $RequiredRule = @(
            'blockexecutablecontentfromemailclientandwebmail',
            'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent',
            'blockallofficeapplicationsfromcreatingchildprocesses',
            'blockofficeapplicationsfromcreatingexecutablecontent'
        )
    )

    $prefix = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_'
    $windowsDevices = @(Get-CeManagedDevice | Where-Object Platform -EQ 'Windows')
    if ($windowsDevices.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The tenant has no Intune-managed Windows devices, so there is no attack surface reduction policy to check. Record how malware protection is configured on your devices from the tool that manages them.'
        return
    }

    $assigned = @(Get-CeConfigurationPolicy -Platform windows10 | Where-Object { $_.Assignment.Reach -ne 'None' })
    Resolve-CeAssignmentScope -Scope $assigned.Assignment
    $results = @($RequiredRule | ForEach-Object { Get-CeAttackSurfaceRuleRow -Policy $assigned -SettingDefinitionId "$prefix$_" -Rule $_ })
    $failed = @($results | Where-Object Blocks -EQ 'No')
    $limited = @($results | Where-Object Blocks -EQ 'Groups only')

    $table = "| Rule | Mode by policy | Blocks |`n| --- | --- | --- |`n" +
        (($results | ForEach-Object { "| $($_.Rule) | $($_.Modes) | $($_.Blocks) |" }) -join "`n")
    if ($failed.Count -gt 0) {
        Add-MtTestResultDetail -Result "$($failed.Count) of $($results.Count) required attack surface reduction rules are not set to Block, or are also set to a weaker mode, by the assigned Intune Windows policies.`n`n$table"
        return $false
    }
    if ($limited.Count -gt 0) {
        Add-MtTestResultDetail -Investigate -Result "$($limited.Count) of $($results.Count) required attack surface reduction rules are set to Block only by policies assigned to groups. Confirm the groups listed below cover every Windows device.`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "Well done. All $($results.Count) required attack surface reduction rules are set to Block by Intune Windows policies assigned to all devices or users, with no conflicting mode.`n`n$table"
    return $true
}

function Get-CeAttackSurfaceRuleRow {
    <#
    .SYNOPSIS
    Evaluates one attack surface reduction rule across the assigned policies: Yes, Groups only or No.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]] $Policy,
        [Parameter(Mandatory)] [string] $SettingDefinitionId,
        [Parameter(Mandatory)] [string] $Rule
    )

    $rows = @($Policy | ForEach-Object {
            $item = $_
            $item.Settings | Where-Object SettingDefinitionId -EQ $SettingDefinitionId | ForEach-Object {
                [pscustomobject]@{ Policy = $item; Mode = (([string]$_.Value) -split '_')[-1] }
            }
        })
    $modes = @($rows | ForEach-Object { "$(Get-MtSafeMarkdown -Text $_.Policy.Name) ($($_.Policy.Assignment.Text)): $($_.Mode)" })
    $weaker = @($rows | Where-Object Mode -NE 'block')
    $reach = Get-CeWidestReach -Scope @($rows | Where-Object Mode -EQ 'block' | ForEach-Object { $_.Policy.Assignment })
    $blocks = if ($weaker.Count -gt 0 -or $reach -eq 'None') { 'No' } elseif ($reach -eq 'Limited') { 'Groups only' } else { 'Yes' }
    [pscustomobject]@{
        Rule   = $Rule
        Modes  = if ($modes.Count -gt 0) { $modes -join '; ' } else { 'Not configured' }
        Blocks = $blocks
    }
}
