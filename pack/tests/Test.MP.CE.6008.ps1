function Test-CeSafeLinksPolicy {
    <#
    .SYNOPSIS
    Checks that every Safe Links policy in force turns on Safe Links for email, Teams and Office apps, and
    that Built-in protection covers everyone else.

    .DESCRIPTION
    Reads the Safe Links policies and rules with Get-MtExo. Microsoft applies, in this order, the Strict
    preset, the Standard preset, custom Safe Links policies by priority, and last the Built-in protection
    preset, which covers every recipient the others do not and is on by default in tenants with Defender
    for Office 365. Every enabled layer must turn on EnableSafeLinksForEmail, EnableSafeLinksForTeams and
    EnableSafeLinksForOffice, or its recipients are not protected:

    - any enabled layer without all three, fails;
    - all layers meet it and the Built-in protection rule is enabled with no exceptions, passes;
    - all layers meet it but Built-in protection has exceptions, is off, or was not returned, or an enabled
      rule's policy was not returned, is Investigate: nothing shows that every recipient is covered;
    - Built-in protection is off and no other layer is enabled, fails;
    - nothing is returned at all, skips.

    Real-time URL scanning and click-through are shown but do not decide the result. Built-in protection
    lets users click through a warning, and Microsoft does not let that be changed.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.6008',
        Title              = 'Safe Links checks links in email, Teams and Office apps when they are clicked',
        Product            = 'defender',
        RelatedProduct     = 'exchange',
        Feature            = 'safe-links',
        Area               = 'email-protection',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1566.002', 'T1204.001'),
        Control            = 'ncsc-cyber-essentials:A8.3',
        Service            = 'ExchangeOnline',
        License            = 'ATP_ENTERPRISE',
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $policies = @(Get-MtExo -Request SafeLinksPolicy)
    $builtInRule = @(Get-MtExo -Request ATPBuiltInProtectionRule) | Select-Object -First 1
    $presetNames = 'Strict Preset Security Policy', 'Standard Preset Security Policy'
    $presetRules = @(Get-MtExo -Request ATPProtectionPolicyRule | Where-Object { $_.State -eq 'Enabled' -and $_.Identity -in $presetNames })
    $customRules = @(Get-MtExo -Request SafeLinksRule | Where-Object { $_.State -eq 'Enabled' } | Sort-Object { [int]$_.Priority })

    $rows = @(
        foreach ($name in $presetNames) {
            if ($presetRules.Identity -notcontains $name) { continue }
            $type = $name.Split(' ')[0]
            ConvertTo-CeSafeLinksRow -AppliesTo "$type preset" -Policy ($policies | Where-Object RecommendedPolicyType -EQ $type | Select-Object -First 1)
        }
        foreach ($rule in $customRules) {
            $policy = $policies | Where-Object { $_.Name -eq $rule.SafeLinksPolicy } | Select-Object -First 1
            ConvertTo-CeSafeLinksRow -AppliesTo "Custom rule $($rule.Name) (priority $($rule.Priority))" -Policy $policy
        }
    )
    $builtInOn = $builtInRule -and $builtInRule.State -eq 'Enabled'
    if ($builtInOn) {
        $policy = $policies | Where-Object { $_.IsBuiltInProtection -eq $true -or ($builtInRule.SafeLinksPolicy -and $_.Name -eq $builtInRule.SafeLinksPolicy) } | Select-Object -First 1
        $rows += ConvertTo-CeSafeLinksRow -AppliesTo 'Built-in protection (everyone else)' -Policy $policy
    }

    if ($rows.Count -eq 0) {
        if (-not $builtInRule) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Exchange Online returned no Built-in protection rule and no enabled Safe Links rule, so Safe Links cannot be read. Check the tenant has Microsoft Defender for Office 365 and that Get-ATPBuiltInProtectionRule returns the ATP Built-In Protection Rule.'
            return
        }
        Add-MtTestResultDetail -Investigate -Result 'No Safe Links protection is on: the Built-in protection rule is not enabled and no Standard, Strict or custom Safe Links policy is enabled. Confirm that endpoint or browser web protection (such as Defender Network Protection, SmartScreen, or a third-party gateway) blocks malicious websites instead.'
        return $false
    }

    $table = "| Applies to | Policy | Email | Teams | Office apps | Real-time URL scanning | Click-through allowed | Meets |`n| --- | --- | --- | --- | --- | --- | --- | --- |`n" +
        (($rows | ForEach-Object {
                "| $(Get-MtSafeMarkdown -Text $_.AppliesTo) | $(Get-MtSafeMarkdown -Text $_.Policy) | $($_.Email) | $($_.Teams) | $($_.Office) | $($_.ScanUrls) | $($_.ClickThrough) | $($_.Meets) |"
            }) -join "`n")

    if (@($rows | Where-Object Meets -EQ 'No').Count -gt 0) {
        Add-MtTestResultDetail -Investigate -Result "An enabled Safe Links policy does not turn on Safe Links for email, Teams and Office apps. Confirm that endpoint or browser web protection (such as Defender Network Protection, SmartScreen, or a third-party gateway) blocks malicious websites for those recipients.`n`n$table"
        return $false
    }
    if (@($rows | Where-Object Meets -EQ 'Not found').Count -gt 0) {
        Add-MtTestResultDetail -Investigate -Result "An enabled Safe Links rule names a policy that Exchange Online did not return. Check its settings in the Defender portal.`n`n$table"
        return $false
    }
    if (-not $builtInOn) {
        Add-MtTestResultDetail -Investigate -Result "The enabled Safe Links policies turn on Safe Links for email, Teams and Office apps, but Built-in protection is not on for everyone else. Confirm these policies cover every recipient.`n`n$table"
        return $false
    }
    $exceptions = @($builtInRule.ExceptIfSentTo) + @($builtInRule.ExceptIfSentToMemberOf) + @($builtInRule.ExceptIfRecipientDomainIs) |
        Where-Object { $_ } | ForEach-Object { Get-MtSafeMarkdown -Text ([string]$_) }
    if (@($exceptions).Count -gt 0) {
        Add-MtTestResultDetail -Investigate -Result "Safe Links is on for email, Teams and Office apps, but Built-in protection excludes $($exceptions -join ', '). Confirm another Safe Links policy covers them.`n`n$table"
        return $false
    }

    Add-MtTestResultDetail -Result "Well done. Every Safe Links policy in force turns on Safe Links for email, Teams and Office apps, and Built-in protection covers every other recipient.`n`n$table"
    return $true
}

function ConvertTo-CeSafeLinksRow {
    <#
    .SYNOPSIS
    Describes one Safe Links policy in force and whether it turns on Safe Links for email, Teams and Office
    apps.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $AppliesTo,
        [object] $Policy
    )

    if (-not $Policy) {
        return [pscustomobject]@{ AppliesTo = $AppliesTo; Policy = 'Not returned'; Email = ''; Teams = ''; Office = ''; ScanUrls = ''; ClickThrough = ''; Meets = 'Not found' }
    }
    $meets = $Policy.EnableSafeLinksForEmail -eq $true -and $Policy.EnableSafeLinksForTeams -eq $true -and $Policy.EnableSafeLinksForOffice -eq $true
    [pscustomobject]@{
        AppliesTo    = $AppliesTo
        Policy       = [string]$Policy.Name
        Email        = $Policy.EnableSafeLinksForEmail
        Teams        = $Policy.EnableSafeLinksForTeams
        Office       = $Policy.EnableSafeLinksForOffice
        ScanUrls     = $Policy.ScanUrls
        ClickThrough = $Policy.AllowClickThrough
        Meets        = if ($meets) { 'Yes' } else { 'No' }
    }
}
