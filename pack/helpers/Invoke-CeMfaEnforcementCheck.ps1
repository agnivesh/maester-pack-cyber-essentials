function Invoke-CeMfaEnforcementCheck {
    <#
    .SYNOPSIS
    Checks that an MFA protection is enforced through Security Defaults or, in a tenant with Entra ID P1,
    Conditional Access.

    .DESCRIPTION
    Cyber Essentials accepts any mechanism that applies MFA. A tenant without Entra ID P1 enforces it with
    Security Defaults; a tenant with P1 does so with Conditional Access, or may still use Security Defaults.
    Security Defaults require MFA for every user, guest and administrator, and block legacy authentication.
    The helper reads the same facts as Maester's Security Defaults test (MT.1021), without depending on how
    that test reports a skip:

    - Security Defaults are on: passes.
    - Security Defaults are off and the tenant has no Entra ID P1: per-user MFA may still cover every
      account, which this check cannot confirm, so the result is Investigate.
    - Security Defaults are off and the tenant has Entra ID P1 or better: Conditional Access decides
      (Invoke-CeConditionalAccessMfaCheck for the MFA protections; CIS.M365.5.2.2.3 directly for legacy
      authentication).

    Throws when Security Defaults or the licences cannot be read, including a response without a
    true/false isEnabled value or an empty licence answer: unreadable is never treated as off or on.

    .PARAMETER ConditionalAccessTestId
    The built-in test that checks a Conditional Access policy applies the protection in question.

    .PARAMETER EmergencyAccessAccounts
    The entries of the EmergencyAccessAccounts setting: exclusions of these accounts are expected.

    .EXAMPLE
    return Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2'
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('CIS.M365.5.2.2.1', 'CIS.M365.5.2.2.2', 'CIS.M365.5.2.2.3', 'MT.1016')]
        [string] $ConditionalAccessTestId,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $EmergencyAccessAccounts = @()
    )

    $protection = Get-CeMfaProtection -ConditionalAccessTestId $ConditionalAccessTestId

    if (Test-CeSecurityDefaultsEnabled) {
        Add-MtTestResultDetail -Result "Well done. Security Defaults are on, so $($protection.Enforced)."
        return $true
    }

    $license = Get-MtLicenseInformation -Product EntraID -ErrorAction Stop
    if (-not $license) {
        throw 'The Entra ID licence of the tenant could not be read: Get-MtLicenseInformation returned nothing. Check the connection to Microsoft Graph and the Directory.Read.All permission, then run the check again.'
    }
    if ($license -eq 'Free') {
        $result = 'The tenant has no Microsoft Entra ID P1 licence for Conditional Access, and Security Defaults are off. ' +
            "$($protection.Gap) Turn on Security Defaults, or record how the gap is closed."
        Add-MtTestResultDetail -Result $result -Investigate
        return $false
    }

    if ($ConditionalAccessTestId -eq 'CIS.M365.5.2.2.3') {
        return Invoke-CeBuiltInCheck -TestId $ConditionalAccessTestId
    }
    $caArgs = @{
        ConditionalAccessTestId = $ConditionalAccessTestId
        Accounts                = $protection.Accounts
        EmergencyAccessAccounts = $EmergencyAccessAccounts
    }
    return Invoke-CeConditionalAccessMfaCheck @caArgs
}

function Get-CeMfaProtection {
    <#
    .SYNOPSIS
    Returns the wording for one MFA protection: what Security Defaults enforce, the gap without them, and
    the accounts it covers.

    .PARAMETER ConditionalAccessTestId
    The built-in test that checks the protection.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [string] $ConditionalAccessTestId
    )

    return @{
        'CIS.M365.5.2.2.1' = @{
            Enforced = 'every administrator must register for MFA and use it at each sign-in to an administrator role that Security Defaults protect, and when Microsoft judges it necessary otherwise'
            Gap      = 'Unless per-user MFA is enforced for every administrator, MFA is not applied to all administrators.'
            Accounts = 'every administrator'
        }
        'CIS.M365.5.2.2.2' = @{
            Enforced = 'every user must register for MFA and is asked for it when Microsoft judges it necessary'
            Gap      = 'Unless per-user MFA is enforced for every user, MFA is not applied to all users.'
            Accounts = 'every user'
        }
        'CIS.M365.5.2.2.3' = @{
            Enforced = 'legacy authentication protocols, which cannot use MFA, are blocked'
            Gap      = 'Nothing in Microsoft Entra ID blocks legacy authentication protocols, which cannot use MFA. Confirm basic authentication is off in every service that accepts it.'
        }
        'MT.1016'          = @{
            Enforced = 'guests must register for MFA and use it like members of the organisation'
            Gap      = 'Unless per-user MFA is enforced for every guest, MFA is not applied to guests.'
            Accounts = 'every guest'
        }
    }[$ConditionalAccessTestId]
}

function Test-CeSecurityDefaultsEnabled {
    <#
    .SYNOPSIS
    Returns whether Security Defaults are on. Throws when the setting cannot be read as true or false.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $policy = Invoke-MtGraphRequest -RelativeUri 'policies/identitySecurityDefaultsEnforcementPolicy' -ApiVersion beta -ErrorAction Stop
    if ($null -eq $policy -or $policy.isEnabled -isnot [bool]) {
        throw 'The Security Defaults setting could not be read: policies/identitySecurityDefaultsEnforcementPolicy returned no true or false isEnabled value. Check the Policy.Read.All permission, then run the check again.'
    }
    return $policy.isEnabled
}

function Invoke-CeConditionalAccessMfaCheck {
    <#
    .SYNOPSIS
    Decides an MFA protection for users, administrators or guests through Conditional Access.

    .DESCRIPTION
    A Conditional Access policy that requires MFA for all users also covers every administrator and every
    guest, but CIS.M365.5.2.2.1 only accepts a policy that names the administrator roles, and MT.1016 only
    one that names guests. So CIS.M365.5.2.2.2 runs first, for every protection:

    - It passes and Get-CeMfaPolicyExclusion finds a policy it accepts that excludes nothing beyond the
      emergency-access accounts: passes.
    - It passes but no such policy is found (every accepted policy excludes accounts, or none could be
      read back): for all users, Investigate with the exclusions. For administrators and guests the
      persona test (CIS.M365.5.2.2.1 or MT.1016) runs; if it passes the check passes (MT.1016 still gives
      Investigate, see below), otherwise Investigate with the all-users exclusions, because the excluded
      accounts may be covered by another policy.
    - It does not pass: for all users its result is reported; for administrators and guests the persona
      test decides.

    MT.1016 accepts MFA OR'd with another grant and does not read user or group exclusions, so its pass
    alone is Investigate. When a test fails, the result notes that per-user MFA is not read, so an
    organisation that enforces it for every account records that as evidence. Throws when
    CIS.M365.5.2.2.2 ends with an error or does not return one result.

    .PARAMETER ConditionalAccessTestId
    CIS.M365.5.2.2.2 (all users), CIS.M365.5.2.2.1 (administrators) or MT.1016 (guests).

    .PARAMETER Accounts
    The accounts the protection covers, in words, such as 'every user'.

    .PARAMETER EmergencyAccessAccounts
    The entries of the EmergencyAccessAccounts setting.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('CIS.M365.5.2.2.1', 'CIS.M365.5.2.2.2', 'MT.1016')]
        [string] $ConditionalAccessTestId,

        [Parameter(Mandatory)]
        [string] $Accounts,

        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $EmergencyAccessAccounts = @()
    )

    $guestCaveat = 'MT.1016 passes on a guest policy that accepts MFA or another grant control, and it does not read excluded users or groups. Confirm the guest policy requires MFA, with no other grant that can replace it, and excludes no guests.'
    $checkArgs = @{
        TestId     = $ConditionalAccessTestId
        FailedNote = "Per-user MFA is not read by this check. If it is enforced for $Accounts, record that as evidence for the assessor, such as an export of the per-user MFA state of each account."
    }

    $allUsers = Get-CeAllUsersMfaRow
    if ($allUsers.Result -ne 'Passed') {
        if ($ConditionalAccessTestId -eq 'CIS.M365.5.2.2.2') { $checkArgs.Row = $allUsers }
        if ($ConditionalAccessTestId -eq 'MT.1016') {
            $checkArgs.PassedMeansInvestigate = "The test for an all-users MFA policy (CIS.M365.5.2.2.2) did not pass. $guestCaveat"
        }
        return Invoke-CeBuiltInCheck @checkArgs
    }

    $policies = @(Get-CeMfaPolicyExclusion -EmergencyAccessAccounts $EmergencyAccessAccounts)
    if (@($policies | Where-Object { $_.Exclusions.Count -eq 0 }).Count -gt 0) {
        return Write-CeAllUsersMfaPass -Row $allUsers -Accounts $Accounts
    }

    $gap = Get-CeAllUsersMfaGap -Row $allUsers -Policies $policies -Accounts $Accounts
    if ($ConditionalAccessTestId -eq 'CIS.M365.5.2.2.2') {
        Add-MtTestResultDetail -Result $gap -Investigate
        return $false
    }
    $checkArgs.NotPassedMeansInvestigate = "$gap`n`nThe test for a policy aimed at $Accounts ($ConditionalAccessTestId) did not pass either; its result follows."
    if ($ConditionalAccessTestId -eq 'MT.1016') {
        $checkArgs.PassedMeansInvestigate = "$guestCaveat`n`n$gap"
    }
    return Invoke-CeBuiltInCheck @checkArgs
}

function Get-CeAllUsersMfaRow {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.2 and returns its one result row. Throws when it ends with an error or does not
    return one row.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param()

    $rows = @(Invoke-MtTest -Id 'CIS.M365.5.2.2.2' -ErrorAction Stop)
    if ($rows.Count -ne 1) {
        throw "The built-in test CIS.M365.5.2.2.2 returned $($rows.Count) results; a Cyber Essentials check expects one. Check the test ID with Get-MtTest -Id CIS.M365.5.2.2.2."
    }
    if ($rows[0].Result -eq 'Error') {
        throw "The built-in test CIS.M365.5.2.2.2 ended with an error ($($rows[0].ReasonCode)): $($rows[0].ReasonDetail)"
    }
    return $rows[0]
}

function Write-CeAllUsersMfaPass {
    <#
    .SYNOPSIS
    Reports that an all-users MFA policy excludes no one beyond the emergency-access accounts, and passes.

    .PARAMETER Row
    The Passed result row of CIS.M365.5.2.2.2.

    .PARAMETER Accounts
    The accounts the protection covers, in words, such as 'every user'.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Row,

        [Parameter(Mandatory)]
        [string] $Accounts
    )

    $link = if ($Row.HelpUrl) { "[CIS.M365.5.2.2.2]($($Row.HelpUrl))" } else { 'CIS.M365.5.2.2.2' }
    $result = "Well done. A Conditional Access policy requires MFA for all users and excludes no one beyond the emergency-access accounts, so it covers $Accounts. " +
        "This check runs Maester's built-in test $link and reads the policy's exclusions.`n`n$([string] $Row.ResultDetail.TestResult)"
    Add-MtTestResultDetail -Result $result
    return $true
}

function Get-CeAllUsersMfaGap {
    <#
    .SYNOPSIS
    Explains why a passed CIS.M365.5.2.2.2 does not show that MFA covers the accounts: every accepted
    policy excludes accounts (listed in a table), or no accepted policy could be read back.

    .PARAMETER Row
    The Passed result row of CIS.M365.5.2.2.2.

    .PARAMETER Policies
    The policies from Get-CeMfaPolicyExclusion, each with exclusions; may be empty.

    .PARAMETER Accounts
    The accounts the protection covers, in words, such as 'every user'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [object] $Row,

        [AllowEmptyCollection()]
        [object[]] $Policies = @(),

        [Parameter(Mandatory)]
        [string] $Accounts
    )

    $link = if ($Row.HelpUrl) { "[CIS.M365.5.2.2.2]($($Row.HelpUrl))" } else { 'CIS.M365.5.2.2.2' }
    $builtIn = [string] $Row.ResultDetail.TestResult
    if ($Policies.Count -eq 0) {
        return "Maester's built-in test $link passed, but this check could not confirm a qualifying policy: no enabled Conditional Access policy it read back requires MFA for all users and all cloud apps without narrowing conditions, so the policy's excluded users, groups and guests could not be read. MFA may not be applied to $Accounts. " +
            "Confirm the policy the test accepted requires MFA for every account and excludes no one beyond the emergency-access accounts.`n`n$builtIn"
    }

    $rows = foreach ($policy in $Policies) {
        "| $(Get-MtSafeMarkdown -Text $policy.Name) | $(($policy.Exclusions | ForEach-Object { Get-MtSafeMarkdown -Text $_ }) -join '<br>') |"
    }
    return "Every Conditional Access policy that requires MFA for all users excludes users, groups or guests beyond the emergency-access accounts, so MFA may not be applied to $Accounts. " +
        "Confirm another policy requires MFA for each excluded account, or remove the exclusion. Add emergency-access accounts to the EmergencyAccessAccounts setting. This check runs Maester's built-in test $link, which does not read these exclusions.`n`n" +
        "| Policy | Excluded beyond emergency access |`n| --- | --- |`n" + ($rows -join "`n") + "`n`n$builtIn"
}
