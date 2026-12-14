function Test-CeInactiveMemberAccount {
    <#
    .SYNOPSIS
    Checks that no enabled member account has gone without a successful sign-in for 90 days.

    .DESCRIPTION
    Reads every enabled member user with signInActivity (Entra ID P1 and AuditLog.Read.All) and fails when
    one has no successful sign-in within MaximumInactiveDays.

    The check reads lastSuccessfulSignInDateTime, the last successful interactive or non-interactive
    sign-in. lastSignInDateTime also records failed attempts, so a password spray against a dormant account
    would make it look used; Microsoft recommends lastSuccessfulSignInDateTime for inactive-user reports.
    It has been recorded since 1 December 2023 and is not backfilled, so an account with no value has not
    signed in successfully since then.

    Accounts created within the window are not yet counted as inactive. Emergency-access accounts from the
    EmergencyAccessAccounts setting are left out, users by Id or UserPrincipalName and groups by their
    members. Because Cyber Essentials has no fixed inactivity threshold, inactive accounts are reported as
    Investigate for review rather than Failed.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.3001',
        Title              = 'No enabled member account has gone 90 days without a successful sign-in',
        Product            = 'entra',
        Feature            = 'identity-governance',
        Area               = 'identity-lifecycle',
        ResourceType       = 'User',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = 'T1078.004',
        Control            = 'ncsc-cyber-essentials:A5.2',
        Service            = 'Graph',
        License            = 'AAD_PREMIUM',
        Permission         = ('Graph:Scope:AuditLog.Read.All', 'Graph:Scope:Directory.Read.All'),
        Tag                = 'CE'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days without a successful sign-in after which an enabled account counts as unused.
        [ValidateRange(1, 365)]
        [int] $MaximumInactiveDays = 90,

        # The most accounts to list in the result.
        [ValidateRange(1, 500)]
        [int] $MaximumUsersShown = 50,

        # Emergency-access (break-glass) accounts and groups, from the EmergencyAccessAccounts setting.
        [MaesterParameter(Setting = 'EmergencyAccessAccounts')]
        [object[]] $EmergencyAccessAccounts = @()
    )

    try {
        $users = @(Invoke-MtGraphRequest -RelativeUri 'users' -Filter "accountEnabled eq true and userType eq 'Member'" `
                -Select id, userPrincipalName, accountEnabled, userType, createdDateTime, signInActivity -ErrorAction Stop)
    } catch {
        if (Test-CeGraphAccessDenied -ErrorRecord $_) {
            Add-MtTestResultDetail -SkippedBecause NotAuthorized
            return
        }
        throw
    }

    $users = @($users | Where-Object { $_.id -and $_.accountEnabled -eq $true })
    if ($users.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned no enabled member accounts, so account activity cannot be read. Check that the connection reads users with Directory.Read.All.'
        return
    }
    if (@($users | Where-Object { $_.signInActivity }).Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned no sign-in activity for any account. Sign-in activity needs Microsoft Entra ID P1 and AuditLog.Read.All.'
        return
    }

    $excluded = Get-CeEmergencyAccessIdentifier -Account $EmergencyAccessAccounts
    $cutoff = [datetime]::UtcNow.AddDays(-$MaximumInactiveDays)
    $checked = 0
    $inactive = foreach ($user in $users) {
        if ($excluded.Contains([string] $user.id) -or $excluded.Contains([string] $user.userPrincipalName)) { continue }
        $checked++
        $created = if ($user.createdDateTime) { ([datetime] $user.createdDateTime).ToUniversalTime() }
        if ($created -and $created -ge $cutoff) { continue }
        $lastSuccess = $user.signInActivity.lastSuccessfulSignInDateTime
        $lastSuccess = if ($lastSuccess) { ([datetime] $lastSuccess).ToUniversalTime() }
        if ($lastSuccess -and $lastSuccess -ge $cutoff) { continue }
        [pscustomobject]@{
            UserPrincipalName = [string] $user.userPrincipalName
            Created           = if ($created) { $created.ToString('yyyy-MM-dd') } else { 'Unknown' }
            LastSuccess       = if ($lastSuccess) { $lastSuccess.ToString('yyyy-MM-dd') } else { 'None recorded' }
        }
    }
    $inactive = @($inactive)
    $excludedCount = $users.Count - $checked
    $exclusionNote = if ($excludedCount -gt 0) { " $excludedCount emergency-access account(s) were left out." } else { '' }
    if ($checked -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Every enabled member account is an emergency-access account, so no account was left to check.$exclusionNote"
        return
    }

    if ($inactive.Count -eq 0) {
        Add-MtTestResultDetail -Result "Well done. All $checked enabled member accounts signed in successfully within the last $MaximumInactiveDays days, or were created within them.$exclusionNote"
        return $true
    }

    $shown = @($inactive | Sort-Object LastSuccess, UserPrincipalName | Select-Object -First $MaximumUsersShown)
    $rows = foreach ($entry in $shown) {
        "| $(Get-MtSafeMarkdown -Text $entry.UserPrincipalName) | $($entry.Created) | $($entry.LastSuccess) |"
    }
    $more = if ($inactive.Count -gt $shown.Count) { "`n`nShowing $($shown.Count) of $($inactive.Count) accounts." } else { '' }
    $result = "$($inactive.Count) of $checked enabled member accounts have not signed in successfully for $MaximumInactiveDays days or more.$exclusionNote Cyber Essentials has no fixed inactivity window, so review whether each account is still needed.`n`n" +
        "| User | Created | Last successful sign-in |`n| --- | --- | --- |`n" + ($rows -join "`n") + $more
    Add-MtTestResultDetail -Investigate -Result $result
    return $false
}
