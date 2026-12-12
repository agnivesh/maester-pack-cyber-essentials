function Test-CeSingleFactorSignIn {
    <#
    .SYNOPSIS
    Checks that no user signed in successfully with only one factor in the last 30 days.

    .DESCRIPTION
    Reads the interactive sign-in log (Microsoft Graph beta auditLogs/signIns) for successful sign-ins whose
    authenticationRequirement is singleFactorAuthentication: no policy required MFA for them. Emergency-access
    accounts from the EmergencyAccessAccounts setting are left out. When no sign-in qualifies, the check
    passes only if the log holds at least one successful sign-in in the window; an empty log is Investigate,
    never a pass. When Security Defaults are on, which ask for MFA only when Microsoft judges it necessary,
    single-factor sign-ins are Investigate rather than a failure.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5006',
        Title              = 'No user signed in successfully with only one factor in the last 30 days',
        Product            = 'entra',
        Feature            = 'monitoring',
        Area               = 'authentication',
        ResourceType       = 'User',
        Severity           = 'Critical',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1110'),
        Control            = ('ncsc-cyber-essentials:A7.17', 'ncsc-cyber-essentials:A7.16'),
        Service            = 'Graph',
        License            = 'AAD_PREMIUM',
        Permission         = ('Graph:Scope:AuditLog.Read.All', 'Graph:Scope:Policy.Read.All', 'Graph:Scope:Directory.Read.All'),
        Tag                = ('CE', 'CE+', 'AutoFail')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days of sign-in log to read. Entra ID P1 keeps 30 days.
        [ValidateRange(1, 30)]
        [int] $Days = 30,

        # Whether guests' sign-ins count. Cyber Essentials covers every account that reaches your data.
        [bool] $IncludeGuests = $true,

        # The most users to list in the result.
        [ValidateRange(1, 500)]
        [int] $MaximumUsersShown = 50,

        # Emergency access (break glass) accounts and groups, from the EmergencyAccessAccounts setting.
        [MaesterParameter(Setting = 'EmergencyAccessAccounts')]
        [object[]] $EmergencyAccessAccounts = @()
    )

    $now = [datetime]::UtcNow
    $since = Format-CeGraphDate -Date $now.AddDays(-$Days)
    $signIns = @(Get-CeSingleFactorSignIn -From $now.AddDays(-$Days) -To $now)

    $excluded = Get-CeEmergencyAccessIdentifier -Account $EmergencyAccessAccounts
    $counted = @($signIns | Where-Object {
            -not ($excluded.Contains([string]$_.userId) -or $excluded.Contains([string]$_.userPrincipalName)) -and
            ($IncludeGuests -or $_.userType -ne 'guest')
        })

    if ($counted.Count -eq 0) {
        $anySignIn = @(Invoke-MtGraphRequest -RelativeUri 'auditLogs/signIns' -ApiVersion beta -Filter "createdDateTime ge $since and status/errorCode eq 0" -QueryParameters @{ '$top' = 1 } -DisablePaging)
        if ($anySignIn.Count -eq 0) {
            Add-MtTestResultDetail -Investigate -Result "The sign-in log holds no successful interactive sign-in in the last $Days days, so it gives no evidence that MFA is applied. Check that sign-in logs are recorded, or run the check again after users have signed in."
            return $false
        }
        Add-MtTestResultDetail -Result "Well done. No successful interactive sign-in in the last $Days days needed only one factor."
        return $true
    }

    $users = @($counted | Group-Object -Property { if ($_.userId) { $_.userId } else { $_.userPrincipalName } } | ForEach-Object {
            $first = $_.Group[0]
            [pscustomobject]@{
                User     = if ($first.userPrincipalName) { $first.userPrincipalName } else { $first.userDisplayName }
                Type     = $first.userType
                SignIns  = $_.Count
                Apps     = @($_.Group.appDisplayName | Where-Object { $_ } | Sort-Object -Unique)
                LastSeen = ($_.Group | ForEach-Object { ([datetime]$_.createdDateTime).ToUniversalTime() } | Measure-Object -Maximum).Maximum
            }
        } | Sort-Object -Property @{ Expression = 'SignIns'; Descending = $true }, User)

    $rows = foreach ($user in ($users | Select-Object -First $MaximumUsersShown)) {
        $apps = Get-MtSafeMarkdown -Text ($user.Apps -join ', ')
        "| $(Get-MtSafeMarkdown -Text $user.User) | $($user.Type) | $($user.SignIns) | $apps | $($user.LastSeen.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)) |"
    }
    $more = if ($users.Count -gt $MaximumUsersShown) { "`n`nShowing $MaximumUsersShown of $($users.Count) users." } else { '' }
    $table = "| User | Type | Sign-ins | Apps | Last seen (UTC) |`n| --- | --- | --- | --- | --- |`n" + ($rows -join "`n") + $more
    $noun = if ($users.Count -eq 1) { 'user' } else { 'users' }
    $summary = "$($users.Count) $noun signed in successfully with only one factor in the last $Days days, in $($counted.Count) sign-ins."

    $securityDefaults = Invoke-MtGraphRequest -RelativeUri 'policies/identitySecurityDefaultsEnforcementPolicy' -ApiVersion beta
    if ($securityDefaults.isEnabled -eq $true) {
        $note = ' Security Defaults are on: they ask for MFA only when Microsoft judges it necessary, so these sign-ins may be accepted. Record why, or require MFA at every sign-in with Conditional Access.'
        Add-MtTestResultDetail -Investigate -Result "$summary$note`n`n$table"
        return $false
    }
    Add-MtTestResultDetail -Result "$summary`n`n$table"
    return $false
}

function Get-CeSingleFactorSignIn {
    <#
    .SYNOPSIS
    Reads the successful single-factor sign-ins between two times, one day per request.

    .DESCRIPTION
    The sign-in log filters on authenticationRequirement slowly. Over 30 days of a busy tenant one request
    can run past Microsoft Graph's 300-second limit, so the window is read one day at a time, with the same
    filter on each day and full pages of 1000 sign-ins. Each day can take several seconds, so the progress
    is reported with Write-MtTestProgress (a line every few seconds in Stream output, a bar in the
    dashboard). Throws when a request fails, so a failed day is never read as a day without single-factor
    sign-ins.

    .PARAMETER From
    The start of the window, in UTC.

    .PARAMETER To
    The end of the window, in UTC.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [datetime] $From,

        [Parameter(Mandatory)]
        [datetime] $To
    )

    $total = [int][Math]::Ceiling(($To - $From).TotalDays)
    $done = 0
    Write-MtTestOutput -Title 'Reading the sign-in log one day at a time'
    $start = $From
    while ($start -lt $To) {
        Write-MtTestProgress -Stage 'Reading the sign-in log' -Completed $done -Total $total -Current $start.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
        $end = if ($start.AddDays(1) -lt $To) { $start.AddDays(1) } else { $To }
        $filter = "createdDateTime ge $(Format-CeGraphDate -Date $start) and createdDateTime lt $(Format-CeGraphDate -Date $end) and " +
            "authenticationRequirement eq 'singleFactorAuthentication' and status/errorCode eq 0"
        Invoke-MtGraphRequest -RelativeUri 'auditLogs/signIns' -ApiVersion beta -Filter $filter -QueryParameters @{ '$top' = 1000 } -ErrorAction Stop
        $start = $end
        $done++
    }
    Write-MtTestProgress -Stage 'Reading the sign-in log' -Completed $done -Total $total
}

function Format-CeGraphDate {
    <#
    .SYNOPSIS
    Formats a UTC time for a Microsoft Graph $filter, such as 2026-12-11T05:00:00Z.

    .PARAMETER Date
    The time to format, in UTC.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [datetime] $Date
    )

    $Date.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
}

