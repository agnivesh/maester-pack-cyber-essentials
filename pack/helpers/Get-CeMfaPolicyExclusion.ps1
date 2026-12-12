function Get-CeMfaPolicyExclusion {
    <#
    .SYNOPSIS
    Lists the Conditional Access policies that Maester's CIS.M365.5.2.2.2 accepts as MFA for all users,
    and what each excludes beyond the emergency-access accounts.

    .DESCRIPTION
    Maester's CIS test for an all-users MFA policy (CIS.M365.5.2.2.2) checks excluded roles, apps,
    platforms and locations, but not excluded users, groups or guests. A policy that excludes a department
    would pass it, although MFA is then not applied to every user. This helper selects the policies that
    test accepts, with the same rules (Test-CeAllUsersMfaPolicy), and reports for each one:

    - Exclusions: the excluded users and groups that are not emergency-access accounts, and the excluded
      guest or external user types or tenants. Excluded users and groups are object IDs, matched against
      the IDs and user principal names from Get-CeEmergencyAccessIdentifier, which include the object IDs
      of emergency-access users, of emergency-access groups and of their members.

    Policies that the CIS test does not accept are not returned, so a looser policy that excludes no one
    can never stand in for the policy the CIS test passed on. Returns one object per qualifying policy with
    Name, Id and Exclusions. Excluded users and groups are named with Get-CeDirectoryObjectName, their IDs
    kept in the label. Throws when a read fails, except a refused name read, which leaves the IDs.

    .PARAMETER EmergencyAccessAccounts
    The entries of the EmergencyAccessAccounts setting.

    .EXAMPLE
    $policies = Get-CeMfaPolicyExclusion -EmergencyAccessAccounts $EmergencyAccessAccounts
    $policies | Where-Object { $_.Exclusions.Count -eq 0 }
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $EmergencyAccessAccounts = @()
    )

    $allowed = Get-CeEmergencyAccessIdentifier -Account $EmergencyAccessAccounts
    $policies = @(Get-MtConditionalAccessPolicy -ErrorAction Stop | Where-Object { Test-CeAllUsersMfaPolicy -Policy $_ })

    $userIds = @($policies.conditions.users.excludeUsers | Where-Object { $_ -and -not $allowed.Contains([string] $_) } | Sort-Object -Unique)
    $groupIds = @($policies.conditions.users.excludeGroups | Where-Object { $_ -and -not $allowed.Contains([string] $_) } | Sort-Object -Unique)
    $userNames = Get-CeDirectoryObjectName -Id $userIds -Collection users
    $groupNames = Get-CeDirectoryObjectName -Id $groupIds -Collection groups

    foreach ($policy in $policies) {
        $users = $policy.conditions.users
        $exclusions = [System.Collections.Generic.List[string]]::new()
        foreach ($id in @($users.excludeUsers | Where-Object { $_ -and -not $allowed.Contains([string] $_) })) {
            $exclusions.Add((Format-CeExcludedObject -Kind user -Id $id -Name $userNames[[string] $id]))
        }
        foreach ($id in @($users.excludeGroups | Where-Object { $_ -and -not $allowed.Contains([string] $_) })) {
            $exclusions.Add((Format-CeExcludedObject -Kind group -Id $id -Name $groupNames[[string] $id]))
        }
        $guests = Get-CeGuestExclusion -Exclusion $users.excludeGuestsOrExternalUsers
        if ($guests) { $exclusions.Add($guests) }
        [pscustomobject]@{
            Name       = [string] $policy.displayName
            Id         = [string] $policy.id
            Exclusions = @($exclusions)
        }
    }
}

function Format-CeExcludedObject {
    <#
    .SYNOPSIS
    Labels an excluded user or group with its name and object ID, such as "user Ann (ann@contoso.com) [id]",
    or "user <id>" when it has no name.

    .PARAMETER Kind
    user or group.

    .PARAMETER Id
    The object ID.

    .PARAMETER Name
    The name from Get-CeDirectoryObjectName, which is the ID itself when the object could not be named.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('user', 'group')]
        [string] $Kind,

        [Parameter(Mandatory)]
        [string] $Id,

        [AllowEmptyString()]
        [AllowNull()]
        [string] $Name
    )

    if (-not $Name -or $Name -eq $Id) { return "$Kind $Id" }
    "$Kind $Name [$Id]"
}

function Get-CeGuestExclusion {
    <#
    .SYNOPSIS
    Describes a policy's excludeGuestsOrExternalUsers condition, or returns nothing when it excludes no one.

    .DESCRIPTION
    The condition excludes someone when guestOrExternalUserTypes names a type other than 'none', or when
    externalTenants lists tenants.

    .PARAMETER Exclusion
    The excludeGuestsOrExternalUsers object of a Conditional Access policy.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Exclusion
    )

    if (-not $Exclusion) { return }
    $types = @(([string] $Exclusion.guestOrExternalUserTypes) -split ',' | ForEach-Object { $_.Trim() } |
            Where-Object { $_ -and $_ -ne 'none' })
    $tenants = @($Exclusion.externalTenants.members | Where-Object { $_ })
    if ($types.Count -eq 0 -and $tenants.Count -eq 0) { return }

    $text = "guest or external user types: $(if ($types.Count -gt 0) { $types -join ', ' } else { 'none' })"
    if ($tenants.Count -gt 0) { $text += "; tenants: $($tenants -join ', ')" }
    return $text
}

function Test-CeAllUsersMfaPolicy {
    <#
    .SYNOPSIS
    Returns $true when a Conditional Access policy meets every rule of Maester's CIS.M365.5.2.2.2 for MFA
    for all users in all cloud apps.

    .DESCRIPTION
    Mirrors the rules CIS.M365.5.2.2.2 applies through Maester's private scope and grant helpers (called
    with Users AllUsers): enabled; all users and all cloud apps included; no excluded roles but the two
    directory synchronisation roles; no excluded apps but Microsoft Rights Management Services; MFA or an
    authentication strength required, combined correctly with other grants; and no condition that narrows
    it (platforms, locations, device filter, client app types, risk levels, authentication flows).
    Excluded users, groups and guests are not judged here.

    .PARAMETER Policy
    A Conditional Access policy as returned by Get-MtConditionalAccessPolicy.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Policy
    )

    return $Policy.state -eq 'enabled' -and
        (Test-CeAllUsersMfaScope -Policy $Policy) -and
        (Test-CeMfaGrant -Grant $Policy.grantControls) -and
        (Test-CeLocationAndPlatformUnlimited -Conditions $Policy.conditions) -and
        (Test-CeOtherConditionUnlimited -Conditions $Policy.conditions)
}

function Test-CeAllUsersMfaScope {
    <#
    .SYNOPSIS
    Returns $true when a policy includes all users and all cloud apps, and excludes only the roles and the
    app that CIS.M365.5.2.2.2 allows.

    .PARAMETER Policy
    A Conditional Access policy as returned by Get-MtConditionalAccessPolicy.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [object] $Policy
    )

    # Directory Synchronization Accounts and On Premises Directory Sync Account.
    $syncRoleIds = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')
    $rightsManagementServiceId = '00000012-0000-0000-c000-000000000000'
    $users = $Policy.conditions.users
    $apps = $Policy.conditions.applications
    $otherRoles = @($users.excludeRoles | Where-Object { $_ -and $syncRoleIds -notcontains $_ })
    $otherApps = @($apps.excludeApplications | Where-Object { $_ -and $_ -ne $rightsManagementServiceId })

    return @($users.includeUsers) -contains 'All' -and
        @($apps.includeApplications) -contains 'All' -and
        $otherRoles.Count -eq 0 -and
        $otherApps.Count -eq 0
}

function Test-CeMfaGrant {
    <#
    .SYNOPSIS
    Returns $true when grant controls require MFA or an authentication strength that no other grant can
    replace, as CIS.M365.5.2.2.2 requires.

    .DESCRIPTION
    MFA comes from the 'mfa' built-in control or an authentication strength. Built-in controls, the
    authentication strength, terms of use and custom authentication factors each count as one control.
    A block may not be combined with other controls, and with more than one control the operator must be
    AND.

    .PARAMETER Grant
    The grantControls object of a Conditional Access policy.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object] $Grant
    )

    $builtIn = @($Grant.builtInControls | Where-Object { $_ })
    $strength = [bool] $Grant.authenticationStrength.id
    $others = @($Grant.termsOfUse | Where-Object { $_ }) + @($Grant.customAuthenticationFactors | Where-Object { $_ })
    $controlCount = $builtIn.Count + [int] $strength + $others.Count

    if (-not ($builtIn -contains 'mfa' -or $strength)) { return $false }
    if ($builtIn -contains 'block' -and $controlCount -gt 1) { return $false }
    return $controlCount -eq 1 -or $Grant.operator -eq 'AND'
}

function Test-CeLocationAndPlatformUnlimited {
    <#
    .SYNOPSIS
    Returns $true when a policy is not limited to some platforms or locations.

    .PARAMETER Conditions
    The conditions object of a Conditional Access policy.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object] $Conditions
    )

    $includedPlatforms = @($Conditions.platforms.includePlatforms | Where-Object { $_ })
    $excludedPlatforms = @($Conditions.platforms.excludePlatforms | Where-Object { $_ })
    $includedLocations = @($Conditions.locations.includeLocations | Where-Object { $_ })
    $excludedLocations = @($Conditions.locations.excludeLocations | Where-Object { $_ })

    $platformsLimited = ($includedPlatforms.Count -gt 0 -and $includedPlatforms -notcontains 'all') -or $excludedPlatforms.Count -gt 0
    $locationsLimited = ($includedLocations.Count -gt 0 -and $includedLocations -notcontains 'All') -or $excludedLocations.Count -gt 0
    return -not ($platformsLimited -or $locationsLimited)
}

function Test-CeOtherConditionUnlimited {
    <#
    .SYNOPSIS
    Returns $true when no device filter, client app type, risk level or authentication flow narrows a
    policy.

    .PARAMETER Conditions
    The conditions object of a Conditional Access policy.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object] $Conditions
    )

    $clientAppTypes = @($Conditions.clientAppTypes | Where-Object { $_ })
    $narrowing = @(
        @($Conditions.userRiskLevels | Where-Object { $_ })
        @($Conditions.signInRiskLevels | Where-Object { $_ })
        @($Conditions.insiderRiskLevels | Where-Object { $_ })
        @($Conditions.authenticationFlows.transferMethods | Where-Object { $_ })
    )

    return -not $Conditions.devices.deviceFilter.rule -and
        ($clientAppTypes.Count -eq 0 -or $clientAppTypes -contains 'all') -and
        $narrowing.Count -eq 0
}
