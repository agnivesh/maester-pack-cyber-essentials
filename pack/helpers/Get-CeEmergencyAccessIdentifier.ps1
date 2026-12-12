function Get-CeEmergencyAccessIdentifier {
    <#
    .SYNOPSIS
    Returns the object IDs and user principal names of the emergency-access accounts and groups, groups
    expanded, for exclusion.

    .DESCRIPTION
    Reads the entries of the EmergencyAccessAccounts setting: objects with Id or UserPrincipalName, and Type
    (User, the default, or Group).

    - A user entry adds its Id and its UserPrincipalName, whichever are given. A user given only by user
      principal name is looked up, and its object ID is added too, because Conditional Access exclusions
      hold object IDs.
    - A group entry adds the group's own object ID and the ID and user principal name of each member,
      nested groups included. A group named by mail address instead of Id is looked up by mail first.
    - A user or group that cannot be found, or a group that Get-MtGroupMember returns nothing for, throws,
      so a configured exclusion is never dropped without notice.

    Returns one case-insensitive HashSet of strings, empty when no account is configured.

    .PARAMETER Account
    The entries of the EmergencyAccessAccounts setting.

    .EXAMPLE
    $excluded = Get-CeEmergencyAccessIdentifier -Account $EmergencyAccessAccounts
    $excluded.Contains($user.userPrincipalName)
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Account = @()
    )

    $keys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in @($Account | Where-Object { $_ })) {
        $values = if ([string] $entry.Type -eq 'group') {
            Get-CeEmergencyAccessGroupIdentifier -Entry $entry
        } else {
            Get-CeEmergencyAccessUserIdentifier -Entry $entry
        }
        foreach ($value in @($values | Where-Object { $_ })) {
            [void] $keys.Add([string] $value)
        }
    }
    # -NoEnumerate keeps an empty set from being unrolled to $null on output.
    Write-Output $keys -NoEnumerate
}

function Get-CeEmergencyAccessUserIdentifier {
    <#
    .SYNOPSIS
    Returns the Id and user principal name of an emergency-access user entry, looking up the Id when only
    the user principal name is given. Throws when that user is not found.

    .PARAMETER Entry
    One User entry of the EmergencyAccessAccounts setting.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry
    )

    $id = [string] $Entry.Id
    $upn = [string] $Entry.UserPrincipalName
    if (-not $id -and $upn) {
        $escaped = $upn.Replace("'", "''")
        $user = @(Invoke-MtGraphRequest -RelativeUri 'users' -Filter "userPrincipalName eq '$escaped'" -Select id -ErrorAction Stop) |
            Select-Object -First 1
        if (-not $user.id) {
            throw "The emergency-access user '$upn' was not found. Correct the EmergencyAccessAccounts setting."
        }
        $id = [string] $user.id
    }
    return @($id, $upn)
}

function Get-CeEmergencyAccessGroupIdentifier {
    <#
    .SYNOPSIS
    Returns the object ID of an emergency-access group and the IDs and user principal names of its nested
    members. Throws when the group is not found or its members cannot be read.

    .PARAMETER Entry
    One Group entry of the EmergencyAccessAccounts setting, with Id or a mail address in UserPrincipalName.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        [object] $Entry
    )

    $identifier = if ($Entry.Id) { [string] $Entry.Id } else { [string] $Entry.UserPrincipalName }
    if (-not $identifier) { return @() }
    $notFound = "The emergency-access group '$identifier' was not found. Correct the EmergencyAccessAccounts setting."
    $groupId = $identifier
    if ($identifier -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
        $escaped = $identifier.Replace("'", "''")
        $group = @(Invoke-MtGraphRequest -RelativeUri 'groups' -Filter "mail eq '$escaped'" -Select id -ErrorAction Stop) |
            Select-Object -First 1
        if (-not $group.id) { throw $notFound }
        $groupId = [string] $group.id
    }
    $members = Get-MtGroupMember -GroupId $groupId -Recursive
    if ($null -eq $members) { throw $notFound }

    $values = [System.Collections.Generic.List[string]]::new()
    $values.Add($groupId)
    foreach ($member in @($members)) {
        $values.Add([string] $member.id)
        $values.Add([string] $member.userPrincipalName)
    }
    return $values.ToArray()
}
