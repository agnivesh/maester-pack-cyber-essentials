function Get-CeDirectoryObjectName {
    <#
    .SYNOPSIS
    Maps Entra user or group object IDs to readable names.

    .DESCRIPTION
    Reads v1.0 users or groups with $filter=id in (...), 15 IDs per request because Graph limits the in
    operator. A user is named "Display name (user principal name)", a group by its display name. An ID that
    is not a GUID is never sent and maps to itself, as does an object that is not found. A refused read (401
    or 403) leaves every ID as it is, so results still show IDs; any other failure throws.

    Names are returned as they are in the directory: escape them before putting them in Markdown.

    .PARAMETER Id
    The object IDs to name.

    .PARAMETER Collection
    users or groups.

    .EXAMPLE
    $names = Get-CeDirectoryObjectName -Id $policy.conditions.users.excludeGroups -Collection groups
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowEmptyCollection()]
        [string[]] $Id,

        [Parameter(Mandatory)]
        [ValidateSet('users', 'groups')]
        [string] $Collection
    )

    $names = @{}
    foreach ($objectId in $Id) { $names[$objectId] = $objectId }
    $guids = @($Id | Where-Object { [guid]::TryParse($_, [ref] [guid]::Empty) } | Sort-Object -Unique)
    $select = if ($Collection -eq 'users') { 'id', 'displayName', 'userPrincipalName' } else { 'id', 'displayName' }
    for ($start = 0; $start -lt $guids.Count; $start += 15) {
        $chunk = $guids[$start..([math]::Min($start + 14, $guids.Count - 1))]
        $filter = "id in ($(($chunk | ForEach-Object { "'$_'" }) -join ', '))"
        try {
            $objects = @(Invoke-MtGraphRequest -RelativeUri $Collection -Filter $filter -Select $select -ErrorAction Stop)
        } catch {
            if (Test-CeGraphAccessDenied -ErrorRecord $_) { return $names }
            throw
        }
        foreach ($object in ($objects | Where-Object { $_.id -and $_.displayName })) {
            $name = [string] $object.displayName
            if ($object.userPrincipalName) { $name += " ($($object.userPrincipalName))" }
            $names[[string] $object.id] = $name
        }
    }
    return $names
}
