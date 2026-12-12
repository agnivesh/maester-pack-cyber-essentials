function Get-CeAssignmentScope {
    <#
    .SYNOPSIS
    Tells whether an Intune policy is assigned to all devices or users, only to some groups, or to nothing.

    .DESCRIPTION
    Intune returns inclusion and exclusion targets in the same assignments collection. Only the target types
    Microsoft Graph documents as inclusions count: a group, all devices, all licensed users, or a
    Configuration Manager collection. A target with no type or an unknown type cannot be shown to include
    anyone, so it does not count.

    Reach is:

    - All when an All devices or All licensed users target has no assignment filter;
    - Limited when the policy reaches only groups, collections, or an All devices or All users target
      narrowed by an assignment filter. A person must confirm these cover every in-scope device;
    - None when nothing is included.

    Exclusions do not change Reach; their group IDs are returned so a result can name them. Text is empty
    until Resolve-CeAssignmentScope fills it in.

    .PARAMETER Assignment
    The assignments of one policy, as Graph returns them with $expand=assignments.

    .EXAMPLE
    Get-CeAssignmentScope -Assignment $policy.assignments
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Assignment
    )

    $scope = [pscustomobject]@{
        Reach            = 'None'
        AllTargets       = [System.Collections.Generic.List[string]]::new()
        LimitedTargets   = [System.Collections.Generic.List[string]]::new()
        IncludedGroupIds = [System.Collections.Generic.List[string]]::new()
        ExcludedGroupIds = [System.Collections.Generic.List[string]]::new()
        Text             = ''
    }
    foreach ($target in @($Assignment | Where-Object { $null -ne $_.target } | ForEach-Object { $_.target })) {
        $entry = ConvertTo-CeAssignmentTarget -Target $target
        switch ($entry.Kind) {
            'All' { $scope.AllTargets.Add($entry.Label) }
            'Limited' { $scope.LimitedTargets.Add($entry.Label); $scope.IncludedGroupIds.AddRange([string[]] @($entry.GroupId)) }
            'Excluded' { $scope.ExcludedGroupIds.AddRange([string[]] @($entry.GroupId)) }
        }
    }
    $scope.Reach = if ($scope.AllTargets.Count -gt 0) { 'All' } elseif ($scope.LimitedTargets.Count -gt 0) { 'Limited' } else { 'None' }
    return $scope
}

function ConvertTo-CeAssignmentTarget {
    <#
    .SYNOPSIS
    Classifies one assignment target as All, Limited, Excluded or ignored, with a label for the result.

    .DESCRIPTION
    A group target is labelled group:<ID> and a tab so Resolve-CeAssignmentScope can replace the ID with the group
    name. A target narrowed by an assignment filter (include or exclude) is Limited, even when it is All
    devices or All users.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Target
    )

    $prefix = '#microsoft.graph.'
    $type = ([string] $Target.'@odata.type').Replace($prefix, '')
    $filtered = [string] $Target.deviceAndAppManagementAssignmentFilterType -in 'include', 'exclude'
    $suffix = if ($filtered) { ' (with an assignment filter)' } else { '' }
    $labels = @{
        groupAssignmentTarget                          = "group:$($Target.groupId)`t"
        configurationManagerCollectionAssignmentTarget = "Configuration Manager collection $($Target.collectionId)"
        allDevicesAssignmentTarget                     = 'All devices'
        allLicensedUsersAssignmentTarget               = 'All users'
    }

    $kind = 'Ignored'
    if ($type -eq 'exclusionGroupAssignmentTarget') { $kind = 'Excluded' }
    elseif ($type -like 'all*' -and $labels.ContainsKey($type) -and -not $filtered) { $kind = 'All' }
    elseif ($labels.ContainsKey($type)) { $kind = 'Limited' }

    [pscustomobject]@{
        Kind    = $kind
        Label   = if ($labels.ContainsKey($type)) { $labels[$type] + $suffix } else { '' }
        GroupId = @($Target.groupId | Where-Object { $_ } | ForEach-Object { [string] $_ })
    }
}

function Resolve-CeAssignmentScope {
    <#
    .SYNOPSIS
    Fills in the Text of assignment scopes, naming their groups from Microsoft Graph.

    .DESCRIPTION
    Collects the included and excluded group IDs of every scope and reads their display names with
    Get-CeDirectoryObjectName: one Graph read for up to 15 groups. When that read is refused (401 or 403), or
    a group is not found, the group ID is shown instead. Any other failure throws.

    Text reads, for example, "All devices", "Pilot, Finance" or "All users, excluding Kiosks", and
    "Not assigned" for a scope with Reach None. Names are escaped for Markdown.

    .PARAMETER Scope
    Scopes from Get-CeAssignmentScope. Their Text is set in place.

    .EXAMPLE
    Resolve-CeAssignmentScope -Scope $policies.Assignment
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Scope
    )

    $scopes = @($Scope | Where-Object { $null -ne $_ })
    $ids = @($scopes | ForEach-Object { $_.IncludedGroupIds; $_.ExcludedGroupIds } | Where-Object { $_ } | Sort-Object -Unique)
    $names = @{}
    $raw = Get-CeDirectoryObjectName -Id $ids -Collection groups
    foreach ($key in $raw.Keys) { $names[$key] = Get-MtSafeMarkdown -Text $raw[$key] }

    foreach ($item in $scopes) {
        $included = foreach ($label in @($item.AllTargets) + @($item.LimitedTargets)) {
            $match = [regex]::Match($label, '^group:([^\t]*)\t(.*)$')
            if ($match.Success) { $names[$match.Groups[1].Value] + $match.Groups[2].Value } else { $label }
        }
        $text = if (@($included).Count -gt 0) { @($included) -join ', ' } else { 'Not assigned' }
        if ($item.ExcludedGroupIds.Count -gt 0) {
            $text += ', excluding ' + (@($item.ExcludedGroupIds | ForEach-Object { $names[$_] }) -join ', ')
        }
        $item.Text = $text
    }
}

function Get-CeWidestReach {
    <#
    .SYNOPSIS
    Returns the widest Reach among assignment scopes: All, then Limited, then None.

    .DESCRIPTION
    A check passes only when a policy that meets it reaches All. When the policies that meet it reach only
    groups (Limited), the check asks a person to confirm the groups cover every in-scope device. None means
    no policy that meets it is assigned.

    .PARAMETER Scope
    Scopes from Get-CeAssignmentScope, usually those of the policies that meet a check.

    .EXAMPLE
    Get-CeWidestReach -Scope $meeting.Assignment
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]] $Scope
    )

    $reaches = @($Scope | Where-Object { $null -ne $_ } | ForEach-Object { $_.Reach })
    foreach ($reach in 'All', 'Limited') {
        if ($reaches -contains $reach) { return $reach }
    }
    return 'None'
}
