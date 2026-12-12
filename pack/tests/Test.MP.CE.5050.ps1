function Get-CePrivilegedAssignment {
    <#
    .SYNOPSIS
    Reads the active and, when the tenant has Entra ID P2, eligible assignments of privileged directory roles.

    .DESCRIPTION
    Returns an object with Roles (id to display name of every role Microsoft marks isPrivileged), Active and
    Eligible (assignments of those roles, principal expanded) and EligibleRead, which is false when eligible
    assignments could not be read because the tenant has no Entra ID P2 or Governance licence.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $roles = @{}
    foreach ($role in @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleDefinitions' -Filter 'isPrivileged eq true' -Select id, displayName)) {
        if ($role.id) { $roles[[string]$role.id] = [string]$role.displayName }
    }

    $expand = @{ expand = 'principal' }
    $active = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignments' -QueryParameters $expand)

    $eligible = @()
    $eligibleRead = (Get-MtLicenseInformation -Product EntraID) -in @('P2', 'Governance')
    if ($eligibleRead) {
        try {
            $eligible = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleEligibilitySchedules' -QueryParameters $expand)
        } catch {
            # subscribedSkus can list a P2 service plan that the PIM APIs do not accept.
            if ("$($_.ErrorDetails.Message) $($_.Exception.Message)" -notmatch 'AadPremiumLicenseRequired') { throw }
            $eligibleRead = $false
        }
    }

    [pscustomobject]@{
        Roles        = $roles
        Active       = @($active | Where-Object { $_ -and $roles.ContainsKey([string]$_.roleDefinitionId) })
        Eligible     = @($eligible | Where-Object { $_ -and $roles.ContainsKey([string]$_.roleDefinitionId) })
        EligibleRead = $eligibleRead
    }
}

function ConvertTo-CeAdministratorRow {
    <#
    .SYNOPSIS
    Turns one role assignment into register rows: one for the principal and, for a group, one per member.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Assignment,
        [Parameter(Mandatory)] [string] $RoleName,
        [Parameter(Mandatory)] [string] $Status
    )

    $principal = $Assignment.principal
    $type = if ($principal) { ([string]$principal.'@odata.type') -replace '^#microsoft\.graph\.', '' } else { 'unknown' }
    $scope = if ($Assignment.directoryScopeId -eq '/') { 'Tenant' } else { [string]$Assignment.directoryScopeId }
    $name = if ($principal.displayName) { [string]$principal.displayName } else { [string]$Assignment.principalId }
    $account = if ($principal.userPrincipalName) { [string]$principal.userPrincipalName } else { [string]$principal.appId }

    [pscustomobject]@{ Role = $RoleName; Name = $name; Account = $account; Type = $type; Status = $Status; Scope = $scope; Via = '' }

    if ($type -ne 'group') { return }
    foreach ($member in @(Get-MtGroupMember -GroupId $Assignment.principalId)) {
        if (-not $member) { continue }
        $memberType = ([string]$member.'@odata.type') -replace '^#microsoft\.graph\.', ''
        $memberAccount = if ($member.userPrincipalName) { [string]$member.userPrincipalName } else { [string]$member.appId }
        [pscustomobject]@{ Role = $RoleName; Name = [string]$member.displayName; Account = $memberAccount; Type = $memberType; Status = $Status; Scope = $scope; Via = $name }
    }
}

function Test-CeAdministratorRegister {
    <#
    .SYNOPSIS
    Lists every active and eligible privileged directory role assignment, for comparison with the
    organisation's register of administrator accounts.

    .DESCRIPTION
    Reads the roles Microsoft marks as privileged (isPrivileged), their active assignments and, with Entra ID
    P2, their eligible assignments in Privileged Identity Management. Members of role-assignable groups are
    listed under their group. The result is always Investigate: only a person can say whether the list
    matches the register. No privileged assignment at all means the read failed or was incomplete, so the test
    skips rather than passes.
    #>
    [MaesterTest(
        Id                 = 'MP.CE.5050',
        Title              = 'Every privileged administrator account is listed for comparison with the administrator register',
        Product            = 'entra',
        Feature            = 'roles',
        Area               = 'privileged-access',
        ResourceType       = 'DirectoryRole',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1078.004', 'T1098.003'),
        Control            = 'ncsc-cyber-essentials:A7.8',
        Service            = 'Graph',
        Permission         = ('Graph:Scope:RoleManagement.Read.Directory', 'Graph:Scope:Directory.Read.All'),
        Tag                = ('CE', 'CE+')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The most register rows to show in the result.
        [ValidateRange(1, 1000)]
        [int] $MaximumRowsShown = 200
    )

    $read = Get-CePrivilegedAssignment
    if ($read.Roles.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned no role definition marked as privileged, so the administrator register cannot be built. Check that the connection can read roleManagement/directory/roleDefinitions.'
        return
    }

    $eligibleKeys = @{}
    foreach ($assignment in $read.Eligible) { $eligibleKeys["$($assignment.principalId)|$($assignment.roleDefinitionId)|$($assignment.directoryScopeId)"] = $true }

    $rows = @(
        foreach ($assignment in $read.Eligible) {
            ConvertTo-CeAdministratorRow -Assignment $assignment -RoleName $read.Roles[[string]$assignment.roleDefinitionId] -Status 'Eligible'
        }
        foreach ($assignment in $read.Active) {
            # An eligible assignment that is activated now also appears as active; it is listed once, as eligible.
            if ($eligibleKeys.ContainsKey("$($assignment.principalId)|$($assignment.roleDefinitionId)|$($assignment.directoryScopeId)")) { continue }
            ConvertTo-CeAdministratorRow -Assignment $assignment -RoleName $read.Roles[[string]$assignment.roleDefinitionId] -Status 'Active'
        }
    )
    if ($rows.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Microsoft Graph returned no assignment of a privileged role. Every tenant has at least one Global Administrator, so the read failed or was incomplete. Check the connection has RoleManagement.Read.Directory and run the test again.'
        return
    }

    $accounts = @($rows | ForEach-Object { if ($_.Account) { $_.Account } else { $_.Name } } | Sort-Object -Unique).Count
    $eligibleNote = if ($read.EligibleRead) { 'Active and eligible assignments are listed.' } else { 'Only active assignments are listed: eligible assignments in Privileged Identity Management need Entra ID P2 to read.' }
    $table = foreach ($row in ($rows | Sort-Object Role, Status, Name | Select-Object -First $MaximumRowsShown)) {
        $via = if ($row.Via) { Get-MtSafeMarkdown -Text $row.Via } else { 'Direct' }
        "| $(Get-MtSafeMarkdown -Text $row.Role) | $(Get-MtSafeMarkdown -Text $row.Name) | $(Get-MtSafeMarkdown -Text $row.Account) | $($row.Type) | $($row.Status) | $(Get-MtSafeMarkdown -Text $row.Scope) | $via |"
    }
    $more = if ($rows.Count -gt $MaximumRowsShown) { "`n`nShowing $MaximumRowsShown of $($rows.Count) rows." } else { '' }
    $holders = if ($accounts -eq 1) { '1 account holds' } else { "$accounts accounts hold" }
    $assignments = if ($rows.Count -eq 1) { '1 privileged role assignment' } else { "$($rows.Count) privileged role assignments" }
    $result = "$holders $assignments; compare them with your register of administrator accounts. $eligibleNote`n`n" +
        "| Role | Name | Account | Type | Status | Scope | Via group |`n| --- | --- | --- | --- | --- | --- | --- |`n" + ($table -join "`n") + $more
    Add-MtTestResultDetail -Result $result -Investigate
    return $false
}
