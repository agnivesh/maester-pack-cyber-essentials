#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5050.ps1')

    $script:globalAdmin = '62e90394-69f5-4237-9190-012177145e10'
    $script:privRoleAdmin = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
    $script:messageCenterReader = '790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b'

    function New-Assignment {
        param([string] $RoleId, [string] $PrincipalId, [string] $Type = 'user', [string] $Name, [string] $Upn)
        [pscustomobject]@{
            roleDefinitionId = $RoleId
            principalId      = $PrincipalId
            directoryScopeId = '/'
            principal        = [pscustomobject]@{ '@odata.type' = "#microsoft.graph.$Type"; id = $PrincipalId; displayName = $Name; userPrincipalName = $Upn }
        }
    }

    # Mocks the Graph reads: role definitions, assignments, eligibility schedules, the licence plan and group members.
    # The licence and group reads happen inside Maester's own helpers, so they are mocked in the module too.
    function Set-GraphMock {
        param([string] $Plan = 'P1', [object[]] $Active = @(), [object[]] $Eligible = @(), [object[]] $GroupMembers = @())
        $planIds = @{ P1 = '41781fb2-bc02-4b7c-bd55-b576c07bb09d'; P2 = 'eec0eb4f-6444-4f95-aba0-50c24d67f998' }
        $skus = @([pscustomobject]@{ capabilityStatus = 'Enabled'; servicePlans = @([pscustomobject]@{ servicePlanId = $planIds[$Plan] }) })
        $roles = @(
            [pscustomobject]@{ id = $script:globalAdmin; displayName = 'Global Administrator' }
            [pscustomobject]@{ id = $script:privRoleAdmin; displayName = 'Privileged Role Administrator' }
        )
        Mock Invoke-MtGraphRequest ({ $roles }.GetNewClosure()) -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleDefinitions' }
        Mock Invoke-MtGraphRequest ({ $Active }.GetNewClosure()) -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleAssignments' }
        Mock Invoke-MtGraphRequest ({ $Eligible }.GetNewClosure()) -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleEligibilitySchedules' }
        Mock Invoke-MtGraphRequest ({ $skus }.GetNewClosure()) -ModuleName Maester -ParameterFilter { $RelativeUri -eq 'subscribedSkus' }
        Mock Invoke-MtGraphRequest ({ $GroupMembers }.GetNewClosure()) -ModuleName Maester -ParameterFilter { $RelativeUri -like 'groups/*/members' }
    }
}

Describe 'MP.CE.5050 administrator register' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'lists active privileged assignments for a person to check, and reads no eligible ones without P2' {
        Set-GraphMock -Plan P1 -Active @(New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada Admin' -Upn 'ada.admin@contoso.com')

        Test-CeAdministratorRegister | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match '^1 account holds 1 privileged role assignment;' -and $Result -match 'ada\.admin\\?@contoso\.com' -and
            $Result -match 'Global Administrator' -and $Result -match '\| Active \|' -and $Result -match 'Only active assignments'
        }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleEligibilitySchedules' }
    }

    It 'asks Graph only for the roles Microsoft marks as privileged, with the principal expanded' {
        Set-GraphMock -Active @(New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada' -Upn 'ada@contoso.com')

        Test-CeAdministratorRegister | Out-Null
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleDefinitions' -and $Filter -eq 'isPrivileged eq true' }
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleAssignments' -and $QueryParameters.expand -eq 'principal' }
    }

    It 'leaves out assignments of roles that are not privileged' {
        Set-GraphMock -Active @(
            New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada' -Upn 'ada@contoso.com'
            New-Assignment -RoleId $messageCenterReader -PrincipalId 'u2' -Name 'Reader' -Upn 'reader@contoso.com'
        )

        Test-CeAdministratorRegister | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'ada\\?@contoso\.com' -and $Result -notmatch 'reader\\?@contoso\.com' }
    }

    It 'lists eligible assignments with P2, and an activated eligible assignment once' {
        Set-GraphMock -Plan P2 -Active @(
            New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada' -Upn 'ada@contoso.com'
            New-Assignment -RoleId $privRoleAdmin -PrincipalId 'u2' -Name 'Bob' -Upn 'bob@contoso.com'
        ) -Eligible @(
            New-Assignment -RoleId $privRoleAdmin -PrincipalId 'u2' -Name 'Bob' -Upn 'bob@contoso.com'
            New-Assignment -RoleId $globalAdmin -PrincipalId 'u3' -Name 'Cy' -Upn 'cy@contoso.com'
        )

        Test-CeAdministratorRegister | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match '^3 accounts hold 3 privileged role assignments;' -and $Result -match 'Active and eligible' -and
            $Result -match 'bob\\?@contoso\.com \| user \| Eligible' -and $Result -notmatch 'bob\\?@contoso\.com \| user \| Active' -and
            $Result -match 'cy\\?@contoso\.com \| user \| Eligible'
        }
    }

    It 'lists the members of a role-assignable group under the group' {
        Set-GraphMock -Active @(New-Assignment -RoleId $globalAdmin -PrincipalId '55555555-5555-5555-5555-555555555555' -Type group -Name 'Tier 0 admins') -GroupMembers @(
            [pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = 'u9'; displayName = 'Dee'; userPrincipalName = 'dee@contoso.com' }
        )

        Test-CeAdministratorRegister | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Result -match '\| Tier 0 admins \|  \| group \| Active \| Tenant \| Direct \|' -and $Result -match 'dee\\?@contoso\.com \| user \| Active \| Tenant \| Tier 0 admins \|'
        }
    }

    It 'falls back to active assignments when the PIM API rejects the licence' {
        Set-GraphMock -Plan P2 -Active @(New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada' -Upn 'ada@contoso.com')
        Mock Invoke-MtGraphRequest { throw 'AadPremiumLicenseRequired: the tenant needs Entra ID P2' } -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleEligibilitySchedules' }

        Test-CeAdministratorRegister | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Only active assignments' }
    }

    It 'skips, and gives no verdict, when no privileged assignment is returned' {
        Set-GraphMock -Plan P2

        Test-CeAdministratorRegister | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'read failed or was incomplete' }
    }

    It 'skips when only roles that are not privileged are assigned' {
        Set-GraphMock -Active @(New-Assignment -RoleId $messageCenterReader -PrincipalId 'u2' -Name 'Reader' -Upn 'reader@contoso.com')

        Test-CeAdministratorRegister | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'skips when Graph returns no privileged role definition' {
        Set-GraphMock -Active @(New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada' -Upn 'ada@contoso.com')
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleDefinitions' }

        Test-CeAdministratorRegister | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no role definition marked as privileged' }
    }

    It 'limits the table and says how many rows were left out' {
        Set-GraphMock -Active @(1..3 | ForEach-Object { New-Assignment -RoleId $globalAdmin -PrincipalId "u$_" -Name "Admin $_" -Upn "admin$_@contoso.com" })

        Test-CeAdministratorRegister -MaximumRowsShown 2 | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Showing 2 of 3 rows' -and $Result -notmatch 'admin3\\?@contoso\.com' }
    }

    It 'lets a failed eligibility read end the test as an error' {
        Set-GraphMock -Plan P2 -Active @(New-Assignment -RoleId $globalAdmin -PrincipalId 'u1' -Name 'Ada' -Upn 'ada@contoso.com')
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleEligibilitySchedules' }

        { Test-CeAdministratorRegister } | Should -Throw '*Forbidden*'
    }

    It 'lets a failed assignment read end the test as an error' {
        Set-GraphMock
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'roleManagement/directory/roleAssignments' }

        { Test-CeAdministratorRegister } | Should -Throw '*Forbidden*'
    }
}
