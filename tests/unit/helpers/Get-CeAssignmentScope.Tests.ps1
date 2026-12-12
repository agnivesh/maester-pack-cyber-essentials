#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Test-CeGraphAccessDenied.ps1')
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeAssignmentScope.ps1')
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeDirectoryObjectName.ps1')

    function New-Assignment {
        param([string] $Type, [string] $GroupId, [string] $FilterType)
        $target = [pscustomobject]@{ '@odata.type' = $Type; groupId = $GroupId; collectionId = 'SMS00001' }
        if ($FilterType) { $target | Add-Member deviceAndAppManagementAssignmentFilterType $FilterType }
        [pscustomobject]@{ target = $target }
    }

    $script:group = '#microsoft.graph.groupAssignmentTarget'
    $script:exclusion = '#microsoft.graph.exclusionGroupAssignmentTarget'
    $script:allDevices = '#microsoft.graph.allDevicesAssignmentTarget'
    $script:allUsers = '#microsoft.graph.allLicensedUsersAssignmentTarget'
    $script:collection = '#microsoft.graph.configurationManagerCollectionAssignmentTarget'

    function New-AccessDenied {
        $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Forbidden)
        $exception = [Microsoft.PowerShell.Commands.HttpResponseException]::new('Forbidden', $response)
        [System.Management.Automation.ErrorRecord]::new($exception, 'Forbidden', 'PermissionDenied', $null)
    }
}

Describe 'Get-CeAssignmentScope' {
    It 'reaches All for an unfiltered <Label> target' -ForEach @(
        @{ Label = 'All devices'; Type = '#microsoft.graph.allDevicesAssignmentTarget' }
        @{ Label = 'All users'; Type = '#microsoft.graph.allLicensedUsersAssignmentTarget' }
    ) {
        $scope = Get-CeAssignmentScope -Assignment @(New-Assignment $Type)
        $scope.Reach | Should -Be 'All'
        $scope.AllTargets | Should -Be @($Label)
    }

    It 'is Limited for a group or a Configuration Manager collection' {
        $scope = Get-CeAssignmentScope -Assignment @((New-Assignment $group '11111111-1111-1111-1111-111111111111'), (New-Assignment $collection))
        $scope.Reach | Should -Be 'Limited'
        $scope.IncludedGroupIds | Should -Be @('11111111-1111-1111-1111-111111111111')
        $scope.LimitedTargets | Should -Be @("group:11111111-1111-1111-1111-111111111111`t", 'Configuration Manager collection SMS00001')
    }

    It 'is Limited for an All devices target narrowed by an <FilterType> filter' -ForEach @(
        @{ FilterType = 'include' }
        @{ FilterType = 'exclude' }
    ) {
        $scope = Get-CeAssignmentScope -Assignment @(New-Assignment $allDevices -FilterType $FilterType)
        $scope.Reach | Should -Be 'Limited'
        $scope.LimitedTargets | Should -Be @('All devices (with an assignment filter)')
    }

    It 'stays All when an assignment filter type is none' {
        (Get-CeAssignmentScope -Assignment @(New-Assignment $allDevices -FilterType 'none')).Reach | Should -Be 'All'
    }

    It 'is All when one target is All, whatever groups are also included or excluded' {
        $scope = Get-CeAssignmentScope -Assignment @((New-Assignment $group '11111111-1111-1111-1111-111111111111'), (New-Assignment $allUsers), (New-Assignment $exclusion '22222222-2222-2222-2222-222222222222'))
        $scope.Reach | Should -Be 'All'
        $scope.ExcludedGroupIds | Should -Be @('22222222-2222-2222-2222-222222222222')
    }

    It 'reaches None for <Case>' -ForEach @(
        @{ Case = 'no assignments'; Value = @() }
        @{ Case = 'null'; Value = $null }
        @{ Case = 'a null entry'; Value = @($null) }
        @{ Case = 'an exclusion only'; Value = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '22222222-2222-2222-2222-222222222222' } }) }
        @{ Case = 'a missing type'; Value = @([pscustomobject]@{ target = [pscustomobject]@{ groupId = '11111111-1111-1111-1111-111111111111' } }) }
        @{ Case = 'an unknown type'; Value = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.someFutureAssignmentTarget' } }) }
        @{ Case = 'a missing target'; Value = @([pscustomobject]@{ target = $null }) }
    ) {
        $scope = Get-CeAssignmentScope -Assignment $Value
        $scope.Reach | Should -Be 'None'
        $scope.IncludedGroupIds.Count | Should -Be 0
    }
}

Describe 'Resolve-CeAssignmentScope' {
    BeforeEach {
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Pilot' }, [pscustomobject]@{ id = '22222222-2222-2222-2222-222222222222'; displayName = 'Kiosk_devices' })
        } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'names every group of every scope with one GET of groups filtered by ID' {
        $scopes = @(
            Get-CeAssignmentScope -Assignment @((New-Assignment $group '11111111-1111-1111-1111-111111111111'), (New-Assignment $exclusion '22222222-2222-2222-2222-222222222222'))
            Get-CeAssignmentScope -Assignment @((New-Assignment $allDevices), (New-Assignment $exclusion '22222222-2222-2222-2222-222222222222'))
            Get-CeAssignmentScope -Assignment @()
        )
        Resolve-CeAssignmentScope -Scope $scopes

        $scopes[0].Text | Should -Be 'Pilot, excluding Kiosk\_devices'
        $scopes[1].Text | Should -Be 'All devices, excluding Kiosk\_devices'
        $scopes[2].Text | Should -Be 'Not assigned'
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $Method -ne 'POST' -and $Select -contains 'displayName' -and
            $Filter -eq "id in ('11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222')"
        }
    }

    It 'reads 15 IDs per request and never sends an ID that is not a GUID' {
        $ids = @(1..16 | ForEach-Object { [guid]::NewGuid().Guid }) + @("x') or (1 eq 1")
        $scope = Get-CeAssignmentScope -Assignment @($ids | ForEach-Object { New-Assignment $group $_ })
        Resolve-CeAssignmentScope -Scope $scope

        Should -Invoke Invoke-MtGraphRequest -Times 2 -Exactly
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $Filter -like '*1 eq 1*' }
        $scope.Text | Should -BeLike "*, x'\) or \(1 eq 1"
    }

    It 'shows the ID of a group that is not found and marks a filtered group' {
        $scope = Get-CeAssignmentScope -Assignment @((New-Assignment $group 'gone'), (New-Assignment $group '11111111-1111-1111-1111-111111111111' -FilterType include))
        Resolve-CeAssignmentScope -Scope $scope
        $scope.Text | Should -Be 'gone, Pilot (with an assignment filter)'
    }

    It 'makes no Graph read when no scope names a group' {
        $scope = Get-CeAssignmentScope -Assignment @(New-Assignment $allDevices)
        Resolve-CeAssignmentScope -Scope $scope
        $scope.Text | Should -Be 'All devices'
        Should -Invoke Invoke-MtGraphRequest -Times 0
    }

    It 'shows group IDs when the read is refused' {
        Mock Invoke-MtGraphRequest { throw (New-AccessDenied) } -ParameterFilter { $RelativeUri -eq 'groups' }
        $scope = Get-CeAssignmentScope -Assignment @(New-Assignment $group '11111111-1111-1111-1111-111111111111')
        Resolve-CeAssignmentScope -Scope $scope
        $scope.Text | Should -Be '11111111-1111-1111-1111-111111111111'
    }

    It 'throws on any other failure' {
        Mock Invoke-MtGraphRequest { throw 'Service unavailable' } -ParameterFilter { $RelativeUri -eq 'groups' }
        $scope = Get-CeAssignmentScope -Assignment @(New-Assignment $group '11111111-1111-1111-1111-111111111111')
        { Resolve-CeAssignmentScope -Scope $scope } | Should -Throw '*Service unavailable*'
    }
}

Describe 'Get-CeWidestReach' {
    It 'returns <Expected> for <Case>' -ForEach @(
        @{ Case = 'All among others'; Reaches = @('None', 'Limited', 'All'); Expected = 'All' }
        @{ Case = 'groups only'; Reaches = @('Limited', 'None'); Expected = 'Limited' }
        @{ Case = 'nothing assigned'; Reaches = @('None'); Expected = 'None' }
        @{ Case = 'no scopes'; Reaches = @(); Expected = 'None' }
    ) {
        $scopes = @($Reaches | ForEach-Object { [pscustomobject]@{ Reach = $_ } })
        Get-CeWidestReach -Scope $scopes | Should -Be $Expected
    }

    It 'returns None for null' {
        Get-CeWidestReach -Scope $null | Should -Be 'None'
    }
}
