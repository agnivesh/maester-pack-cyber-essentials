#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeAssignmentScope.ps1')
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeDirectoryObjectName.ps1')
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeConfigurationPolicy.ps1')

    $script:include = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g1' } }
    $script:allDevices = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }
    $script:exclude = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget' } }

    function New-Choice {
        param([string] $Id, [string] $Value, [object[]] $Children = @())
        [pscustomobject]@{ settingDefinitionId = $Id; choiceSettingValue = [pscustomobject]@{ value = $Value; children = $Children } }
    }

    function New-Simple {
        param([string] $Id, $Value)
        [pscustomobject]@{ settingDefinitionId = $Id; simpleSettingValue = [pscustomobject]@{ value = $Value } }
    }

    # Mocks the policy list (with assignments) and the settings of each policy, keyed by policy ID.
    function Set-Policy {
        param([object[]] $Policies = @(), [hashtable] $Settings = @{})
        $script:policies = $Policies
        $script:settingsById = $Settings
        Mock Invoke-MtGraphRequest { $script:policies } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest {
            $id = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            @($script:settingsById[$id]) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ settingInstance = $_ } }
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
    }
}

Describe 'Get-CeConfigurationPolicy' {
    It 'reads the <Platform> policies with their assignments from beta, then the settings of each' -ForEach @(
        @{ Platform = 'windows10' }
        @{ Platform = 'macOS' }
        @{ Platform = 'iOS' }
    ) {
        Set-Policy -Policies @([pscustomobject]@{ id = 'p1'; name = 'One'; assignments = @($include) })

        $policy = Get-CeConfigurationPolicy -Platform $Platform
        $policy.Id | Should -Be 'p1'
        $policy.Name | Should -Be 'One'
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/configurationPolicies' -and $ApiVersion -eq 'beta' -and
            $Filter -eq "platforms has '$Platform'" -and $QueryParameters['$expand'] -eq 'assignments'
        }
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/configurationPolicies/p1/settings' -and $ApiVersion -eq 'beta'
        }
    }

    It 'rejects an unknown platform' {
        { Get-CeConfigurationPolicy -Platform android } | Should -Throw
    }

    It 'returns unassigned policies too, with the reach of their inclusions' {
        Set-Policy -Policies @(
            [pscustomobject]@{ id = 'p0'; name = 'Everyone'; assignments = @($allDevices, $exclude) }
            [pscustomobject]@{ id = 'p1'; name = 'Groups'; assignments = @($include, $include, $exclude) }
            [pscustomobject]@{ id = 'p2'; name = 'Excluded only'; assignments = @($exclude) }
            [pscustomobject]@{ id = 'p3'; name = 'Unassigned'; assignments = @() }
        ) -Settings @{ p2 = @(New-Simple 'a' 1) }

        $policies = @(Get-CeConfigurationPolicy -Platform windows10)
        $policies.Assignment.Reach | Should -Be @('All', 'Limited', 'None', 'None')
        $policies[1].Assignment.IncludedGroupIds | Should -Be @('g1', 'g1')
        $policies[2].Settings.SettingDefinitionId | Should -Be 'a'
    }

    It 'drops policies without an ID and returns nothing when there is no policy' {
        Set-Policy -Policies @([pscustomobject]@{ id = ''; name = 'Broken' }, $null)
        @(Get-CeConfigurationPolicy -Platform windows10).Count | Should -Be 0

        Set-Policy
        @(Get-CeConfigurationPolicy -Platform windows10).Count | Should -Be 0
    }

    It 'returns an empty Settings list for a policy with no settings' {
        Set-Policy -Policies @([pscustomobject]@{ id = 'p1'; name = 'Empty'; assignments = @($include) })

        $policy = Get-CeConfigurationPolicy -Platform windows10
        , $policy.Settings | Should -BeOfType [object[]]
        $policy.Settings.Count | Should -Be 0
    }

    It 'throws when the <Read> read fails' -ForEach @(
        @{ Read = 'policy list'; Filter = { $RelativeUri -eq 'deviceManagement/configurationPolicies' } }
        @{ Read = 'settings'; Filter = { $RelativeUri -like '*/settings' } }
    ) {
        Set-Policy -Policies @([pscustomobject]@{ id = 'p1'; name = 'One'; assignments = @($include) })
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter $Filter

        { Get-CeConfigurationPolicy -Platform windows10 } | Should -Throw '*Forbidden*'
    }
}

Describe 'ConvertTo-CeFlatSetting' {
    It 'returns each kind of setting with its value' {
        $instances = @(
            New-Choice 'choice' 'choice_1'
            New-Simple 'simple' 5
            [pscustomobject]@{ settingDefinitionId = 'simplecollection'; simpleSettingCollectionValue = @([pscustomobject]@{ value = 'x' }, [pscustomobject]@{ value = 'y' }) }
            [pscustomobject]@{ settingDefinitionId = 'choicecollection'; choiceSettingCollectionValue = @([pscustomobject]@{ value = 'c_1'; children = @() }) }
            [pscustomobject]@{ settingDefinitionId = 'group'; groupSettingValue = [pscustomobject]@{ children = @() } }
        )

        $rows = @(ConvertTo-CeFlatSetting -SettingInstance $instances -PolicyId 'p1' -PolicyName 'Policy')
        $rows.SettingDefinitionId | Should -Be @('choice', 'simple', 'simplecollection', 'choicecollection', 'group')
        $rows[0].Value | Should -Be 'choice_1'
        $rows[1].Value | Should -Be 5
        $rows[2].Value | Should -Be @('x', 'y')
        , $rows[3].Value | Should -BeOfType [object[]]
        $rows[3].Value | Should -Be @('c_1')
        $rows[4].Value | Should -BeNullOrEmpty
        $rows.PolicyId | Select-Object -Unique | Should -Be 'p1'
        $rows.PolicyName | Select-Object -Unique | Should -Be 'Policy'
    }

    It 'walks the children of choice, choice collection, group and group collection values' {
        $instances = @(
            New-Choice 'choice' 'choice_1' -Children @(New-Simple 'underchoice' 1)
            [pscustomobject]@{ settingDefinitionId = 'choicecollection'; choiceSettingCollectionValue = @([pscustomobject]@{ value = 'c_1'; children = @(New-Simple 'underchoicecollection' 2) }) }
            [pscustomobject]@{ settingDefinitionId = 'group'; groupSettingValue = [pscustomobject]@{ children = @(New-Simple 'undergroup' 3) } }
            [pscustomobject]@{
                settingDefinitionId         = 'groupcollection'
                groupSettingCollectionValue = @(
                    [pscustomobject]@{ children = @(New-Choice 'rule1' 'rule1_block' -Children @(New-Simple 'deep' 4)) }
                    [pscustomobject]@{ children = @(New-Choice 'rule2' 'rule2_audit') }
                )
            }
        )

        $rows = @(ConvertTo-CeFlatSetting -SettingInstance $instances)
        $rows.SettingDefinitionId | Should -Be @(
            'choice', 'choicecollection', 'group', 'groupcollection',
            'underchoice', 'underchoicecollection', 'undergroup', 'rule1', 'rule2', 'deep'
        )
        ($rows | Where-Object SettingDefinitionId -EQ 'deep').Value | Should -Be 4
        ($rows | Where-Object SettingDefinitionId -EQ 'rule2').Value | Should -Be 'rule2_audit'
    }

    It 'keeps every instance of a setting that appears more than once' {
        $rows = @(ConvertTo-CeFlatSetting -SettingInstance @((New-Simple 'a' 1), (New-Simple 'a' 2)))
        $rows.Value | Should -Be @(1, 2)
    }

    It 'returns nothing for <Case>' -ForEach @(
        @{ Case = 'no instances'; Value = @() }
        @{ Case = 'null'; Value = $null }
        @{ Case = 'null entries'; Value = @($null, $null) }
    ) {
        @(ConvertTo-CeFlatSetting -SettingInstance $Value).Count | Should -Be 0
    }
}
