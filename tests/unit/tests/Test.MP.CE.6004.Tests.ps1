#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6004.ps1')

    $puaSettingId = 'device_vendor_msft_policy_config_defender_puaprotection'
    function New-PuaSetting {
        param([string] $Value)
        [pscustomobject]@{ settingInstance = [pscustomobject]@{ settingDefinitionId = $puaSettingId; choiceSettingValue = [pscustomobject]@{ value = "$($puaSettingId)_$Value"; children = @() } } }
    }
    $assigned = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }
    $groupOnly = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = '11111111-1111-1111-1111-111111111111' } }
    $excluded = [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '22222222-2222-2222-2222-222222222222' } }
}

Describe 'MP.CE.6004 potentially unwanted apps blocked' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { @([pscustomobject]@{ id = 'd1'; operatingSystem = 'Windows' }) } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        $script:p1Assignments = @($assigned)
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{ id = 'p1'; name = 'AV block'; assignments = $script:p1Assignments }, [pscustomobject]@{ id = 'p2'; name = 'AV other'; assignments = @($assigned) })
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' -and $Filter -eq "platforms has 'windows10'" -and $QueryParameters['$expand'] -eq 'assignments' }
        Mock Invoke-MtGraphRequest { @(New-PuaSetting -Value '1') } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies/p1/settings' }
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies/p2/settings' }
        Mock Invoke-MtGraphRequest {
            [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'AV pilot' }
            [pscustomobject]@{ id = '22222222-2222-2222-2222-222222222222'; displayName = 'Servers' }
        } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'passes when an assigned policy blocks and none sets a weaker mode' {
        Test-CePotentiallyUnwantedAppBlock | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match '\| AV block \| Block \| All devices \|' }
    }

    It 'is Investigate, naming the groups, when the blocking policy is assigned only to groups' {
        $script:p1Assignments = @($groupOnly, $excluded)

        Test-CePotentiallyUnwantedAppBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '\| AV block \| Block \| AV pilot, excluding Servers \|' }
    }

    It 'fails, not Investigate, when a group-assigned policy sets Audit beside a blocking policy for all devices' {
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{ id = 'p1'; name = 'AV block'; assignments = @($assigned) }, [pscustomobject]@{ id = 'p2'; name = 'AV pilot audit'; assignments = @($groupOnly) })
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest { @(New-PuaSetting -Value '2') } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies/p2/settings' }

        Test-CePotentiallyUnwantedAppBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'Audit or Off' }
    }

    It 'fails when only audit mode is set' {
        Mock Invoke-MtGraphRequest { @(New-PuaSetting -Value '2') } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies/p1/settings' }

        Test-CePotentiallyUnwantedAppBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'no assigned policy sets it to Block' -and $Result -match 'Audit' }
    }

    It 'fails when another assigned policy conflicts with Block' {
        Mock Invoke-MtGraphRequest { @(New-PuaSetting -Value '0') } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies/p2/settings' }

        Test-CePotentiallyUnwantedAppBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '1 assigned policies set it to Audit or Off' }
    }

    It 'fails, and does not pass, when no assigned policy sets PUA protection' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -like '*/settings' }

        Test-CePotentiallyUnwantedAppBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'None of the 2 assigned' }
    }

    It 'ignores a blocking policy that is not assigned or only excludes groups' {
        $script:p1Assignments = @($excluded)

        Test-CePotentiallyUnwantedAppBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'None of the 1 assigned' }
    }

    It 'skips when Intune manages no Windows device' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CePotentiallyUnwantedAppBlock | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
    }

    It 'lets a failed Graph read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -like '*/settings' }

        { Test-CePotentiallyUnwantedAppBlock } | Should -Throw '*Forbidden*'
    }
}
