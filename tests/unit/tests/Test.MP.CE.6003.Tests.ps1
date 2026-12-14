#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6003.ps1')

    $networkSettingId = 'device_vendor_msft_policy_config_defender_enablenetworkprotection'
    function New-NetworkProtectionSetting {
        param([string] $Value)
        [pscustomobject]@{ settingInstance = [pscustomobject]@{ settingDefinitionId = $networkSettingId; choiceSettingValue = [pscustomobject]@{ value = "$($networkSettingId)_$Value"; children = @() } } }
    }
}

Describe 'MP.CE.6003 network protection in block mode' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { @([pscustomobject]@{ id = 'd1'; operatingSystem = 'Windows' }) } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{ id = 'p1'; name = 'Baseline'; assignments = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }) })
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest { @(New-NetworkProtectionSetting -Value '1') } -ParameterFilter { $RelativeUri -like '*/settings' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Web pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'passes when an assigned policy turns on block mode' {
        Test-CeNetworkProtectionBlock | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match '\| Baseline \| Block \| All devices \|' }
    }

    It 'is Investigate, naming the groups, when the blocking policy is assigned only to groups' {
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{ id = 'p1'; name = 'Baseline'; assignments = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = '11111111-1111-1111-1111-111111111111' } }) })
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }

        Test-CeNetworkProtectionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '\| Baseline \| Block \| Web pilot \|' }
    }

    It 'is Investigate when an All-devices Block policy excludes a group' {
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{
                    id          = 'p1'
                    name        = 'Baseline'
                    assignments = @(
                        [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }
                        [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = '11111111-1111-1111-1111-111111111111' } }
                    )
                })
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }

        Test-CeNetworkProtectionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'excludes one or more groups' -and $Result -match 'All devices, excluding Web pilot' }
    }

    It 'fails on audit mode, which does not block' {
        Mock Invoke-MtGraphRequest { @(New-NetworkProtectionSetting -Value '2') } -ParameterFilter { $RelativeUri -like '*/settings' }

        Test-CeNetworkProtectionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '\| Baseline \| Audit \|' }
    }

    It 'marks Investigate, and does not pass, when no policy sets network protection' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -like '*/settings' }

        Test-CeNetworkProtectionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'None of the 1 assigned Intune Windows policies' }
    }

    It 'skips when Intune manages no Windows device' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CeNetworkProtectionBlock | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed Graph read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }

        { Test-CeNetworkProtectionBlock } | Should -Throw '*Forbidden*'
    }
}
