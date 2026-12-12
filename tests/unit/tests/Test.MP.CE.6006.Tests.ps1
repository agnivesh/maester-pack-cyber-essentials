#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6006.ps1')

    $asrPrefix = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules'
    $defaultRules = @(
        'blockexecutablecontentfromemailclientandwebmail',
        'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent',
        'blockallofficeapplicationsfromcreatingchildprocesses',
        'blockofficeapplicationsfromcreatingexecutablecontent'
    )
    # Intune stores the rules as children of one group setting collection.
    function New-AsrSetting {
        param([hashtable] $Mode)
        $children = foreach ($rule in $Mode.Keys) {
            [pscustomobject]@{ settingDefinitionId = "$($asrPrefix)_$rule"; choiceSettingValue = [pscustomobject]@{ value = "$($asrPrefix)_$($rule)_$($Mode[$rule])"; children = @() } }
        }
        [pscustomobject]@{ settingInstance = [pscustomobject]@{ settingDefinitionId = $asrPrefix; groupSettingCollectionValue = @([pscustomobject]@{ children = @($children) }) } }
    }
    $allBlock = @{}
    foreach ($rule in $defaultRules) { $allBlock[$rule] = 'block' }
}

Describe 'MP.CE.6006 attack surface reduction rules in Block mode' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { @([pscustomobject]@{ id = 'd1'; operatingSystem = 'Windows' }) } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        $script:target = '#microsoft.graph.allDevicesAssignmentTarget'
        Mock Invoke-MtGraphRequest {
            @([pscustomobject]@{ id = 'p1'; name = 'ASR'; assignments = @([pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = $script:target; groupId = '11111111-1111-1111-1111-111111111111' } }) })
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'ASR pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
        Mock Invoke-MtGraphRequest { @(New-AsrSetting -Mode $allBlock) } -ParameterFilter { $RelativeUri -like '*/settings' }
    }

    It 'passes when every required rule is set to Block' {
        Test-CeAttackSurfaceReductionBlock | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All 4 required' -and $Result -match 'ASR \(All devices\): block \| Yes' }
    }

    It 'is Investigate, naming the groups, when the blocking policy is assigned only to groups' {
        $script:target = '#microsoft.graph.groupAssignmentTarget'

        Test-CeAttackSurfaceReductionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '4 of 4' -and $Result -match 'ASR \(ASR pilot\): block \| Groups only' }
    }

    It 'fails when a required rule is only audited' {
        $mode = $allBlock.Clone()
        $mode['blockexecutablecontentfromemailclientandwebmail'] = 'audit'
        Mock Invoke-MtGraphRequest { @(New-AsrSetting -Mode $mode) } -ParameterFilter { $RelativeUri -like '*/settings' }

        Test-CeAttackSurfaceReductionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '1 of 4' -and $Result -match 'ASR \(All devices\): audit \| No' }
    }

    It 'fails, and does not pass, when no rule is configured' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -like '*/settings' }

        Test-CeAttackSurfaceReductionBlock | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '4 of 4' -and $Result -match 'Not configured' }
    }

    It 'checks only the rules given in RequiredRule' {
        Mock Invoke-MtGraphRequest { @(New-AsrSetting -Mode @{ blockexecutablecontentfromemailclientandwebmail = 'block' }) } -ParameterFilter { $RelativeUri -like '*/settings' }

        Test-CeAttackSurfaceReductionBlock -RequiredRule 'blockexecutablecontentfromemailclientandwebmail' | Should -BeTrue
    }

    It 'skips when Intune manages no Windows device' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CeAttackSurfaceReductionBlock | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed Graph read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -like '*/settings' }

        { Test-CeAttackSurfaceReductionBlock } | Should -Throw '*Forbidden*'
    }
}
