#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.4006.ps1')

    # Settings as Graph returns them for a settings catalog "Software Update Enforce Latest" policy.
    function New-EnforceLatestSetting {
        param([int] $Delay)
        [pscustomobject]@{
            settingInstance = [pscustomobject]@{
                settingDefinitionId         = 'ddm-latestsoftwareupdate_ddm-latestsoftwareupdate'
                groupSettingCollectionValue = @([pscustomobject]@{
                        children = @([pscustomobject]@{
                                settingDefinitionId = 'ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion'
                                choiceSettingValue  = [pscustomobject]@{
                                    value    = 'ddm-latestsoftwareupdate_enforcelatestsoftwareupdateversion_0'
                                    children = @(
                                        [pscustomobject]@{ settingDefinitionId = 'ddm-latestsoftwareupdate_delayindays'; simpleSettingValue = [pscustomobject]@{ value = $Delay } }
                                        [pscustomobject]@{ settingDefinitionId = 'ddm-latestsoftwareupdate_installtime'; simpleSettingValue = [pscustomobject]@{ value = '12:00' } }
                                    )
                                }
                            })
                    })
            }
        }
    }

    function New-TargetedSetting {
        [pscustomobject]@{
            settingInstance = [pscustomobject]@{
                settingDefinitionId         = 'enforcement_enforcement'
                groupSettingCollectionValue = @([pscustomobject]@{
                        children = @(
                            [pscustomobject]@{ settingDefinitionId = 'enforcement_targetosversion'; simpleSettingValue = [pscustomobject]@{ value = '27.2.1' } }
                            [pscustomobject]@{ settingDefinitionId = 'enforcement_targetlocaldatetime'; simpleSettingValue = [pscustomobject]@{ value = '2026-12-20T12:00:00' } }
                        )
                    })
            }
        }
    }

    function New-Assignment {
        param([string] $Type = '#microsoft.graph.allDevicesAssignmentTarget')
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; target = [pscustomobject]@{ '@odata.type' = $Type; groupId = '11111111-1111-1111-1111-111111111111' } }
    }

    # Mocks Graph for one tenant: devices, and per platform a list of policies with settings and assignments.
    function Set-Tenant {
        param([string[]] $OperatingSystem, [hashtable] $Policies = @{})
        $script:devices = @($OperatingSystem | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "dev-$_"; operatingSystem = $_; osVersion = '27.2' } })
        $script:policies = $Policies
        Mock Invoke-MtGraphRequest { $script:devices } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest {
            $platform = [regex]::Match($Filter, "has '(\w+)'").Groups[1].Value
            @($script:policies[$platform]) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ id = $_.Id; name = $_.Name; assignments = $_.Assignments } }
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest {
            $id = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            $all = @($script:policies.Values | ForEach-Object { $_ })
            ($all | Where-Object Id -EQ $id).Settings
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
    }

    function New-Policy {
        param([string] $Id, [object[]] $Settings, [object[]] $Assignments = @(New-Assignment))
        [pscustomobject]@{ Id = $Id; Name = "Policy $Id"; Settings = $Settings; Assignments = $Assignments }
    }
}

Describe 'MP.CE.4006 Apple software update enforcement' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Mac pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'skips, and gives no verdict, when Intune manages no Apple device' {
        Set-Tenant -OperatingSystem 'Windows', 'Android'

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }
    }

    It 'passes when each Apple platform has an assigned enforce-latest policy within the limit' {
        Set-Tenant -OperatingSystem 'macOS', 'iPadOS' -Policies @{
            macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7))
            iOS   = @(New-Policy -Id 'i1' -Settings @(New-EnforceLatestSetting -Delay 14))
        }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match 'delay 7 days' -and -not $Investigate }
    }

    It 'checks only the platforms that have devices' {
        Set-Tenant -OperatingSystem 'macOS' -Policies @{ macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 3)) }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeTrue
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -like "*has 'iOS'*" }
    }

    It 'fails when <Name>' -ForEach @(
        @{ Name = 'the delay is over 14 days'; Delay = 21; Assigned = $true }
        @{ Name = 'the policy is not assigned'; Delay = 7; Assigned = $false }
    ) {
        $assignments = if ($Assigned) { @(New-Assignment) } else { @() }
        Set-Tenant -OperatingSystem 'macOS' -Policies @{ macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay $Delay) -Assignments $assignments) }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'Not every Apple platform' -and $Result -match 'Policy m1' }
    }

    It 'does not count a policy assigned only to excluded groups' {
        Set-Tenant -OperatingSystem 'macOS' -Policies @{
            macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7) -Assignments @(New-Assignment -Type '#microsoft.graph.exclusionGroupAssignmentTarget'))
        }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeFalse
    }

    It 'fails when one platform is covered and the other has no policy' {
        Set-Tenant -OperatingSystem 'macOS', 'iOS' -Policies @{ macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7)) }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match '\| iOS \| 1 \| None \|' }
    }

    It 'is Investigate, naming the groups, when the enforce-latest policy is assigned only to groups' {
        Set-Tenant -OperatingSystem 'macOS' -Policies @{
            macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7) -Assignments @(New-Assignment -Type '#microsoft.graph.groupAssignmentTarget'))
        }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '\| macOS \| 1 \| Policy m1 \| Enforce latest, delay 7 days \| Mac pilot \| Groups only \|' }
    }

    It 'fails, not Investigate, when one platform has a group-only policy and another has none' {
        Set-Tenant -OperatingSystem 'macOS', 'iOS' -Policies @{
            macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7) -Assignments @(New-Assignment -Type '#microsoft.graph.groupAssignmentTarget'))
        }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match '\| iOS \| 1 \| None \| \| \| Not met \|' }
    }

    It 'passes and names the excluded group when the policy reaches all users with an exclusion' {
        Set-Tenant -OperatingSystem 'macOS' -Policies @{
            macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7) -Assignments @((New-Assignment -Type '#microsoft.graph.allLicensedUsersAssignmentTarget'), (New-Assignment -Type '#microsoft.graph.exclusionGroupAssignmentTarget')))
        }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All users, excluding Mac pilot' }
    }

    It 'marks a platform with only a targeted version policy Investigate' {
        Set-Tenant -OperatingSystem 'iOS' -Policies @{ iOS = @(New-Policy -Id 'i1' -Settings @(New-TargetedSetting)) }

        Test-CeAppleSoftwareUpdateEnforcement | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Target version 27\.2\.1' }
    }

    It 'applies MaximumDelayDays' {
        Set-Tenant -OperatingSystem 'macOS' -Policies @{ macOS = @(New-Policy -Id 'm1' -Settings @(New-EnforceLatestSetting -Delay 7)) }

        Test-CeAppleSoftwareUpdateEnforcement -MaximumDelayDays 5 | Should -BeFalse
        Test-CeAppleSoftwareUpdateEnforcement -MaximumDelayDays 7 | Should -BeTrue
    }

    It 'lets a failed Graph request end the test as an error' {
        Set-Tenant -OperatingSystem 'macOS'
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }

        { Test-CeAppleSoftwareUpdateEnforcement } | Should -Throw '*Forbidden*'
    }
}
