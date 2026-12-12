#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.4007.ps1')

    $setting = 'device_vendor_msft_policy_config_office16v2~policy~l_microsoftofficemachine~l_updates_l_enableautomaticupdates'

    # A policy as Graph returns it: list row, settings and assignments.
    function New-Policy {
        param([string] $Id, [ValidateSet('Enabled', 'Disabled', 'Other')] [string] $Value, [bool] $Assigned = $true, [string] $Target = '#microsoft.graph.allDevicesAssignmentTarget')
        $option = @{ Enabled = "$($setting)_1"; Disabled = "$($setting)_0"; Other = 'unrelated' }[$Value]
        $definition = if ($Value -eq 'Other') { 'device_vendor_msft_policy_config_office16v2~policy~l_microsoftofficemachine~l_updates_l_hideupdatenotifications' } else { $setting }
        [pscustomobject]@{
            Id          = $Id
            Settings    = @([pscustomobject]@{ settingInstance = [pscustomobject]@{ settingDefinitionId = $definition; choiceSettingValue = [pscustomobject]@{ value = $option; children = @() } } })
            Assignments = if ($Assigned) { @([pscustomobject]@{ id = 'a1'; target = [pscustomobject]@{ '@odata.type' = $Target; groupId = '11111111-1111-1111-1111-111111111111' } }) } else { @() }
        }
    }

    function Set-Tenant {
        param([string[]] $OperatingSystem, [object[]] $Policies = @())
        $script:devices = @($OperatingSystem | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "dev-$_"; operatingSystem = $_; osVersion = '10.0.26200.1' } })
        $script:policies = $Policies
        Mock Invoke-MtGraphRequest { $script:devices } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest {
            $script:policies | ForEach-Object { [pscustomobject]@{ id = $_.Id; name = "Policy $($_.Id)"; assignments = $_.Assignments } }
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' -and $Filter -eq "platforms has 'windows10'" }
        Mock Invoke-MtGraphRequest {
            $id = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            ($script:policies | Where-Object Id -EQ $id).Settings
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
    }
}

Describe 'MP.CE.4007 Microsoft 365 Apps automatic updates' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Office pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'skips, and gives no verdict, when Intune manages no Windows device' {
        Set-Tenant -OperatingSystem 'macOS', 'iOS'

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'passes when an assigned policy turns automatic updates on' {
        Set-Tenant -OperatingSystem 'Windows' -Policies @(New-Policy -Id 'p1' -Value Enabled)

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match '\| Policy p1 \| Enabled \| All devices \|' }
    }

    It 'is Investigate, naming the groups, when the policy that turns updates on is assigned only to groups' {
        Set-Tenant -OperatingSystem 'Windows' -Policies @(New-Policy -Id 'p1' -Value Enabled -Target '#microsoft.graph.groupAssignmentTarget')

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'assigned only to groups' -and $Result -match '\| Policy p1 \| Enabled \| Office pilot \|' }
    }

    It 'fails when a group-assigned policy turns updates off beside one for all devices that turns them on' {
        Set-Tenant -OperatingSystem 'Windows' -Policies @(
            New-Policy -Id 'p1' -Value Enabled
            New-Policy -Id 'p2' -Value Disabled -Target '#microsoft.graph.groupAssignmentTarget'
        )

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'turns off automatic updates' }
    }

    It 'fails when an assigned policy turns automatic updates off, even beside one that turns them on' {
        Set-Tenant -OperatingSystem 'Windows', 'Windows' -Policies @(
            New-Policy -Id 'p1' -Value Enabled
            New-Policy -Id 'p2' -Value Disabled
        )

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'turns off automatic updates' -and $Result -match '2 Windows devices' -and $Result -match 'Policy p2 \| Disabled' }
    }

    It 'marks the result Investigate when no policy configures the setting' {
        Set-Tenant -OperatingSystem 'Windows' -Policies @(New-Policy -Id 'p1' -Value Other)

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'cloud policy' -and $Result -notmatch '\| Policy' }
    }

    It 'marks the result Investigate when the only policy that sets it is <State>' -ForEach @(
        @{ State = 'unassigned and enabled'; Value = 'Enabled' }
        @{ State = 'unassigned and disabled'; Value = 'Disabled' }
    ) {
        Set-Tenant -OperatingSystem 'Windows' -Policies @(New-Policy -Id 'p1' -Value $Value -Assigned $false)

        Test-CeMicrosoft365AppsAutomaticUpdate | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Not assigned' }
    }

    It 'lets a failed Graph request end the test as an error' {
        Set-Tenant -OperatingSystem 'Windows'
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }

        { Test-CeMicrosoft365AppsAutomaticUpdate } | Should -Throw '*Forbidden*'
    }
}
