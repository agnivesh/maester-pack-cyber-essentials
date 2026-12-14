#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.3006.ps1')

    $script:prefix = 'device_vendor_msft_policy_config_autoplay_'

    # An ADMX-backed choice, Enabled (_1), with its option as a child choice, as the settings catalog returns it.
    function New-AdmxSetting {
        param([string] $Name, [string] $ChildName, [string] $ChildOption, [string] $Prefix = $script:prefix, [string] $State = '1')
        $child = [pscustomobject]@{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = "$Prefix$($Name)_$ChildName"
            choiceSettingValue  = [pscustomobject]@{ value = "$Prefix$($Name)_$($ChildName)_$ChildOption"; children = @() }
        }
        [pscustomobject]@{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = "$Prefix$Name"
            choiceSettingValue  = [pscustomobject]@{ value = "$Prefix$($Name)_$State"; children = if ($State -eq '1') { @($child) } else { @() } }
        }
    }

    function New-AutoPlaySetting {
        param([string] $Drives = '255', [string] $Prefix = $script:prefix, [string] $State = '1')
        New-AdmxSetting -Name 'turnoffautoplay' -ChildName 'autorun_box' -ChildOption $Drives -Prefix $Prefix -State $State
    }

    function New-AutoRunSetting {
        param([string] $Behaviour = '1')
        New-AdmxSetting -Name 'setdefaultautorunbehavior' -ChildName 'noautorun_dropdown' -ChildOption $Behaviour
    }

    function New-CatalogPolicy {
        param([string] $Name, [object[]] $Instances, [string[]] $Targets = @('#microsoft.graph.allDevicesAssignmentTarget'))
        [pscustomobject]@{
            Id          = [guid]::NewGuid().ToString()
            Name        = $Name
            Instances   = $Instances
            Assignments = @($Targets | ForEach-Object { [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = $_; groupId = '11111111-1111-1111-1111-111111111111' } } })
        }
    }

    function Set-GraphPolicy {
        param([object[]] $Catalog = @())
        $script:catalog = $Catalog
        Mock Invoke-MtGraphRequest {
            $script:catalog | ForEach-Object { [pscustomobject]@{ id = $_.Id; name = $_.Name; assignments = $_.Assignments } }
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest {
            $policyId = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            $script:catalog | Where-Object Id -EQ $policyId | ForEach-Object { $_.Instances | ForEach-Object { [pscustomobject]@{ settingInstance = $_ } } }
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
    }

    function New-GraphError {
        param([int] $StatusCode)
        $exception = [System.Exception]::new("Response status code does not indicate success: $StatusCode")
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $StatusCode })
        throw [System.Management.Automation.ErrorRecord]::new($exception, 'GraphError', 'NotSpecified', $null)
    }
}

Describe 'MP.CE.3006 Windows AutoPlay and AutoRun' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @([pscustomobject]@{ id = 'd1'; deviceName = 'PC-1'; operatingSystem = 'Windows' })
        Mock Invoke-MtGraphRequest { $script:ManagedDevices } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'is Investigate, naming the groups, when the policy that meets it is assigned only to groups' {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Baseline' -Instances @((New-AutoPlaySetting), (New-AutoRunSetting)) -Targets @('#microsoft.graph.groupAssignmentTarget'))

        Test-CeWindowsAutoPlayOff | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'assigned only to groups' -and $Result -match '\| Baseline \| Off on all drives \| Commands not run \| Pilot \| Yes \|'
        }
    }

    It 'passes on a policy for all users and names its excluded group' {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Baseline' -Instances @((New-AutoPlaySetting), (New-AutoRunSetting)) -Targets @('#microsoft.graph.allLicensedUsersAssignmentTarget', '#microsoft.graph.exclusionGroupAssignmentTarget'))

        Test-CeWindowsAutoPlayOff | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All users, excluding Pilot' }
    }

    It 'passes when an assigned policy turns off AutoPlay on all drives and stops AutoRun' {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Baseline' -Instances @((New-AutoPlaySetting), (New-AutoRunSetting)))

        Test-CeWindowsAutoPlayOff | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match 'Baseline' -and $Result -match 'Off on all drives' }
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/configurationPolicies' -and $ApiVersion -eq 'beta' -and
            $Filter -eq "platforms has 'windows10'" -and $QueryParameters['$expand'] -eq 'assignments'
        }
    }

    It 'fails when <Case>' -ForEach @(
        @{ Case = 'AutoPlay is off only on CD-ROM and removable drives'; AutoPlay = @{ Drives = '181' }; AutoRun = @{} }
        @{ Case = 'Turn off Autoplay is disabled'; AutoPlay = @{ State = '0' }; AutoRun = @{} }
        @{ Case = 'AutoRun commands still run'; AutoPlay = @{}; AutoRun = @{ Behaviour = '2' } }
        @{ Case = 'AutoPlay is turned off only at user scope'; AutoPlay = @{ Prefix = 'user_vendor_msft_policy_config_autoplay_' }; AutoRun = @{} }
    ) {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Partial' -Instances @((New-AutoPlaySetting @AutoPlay), (New-AutoRunSetting @AutoRun)))

        Test-CeWindowsAutoPlayOff | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'No assigned Windows policy' -and -not $Investigate }
    }

    It 'requires both settings in the same policy' {
        Set-GraphPolicy -Catalog @(
            New-CatalogPolicy -Name 'AutoPlay' -Instances @(New-AutoPlaySetting)
            New-CatalogPolicy -Name 'AutoRun' -Instances @(New-AutoRunSetting)
        )

        Test-CeWindowsAutoPlayOff | Should -BeFalse
    }

    It 'does not count a policy that is unassigned or only excludes a group' {
        Set-GraphPolicy -Catalog @(
            New-CatalogPolicy -Name 'Unassigned' -Instances @((New-AutoPlaySetting), (New-AutoRunSetting)) -Targets @()
            New-CatalogPolicy -Name 'Excluded' -Instances @((New-AutoPlaySetting), (New-AutoRunSetting)) -Targets @('#microsoft.graph.exclusionGroupAssignmentTarget')
        )

        Test-CeWindowsAutoPlayOff | Should -BeFalse
    }

    It 'marks Investigate when Windows policies exist but none configures AutoPlay' {
        $other = [pscustomobject]@{ settingDefinitionId = 'device_vendor_msft_policy_config_other'; simpleSettingValue = [pscustomobject]@{ value = 1 } }
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Other' -Instances @($other))

        Test-CeWindowsAutoPlayOff | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'None of the 1 Intune settings catalog Windows policies' }
    }

    It 'marks the result Investigate, never passed, when there is no Windows policy' {
        Set-GraphPolicy

        Test-CeWindowsAutoPlayOff | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate }
    }

    It 'skips as NotAuthorized when Intune answers 403' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 403 }

        Test-CeWindowsAutoPlayOff | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'NotAuthorized' }
    }

    It 'lets any other Graph error end the test as an error' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 500 }

        { Test-CeWindowsAutoPlayOff } | Should -Throw '*500*'
    }

    It 'skips, and does not read the policies, when Intune manages no Windows device: <Case>' -ForEach @(
        @{ Case = 'only other platforms'; OperatingSystem = @('iOS', 'macOS', 'Android') }
        @{ Case = 'no devices'; OperatingSystem = @() }
    ) {
        $script:ManagedDevices = @($OperatingSystem | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = $_; operatingSystem = $_ } })
        Mock Invoke-MtGraphRequest { throw 'policies must not be read' } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }

        Test-CeWindowsAutoPlayOff | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no Windows device' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }
    }

    It 'lets a failed Intune device read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        { Test-CeWindowsAutoPlayOff } | Should -Throw '*Forbidden*'
    }
}
