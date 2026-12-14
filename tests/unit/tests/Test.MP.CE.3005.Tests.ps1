#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.3005.ps1')

    $script:maxFailedId = 'device_vendor_msft_policy_config_devicelock_maxdevicepasswordfailedattempts'
    $script:machineLockoutId = 'device_vendor_msft_policy_config_localpoliciessecurityoptions_interactivelogon_machineaccountlockoutthreshold'
    $script:passwordEnabledId = 'device_vendor_msft_policy_config_devicelock_devicepasswordenabled'

    function New-SimpleSetting {
        param([string] $DefinitionId, $Value)
        [pscustomobject]@{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
            settingDefinitionId = $DefinitionId
            simpleSettingValue  = [pscustomobject]@{ value = $Value }
        }
    }

    # Device Lock settings in the settings catalog sit under Device Password Enabled.
    function New-UnderPasswordEnabled {
        param($Child)
        [pscustomobject]@{
            '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
            settingDefinitionId = $script:passwordEnabledId
            choiceSettingValue  = [pscustomobject]@{ value = "$($script:passwordEnabledId)_0"; children = @($Child) }
        }
    }

    function New-Assignment {
        param([string[]] $Targets = @('#microsoft.graph.allDevicesAssignmentTarget'))
        @($Targets | ForEach-Object { [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = $_; groupId = '11111111-1111-1111-1111-111111111111' } } })
    }

    # Mocks the three Graph reads: settings catalog policies, their settings, and legacy device configurations.
    function Set-GraphPolicy {
        param([object[]] $Catalog = @(), [object[]] $Legacy = @())
        $script:catalog = $Catalog
        $script:legacy = $Legacy
        Mock Invoke-MtGraphRequest {
            $script:catalog | ForEach-Object { [pscustomobject]@{ id = $_.Id; name = $_.Name; assignments = $_.Assignments } }
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/configurationPolicies' }
        Mock Invoke-MtGraphRequest {
            $policyId = [regex]::Match($RelativeUri, 'configurationPolicies/([^/]+)/settings').Groups[1].Value
            $script:catalog | Where-Object Id -EQ $policyId | ForEach-Object { $_.Instances | ForEach-Object { [pscustomobject]@{ settingInstance = $_ } } }
        } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies/*/settings' }
        Mock Invoke-MtGraphRequest { $script:legacy } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceConfigurations' }
    }

    function New-CatalogPolicy {
        param([string] $Name, [object[]] $Instances, [object[]] $Assignments = (New-Assignment))
        [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); Name = $Name; Instances = $Instances; Assignments = $Assignments }
    }

    function New-LegacyPolicy {
        param($Failures, [object[]] $Assignments = (New-Assignment), [string] $Type = '#microsoft.graph.windows10GeneralConfiguration')
        [pscustomobject]@{
            '@odata.type'                                = $Type
            id                                           = [guid]::NewGuid().ToString()
            displayName                                  = 'Device restrictions'
            passwordSignInFailureCountBeforeFactoryReset = $Failures
            assignments                                  = $Assignments
        }
    }

    function New-GraphError {
        param([int] $StatusCode)
        $exception = [System.Exception]::new("Response status code does not indicate success: $StatusCode")
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $StatusCode })
        throw [System.Management.Automation.ErrorRecord]::new($exception, 'GraphError', 'NotSpecified', $null)
    }
}

Describe 'MP.CE.3005 Windows failed unlock limit' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @([pscustomobject]@{ id = 'd1'; deviceName = 'PC-1'; operatingSystem = 'Windows' })
        Mock Invoke-MtGraphRequest { $script:ManagedDevices } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'maps to the device unlocking question A5.10' {
        (Get-Command Test-CeWindowsFailedUnlockLimit).ScriptBlock.Attributes.Where({ $_.TypeId.Name -eq 'MaesterTestAttribute' }).Control | Should -Be 'ncsc-cyber-essentials:A5.10'
    }

    It 'is Investigate, naming the groups, when only a group-assigned policy sets the limit' {
        Set-GraphPolicy -Catalog @(
            New-CatalogPolicy -Name 'Pilot lock' -Instances @(New-SimpleSetting $maxFailedId 5) -Assignments (New-Assignment '#microsoft.graph.groupAssignmentTarget')
            New-CatalogPolicy -Name 'Weak for everyone' -Instances @(New-SimpleSetting $maxFailedId 20)
        )

        Test-CeWindowsFailedUnlockLimit | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'assigned only to groups' -and $Result -match '\| Pilot lock \| Max Device Password Failed Attempts \| 5 \| Pilot \| Yes \|'
        }
    }

    It 'passes on a device restrictions profile for all users, naming its excluded group' {
        Set-GraphPolicy -Legacy @(New-LegacyPolicy -Failures 8 -Assignments (New-Assignment '#microsoft.graph.allLicensedUsersAssignmentTarget', '#microsoft.graph.exclusionGroupAssignmentTarget'))

        Test-CeWindowsFailedUnlockLimit | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All users, excluding Pilot' }
    }

    It 'passes when an assigned settings catalog policy sets Max Device Password Failed Attempts to <Value>' -ForEach @(
        @{ Value = 10 }
        @{ Value = 1 }
    ) {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Device lock' -Instances @(New-UnderPasswordEnabled (New-SimpleSetting $maxFailedId $Value)))

        Test-CeWindowsFailedUnlockLimit | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match 'Max Device Password Failed Attempts' }
    }

    It 'passes on the machine account lockout threshold' {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Security options' -Instances @(New-SimpleSetting $machineLockoutId 5))

        Test-CeWindowsFailedUnlockLimit | Should -BeTrue
    }

    It 'passes on the device restrictions template' {
        Set-GraphPolicy -Legacy @(New-LegacyPolicy -Failures 8)

        Test-CeWindowsFailedUnlockLimit | Should -BeTrue
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/deviceConfigurations' -and $QueryParameters['$expand'] -eq 'assignments'
        }
    }

    It 'fails when the limit is <Value>' -ForEach @(
        @{ Value = 11 }
        @{ Value = 0 }
    ) {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Device lock' -Instances @(New-SimpleSetting $maxFailedId $Value)) -Legacy @(New-LegacyPolicy -Failures $Value)

        Test-CeWindowsFailedUnlockLimit | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'No assigned Windows policy' -and -not $Investigate }
    }

    It 'does not count a policy that is unassigned or only excludes a group' {
        Set-GraphPolicy -Catalog @(
            New-CatalogPolicy -Name 'Unassigned' -Instances @(New-SimpleSetting $maxFailedId 5) -Assignments @()
            New-CatalogPolicy -Name 'Excluded' -Instances @(New-SimpleSetting $maxFailedId 5) -Assignments (New-Assignment '#microsoft.graph.exclusionGroupAssignmentTarget')
        ) -Legacy @(New-LegacyPolicy -Failures 5 -Assignments @())

        Test-CeWindowsFailedUnlockLimit | Should -BeFalse
    }

    It 'marks Investigate when Windows policies exist but none limits failed attempts' {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Other' -Instances @(New-SimpleSetting 'device_vendor_msft_policy_config_other' 3)) `
            -Legacy @(New-LegacyPolicy -Failures $null)

        Test-CeWindowsFailedUnlockLimit | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'None of the 2 Intune Windows configuration policies' }
    }

    It 'ignores legacy profiles for other platforms' {
        Set-GraphPolicy -Legacy @(New-LegacyPolicy -Failures 5 -Type '#microsoft.graph.iosGeneralDeviceConfiguration')

        Test-CeWindowsFailedUnlockLimit | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate }
    }

    It 'marks the result Investigate, never passed, when there is no Windows policy' {
        Set-GraphPolicy

        Test-CeWindowsFailedUnlockLimit | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate }
    }

    It 'uses MaximumFailedAttempts' {
        Set-GraphPolicy -Catalog @(New-CatalogPolicy -Name 'Device lock' -Instances @(New-SimpleSetting $maxFailedId 8))

        Test-CeWindowsFailedUnlockLimit -MaximumFailedAttempts 5 | Should -BeFalse
        Test-CeWindowsFailedUnlockLimit -MaximumFailedAttempts 8 | Should -BeTrue
        { Test-CeWindowsFailedUnlockLimit -MaximumFailedAttempts 11 } | Should -Throw
    }

    It 'skips as NotAuthorized when Intune answers 403' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 403 }

        Test-CeWindowsFailedUnlockLimit | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'NotAuthorized' }
    }

    It 'lets any other Graph error end the test as an error' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 500 }

        { Test-CeWindowsFailedUnlockLimit } | Should -Throw '*500*'
    }

    It 'skips, and does not read the policies, when Intune manages no Windows device: <Case>' -ForEach @(
        @{ Case = 'only other platforms'; OperatingSystem = @('iOS', 'macOS', 'Android') }
        @{ Case = 'no devices'; OperatingSystem = @() }
    ) {
        $script:ManagedDevices = @($OperatingSystem | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = $_; operatingSystem = $_ } })
        Mock Invoke-MtGraphRequest { throw 'policies must not be read' } -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }

        Test-CeWindowsFailedUnlockLimit | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no Windows device' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -like 'deviceManagement/configurationPolicies*' }
    }

    It 'lets a failed Intune device read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        { Test-CeWindowsFailedUnlockLimit } | Should -Throw '*Forbidden*'
    }
}
