#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.3002.ps1')

    function New-WindowsPolicy {
        param(
            [string] $Name = 'Windows baseline',
            [bool] $Required = $true,
            $Length = 6,
            $Lock = 15,
            [string[]] $Targets = @('#microsoft.graph.allDevicesAssignmentTarget'),
            [string] $Type = '#microsoft.graph.windows10CompliancePolicy'
        )
        [pscustomobject]@{
            '@odata.type'                         = $Type
            id                                    = [guid]::NewGuid().ToString()
            displayName                           = $Name
            passwordRequired                      = $Required
            passwordMinimumLength                 = $Length
            passwordMinutesOfInactivityBeforeLock = $Lock
            assignments                           = @($Targets | ForEach-Object { [pscustomobject]@{ target = [pscustomobject]@{ '@odata.type' = $_; groupId = '11111111-1111-1111-1111-111111111111' } } })
        }
    }

    function New-GraphError {
        param([int] $StatusCode)
        $exception = [System.Exception]::new("Response status code does not indicate success: $StatusCode")
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $StatusCode })
        throw [System.Management.Automation.ErrorRecord]::new($exception, 'GraphError', 'NotSpecified', $null)
    }
}

Describe 'MP.CE.3002 Windows compliance password' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        $script:ManagedDevices = @([pscustomobject]@{ id = 'd1'; deviceName = 'PC-1'; operatingSystem = 'Windows' })
        Mock Invoke-MtGraphRequest { $script:ManagedDevices } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Pilot' } } -ParameterFilter { $RelativeUri -eq 'groups' }
    }

    It 'passes when a policy for all <Case> requires six characters and locks within 15 minutes' -ForEach @(
        @{ Case = 'devices'; Target = '#microsoft.graph.allDevicesAssignmentTarget' }
        @{ Case = 'users'; Target = '#microsoft.graph.allLicensedUsersAssignmentTarget' }
    ) {
        Mock Invoke-MtGraphRequest { New-WindowsPolicy -Targets $Target } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceCompliancePolicies' }

        Test-CeWindowsCompliancePassword | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match 'Windows baseline' }
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/deviceCompliancePolicies' -and $ApiVersion -eq 'beta' -and $QueryParameters.expand -eq 'assignments'
        }
    }

    It 'fails when <Case>' -ForEach @(
        @{ Case = 'no password is required'; Policy = @{ Required = $false } }
        @{ Case = 'the minimum length is five'; Policy = @{ Length = 5 } }
        @{ Case = 'the minimum length is not set'; Policy = @{ Length = $null } }
        @{ Case = 'the inactivity lock is not set'; Policy = @{ Lock = $null } }
        @{ Case = 'the inactivity lock is zero'; Policy = @{ Lock = 0 } }
        @{ Case = 'the inactivity lock is 30 minutes'; Policy = @{ Lock = 30 } }
    ) {
        Mock Invoke-MtGraphRequest { New-WindowsPolicy @Policy }

        Test-CeWindowsCompliancePassword | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'None of the 1 Windows compliance policies' -and -not $Investigate }
    }

    It 'is Investigate, naming the groups, when the policy that meets it is assigned only to groups' {
        Mock Invoke-MtGraphRequest {
            New-WindowsPolicy -Name 'Pilot policy' -Targets @('#microsoft.graph.groupAssignmentTarget')
            New-WindowsPolicy -Name 'Weak for everyone' -Length 4
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceCompliancePolicies' }

        Test-CeWindowsCompliancePassword | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'assigned only to groups' -and $Result -match '\| Pilot policy \| Yes \| 6 \| 15 min \| Pilot \| Yes \|'
        }
    }

    It 'passes and names the excluded group when the policy reaches all devices with an exclusion' {
        Mock Invoke-MtGraphRequest {
            New-WindowsPolicy -Targets @('#microsoft.graph.allDevicesAssignmentTarget', '#microsoft.graph.exclusionGroupAssignmentTarget')
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceCompliancePolicies' }

        Test-CeWindowsCompliancePassword | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All devices, excluding Pilot' }
    }

    It 'does not count a policy that is unassigned or only excludes a group' {
        Mock Invoke-MtGraphRequest {
            New-WindowsPolicy -Name 'Unassigned' -Targets @()
            New-WindowsPolicy -Name 'Excluded' -Targets @('#microsoft.graph.exclusionGroupAssignmentTarget')
        }

        Test-CeWindowsCompliancePassword | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'not assigned' }
    }

    It 'requires the three settings on the same policy' {
        Mock Invoke-MtGraphRequest {
            New-WindowsPolicy -Name 'Length only' -Lock $null
            New-WindowsPolicy -Name 'Lock only' -Length 4
        }

        Test-CeWindowsCompliancePassword | Should -BeFalse
    }

    It 'ignores compliance policies for other platforms' {
        Mock Invoke-MtGraphRequest { New-WindowsPolicy -Type '#microsoft.graph.iosCompliancePolicy' }

        Test-CeWindowsCompliancePassword | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'No Windows compliance policy' }
    }

    It 'marks the result Investigate, never passed, when there is no compliance policy' {
        Mock Invoke-MtGraphRequest { @() }

        Test-CeWindowsCompliancePassword | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate }
    }

    It 'uses MinimumPasswordLength and MaximumInactivityMinutes' {
        Mock Invoke-MtGraphRequest { New-WindowsPolicy -Length 8 -Lock 5 }

        Test-CeWindowsCompliancePassword -MinimumPasswordLength 8 -MaximumInactivityMinutes 5 | Should -BeTrue
        Test-CeWindowsCompliancePassword -MinimumPasswordLength 10 | Should -BeFalse
        Test-CeWindowsCompliancePassword -MaximumInactivityMinutes 1 | Should -BeFalse
    }

    It 'rejects a minimum length below six' {
        { Test-CeWindowsCompliancePassword -MinimumPasswordLength 4 } | Should -Throw
    }

    It 'skips as NotAuthorized when Intune answers 403' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 403 }

        Test-CeWindowsCompliancePassword | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'NotAuthorized' }
    }

    It 'lets any other Graph error end the test as an error' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 500 }

        { Test-CeWindowsCompliancePassword } | Should -Throw '*500*'
    }

    It 'skips, and does not read the policies, when Intune manages no Windows device: <Case>' -ForEach @(
        @{ Case = 'only other platforms'; OperatingSystem = @('iOS', 'macOS', 'Android') }
        @{ Case = 'no devices'; OperatingSystem = @() }
    ) {
        $script:ManagedDevices = @($OperatingSystem | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = $_; operatingSystem = $_ } })
        Mock Invoke-MtGraphRequest { throw 'policies must not be read' } -ParameterFilter { $RelativeUri -like 'deviceManagement/deviceCompliancePolicies*' }

        Test-CeWindowsCompliancePassword | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no Windows device' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -like 'deviceManagement/deviceCompliancePolicies*' }
    }

    It 'lets a failed Intune device read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        { Test-CeWindowsCompliancePassword } | Should -Throw '*Forbidden*'
    }
}
