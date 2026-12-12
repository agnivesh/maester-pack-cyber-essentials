#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.4001.ps1')

    function New-Target {
        param([string] $Type = '#microsoft.graph.allDevicesAssignmentTarget', [string] $GroupId = '11111111-1111-1111-1111-111111111111')
        [pscustomobject]@{ id = [guid]::NewGuid().Guid; target = [pscustomobject]@{ '@odata.type' = "#microsoft.graph.$Type"; groupId = $GroupId } }
    }

    # An update ring as Graph returns it, with a 0 + 7 + 0 day path to forced installation by default.
    function New-Ring {
        param(
            [string] $Name = 'Workstations', $Deferral = 0, $Deadline = 7, $Grace = 0, [bool] $Paused = $false,
            [object[]] $Assignments = @(New-Target 'allDevicesAssignmentTarget')
        )
        [pscustomobject]@{
            '@odata.type'                      = '#microsoft.graph.windowsUpdateForBusinessConfiguration'
            id                                 = [guid]::NewGuid().Guid
            displayName                        = $Name
            qualityUpdatesDeferralPeriodInDays = $Deferral
            deadlineForQualityUpdatesInDays    = $Deadline
            deadlineGracePeriodInDays          = $Grace
            qualityUpdatesPaused               = $Paused
            assignments                        = $Assignments
        }
    }

    function Set-Tenant {
        param([string[]] $OperatingSystem = @('Windows'), [object[]] $Rings = @())
        $script:devices = @($OperatingSystem | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().Guid; deviceName = "dev-$_"; operatingSystem = $_ } })
        $script:rings = $Rings
    }
}

Describe 'MP.CE.4001 Windows update ring deadline' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { $script:devices } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphRequest { $script:rings } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceConfigurations' }
        Mock Invoke-MtGraphRequest {
            [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; displayName = 'Pilot ring' }
            [pscustomobject]@{ id = '22222222-2222-2222-2222-222222222222'; displayName = 'Kiosks' }
        } -ParameterFilter { $RelativeUri -eq 'groups' }
        Mock Invoke-MtTest { throw 'MP.CE.4001 must not run a built-in test' }
    }

    It 'passes when a ring for all <Case> forces updates within 14 days, reading rings from beta with assignments' -ForEach @(
        @{ Case = 'devices'; Type = 'allDevicesAssignmentTarget' }
        @{ Case = 'users'; Type = 'allLicensedUsersAssignmentTarget' }
    ) {
        Set-Tenant -Rings @(New-Ring -Deferral 3 -Deadline 7 -Grace 4 -Assignments @(New-Target $Type))

        Test-CeWindowsUpdateDeadline | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Well done' -and $Result -match '\| 14 \| Yes \|' }
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/deviceConfigurations' -and $ApiVersion -eq 'beta' -and
            $Filter -eq "isof('microsoft.graph.windowsUpdateForBusinessConfiguration')" -and $QueryParameters['$expand'] -eq 'assignments'
        }
        Should -Invoke Invoke-MtTest -Times 0
    }

    It 'fails when <Case>' -ForEach @(
        @{ Case = 'the total is 15 days'; Ring = @{ Deferral = 1; Deadline = 7; Grace = 7 }; Reason = 'more than 14 days' }
        @{ Case = 'quality updates are paused'; Ring = @{ Paused = $true }; Reason = 'paused' }
        @{ Case = 'the ring has no deadline'; Ring = @{ Deadline = $null }; Reason = 'without a deadline' }
        @{ Case = 'the grace period has no value'; Ring = @{ Grace = $null }; Reason = 'grace period is not set' }
        @{ Case = 'the deferral has no value'; Ring = @{ Deferral = $null }; Reason = 'deferral or grace period is not set' }
    ) {
        Set-Tenant -Rings @(New-Ring @Ring)

        Test-CeWindowsUpdateDeadline | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { -not $Investigate -and $Result -match 'No assigned update ring' -and $Result -match $Reason }
    }

    It 'fails when the ring is not assigned or only excludes groups' {
        Set-Tenant -Rings @(
            New-Ring -Name 'Unassigned' -Assignments @()
            New-Ring -Name 'Excluded' -Assignments @(New-Target 'exclusionGroupAssignmentTarget' -GroupId '22222222-2222-2222-2222-222222222222')
        )

        Test-CeWindowsUpdateDeadline | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            -not $Investigate -and $Result -match '\| Unassigned \| Not assigned \|' -and $Result -match '\| Excluded \| Not assigned, excluding Kiosks \|'
        }
    }

    It 'is Investigate, naming the groups, when the ring that meets the limit is assigned only to groups' {
        Set-Tenant -Rings @(
            New-Ring -Name 'Pilot' -Assignments @((New-Target 'groupAssignmentTarget'), (New-Target 'exclusionGroupAssignmentTarget' -GroupId '22222222-2222-2222-2222-222222222222'))
            New-Ring -Name 'Broad' -Deadline 30
        )

        Test-CeWindowsUpdateDeadline | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match 'assigned only to groups' -and $Result -match '\| Pilot \| Pilot ring, excluding Kiosks \|'
        }
    }

    It 'is Investigate, never passed, when Windows devices exist but there is no update ring' {
        Set-Tenant -Rings @()

        Test-CeWindowsUpdateDeadline | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Autopatch' -and $Result -match 'settings catalog' }
    }

    It 'skips when Intune manages no Windows device' {
        Set-Tenant -OperatingSystem 'macOS' -Rings @(New-Ring)

        Test-CeWindowsUpdateDeadline | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphRequest -Times 0 -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceConfigurations' }
    }

    It 'applies MaximumInstallDelayDays and rejects values over 14' {
        Set-Tenant -Rings @(New-Ring -Deadline 7)

        Test-CeWindowsUpdateDeadline -MaximumInstallDelayDays 7 | Should -BeTrue
        Test-CeWindowsUpdateDeadline -MaximumInstallDelayDays 6 | Should -BeFalse
        { Test-CeWindowsUpdateDeadline -MaximumInstallDelayDays 15 } | Should -Throw
        { Test-CeWindowsUpdateDeadline -MaximumInstallDelayDays 0 } | Should -Throw
    }

    It 'lets a failed Graph request end the test as an error' {
        Set-Tenant -Rings @(New-Ring)
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/deviceConfigurations' }

        { Test-CeWindowsUpdateDeadline } | Should -Throw '*Forbidden*'
    }
}
