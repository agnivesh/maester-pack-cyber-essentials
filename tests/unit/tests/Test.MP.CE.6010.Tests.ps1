#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6010.ps1')

    $recent = (Get-Date).ToUniversalTime().AddDays(-2).ToString('o')
    $old = (Get-Date).ToUniversalTime().AddDays(-20).ToString('o')
    function New-IntuneDevice {
        param([string] $Name, [string] $EntraId, [string] $Os = 'Windows', [string] $LastSync = $recent)
        [pscustomobject]@{ id = "i-$Name"; deviceName = $Name; operatingSystem = $Os; azureADDeviceId = $EntraId; lastSyncDateTime = $LastSync }
    }
    function New-DefenderDevice {
        param([string] $Name, [string] $EntraId, [string] $Status = 'Onboarded')
        [pscustomobject]@{ DeviceId = "m-$Name"; DeviceName = "$Name.contoso.local"; AadDeviceId = $EntraId; OnboardingStatus = $Status }
    }
}

Describe 'MP.CE.6010 Intune devices onboarded to Defender' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest {
            @(
                New-IntuneDevice -Name 'pc-01' -EntraId 'aaaa'
                New-IntuneDevice -Name 'mac-01' -EntraId 'bbbb' -Os 'macOS'
                New-IntuneDevice -Name 'phone-01' -EntraId 'cccc' -Os 'iOS'
            )
        } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }
        Mock Invoke-MtGraphSecurityQuery { @((New-DefenderDevice -Name 'pc-01' -EntraId 'aaaa'), (New-DefenderDevice -Name 'mac-01' -EntraId 'bbbb')) }
    }

    It 'passes when every active Windows and macOS device is onboarded' {
        Test-CeDefenderOnboardedDevice | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All 2 active' }
    }

    It 'marks Investigate and lists a device Defender does not see' {
        Mock Invoke-MtGraphSecurityQuery { @(New-DefenderDevice -Name 'pc-01' -EntraId 'aaaa') }

        Test-CeDefenderOnboardedDevice | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match '1 of 2' -and $Result -match 'mac-01 \| macOS \| Not seen by Defender' }
    }

    It 'marks Investigate when Defender reports a device as not onboarded' {
        Mock Invoke-MtGraphSecurityQuery { @((New-DefenderDevice -Name 'pc-01' -EntraId 'aaaa' -Status 'Can be onboarded'), (New-DefenderDevice -Name 'mac-01' -EntraId 'bbbb')) }

        Test-CeDefenderOnboardedDevice | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'pc-01 \| Windows \| Can be onboarded' }
    }

    It 'asks to investigate an onboarded device matched by name only' {
        Mock Invoke-MtGraphSecurityQuery { @((New-DefenderDevice -Name 'pc-01' -EntraId 'aaaa'), (New-DefenderDevice -Name 'mac-01' -EntraId '')) }

        Test-CeDefenderOnboardedDevice | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'by name only' -and $Result -match 'mac-01' }
    }

    It 'asks to investigate, and does not pass, when Defender reports no devices' {
        Mock Invoke-MtGraphSecurityQuery { @() }

        Test-CeDefenderOnboardedDevice | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'reports no devices' }
    }

    It 'asks to investigate when advanced hunting cannot be read' {
        Mock Invoke-MtGraphSecurityQuery { throw 'Failed to resolve table expression named DeviceInfo' }

        Test-CeDefenderOnboardedDevice | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'DeviceInfo' }
    }

    It 'skips when Intune has no active Windows or macOS device' {
        Mock Invoke-MtGraphRequest { @(New-IntuneDevice -Name 'phone-01' -EntraId 'cccc' -Os 'iOS') } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CeDefenderOnboardedDevice | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        Should -Invoke Invoke-MtGraphSecurityQuery -Times 0
    }

    It 'leaves out devices not seen within ActiveWithinDays and queries that period' {
        Mock Invoke-MtGraphRequest { @((New-IntuneDevice -Name 'pc-01' -EntraId 'aaaa'), (New-IntuneDevice -Name 'pc-old' -EntraId 'dddd' -LastSync $old)) } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        Test-CeDefenderOnboardedDevice -ActiveWithinDays 10 | Should -BeTrue
        Should -Invoke Invoke-MtGraphSecurityQuery -Times 1 -ParameterFilter { $Timespan -eq 'P10D' }
    }

    It 'compares check-in times in UTC when the local time zone is <Zone>' -ForEach @(
        @{ Zone = 'Pacific/Honolulu'; Hours = 2; Counted = $true }
        @{ Zone = 'Pacific/Kiritimati'; Hours = -2; Counted = $false }
    ) {
        $savedZone = $env:TZ
        try {
            $env:TZ = $Zone
            [System.TimeZoneInfo]::ClearCachedData()
            $lastSync = (Get-Date).ToUniversalTime().AddDays(-10).AddHours($Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
            Mock Invoke-MtGraphRequest { @(New-IntuneDevice -Name 'pc-01' -EntraId 'aaaa' -LastSync $lastSync) } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

            $result = Test-CeDefenderOnboardedDevice -ActiveWithinDays 10
        } finally {
            $env:TZ = $savedZone
            [System.TimeZoneInfo]::ClearCachedData()
        }

        if ($Counted) {
            $result | Should -BeTrue
        } else {
            $result | Should -BeNullOrEmpty
            Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' }
        }
    }

    It 'limits the device table and says how many were left out' {
        Mock Invoke-MtGraphSecurityQuery { @(New-DefenderDevice -Name 'other' -EntraId 'zzzz') }

        Test-CeDefenderOnboardedDevice -MaximumDevicesShown 1 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Showing 1 of 2 devices' }
    }

    It 'lets a failed Intune read end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'deviceManagement/managedDevices' }

        { Test-CeDefenderOnboardedDevice } | Should -Throw '*Forbidden*'
    }
}
