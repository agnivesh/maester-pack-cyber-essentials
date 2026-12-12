#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeManagedDevice.ps1')

    function New-Device {
        param([string] $Id = 'd1', [string] $OperatingSystem = 'Windows')
        [pscustomobject]@{
            id                = $Id
            deviceName        = "dev-$Id"
            operatingSystem   = $OperatingSystem
            osVersion         = '10.0.26200.1'
            lastSyncDateTime  = '2026-12-01T10:00:00Z'
            userPrincipalName = 'ann@contoso.com'
            azureADDeviceId   = 'entra-1'
        }
    }
}

Describe 'Get-CeManagedDevice' {
    It 'reads managedDevices once from v1.0 with every field a caller needs' {
        Mock Invoke-MtGraphRequest { New-Device }

        $device = Get-CeManagedDevice
        $device.Id | Should -Be 'd1'
        $device.DeviceName | Should -Be 'dev-d1'
        $device.OperatingSystem | Should -Be 'Windows'
        $device.OsVersion | Should -Be '10.0.26200.1'
        $device.LastSyncDateTime | Should -Be '2026-12-01T10:00:00Z'
        $device.UserPrincipalName | Should -Be 'ann@contoso.com'
        $device.AzureADDeviceId | Should -Be 'entra-1'
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'deviceManagement/managedDevices' -and $ApiVersion -eq 'v1.0' -and -not $Filter -and
            (@('id', 'deviceName', 'operatingSystem', 'osVersion', 'lastSyncDateTime', 'userPrincipalName', 'azureADDeviceId') |
                Where-Object { $_ -notin $Select }).Count -eq 0
        }
    }

    It 'maps <OperatingSystem> to the <Platform> platform' -ForEach @(
        @{ OperatingSystem = 'Windows'; Platform = 'Windows' }
        @{ OperatingSystem = 'Windows Holographic'; Platform = 'Windows' }
        @{ OperatingSystem = 'iOS'; Platform = 'iOS' }
        @{ OperatingSystem = 'iPadOS'; Platform = 'iOS' }
        @{ OperatingSystem = 'macOS'; Platform = 'macOS' }
        @{ OperatingSystem = 'Android'; Platform = 'Android' }
        @{ OperatingSystem = 'AndroidEnterprise'; Platform = 'Android' }
        @{ OperatingSystem = 'Linux'; Platform = 'Other' }
        @{ OperatingSystem = ''; Platform = 'Other' }
    ) {
        Mock Invoke-MtGraphRequest { New-Device -OperatingSystem $OperatingSystem }

        (Get-CeManagedDevice).Platform | Should -Be $Platform
    }

    It 'drops rows without an ID and returns nothing when Intune has no device' {
        Mock Invoke-MtGraphRequest { (New-Device -Id ''), $null, (New-Device -Id 'd2') }
        @(Get-CeManagedDevice).Id | Should -Be @('d2')

        Mock Invoke-MtGraphRequest { }
        @(Get-CeManagedDevice).Count | Should -Be 0
    }

    It 'throws when the request fails' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Get-CeManagedDevice } | Should -Throw '*Forbidden*'
    }
}
