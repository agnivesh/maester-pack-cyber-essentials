#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5007.ps1')

    function New-Row {
        param([string] $Id, [string] $Result)
        [pscustomobject]@{
            Id           = $Id
            Result       = $Result
            ReasonCode   = ''
            ReasonDetail = 'inner reason'
            HelpUrl      = "https://maester.dev/docs/tests/$Id"
            ResultDetail = [pscustomobject]@{ TestResult = "$Id result text" }
        }
    }
}

Describe 'MP.CE.5007 MFA for guests' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed }
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @() } }
    }

    It 'passes when Security Defaults are on' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $true } }

        Test-CeMfaForGuest | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Security Defaults are on' }
    }

    It 'is Investigate, not passed, without Entra ID P1 and with Security Defaults off' {
        Mock Get-MtLicenseInformation { 'Free' }

        Test-CeMfaForGuest | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate }
    }

    It 'passes when an all-users MFA policy passes, without asking MT.1016' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Passed } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }

        Test-CeMfaForGuest | Should -BeTrue
        Should -Invoke Invoke-MtTest -Times 0 -Exactly -ParameterFilter { $Id -eq 'MT.1016' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -match 'every guest' }
    }

    It 'is Investigate, not passed, when only MT.1016 passes' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Passed } -ParameterFilter { $Id -eq 'MT.1016' }

        Test-CeMfaForGuest | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'MT\.1016 result text' }
    }

    It 'fails, noting per-user MFA, when neither the all-users policy nor MT.1016 passes' {
        Test-CeMfaForGuest | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'MT.1016' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            -not $Investigate -and $Result -match 'Per-user MFA is not read' -and $Result -match 'every guest'
        }
    }

    It 'skips, and gives no verdict, when the Conditional Access test is skipped' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Skipped }

        Test-CeMfaForGuest | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed read of Security Defaults end the check as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeMfaForGuest } | Should -Throw '*Forbidden*'
    }
}

Describe 'MP.CE.5007 when the all-users MFA policy has exclusions' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Passed } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @('group g-sales') } }
    }

    It 'asks MT.1016 and is Investigate with the exclusions, never passed, when it is <Inner>' -ForEach @(
        @{ Inner = 'Passed' }
        @{ Inner = 'Failed' }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq 'MT.1016' }

        Test-CeMfaForGuest | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'MT.1016' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'group g-sales' -and $Result -match 'MT\.1016 result text' }
    }

    It 'throws with the reason when CIS.M365.5.2.2.2 ends with an error' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Error } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }

        { Test-CeMfaForGuest } | Should -Throw '*CIS.M365.5.2.2.2 ended with an error*inner reason*'
    }
}
