#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5001.ps1')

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

Describe 'MP.CE.5001 MFA for every user' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed }
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @() } }
    }

    It 'passes when Security Defaults are on' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $true } }

        Test-CeMfaForAllUser | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Security Defaults are on' }
    }

    It 'is Investigate, not passed, without Entra ID P1 and with Security Defaults off' {
        Mock Get-MtLicenseInformation { 'Free' }

        Test-CeMfaForAllUser | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate }
    }

    It 'asks CIS.M365.5.2.2.2 with Entra ID P1 and Security Defaults off: <Inner>' -ForEach @(
        @{ Inner = 'Passed'; Expected = $true }
        @{ Inner = 'Failed'; Expected = $false }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }

        Test-CeMfaForAllUser | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
    }

    It 'skips, and gives no verdict, when the Conditional Access test is skipped' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Skipped }

        Test-CeMfaForAllUser | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' }
    }

    It 'lets a failed read of Security Defaults end the check as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }

        { Test-CeMfaForAllUser } | Should -Throw '*Forbidden*'
    }
}

Describe 'MP.CE.5001 reads the policies CIS.M365.5.2.2.2 accepts' {
    BeforeAll {
        function New-Policy {
            param([string] $Name, [string[]] $ExcludeGroups = @(), [string[]] $Grant = @('mfa'))
            [pscustomobject]@{
                id            = [guid]::NewGuid().Guid
                displayName   = $Name
                state         = 'enabled'
                conditions    = [pscustomobject]@{
                    users          = [pscustomobject]@{ includeUsers = @('All'); excludeUsers = @(); excludeGroups = $ExcludeGroups }
                    applications   = [pscustomobject]@{ includeApplications = @('All') }
                    clientAppTypes = @('all')
                }
                grantControls = [pscustomobject]@{ operator = 'OR'; builtInControls = $Grant }
            }
        }
    }

    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Passed }
    }

    It 'is Investigate, not passed, when the CIS policy excludes a group and only an MFA-or-compliant-device policy excludes no one' {
        Mock Get-MtConditionalAccessPolicy {
            New-Policy -Name 'A: MFA for all users' -ExcludeGroups 'g-sales'
            New-Policy -Name 'B: MFA or compliant device' -Grant 'mfa', 'compliantDevice'
        }

        Test-CeMfaForAllUser | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'group g-sales' -and $Result -notmatch 'B: MFA or compliant device'
        }
    }

    It 'passes when the CIS policy excludes no one' {
        Mock Get-MtConditionalAccessPolicy { New-Policy -Name 'A: MFA for all users' }

        Test-CeMfaForAllUser | Should -BeTrue
    }
}
