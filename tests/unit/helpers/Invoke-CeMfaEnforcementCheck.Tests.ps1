#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $helpers = Join-Path $PSScriptRoot '../../../pack/helpers'
    . (Join-Path $helpers 'Invoke-CeBuiltInCheck.ps1')
    . (Join-Path $helpers 'Invoke-CeMfaEnforcementCheck.ps1')
    . (Join-Path $helpers 'Get-CeMfaPolicyExclusion.ps1')
    . (Join-Path $helpers 'Get-CeDirectoryObjectName.ps1')
    . (Join-Path $helpers 'Get-CeEmergencyAccessIdentifier.ps1')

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

Describe 'Invoke-CeMfaEnforcementCheck' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } }
        Mock Get-MtLicenseInformation { 'P1' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Passed }
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @() } }
    }

    It 'is Investigate for all users, not passed, when every all-users MFA policy excludes more than emergency access' {
        Mock Get-CeMfaPolicyExclusion {
            [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @('group 1111') }
            [pscustomobject]@{ Name = 'MFA second'; Id = 'p2'; Exclusions = @('user 2222', 'guest or external user types: b2bCollaborationGuest') }
        }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'group 1111' -and $Result -match 'user 2222' -and $Result -match 'MFA second'
        }
    }

    It 'passes the administrator check through CIS.M365.5.2.2.1 when every all-users policy has exclusions' {
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @('group 1111') } }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.1' | Should -BeTrue
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -match 'CIS\.M365\.5\.2\.2\.1 result text' }
    }

    It 'is Investigate with the all-users exclusions when every all-users policy has exclusions and <TestId> is <Inner>' -ForEach @(
        @{ TestId = 'CIS.M365.5.2.2.1'; Inner = 'Failed' }
        @{ TestId = 'CIS.M365.5.2.2.1'; Inner = 'Skipped' }
        @{ TestId = 'MT.1016'; Inner = 'Failed' }
        @{ TestId = 'MT.1016'; Inner = 'Investigate' }
        @{ TestId = 'MT.1016'; Inner = 'Passed' }
    ) {
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @('group 1111') } }
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq $TestId }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq $TestId }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'group 1111' -and $Result -match 'Every Conditional Access policy that requires MFA for all users excludes'
        }
    }

    It 'adds the guest caveat when MT.1016 passes but every all-users policy has exclusions' {
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = @('group 1111') } }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'MT.1016' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'MT\.1016 result text' -and $Result -match 'excludes no guests' -and $Result -notmatch 'did not pass\. MT\.1016'
        }
    }

    It 'passes when at least one all-users MFA policy excludes only emergency-access accounts' {
        Mock Get-CeMfaPolicyExclusion {
            [pscustomobject]@{ Name = 'Pilot'; Id = 'p1'; Exclusions = @('group 1111') }
            [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p2'; Exclusions = @() }
        }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate -and $Result -match 'excludes no one beyond the emergency-access accounts' }
    }

    It 'names CIS.M365.5.2.2.2 as plain text when its row has no help link (<Case>)' -ForEach @(
        @{ Case = 'pass'; Exclusions = @() }
        @{ Case = 'exclusions'; Exclusions = @('group 1111') }
    ) {
        Mock Invoke-MtTest { $row = New-Row -Id $Id -Result Passed; $row.HelpUrl = ''; $row }
        $script:exclusions = $Exclusions
        Mock Get-CeMfaPolicyExclusion { [pscustomobject]@{ Name = 'MFA for all users'; Id = 'p1'; Exclusions = $script:exclusions } }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match "built-in test CIS\.M365\.5\.2\.2\.2[ ,]" -and $Result -notmatch '\]\(\)' }
    }

    It 'is Investigate, saying no qualifying policy was confirmed, when CIS.M365.5.2.2.2 passed but no policy is read back' {
        Mock Get-CeMfaPolicyExclusion { }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'could not confirm a qualifying policy' -and $Result -notmatch 'Every Conditional Access policy'
        }
    }

    It 'runs <TestId> when CIS.M365.5.2.2.2 passed but no policy is read back: <Inner>' -ForEach @(
        @{ TestId = 'CIS.M365.5.2.2.1'; Inner = 'Passed'; Expected = $true }
        @{ TestId = 'CIS.M365.5.2.2.1'; Inner = 'Failed'; Expected = $false }
        @{ TestId = 'MT.1016'; Inner = 'Failed'; Expected = $false }
    ) {
        Mock Get-CeMfaPolicyExclusion { }
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq $TestId }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq $TestId }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            [bool]$Investigate -ne $Expected -and ($Expected -or $Result -match 'could not confirm a qualifying policy')
        }
    }

    It 'passes the emergency-access accounts on to the exclusion check' {
        $accounts = @([pscustomobject]@{ Id = 'b7d1'; Type = 'User' })

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' -EmergencyAccessAccounts $accounts | Out-Null
        Should -Invoke Get-CeMfaPolicyExclusion -Times 1 -Exactly -ParameterFilter { $EmergencyAccessAccounts[0].Id -eq 'b7d1' }
    }

    It 'runs CIS.M365.5.2.2.2 once when it fails' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
    }

    It 'reads Security Defaults from the beta policy endpoint' {
        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Out-Null
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'policies/identitySecurityDefaultsEnforcementPolicy' -and $ApiVersion -eq 'beta'
        }
    }

    It 'passes for <TestId> with <Plan> when Security Defaults are on, without running Conditional Access tests' -ForEach @(
        @{ TestId = 'CIS.M365.5.2.2.2'; Text = 'every user'; Plan = 'Free' }
        @{ TestId = 'CIS.M365.5.2.2.1'; Text = 'every administrator'; Plan = 'P1' }
        @{ TestId = 'CIS.M365.5.2.2.3'; Text = 'legacy authentication'; Plan = 'P2' }
        @{ TestId = 'MT.1016'; Text = 'guests'; Plan = 'Free' }
    ) {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $true } }
        Mock Get-MtLicenseInformation { $Plan }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Security Defaults are on' -and $Result -match $Text -and -not $Investigate }
        Should -Invoke Invoke-MtTest -Times 0 -Exactly
    }

    It 'marks <TestId> Investigate, never passed, without Entra ID P1 and with Security Defaults off' -ForEach @(
        @{ TestId = 'CIS.M365.5.2.2.2'; Text = 'per-user MFA is enforced for every user' }
        @{ TestId = 'CIS.M365.5.2.2.1'; Text = 'per-user MFA is enforced for every administrator' }
        @{ TestId = 'CIS.M365.5.2.2.3'; Text = 'blocks legacy authentication' }
        @{ TestId = 'MT.1016'; Text = 'per-user MFA is enforced for every guest' }
    ) {
        Mock Get-MtLicenseInformation { 'Free' }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId | Should -BeFalse
        Should -Invoke Get-MtLicenseInformation -Times 1 -Exactly -ParameterFilter { $Product -eq 'EntraID' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'Security Defaults are off' -and $Result -match $Text }
        Should -Invoke Invoke-MtTest -Times 0 -Exactly
    }

    It 'throws, never treating Security Defaults as off, when the setting reads as <Case>' -ForEach @(
        @{ Case = 'nothing'; Response = $null }
        @{ Case = 'no isEnabled value'; Response = [pscustomobject]@{ id = 'x' } }
        @{ Case = 'a string'; Response = [pscustomobject]@{ isEnabled = 'false' } }
    ) {
        $script:response = $Response
        Mock Invoke-MtGraphRequest { $script:response }

        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.3' } | Should -Throw '*Security Defaults setting could not be read*'
        Should -Invoke Invoke-MtTest -Times 0 -Exactly
        Should -Invoke Add-MtTestResultDetail -Times 0 -Exactly
    }

    It 'throws when the licence read returns <Case>' -ForEach @(
        @{ Case = 'nothing'; Value = $null }
        @{ Case = 'an empty string'; Value = '' }
    ) {
        $script:license = $Value
        Mock Get-MtLicenseInformation { $script:license }

        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' } | Should -Throw '*licence of the tenant could not be read*'
        Should -Invoke Invoke-MtTest -Times 0 -Exactly
    }

    It 'throws with the reason when the CIS.M365.5.2.2.2 pre-check ends with an error (<TestId>)' -ForEach @(
        @{ TestId = 'MT.1016' }
        @{ TestId = 'CIS.M365.5.2.2.1' }
        @{ TestId = 'CIS.M365.5.2.2.2' }
    ) {
        Mock Invoke-MtTest { $row = New-Row -Id $Id -Result Error; $row.ReasonCode = 'TestError'; $row } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }

        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId } | Should -Throw '*CIS.M365.5.2.2.2 ended with an error (TestError): inner reason*'
        Should -Invoke Invoke-MtTest -Times 0 -Exactly -ParameterFilter { $Id -ne 'CIS.M365.5.2.2.2' }
    }

    It 'throws when the CIS.M365.5.2.2.2 pre-check returns <Count> rows (<TestId>)' -ForEach @(
        @{ TestId = 'MT.1016'; Count = 0 }
        @{ TestId = 'MT.1016'; Count = 2 }
        @{ TestId = 'CIS.M365.5.2.2.2'; Count = 0 }
    ) {
        Mock Invoke-MtTest { if ($Count -gt 0) { 1..$Count | ForEach-Object { New-Row -Id 'CIS.M365.5.2.2.2' -Result Passed } } } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }

        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId } | Should -Throw "*CIS.M365.5.2.2.2 returned $Count results*"
        Should -Invoke Invoke-MtTest -Times 0 -Exactly -ParameterFilter { $Id -ne 'CIS.M365.5.2.2.2' }
    }

    It 'lets the Conditional Access test decide with Entra ID <Plan> and Security Defaults off: <Inner>' -ForEach @(
        @{ Plan = 'P1'; Inner = 'Passed'; Expected = $true }
        @{ Plan = 'P2'; Inner = 'Failed'; Expected = $false }
        @{ Plan = 'Governance'; Inner = 'Failed'; Expected = $false }
    ) {
        Mock Get-MtLicenseInformation { $Plan }
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' | Should -Be $Expected
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'CIS\.M365\.5\.2\.2\.2 result text' }
    }

    It 'skips with the Conditional Access test reason, and gives no verdict, when that test is skipped' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Skipped }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'MT.1016' | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'inner reason' }
    }

    It 'passes the administrator check when the all-users policy passes' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.1' | Should -BeTrue
        Should -Invoke Invoke-MtTest -Times 0 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Result -match 'covers every administrator' -and $Result -match 'CIS\.M365\.5\.2\.2\.2 result text'
        }
    }

    It 'falls back to the administrator-role policy when the all-users test is <AllUsers>' -ForEach @(
        @{ AllUsers = 'Failed' }
        @{ AllUsers = 'Skipped' }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $AllUsers } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.1' | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.1' }
    }

    It 'does not run the all-users test for legacy authentication' {
        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.3' | Should -BeTrue
        Should -Invoke Invoke-MtTest -Times 0 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.3' }
    }

    It 'passes the guest check when the all-users policy passes, without running MT.1016' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed } -ParameterFilter { $Id -eq 'MT.1016' }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'MT.1016' | Should -BeTrue
        Should -Invoke Invoke-MtTest -Times 0 -Exactly -ParameterFilter { $Id -eq 'MT.1016' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            -not $Investigate -and $Result -match 'covers every guest' -and $Result -match 'CIS\.M365\.5\.2\.2\.2 result text'
        }
    }

    It 'marks a passing MT.1016 Investigate, never passed, when the all-users test is <AllUsers>' -ForEach @(
        @{ AllUsers = 'Failed' }
        @{ AllUsers = 'Skipped' }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $AllUsers } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'MT.1016' | Should -BeFalse
        Should -Invoke Invoke-MtTest -Times 1 -Exactly -ParameterFilter { $Id -eq 'MT.1016' }
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            $Investigate -and $Result -match 'MT\.1016 result text' -and $Result -match 'excludes no guests'
        }
    }

    It 'keeps MT.1016 <Inner> when the all-users test fails' -ForEach @(
        @{ Inner = 'Failed'; Expected = $false }
        @{ Inner = 'Skipped'; Expected = $null }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed } -ParameterFilter { $Id -eq 'CIS.M365.5.2.2.2' }
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner } -ParameterFilter { $Id -eq 'MT.1016' }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'MT.1016' | Should -Be $Expected
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { -not $Investigate }
    }

    It 'notes that per-user MFA is not read when the Conditional Access test for <TestId> fails' -ForEach @(
        @{ TestId = 'CIS.M365.5.2.2.2'; Accounts = 'every user' }
        @{ TestId = 'CIS.M365.5.2.2.1'; Accounts = 'every administrator' }
        @{ TestId = 'MT.1016'; Accounts = 'every guest' }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Failed }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            -not $Investigate -and $Result -match "$([regex]::Escape($TestId)) result text" -and
            $Result -match 'Per-user MFA is not read' -and $Result -match $Accounts
        }
    }

    It 'adds no per-user MFA note when <Case>' -ForEach @(
        @{ Case = 'the all-users test passes'; TestId = 'CIS.M365.5.2.2.2'; Inner = 'Passed' }
        @{ Case = 'the legacy authentication test fails'; TestId = 'CIS.M365.5.2.2.3'; Inner = 'Failed' }
    ) {
        Mock Invoke-MtTest { New-Row -Id $Id -Result $Inner }

        Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId $TestId | Out-Null
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -notmatch 'Per-user MFA' }
    }

    It 'lets a failed read of <What> end the check as an error' -ForEach @(
        @{ What = 'Security Defaults'; Command = 'Invoke-MtGraphRequest' }
        @{ What = 'the licences'; Command = 'Get-MtLicenseInformation' }
    ) {
        Mock $Command { throw 'Forbidden' }

        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.2' } | Should -Throw '*Forbidden*'
        Should -Invoke Add-MtTestResultDetail -Times 0 -Exactly
    }

    It 'throws when the Conditional Access test ends with an error' {
        Mock Invoke-MtTest { New-Row -Id $Id -Result Error }

        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'CIS.M365.5.2.2.3' } | Should -Throw '*CIS.M365.5.2.2.3*'
    }

    It 'rejects a test ID that is not a known MFA check' {
        { Invoke-CeMfaEnforcementCheck -ConditionalAccessTestId 'MT.1007' } | Should -Throw
        Should -Invoke Invoke-MtGraphRequest -Times 0 -Exactly
    }
}
