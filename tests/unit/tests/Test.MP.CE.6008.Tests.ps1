#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.6008.ps1')

    function New-SafeLinksPolicy {
        param(
            [string] $Name,
            [bool] $Email = $true,
            [bool] $Teams = $true,
            [bool] $Office = $true,
            [bool] $ClickThrough = $false,
            [string] $RecommendedPolicyType = 'Custom',
            [bool] $IsBuiltInProtection = $false
        )
        [pscustomobject]@{
            Name                     = $Name
            EnableSafeLinksForEmail  = $Email
            EnableSafeLinksForTeams  = $Teams
            EnableSafeLinksForOffice = $Office
            ScanUrls                 = $true
            AllowClickThrough        = $ClickThrough
            RecommendedPolicyType    = $RecommendedPolicyType
            IsBuiltInProtection      = $IsBuiltInProtection
        }
    }

    function New-BuiltInRule {
        param([string] $State = 'Enabled', [string[]] $ExceptIfSentToMemberOf = @())
        [pscustomobject]@{
            Name                      = 'ATP Built-In Protection Rule'
            State                     = $State
            SafeLinksPolicy           = 'Built-In Protection Policy'
            ExceptIfSentTo            = $null
            ExceptIfSentToMemberOf    = $ExceptIfSentToMemberOf
            ExceptIfRecipientDomainIs = $null
        }
    }

    function Set-Exo {
        param([object[]] $Policy = @(), [object[]] $BuiltInRule = @(), [object[]] $PresetRule = @(), [object[]] $CustomRule = @())
        $script:exo = @{ SafeLinksPolicy = $Policy; ATPBuiltInProtectionRule = $BuiltInRule; ATPProtectionPolicyRule = $PresetRule; SafeLinksRule = $CustomRule }
    }
}

Describe 'MP.CE.6008 Safe Links' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Get-MtExo { $script:exo[$Request] }
        $script:builtInPolicy = New-SafeLinksPolicy -Name 'Built-In Protection Policy' -ClickThrough $true -IsBuiltInProtection $true
    }

    It 'passes on Built-in protection alone when it is on with no exceptions' {
        Set-Exo -Policy @($script:builtInPolicy) -BuiltInRule @(New-BuiltInRule)

        Test-CeSafeLinksPolicy | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Result -match 'Well done' -and $Result.Contains('| Built-in protection \(everyone else\) | Built-In Protection Policy | True | True | True | True | True | Yes |')
        }
    }

    It 'passes with a custom priority 0 policy that meets it and Built-in protection for everyone else' {
        Set-Exo -Policy @($script:builtInPolicy, (New-SafeLinksPolicy -Name 'Staff')) -BuiltInRule @(New-BuiltInRule) `
            -CustomRule @([pscustomobject]@{ Name = 'Staff rule'; Priority = 0; State = 'Enabled'; SafeLinksPolicy = 'Staff' })

        Test-CeSafeLinksPolicy | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result.Contains('Custom rule Staff rule \(priority 0\) | Staff |') }
    }

    It 'marks Investigate when an enabled <Layer> policy turns off Safe Links for <Setting>' -ForEach @(
        @{ Layer = 'custom'; Setting = 'Teams'; Weak = @{ Teams = $false } }
        @{ Layer = 'custom'; Setting = 'Office apps'; Weak = @{ Office = $false } }
        @{ Layer = 'Standard preset'; Setting = 'email'; Weak = @{ Email = $false } }
    ) {
        if ($Layer -eq 'custom') {
            Set-Exo -Policy @($script:builtInPolicy, (New-SafeLinksPolicy -Name 'Weak' @Weak)) -BuiltInRule @(New-BuiltInRule) `
                -CustomRule @([pscustomobject]@{ Name = 'Weak rule'; Priority = 0; State = 'Enabled'; SafeLinksPolicy = 'Weak' })
        } else {
            Set-Exo -Policy @($script:builtInPolicy, (New-SafeLinksPolicy -Name 'Standard Preset Security Policy1622650008019' -RecommendedPolicyType 'Standard' @Weak)) `
                -BuiltInRule @(New-BuiltInRule) -PresetRule @([pscustomobject]@{ Identity = 'Standard Preset Security Policy'; State = 'Enabled' })
        }

        Test-CeSafeLinksPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'does not turn on Safe Links' }
    }

    It 'ignores disabled custom rules and disabled presets' {
        Set-Exo -Policy @($script:builtInPolicy, (New-SafeLinksPolicy -Name 'Weak' -Teams $false)) -BuiltInRule @(New-BuiltInRule) `
            -CustomRule @([pscustomobject]@{ Name = 'Weak rule'; Priority = 0; State = 'Disabled'; SafeLinksPolicy = 'Weak' }) `
            -PresetRule @([pscustomobject]@{ Identity = 'Strict Preset Security Policy'; State = 'Disabled' })

        Test-CeSafeLinksPolicy | Should -BeTrue
    }

    It 'marks Investigate when Built-in protection is off and nothing else is enabled' {
        Set-Exo -Policy @($script:builtInPolicy) -BuiltInRule @(New-BuiltInRule -State 'Disabled')

        Test-CeSafeLinksPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'No Safe Links protection is on' }
    }

    It 'is Investigate when Built-in protection is off but an enabled preset meets it' {
        Set-Exo -Policy @(New-SafeLinksPolicy -Name 'Strict Preset Security Policy1642034872546' -RecommendedPolicyType 'Strict') `
            -BuiltInRule @(New-BuiltInRule -State 'Disabled') -PresetRule @([pscustomobject]@{ Identity = 'Strict Preset Security Policy'; State = 'Enabled' })

        Test-CeSafeLinksPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'Built-in protection is not on' -and $Result -match '\| Strict preset \|' }
    }

    It 'is Investigate, naming them, when Built-in protection has exceptions' {
        Set-Exo -Policy @($script:builtInPolicy) -BuiltInRule @(New-BuiltInRule -ExceptIfSentToMemberOf 'Executives')

        Test-CeSafeLinksPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'excludes Executives' }
    }

    It 'is Investigate, never passed, when the Built-in protection policy is not returned' {
        Set-Exo -BuiltInRule @(New-BuiltInRule)

        Test-CeSafeLinksPolicy | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Investigate -and $Result -match 'did not return' }
    }

    It 'skips, and gives no verdict, when nothing is configured or returned' {
        Set-Exo

        Test-CeSafeLinksPolicy | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'Defender for Office 365' }
    }

    It 'lets a failed read end the test as an error' {
        Mock Get-MtExo { throw 'Exchange Online is not connected' }

        { Test-CeSafeLinksPolicy } | Should -Throw '*not connected*'
    }
}
