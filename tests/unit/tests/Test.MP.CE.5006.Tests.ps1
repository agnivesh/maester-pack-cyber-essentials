#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.5006.ps1')

    function New-SignIn {
        param([string] $Upn, [string] $UserId = [guid]::NewGuid().Guid, [string] $App = 'Office 365 Exchange Online', [string] $UserType = 'member', [string] $Created = '2026-12-01T10:00:00Z')
        [pscustomobject]@{ userId = $UserId; userPrincipalName = $Upn; userDisplayName = $Upn; userType = $UserType; appDisplayName = $App; createdDateTime = $Created }
    }
}

Describe 'MP.CE.5006 single-factor sign-ins' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
        Mock Write-MtTestOutput { }
        Mock Write-MtTestProgress { }
        Mock Get-MtGroupMember { }
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }
        Mock Invoke-MtGraphRequest { New-SignIn -Upn 'any@contoso.com' } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -notmatch 'singleFactorAuthentication' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $false } } -ParameterFilter { $RelativeUri -eq 'policies/identitySecurityDefaultsEnforcementPolicy' }
    }

    It 'passes when users signed in and none needed only one factor' {
        Test-CeSingleFactorSignIn | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Well done' -and -not $Investigate }
    }

    It 'is Investigate, never passed, when the log holds no successful sign-in' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -notmatch 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'no successful interactive sign-in' }
    }

    It 'fails and summarises single-factor sign-ins by user' {
        Mock Invoke-MtGraphRequest {
            New-SignIn -Upn 'ann@contoso.com' -UserId 'u1' -App 'Outlook' -Created '2026-12-01T10:00:00Z'
            New-SignIn -Upn 'ann@contoso.com' -UserId 'u1' -App 'Teams' -Created '2026-12-05T10:00:00Z'
            New-SignIn -Upn 'ann@contoso.com' -UserId 'u1' -App 'Outlook' -Created '2026-12-03T10:00:00Z'
            New-SignIn -Upn 'bob@contoso.com' -UserId 'u2'
        } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn -Days 1 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter {
            -not $Investigate -and $Result -match '2 users signed in' -and $Result -match 'in 4 sign-ins' -and
            $Result -match '\| ann\\@contoso\.com \| member \| 3 \| Outlook, Teams \| 2026-12-05 \|' -and $Result -match 'bob'
        }
    }

    It 'is Investigate, not failed, when Security Defaults are on' {
        Mock Invoke-MtGraphRequest { New-SignIn -Upn 'ann@contoso.com' } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ isEnabled = $true } } -ParameterFilter { $RelativeUri -eq 'policies/identitySecurityDefaultsEnforcementPolicy' }

        Test-CeSingleFactorSignIn | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Investigate -and $Result -match 'Security Defaults are on' -and $Result -match 'ann\\@contoso\.com' }
    }

    It 'reads <Days> days as <Days> one-day requests that join up exactly, with full pages' -ForEach @(
        @{ Days = 30 }
        @{ Days = 3 }
    ) {
        $script:windows = [System.Collections.Generic.List[object]]::new()
        Mock Invoke-MtGraphRequest {
            $m = [regex]::Match($Filter, 'createdDateTime ge (\S+) and createdDateTime lt (\S+) and ')
            $script:windows.Add([pscustomobject]@{ From = [datetime]::Parse($m.Groups[1].Value).ToUniversalTime(); To = [datetime]::Parse($m.Groups[2].Value).ToUniversalTime(); Top = $QueryParameters['$top'] })
            @()
        } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn -Days $Days | Out-Null
        $script:windows.Count | Should -Be $Days
        foreach ($i in 1..($script:windows.Count - 1)) { $script:windows[$i].From | Should -Be $script:windows[$i - 1].To }
        ($script:windows[-1].To - $script:windows[0].From).TotalDays | Should -BeGreaterThan ($Days - 0.01)
        @($script:windows | Where-Object { $_.Top -ne 1000 }).Count | Should -Be 0
    }

    It 'reports progress for each of the <Days> days it reads' -ForEach @(@{ Days = 30 }, @{ Days = 3 }) {
        Test-CeSingleFactorSignIn -Days $Days | Out-Null
        Should -Invoke Write-MtTestOutput -Times 1 -Exactly -ParameterFilter { $Title -match 'sign-in log' }
        Should -Invoke Write-MtTestProgress -Times ($Days + 1) -Exactly -ParameterFilter { $Total -eq $Days }
        Should -Invoke Write-MtTestProgress -Times 1 -Exactly -ParameterFilter { $Completed -eq $Days -and $Total -eq $Days }
    }

    It 'adds up single-factor sign-ins from different days' {
        Mock Invoke-MtGraphRequest {
            if ($Filter -match "createdDateTime ge $([datetime]::UtcNow.AddDays(-2).ToString('yyyy-MM-dd'))") { New-SignIn -Upn 'ann@contoso.com' -UserId 'u1' }
            if ($Filter -match "createdDateTime ge $([datetime]::UtcNow.AddDays(-1).ToString('yyyy-MM-dd'))") { New-SignIn -Upn 'bob@contoso.com' -UserId 'u2' }
        } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn -Days 2 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match '2 users signed in' -and $Result -match 'ann' -and $Result -match 'bob' }
    }

    It 'lets a failure on one day end the test as an error, not pass it' {
        Mock Invoke-MtGraphRequest {
            if ($Filter -match "createdDateTime ge $([datetime]::UtcNow.AddDays(-1).ToString('yyyy-MM-dd'))") { throw 'The request was canceled due to the configured HttpClient.Timeout' }
        } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        { Test-CeSingleFactorSignIn -Days 3 } | Should -Throw '*HttpClient.Timeout*'
        Should -Invoke Add-MtTestResultDetail -Times 0 -Exactly
    }

    It 'asks the beta sign-in log for successful single-factor sign-ins in the last <Days> days' -ForEach @(
        @{ Days = 30 }
        @{ Days = 7 }
    ) {
        $expected = [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-dd')

        Test-CeSingleFactorSignIn -Days $Days | Out-Null
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'auditLogs/signIns' -and $ApiVersion -eq 'beta' -and
            $Filter -match "^createdDateTime ge $expected" -and
            $Filter -match "authenticationRequirement eq 'singleFactorAuthentication'" -and $Filter -match 'status/errorCode eq 0'
        }
    }

    It 'rejects a window longer than the 30 days Entra ID P1 keeps' {
        { Test-CeSingleFactorSignIn -Days 31 } | Should -Throw
    }

    It 'leaves out emergency-access accounts by Id, by user principal name and through groups' {
        Mock Get-MtGroupMember { [pscustomobject]@{ id = 'member-of-group'; userPrincipalName = 'bg3@contoso.com' } } -ParameterFilter { $GroupId -eq '11111111-1111-1111-1111-111111111111' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = 'bg2-object-id' } } -ParameterFilter { $RelativeUri -eq 'users' -and $Filter -eq "userPrincipalName eq 'bg2@contoso.com'" }
        Mock Invoke-MtGraphRequest {
            New-SignIn -Upn 'bg1@contoso.com' -UserId 'bg1-id'
            New-SignIn -Upn 'BG2@contoso.com' -UserId 'bg2-id'
            New-SignIn -Upn 'bg3@contoso.com' -UserId 'member-of-group'
        } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }
        $accounts = @(
            [pscustomobject]@{ Id = 'bg1-id'; Type = 'User' }
            @{ UserPrincipalName = 'bg2@contoso.com' }
            [pscustomobject]@{ Id = '11111111-1111-1111-1111-111111111111'; Type = 'Group' }
        )

        Test-CeSingleFactorSignIn -EmergencyAccessAccounts $accounts | Should -BeTrue
        Should -Invoke Get-MtGroupMember -Times 1 -Exactly -ParameterFilter { $Recursive }
    }

    It 'still counts other users when emergency-access accounts are excluded' {
        Mock Invoke-MtGraphRequest {
            New-SignIn -Upn 'bg1@contoso.com' -UserId 'bg1-id'
            New-SignIn -Upn 'ann@contoso.com' -UserId 'u1'
        } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn -EmergencyAccessAccounts @([pscustomobject]@{ Id = 'bg1-id' }) | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match '1 user signed in' -and $Result -match 'ann\\@' -and $Result -notmatch 'bg1' }
    }

    It 'throws when an emergency-access group given by mail address is not found' {
        Mock Invoke-MtGraphRequest { } -ParameterFilter { $RelativeUri -eq 'groups' }

        { Test-CeSingleFactorSignIn -EmergencyAccessAccounts @([pscustomobject]@{ UserPrincipalName = 'bg@contoso.com'; Type = 'Group' }) } |
            Should -Throw '*was not found*'
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter { $RelativeUri -eq 'groups' -and $Filter -eq "mail eq 'bg@contoso.com'" }
    }

    It 'counts guests unless IncludeGuests is false: <IncludeGuests>' -ForEach @(
        @{ IncludeGuests = $true; Expected = $false }
        @{ IncludeGuests = $false; Expected = $true }
    ) {
        Mock Invoke-MtGraphRequest { New-SignIn -Upn 'guest_fabrikam.com#EXT#@contoso.com' -UserType 'guest' } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn -IncludeGuests $IncludeGuests | Should -Be $Expected
    }

    It 'limits the user table and says how many were left out' {
        Mock Invoke-MtGraphRequest { 1..3 | ForEach-Object { New-SignIn -Upn "user$_@contoso.com" -UserId "u$_" } } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' -and $Filter -match 'singleFactorAuthentication' }

        Test-CeSingleFactorSignIn -MaximumUsersShown 2 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -Exactly -ParameterFilter { $Result -match 'Showing 2 of 3 users' -and $Result -notmatch 'user3@' }
    }

    It 'lets a failed read of the sign-in log end the test as an error' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'auditLogs/signIns' }

        { Test-CeSingleFactorSignIn } | Should -Throw '*Forbidden*'
    }
}
