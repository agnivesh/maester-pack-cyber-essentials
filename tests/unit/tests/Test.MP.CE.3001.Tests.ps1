#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $pack = Join-Path $PSScriptRoot '../../../pack'
    Get-ChildItem (Join-Path $pack 'helpers') -Filter '*.ps1' | ForEach-Object { . $_.FullName }
    . (Join-Path $pack 'tests/Test.MP.CE.3001.ps1')

    function New-User {
        param(
            [string] $Upn,
            [int] $CreatedDaysAgo = 400,
            [Nullable[int]] $LastSuccessDaysAgo = 10,
            [Nullable[int]] $LastAttemptDaysAgo = $null,
            [string] $Id = [guid]::NewGuid().ToString()
        )
        $now = [datetime]::UtcNow
        [pscustomobject]@{
            id                = $Id
            userPrincipalName = $Upn
            accountEnabled    = $true
            userType          = 'Member'
            createdDateTime   = $now.AddDays(-$CreatedDaysAgo).ToString('o')
            signInActivity    = [pscustomobject]@{
                lastSuccessfulSignInDateTime = if ($null -ne $LastSuccessDaysAgo) { $now.AddDays(-$LastSuccessDaysAgo).ToString('o') }
                lastSignInDateTime           = if ($null -ne $LastAttemptDaysAgo) { $now.AddDays(-$LastAttemptDaysAgo).ToString('o') }
            }
        }
    }

    function New-GraphError {
        param([int] $StatusCode)
        $exception = [System.Exception]::new("Response status code does not indicate success: $StatusCode")
        $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $StatusCode })
        throw [System.Management.Automation.ErrorRecord]::new($exception, 'GraphError', 'NotSpecified', $null)
    }
}

Describe 'MP.CE.3001 inactive member accounts' {
    BeforeEach {
        Mock Add-MtTestResultDetail { }
    }

    It 'passes when every account signed in successfully within 90 days' {
        Mock Invoke-MtGraphRequest { New-User -Upn 'a@contoso.com'; New-User -Upn 'b@contoso.com' -LastSuccessDaysAgo 89 } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All 2 enabled member accounts' }
    }

    It 'asks Graph for enabled members with their sign-in activity' {
        Mock Invoke-MtGraphRequest { New-User -Upn 'a@contoso.com' } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Out-Null
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter {
            $RelativeUri -eq 'users' -and $Filter -eq "accountEnabled eq true and userType eq 'Member'" -and $Select -contains 'signInActivity'
        }
    }

    It 'marks Investigate and lists an account with no successful sign-in for 90 days' {
        Mock Invoke-MtGraphRequest {
            New-User -Upn 'active@contoso.com'
            New-User -Upn 'stale@contoso.com' -LastSuccessDaysAgo 200
            New-User -Upn 'never@contoso.com' -LastSuccessDaysAgo $null
        } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter {
            $Investigate -and $Result -match '2 of 3 enabled member accounts' -and $Result -match '\| stale\\@contoso\.com \|' -and
            $Result -match '\| never\\@contoso\.com \| .* \| None recorded \|' -and $Result -notmatch 'active\\@'
        }
    }

    It 'reads the last successful sign-in, not a recent failed attempt' {
        Mock Invoke-MtGraphRequest { New-User -Upn 'sprayed@contoso.com' -LastSuccessDaysAgo 200 -LastAttemptDaysAgo 1 } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeFalse
    }

    It 'does not count an account created within the window' {
        Mock Invoke-MtGraphRequest {
            New-User -Upn 'old@contoso.com'
            New-User -Upn 'new@contoso.com' -CreatedDaysAgo 5 -LastSuccessDaysAgo $null
        } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeTrue
    }

    It 'uses MaximumInactiveDays' {
        Mock Invoke-MtGraphRequest { New-User -Upn 'a@contoso.com' -LastSuccessDaysAgo 40 } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount -MaximumInactiveDays 30 | Should -BeFalse
        Test-CeInactiveMemberAccount -MaximumInactiveDays 60 | Should -BeTrue
    }

    It 'limits the table with MaximumUsersShown' {
        Mock Invoke-MtGraphRequest { 1..3 | ForEach-Object { New-User -Upn "u$_@contoso.com" -LastSuccessDaysAgo (100 + $_) } } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount -MaximumUsersShown 2 | Should -BeFalse
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'Showing 2 of 3 accounts' -and $Result -notmatch 'u1@contoso' }
    }

    It 'leaves out emergency-access users named by Id or UserPrincipalName' {
        $script:breakGlassId = [guid]::NewGuid().ToString()
        Mock Invoke-MtGraphRequest {
            New-User -Upn 'active@contoso.com'
            New-User -Upn 'bg1@contoso.com' -LastSuccessDaysAgo $null -Id $script:breakGlassId
            New-User -Upn 'BG2@contoso.com' -LastSuccessDaysAgo $null
        } -ParameterFilter { $RelativeUri -eq 'users' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = 'bg2-object-id' } } -ParameterFilter { $RelativeUri -eq 'users' -and $Filter -eq "userPrincipalName eq 'bg2@contoso.com'" }
        $accounts = @(@{ Id = $script:breakGlassId; Type = 'User' }, @{ UserPrincipalName = 'bg2@contoso.com' })
        Test-CeInactiveMemberAccount -EmergencyAccessAccounts $accounts | Should -BeTrue
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $Result -match 'All 1 enabled' -and $Result -match '2 emergency-access' }
    }

    It 'leaves out the members of an emergency-access group, found by mail address' {
        $script:emergencyMemberId = [guid]::NewGuid().ToString()
        $script:emergencyGroupId = [guid]::NewGuid().ToString()
        Mock Invoke-MtGraphRequest { New-User -Upn 'active@contoso.com'; New-User -Upn 'bg@contoso.com' -LastSuccessDaysAgo $null -Id $script:emergencyMemberId } -ParameterFilter { $RelativeUri -eq 'users' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $script:emergencyGroupId } } -ParameterFilter { $RelativeUri -eq 'groups' }
        Mock Get-MtGroupMember { [pscustomobject]@{ id = $script:emergencyMemberId } } -ParameterFilter { $GroupId -eq $script:emergencyGroupId -and $Recursive }

        Test-CeInactiveMemberAccount -EmergencyAccessAccounts @(@{ UserPrincipalName = 'breakglass@contoso.com'; Type = 'Group' }) | Should -BeTrue
        Should -Invoke Invoke-MtGraphRequest -Times 1 -ParameterFilter { $RelativeUri -eq 'groups' -and $Filter -eq "mail eq 'breakglass@contoso.com'" }
    }

    It 'throws when a configured emergency-access group does not exist' {
        Mock Invoke-MtGraphRequest { New-User -Upn 'active@contoso.com' } -ParameterFilter { $RelativeUri -eq 'users' }
        Mock Get-MtGroupMember { $null }

        { Test-CeInactiveMemberAccount -EmergencyAccessAccounts @(@{ Id = [guid]::NewGuid().ToString(); Type = 'Group' }) } | Should -Throw '*was not found*'
    }

    It 'skips when every enabled member is an emergency-access account' {
        Mock Invoke-MtGraphRequest { New-User -Upn 'bg@contoso.com' -LastSuccessDaysAgo $null } -ParameterFilter { $RelativeUri -eq 'users' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = 'bg-object-id' } } -ParameterFilter { $RelativeUri -eq 'users' -and $Filter -eq "userPrincipalName eq 'bg@contoso.com'" }

        Test-CeInactiveMemberAccount -EmergencyAccessAccounts @(@{ UserPrincipalName = 'bg@contoso.com' }) | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'emergency-access' }
    }

    It 'skips, and gives no verdict, when Graph returns no users' {
        Mock Invoke-MtGraphRequest { @() } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'no enabled member accounts' }
    }

    It 'skips when no user carries sign-in activity' {
        Mock Invoke-MtGraphRequest {
            [pscustomobject]@{ id = '1'; userPrincipalName = 'a@contoso.com'; accountEnabled = $true; createdDateTime = '2020-01-01T00:00:00Z'; signInActivity = $null }
        } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'Custom' -and $SkippedCustomReason -match 'P1' }
    }

    It 'skips as NotAuthorized when Graph answers <Code>' -ForEach @(@{ Code = 401 }, @{ Code = 403 }) {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode $Code } -ParameterFilter { $RelativeUri -eq 'users' }

        Test-CeInactiveMemberAccount | Should -BeNullOrEmpty
        Should -Invoke Add-MtTestResultDetail -Times 1 -ParameterFilter { $SkippedBecause -eq 'NotAuthorized' }
    }

    It 'lets any other Graph error end the test as an error' {
        Mock Invoke-MtGraphRequest { New-GraphError -StatusCode 500 } -ParameterFilter { $RelativeUri -eq 'users' }

        { Test-CeInactiveMemberAccount } | Should -Throw '*500*'
    }
}
