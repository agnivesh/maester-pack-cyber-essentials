#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $helpers = Join-Path $PSScriptRoot '../../../pack/helpers'
    . (Join-Path $helpers 'Get-CeMfaPolicyExclusion.ps1')
    . (Join-Path $helpers 'Get-CeDirectoryObjectName.ps1')
    . (Join-Path $helpers 'Get-CeEmergencyAccessIdentifier.ps1')

    $script:groupId = '11111111-1111-1111-1111-111111111111'

    # A policy shaped like Graph returns it, which CIS.M365.5.2.2.2 accepts unless a test changes it.
    function New-Policy {
        param(
            [string] $Name = 'MFA for all users',
            [string[]] $ExcludeUsers = @(),
            [string[]] $ExcludeGroups = @(),
            [object] $ExcludeGuests = $null
        )
        [pscustomobject]@{
            id            = [guid]::NewGuid().Guid
            displayName   = $Name
            state         = 'enabled'
            conditions    = [pscustomobject]@{
                users                = [pscustomobject]@{
                    includeUsers                 = @('All')
                    excludeUsers                 = $ExcludeUsers
                    excludeGroups                = $ExcludeGroups
                    excludeRoles                 = @()
                    excludeGuestsOrExternalUsers = $ExcludeGuests
                }
                applications         = [pscustomobject]@{ includeApplications = @('All'); excludeApplications = @() }
                platforms            = $null
                locations            = $null
                devices              = $null
                clientAppTypes       = @('all')
                userRiskLevels       = @()
                signInRiskLevels     = @()
                insiderRiskLevels    = $null
                authenticationFlows  = $null
            }
            grantControls = [pscustomobject]@{
                operator                    = 'OR'
                builtInControls             = @('mfa')
                authenticationStrength      = $null
                termsOfUse                  = @()
                customAuthenticationFactors = @()
            }
        }
    }
}

Describe 'Get-CeMfaPolicyExclusion' {
    BeforeEach {
        Mock Invoke-MtGraphRequest { throw 'Unexpected Graph request' }
        Mock Get-MtGroupMember { throw 'Unexpected group read' }
    }

    It 'reports no exclusions for an all-users MFA policy that excludes no one' {
        Mock Get-MtConditionalAccessPolicy { New-Policy }

        $result = @(Get-CeMfaPolicyExclusion)
        $result.Count | Should -Be 1
        $result[0].Exclusions | Should -BeNullOrEmpty
    }

    It 'lists excluded users, groups and guest types that are not emergency access' {
        Mock Get-MtConditionalAccessPolicy {
            New-Policy -ExcludeUsers 'u-dept' -ExcludeGroups 'g-sales' -ExcludeGuests ([pscustomobject]@{ guestOrExternalUserTypes = 'b2bCollaborationGuest' })
        }

        $result = @(Get-CeMfaPolicyExclusion)
        $result[0].Exclusions | Should -Contain 'user u-dept'
        $result[0].Exclusions | Should -Contain 'group g-sales'
        $result[0].Exclusions | Should -Contain 'guest or external user types: b2bCollaborationGuest'
    }

    It 'accepts emergency-access users by Id or by the object ID of a user principal name, and groups by object ID' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = 'u-bg2' } } -ParameterFilter { $RelativeUri -eq 'users' -and $Filter -eq "userPrincipalName eq 'BG2@contoso.com'" }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $script:groupId } } -ParameterFilter { $RelativeUri -eq 'groups' }
        Mock Get-MtGroupMember { [pscustomobject]@{ id = 'u-member'; userPrincipalName = 'member@contoso.com' } }
        $accounts = @(
            [pscustomobject]@{ Id = 'u-bg1'; Type = 'User' }
            [pscustomobject]@{ UserPrincipalName = 'BG2@contoso.com'; Type = 'User' }
            [pscustomobject]@{ UserPrincipalName = 'breakglass@contoso.com'; Type = 'Group' }
        )
        Mock Get-MtConditionalAccessPolicy { New-Policy -ExcludeUsers 'u-bg1', 'u-bg2', 'u-member' -ExcludeGroups $script:groupId }

        $result = @(Get-CeMfaPolicyExclusion -EmergencyAccessAccounts $accounts)
        $result[0].Exclusions | Should -BeNullOrEmpty
    }

    It 'still lists a group that is not an emergency-access group' {
        Mock Get-MtGroupMember { [pscustomobject]@{ id = 'u-member' } }
        Mock Get-MtConditionalAccessPolicy { New-Policy -ExcludeGroups $script:groupId, 'g-other' }

        $result = @(Get-CeMfaPolicyExclusion -EmergencyAccessAccounts @([pscustomobject]@{ Id = $script:groupId; Type = 'Group' }))
        $result[0].Exclusions | Should -Be @('group g-other')
    }

    It 'counts an excludeGuestsOrExternalUsers condition only when it excludes someone: <Case>' -ForEach @(
        @{ Case = 'types none'; Guests = @{ guestOrExternalUserTypes = 'none' }; Expected = @() }
        @{ Case = 'types empty'; Guests = @{ guestOrExternalUserTypes = '' }; Expected = @() }
        @{ Case = 'all tenants, no types'; Guests = @{ guestOrExternalUserTypes = 'none'; externalTenants = @{ membershipKind = 'all' } }; Expected = @() }
        @{ Case = 'two types'; Guests = @{ guestOrExternalUserTypes = 'internalGuest,b2bCollaborationGuest' }; Expected = @('guest or external user types: internalGuest, b2bCollaborationGuest') }
        @{ Case = 'listed tenants'; Guests = @{ guestOrExternalUserTypes = 'none'; externalTenants = @{ membershipKind = 'enumerated'; members = @('t-1') } }; Expected = @('guest or external user types: none; tenants: t-1') }
    ) {
        $script:guests = [pscustomobject]$Guests
        Mock Get-MtConditionalAccessPolicy { New-Policy -ExcludeGuests $script:guests }

        @((Get-CeMfaPolicyExclusion)[0].Exclusions) | Should -Be $Expected
    }

    It 'does not let a looser policy with no exclusions stand in for the CIS policy that excludes a group' {
        Mock Get-MtConditionalAccessPolicy {
            New-Policy -Name 'A: CIS policy' -ExcludeGroups 'g-sales'
            $loose = New-Policy -Name 'B: MFA or compliant device'
            $loose.grantControls.builtInControls = @('mfa', 'compliantDevice')
            $loose
        }

        $result = @(Get-CeMfaPolicyExclusion)
        $result.Count | Should -Be 1
        $result[0].Name | Should -Be 'A: CIS policy'
        $result[0].Exclusions | Should -Be @('group g-sales')
    }

    It 'ignores a policy that <Case>' -ForEach @(
        @{ Case = 'is disabled'; Change = { param($p) $p.state = 'disabled' } }
        @{ Case = 'is report-only'; Change = { param($p) $p.state = 'enabledForReportingButNotEnforced' } }
        @{ Case = 'does not include all users'; Change = { param($p) $p.conditions.users.includeUsers = @('g-some') } }
        @{ Case = 'excludes a role other than the sync roles'; Change = { param($p) $p.conditions.users.excludeRoles = @('62e90394-69f5-4237-9190-012177145e10') } }
        @{ Case = 'does not include all apps'; Change = { param($p) $p.conditions.applications.includeApplications = @('Office365') } }
        @{ Case = 'excludes an app other than Rights Management'; Change = { param($p) $p.conditions.applications.excludeApplications = @('00000003-0000-0ff1-ce00-000000000000') } }
        @{ Case = 'does not require MFA'; Change = { param($p) $p.grantControls.builtInControls = @('compliantDevice') } }
        @{ Case = 'accepts MFA OR a compliant device'; Change = { param($p) $p.grantControls.builtInControls = @('mfa', 'compliantDevice') } }
        @{ Case = 'accepts an authentication strength OR terms of use'; Change = { param($p) $p.grantControls.builtInControls = @(); $p.grantControls.authenticationStrength = @{ id = 's1' }; $p.grantControls.termsOfUse = @('tou') } }
        @{ Case = 'accepts MFA OR a custom factor'; Change = { param($p) $p.grantControls.customAuthenticationFactors = @('cf') } }
        @{ Case = 'combines block with MFA'; Change = { param($p) $p.grantControls.builtInControls = @('block', 'mfa'); $p.grantControls.operator = 'AND' } }
        @{ Case = 'is limited to some platforms'; Change = { param($p) $p.conditions.platforms = @{ includePlatforms = @('android') } } }
        @{ Case = 'excludes a platform'; Change = { param($p) $p.conditions.platforms = @{ includePlatforms = @('all'); excludePlatforms = @('iOS') } } }
        @{ Case = 'is limited to some locations'; Change = { param($p) $p.conditions.locations = @{ includeLocations = @('loc-1') } } }
        @{ Case = 'excludes trusted locations'; Change = { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } } }
        @{ Case = 'has a device filter'; Change = { param($p) $p.conditions.devices = @{ deviceFilter = @{ mode = 'exclude'; rule = 'device.isCompliant -eq True' } } } }
        @{ Case = 'is limited to some client app types'; Change = { param($p) $p.conditions.clientAppTypes = @('browser') } }
        @{ Case = 'applies only to risky users'; Change = { param($p) $p.conditions.userRiskLevels = @('high') } }
        @{ Case = 'applies only to risky sign-ins'; Change = { param($p) $p.conditions.signInRiskLevels = @('medium', 'high') } }
        @{ Case = 'applies only to an insider risk level'; Change = { param($p) $p.conditions.insiderRiskLevels = 'elevated' } }
        @{ Case = 'applies only to some authentication flows'; Change = { param($p) $p.conditions.authenticationFlows = @{ transferMethods = 'deviceCodeFlow' } } }
    ) {
        $script:change = $Change
        Mock Get-MtConditionalAccessPolicy { $policy = New-Policy; & $script:change $policy; $policy }

        @(Get-CeMfaPolicyExclusion).Count | Should -Be 0
    }

    It 'counts a policy that <Case>' -ForEach @(
        @{ Case = 'requires an authentication strength instead of the MFA control'; Change = { param($p) $p.grantControls.builtInControls = @(); $p.grantControls.authenticationStrength = @{ id = 'phish-resistant' } } }
        @{ Case = 'requires MFA AND a compliant device'; Change = { param($p) $p.grantControls.builtInControls = @('mfa', 'compliantDevice'); $p.grantControls.operator = 'AND' } }
        @{ Case = 'excludes only Microsoft Rights Management Services'; Change = { param($p) $p.conditions.applications.excludeApplications = @('00000012-0000-0000-c000-000000000000') } }
        @{ Case = 'excludes only the directory synchronisation roles'; Change = { param($p) $p.conditions.users.excludeRoles = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0') } }
        @{ Case = 'includes all platforms and all locations'; Change = { param($p) $p.conditions.platforms = @{ includePlatforms = @('all') }; $p.conditions.locations = @{ includeLocations = @('All') } } }
        @{ Case = 'sets no client app types'; Change = { param($p) $p.conditions.clientAppTypes = @() } }
    ) {
        $script:change = $Change
        Mock Get-MtConditionalAccessPolicy { $policy = New-Policy; & $script:change $policy; $policy }

        @(Get-CeMfaPolicyExclusion).Count | Should -Be 1
    }

    It 'lets a failed policy read throw' {
        Mock Get-MtConditionalAccessPolicy { throw 'Forbidden' }

        { Get-CeMfaPolicyExclusion } | Should -Throw '*Forbidden*'
    }
}

Describe 'Get-CeMfaPolicyExclusion naming' {
    BeforeEach {
        $script:uid = '33333333-3333-3333-3333-333333333333'
        $script:gid = '44444444-4444-4444-4444-444444444444'
        Mock Get-MtConditionalAccessPolicy { New-Policy -ExcludeUsers $script:uid -ExcludeGroups $script:gid }
    }

    It 'labels excluded users and groups with their names and keeps the IDs' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $script:uid; displayName = 'Ann Smith'; userPrincipalName = 'ann@contoso.com' } } -ParameterFilter { $RelativeUri -eq 'users' }
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $script:gid; displayName = 'Sales' } } -ParameterFilter { $RelativeUri -eq 'groups' }

        $result = @(Get-CeMfaPolicyExclusion)
        $result[0].Exclusions | Should -Contain "user Ann Smith (ann@contoso.com) [$($script:uid)]"
        $result[0].Exclusions | Should -Contain "group Sales [$($script:gid)]"
    }

    It 'falls back to the IDs when the objects cannot be named' {
        Mock Invoke-MtGraphRequest { }

        $result = @(Get-CeMfaPolicyExclusion)
        $result[0].Exclusions | Should -Contain "user $($script:uid)"
        $result[0].Exclusions | Should -Contain "group $($script:gid)"
    }

    It 'does not look up names of emergency-access accounts' {
        Mock Invoke-MtGraphRequest { }
        $accounts = @([pscustomobject]@{ Id = $script:uid; Type = 'User' })

        Get-CeMfaPolicyExclusion -EmergencyAccessAccounts $accounts | Out-Null
        Should -Invoke Invoke-MtGraphRequest -Times 0 -Exactly -ParameterFilter { $RelativeUri -eq 'users' -and $Filter -match $script:uid }
    }
}
