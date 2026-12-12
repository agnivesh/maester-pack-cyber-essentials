#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    . (Join-Path $PSScriptRoot '../../../pack/helpers/Get-CeEmergencyAccessIdentifier.ps1')

    $script:groupId = '11111111-1111-1111-1111-111111111111'
}

Describe 'Get-CeEmergencyAccessIdentifier' {
    BeforeEach {
        Mock Invoke-MtGraphRequest { throw 'Unexpected Graph request' }
        Mock Get-MtGroupMember { throw 'Unexpected group read' }
    }

    It 'returns an empty case-insensitive set for <Case>' -ForEach @(
        @{ Case = 'no accounts'; Value = @() }
        @{ Case = 'null'; Value = $null }
        @{ Case = 'empty entries'; Value = @($null, @{}) }
    ) {
        $keys = Get-CeEmergencyAccessIdentifier -Account $Value
        $null -eq $keys | Should -BeFalse -Because 'an empty set is still returned as one object'
        , $keys | Should -BeOfType [System.Collections.Generic.HashSet[string]]
        $keys.Count | Should -Be 0
    }

    It 'adds both the Id and the user principal name of a user given both, comparing without case, without a lookup' {
        $keys = Get-CeEmergencyAccessIdentifier -Account @(
            [pscustomobject]@{ Id = 'bg1-id'; UserPrincipalName = 'BG1@contoso.com' }
            @{ Id = 'bg2-id'; Type = 'User' }
        )

        @($keys | Sort-Object) | Should -Be @('bg1-id', 'BG1@contoso.com', 'bg2-id')
        $keys.Contains('bg1@CONTOSO.com') | Should -BeTrue
        Should -Invoke Invoke-MtGraphRequest -Times 0
    }

    It 'looks up the object ID of a user given only by user principal name, escaping quotes' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = 'obrien-id' } } -ParameterFilter { $RelativeUri -eq 'users' }

        $keys = Get-CeEmergencyAccessIdentifier -Account @(@{ UserPrincipalName = "o'brien@contoso.com"; Type = 'User' })
        @($keys | Sort-Object) | Should -Be @("o'brien@contoso.com", 'obrien-id')
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'users' -and $Filter -eq "userPrincipalName eq 'o''brien@contoso.com'" -and $Select -contains 'id'
        }
    }

    It 'throws when a user given by user principal name is not found' {
        Mock Invoke-MtGraphRequest { } -ParameterFilter { $RelativeUri -eq 'users' }

        { Get-CeEmergencyAccessIdentifier -Account @(@{ UserPrincipalName = 'gone@contoso.com' }) } |
            Should -Throw "*emergency-access user 'gone@contoso.com' was not found*Correct the EmergencyAccessAccounts setting*"
    }

    It 'lets a failed user lookup throw' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'users' }

        { Get-CeEmergencyAccessIdentifier -Account @(@{ UserPrincipalName = 'bg@contoso.com' }) } | Should -Throw '*Forbidden*'
    }

    It 'adds a group given by Id, and the IDs and user principal names of its nested members' {
        Mock Get-MtGroupMember {
            [pscustomobject]@{ id = 'm1'; userPrincipalName = 'm1@contoso.com' }
            [pscustomobject]@{ id = 'm2' }
        } -ParameterFilter { $GroupId -eq $script:groupId -and $Recursive }

        $keys = Get-CeEmergencyAccessIdentifier -Account @([pscustomobject]@{ Id = $script:groupId; Type = 'Group' })
        @($keys | Sort-Object) | Should -Be @($script:groupId, 'm1', 'm1@contoso.com', 'm2')
        Should -Invoke Invoke-MtGraphRequest -Times 0
    }

    It 'looks up a group given by mail address, escaping quotes, and adds its object ID' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $script:groupId } } -ParameterFilter { $RelativeUri -eq 'groups' }
        Mock Get-MtGroupMember { [pscustomobject]@{ id = 'm1' } } -ParameterFilter { $GroupId -eq $script:groupId }

        $keys = Get-CeEmergencyAccessIdentifier -Account @(@{ UserPrincipalName = "o'brien@contoso.com"; Type = 'group' })
        @($keys | Sort-Object) | Should -Be @($script:groupId, 'm1')
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter { $RelativeUri -eq 'groups' -and $Filter -eq "mail eq 'o''brien@contoso.com'" }
    }

    It 'throws when a group given by mail address is not found' {
        Mock Invoke-MtGraphRequest { } -ParameterFilter { $RelativeUri -eq 'groups' }

        { Get-CeEmergencyAccessIdentifier -Account @(@{ UserPrincipalName = 'bg@contoso.com'; Type = 'Group' }) } | Should -Throw '*bg@contoso.com*was not found*'
    }

    It 'throws when the members of a group cannot be read' {
        Mock Get-MtGroupMember { $null }

        { Get-CeEmergencyAccessIdentifier -Account @(@{ Id = $script:groupId; Type = 'Group' }) } | Should -Throw '*was not found*'
    }

    It 'skips a group entry with neither Id nor user principal name' {
        (Get-CeEmergencyAccessIdentifier -Account @(@{ Type = 'Group' })).Count | Should -Be 0
    }

    It 'lets a failed group lookup throw' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' } -ParameterFilter { $RelativeUri -eq 'groups' }

        { Get-CeEmergencyAccessIdentifier -Account @(@{ UserPrincipalName = 'bg@contoso.com'; Type = 'Group' }) } | Should -Throw '*Forbidden*'
    }
}
