#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $helpers = Join-Path $PSScriptRoot '../../../pack/helpers'
    . (Join-Path $helpers 'Get-CeDirectoryObjectName.ps1')
    . (Join-Path $helpers 'Test-CeGraphAccessDenied.ps1')

    $u1 = '11111111-1111-1111-1111-111111111111'
    $g1 = '22222222-2222-2222-2222-222222222222'
}

Describe 'Get-CeDirectoryObjectName' {
    It 'names a user "display name (UPN)"' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $u1; displayName = 'Ann Smith'; userPrincipalName = 'ann@contoso.com' } } -ParameterFilter { $RelativeUri -eq 'users' }

        $names = Get-CeDirectoryObjectName -Id $u1 -Collection users
        $names[$u1] | Should -Be 'Ann Smith (ann@contoso.com)'
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter { $Filter -eq "id in ('$u1')" -and $Select -contains 'userPrincipalName' }
    }

    It 'names a group by its display name, without asking for a UPN' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $g1; displayName = 'Sales' } } -ParameterFilter { $RelativeUri -eq 'groups' }

        (Get-CeDirectoryObjectName -Id $g1 -Collection groups)[$g1] | Should -Be 'Sales'
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter { $Select -notcontains 'userPrincipalName' }
    }

    It 'returns names raw, for the caller to escape' {
        Mock Invoke-MtGraphRequest { [pscustomobject]@{ id = $g1; displayName = 'R&D | [team]' } }

        (Get-CeDirectoryObjectName -Id $g1 -Collection groups)[$g1] | Should -Be 'R&D | [team]'
    }

    It 'never sends an ID that is not a GUID, and maps it to itself' {
        Mock Invoke-MtGraphRequest { }

        (Get-CeDirectoryObjectName -Id 'GuestsOrExternalUsers' -Collection users)['GuestsOrExternalUsers'] | Should -Be 'GuestsOrExternalUsers'
        Should -Invoke Invoke-MtGraphRequest -Times 0 -Exactly
    }

    It 'keeps the ID of an object that is not found' {
        Mock Invoke-MtGraphRequest { }

        (Get-CeDirectoryObjectName -Id $u1 -Collection users)[$u1] | Should -Be $u1
    }

    It 'reads 15 IDs per request' {
        $ids = 1..31 | ForEach-Object { [guid]::NewGuid().Guid }
        Mock Invoke-MtGraphRequest { }

        Get-CeDirectoryObjectName -Id $ids -Collection users | Out-Null
        Should -Invoke Invoke-MtGraphRequest -Times 3 -Exactly
    }

    It 'keeps every ID when the read is refused' {
        Mock Invoke-MtGraphRequest { throw 'Forbidden' }
        Mock Test-CeGraphAccessDenied { $true }

        (Get-CeDirectoryObjectName -Id $u1 -Collection users)[$u1] | Should -Be $u1
    }

    It 'throws on any other read failure' {
        Mock Invoke-MtGraphRequest { throw 'Service unavailable' }
        Mock Test-CeGraphAccessDenied { $false }

        { Get-CeDirectoryObjectName -Id $u1 -Collection users } | Should -Throw '*Service unavailable*'
    }

    It 'returns an empty map for no IDs without reading Graph' {
        Mock Invoke-MtGraphRequest { }

        (Get-CeDirectoryObjectName -Id @() -Collection groups).Count | Should -Be 0
        Should -Invoke Invoke-MtGraphRequest -Times 0 -Exactly
    }
}
