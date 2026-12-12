#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '6.3.0' }

# Rules every test of the pack must follow. They read the pack's files and Maester's catalogue; nothing here
# connects to a tenant.

BeforeDiscovery {
    Import-Module Maester -ErrorAction Stop
    $packRoot = Join-Path $PSScriptRoot '../../pack'
    $script:tests = @(Get-MtTest -Path (Join-Path $packRoot 'tests'))
    $script:testCases = @($script:tests | ForEach-Object { @{ Test = $_; Id = $_.Id } })
}

BeforeAll {
    Import-Module Maester -ErrorAction Stop
    $packRoot = Join-Path $PSScriptRoot '../../pack'
    $manifest = Get-Content (Join-Path $packRoot 'maester-pack.json') -Raw | ConvertFrom-Json
    $frameworkDir = Join-Path $packRoot 'tests/frameworks'
    $ce = Get-Content (Join-Path $frameworkDir 'ncsc-cyber-essentials.json') -Raw | ConvertFrom-Json
    $cePlus = Get-Content (Join-Path $frameworkDir 'ncsc-cyber-essentials-plus.json') -Raw | ConvertFrom-Json
    $ceById = @{}
    foreach ($r in $ce.Requirements) { $ceById[$r.Id] = $r }
    $cePlusIds = @($cePlus.Requirements.Id)
    $taxonomy = Import-PowerShellDataFile (Join-Path (Get-Module Maester).ModuleBase 'assets/MaesterTaxonomy.psd1')

    function Get-CeRequirement {
        param($Test)
        @($Test.Control | Where-Object { $_ -like 'ncsc-cyber-essentials:*' } | ForEach-Object { $_.Split(':', 2)[1] })
    }

    function Get-WrappedTestId {
        param($Test)
        $source = Get-Content -LiteralPath $Test.File -Raw
        @([regex]::Matches($source, "Invoke-CeBuiltInCheck\s+-TestId\s+'([^']+)'") | ForEach-Object { $_.Groups[1].Value })
    }
}

Describe 'The pack' {
    It 'passes Test-MtPack with Low risk and no warnings' {
        $check = Test-MtPack $packRoot
        $check.Errors | Should -BeNullOrEmpty
        $check.Warnings | Should -BeNullOrEmpty
        $check.IsValid | Should -BeTrue
        $check.Risk | Should -Be 'Low'
    }

    It 'ships the MIT licence text with the pack' {
        $manifest.License | Should -Be 'MIT'
        $packLicence = Join-Path $packRoot 'LICENSE'
        Test-Path -LiteralPath $packLicence | Should -BeTrue
        (Get-FileHash $packLicence).Hash | Should -Be (Get-FileHash (Join-Path $packRoot '../LICENSE')).Hash -Because 'pack/LICENSE must match the repository LICENSE'
    }

    It 'keeps its permanent identity' {
        $manifest.Id | Should -Be 'agnivesh.cyber-essentials'
        $manifest.Guid | Should -Be 'c482229d-bd7b-4aa7-95fe-2e4b6889c90f'
        $manifest.Code | Should -Be 'CE'
    }

    It 'declares every Graph permission its tests name' {
        $named = @($tests.Permission | Where-Object { $_ -match '^Graph:(Scope|ApplicationScope|DelegatedScope):' } |
                ForEach-Object { ($_ -split '\s*\|\s*')[0].Split(':', 3)[2] } | Select-Object -Unique)
        $missing = @($named | Where-Object { $_ -notin $manifest.Uses.GraphScopes })
        $missing | Should -BeNullOrEmpty -Because 'Uses.GraphScopes in maester-pack.json must list them'
    }

    It 'declares every service its tests need' {
        $needed = @($tests.Service | Where-Object { $_ -and $_ -ne 'None' } | Select-Object -Unique)
        $missing = @($needed | Where-Object { $_ -notin $manifest.Uses.Services })
        $missing | Should -BeNullOrEmpty -Because 'Uses.Services in maester-pack.json must list them'
    }
}

Describe 'Test <Id>' -ForEach $testCases {
    BeforeAll {
        $requirements = @(Get-CeRequirement -Test $Test)
    }

    It 'is valid native test metadata' {
        $Test.Errors | Should -BeNullOrEmpty
        $Test.IsValid | Should -BeTrue
    }

    It 'has an ID in the MP.CE.<four digits> form' {
        $Test.Id | Should -Match '^MP\.CE\.[1-6]\d{3}$'
    }

    It 'maps to at least one Cyber Essentials question that the framework lists' {
        $requirements | Should -Not -BeNullOrEmpty
        foreach ($r in $requirements) { $ceById.ContainsKey($r) | Should -BeTrue -Because "$r must be an NCSC assessment question ID" }
        $Test.Benchmark.Framework | Should -Be 'ncsc-cyber-essentials'
    }

    It 'names only CE+ sub-tests the framework lists' {
        $plus = @($Test.Control | Where-Object { $_ -like 'ncsc-cyber-essentials-plus:*' } | ForEach-Object { $_.Split(':', 2)[1] })
        foreach ($p in $plus) { $p | Should -BeIn $cePlusIds }
    }

    It 'is tagged CE, CE+ and AutoFail to match its questions' {
        $Test.Tag | Should -Contain 'CE'
        $isPlus = @($Test.Control | Where-Object { $_ -like 'ncsc-cyber-essentials-plus:*' }).Count -gt 0
        $isAutoFail = @($requirements | Where-Object { $ceById[$_].AutoFail }).Count -gt 0
        ($Test.Tag -contains 'CE+') | Should -Be $isPlus -Because 'CE+ marks tests linked to a CE+ sub-test'
        ($Test.Tag -contains 'AutoFail') | Should -Be $isAutoFail -Because 'AutoFail marks tests of an automatic-fail question'
    }

    It 'is Critical when it checks an automatic-fail question' {
        if (@($requirements | Where-Object { $ceById[$_].AutoFail }).Count -gt 0) { $Test.Severity | Should -Be 'Critical' }
    }

    It 'uses Product, Feature, Area and ResourceType keys from the Maester taxonomy' {
        $product = $taxonomy.Products | Where-Object Key -EQ $Test.Product
        $product | Should -Not -BeNullOrEmpty -Because "'$($Test.Product)' must be a taxonomy product key"
        $features = @($product.Features | ForEach-Object { if ($_ -is [hashtable]) { $_.Key } else { $_ } })
        $Test.Feature | Should -BeIn $features -Because "the feature must belong to product '$($Test.Product)'"
        $Test.Area | Should -BeIn @($taxonomy.Areas.Key)
        $Test.ResourceType | Should -BeIn @($taxonomy.ResourceTypes.Key)
    }

    It 'sets the attributes the report groups by' {
        foreach ($name in 'Product', 'Feature', 'Area', 'ResourceType', 'Severity') {
            $Test.$name | Should -Not -BeNullOrEmpty -Because "$name groups the test in the report"
        }
    }

    It 'has a description that names its questions, a remediation and one result marker' {
        $md = Get-Content -LiteralPath $Test.MarkdownPath -Raw
        $firstLine = ($md -split '\r?\n')[0]
        $firstLine | Should -Match '^\*\*Cyber Essentials:\*\*'
        foreach ($r in $requirements) { $firstLine | Should -Match ([regex]::Escape($r)) }
        $md | Should -Match '(?m)^#### Remediation action\s*$'
        $md | Should -Match '(?m)^#### Evidence for the assessor\s*$'
        ([regex]::Matches($md, '<!--- Results --->')).Count | Should -Be 1
    }

    It 'wraps only built-in tests that exist, with the same Service and License' {
        foreach ($wrapped in @(Get-WrappedTestId -Test $Test)) {
            $inner = @(Get-MtTest -Id $wrapped)
            $inner.Count | Should -Be 1 -Because "$wrapped must be a built-in Maester test"
            @($Test.Service) | Should -Be @($inner[0].Service)
            @($Test.License) | Should -Be @($inner[0].License)
        }
    }
}
