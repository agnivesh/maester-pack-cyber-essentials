# Contributing

Thank you for helping. This guide covers how to write a test for the pack and how to check it before you
open a pull request.

Read these first:

- Maester's guides: [Writing tests](https://maester.dev/docs/writing-tests) and
  [Writing a pack](https://maester.dev/docs/packs/writing-a-pack).
- Two reference tests in this repository:
  - Wrapper: `pack/tests/Test.MP.CE.5003.ps1` and `.md`.
  - New test: `pack/tests/Test.MP.CE.4002.ps1` and `.md`, with its unit tests in
    `tests/unit/tests/Test.MP.CE.4002.Tests.ps1`.

## Test IDs

The first digit of a test ID names the Cyber Essentials area:

| Band | Area |
| --- | --- |
| `MP.CE.1xxx` | Scope and inventory |
| `MP.CE.2xxx` | Firewalls |
| `MP.CE.3xxx` | Secure configuration |
| `MP.CE.4xxx` | Security update management |
| `MP.CE.5xxx` | User access control |
| `MP.CE.6xxx` | Malware protection |

Use the next free ID in the right band. Never reuse an ID that has been released.

## Wrapper or new test

If a Maester built-in test already checks what Cyber Essentials asks, write a **wrapper**. It runs the
built-in test and reports the result as a Cyber Essentials check. Write a **new test** only when no
built-in test covers the requirement.

## Files

- `pack/tests/Test.MP.CE.<id>.ps1` and `.md` for each test.
- `tests/unit/tests/Test.MP.CE.<id>.Tests.ps1` for each new (non-wrapper) test.
- `pack/helpers/<Verb>-Ce<Noun>.ps1` for a helper that more than one test uses. Name it after what it does.

If a test needs a Graph scope or service the manifest (`pack/maester-pack.json`) lacks, add it and say why
in the pull request.

## The attribute

```powershell
[MaesterTest(
    Id                 = 'MP.CE.5001',
    Title              = '<what is true when the check passes, in plain words>',
    Product            = '<taxonomy product key: entra, intune, exchange, defender, microsoft-365 ...>',
    Feature            = '<taxonomy feature key>',
    Area               = '<taxonomy area key>',
    ResourceType       = '<Tenant, User, Device, Policy ...>',
    Severity           = 'Critical',       # Critical for automatic-fail questions, else High/Medium/Low/Info
    UserImpact         = 'Medium',
    ImplementationCost = 'Low',
    Mitre              = ('T1078.004'),
    Control            = ('ncsc-cyber-essentials:A7.17'),   # assessment question IDs only; first one is the Benchmark
    Service            = 'Graph',
    License            = 'AAD_PREMIUM',      # service plan names; omit when none is needed
    Permission         = 'Graph:Scope:Policy.Read.All',
    Tag                = ('CE', 'CE+', 'AutoFail')
)]
```

- `Product`, `Feature` (a feature of that product), `Area` and `ResourceType` must be keys of Maester's
  taxonomy (`powershell/assets/MaesterTaxonomy.psd1` in the Maester repository). Never free text.
- `Control` lists assessment questions only. Do not name CE+ sub-tests: the framework's `Related` field
  adds them.
- `Tag`: always `CE`. Add `CE+` when any of your questions has a `Related` CE+ sub-test in
  `pack/tests/frameworks/ncsc-cyber-essentials.json`. Add `AutoFail` when any question has
  `"AutoFail": true`. The contract tests enforce both.
- A **wrapper** copies `Product`, `RelatedProduct`, `Feature`, `Area`, `ResourceType`, `UserImpact`,
  `ImplementationCost`, `Mitre`, `Service`, `License` and `Permission` from the built-in test it runs.
  Only `Id`, `Title`, `Control`, `Tag`, `Severity` and parameters are its own. Its body is one line:
  `return Invoke-CeBuiltInCheck -TestId '<built-in ID>'`. Add `-Parameter @{...}` to apply a Cyber
  Essentials value.
- Function name: `Test-Ce<SingularNoun>`, describing the check. One function per test file. Private
  helpers may sit in the same file if nothing else needs them.

## The `.md` file

```
**Cyber Essentials:** A7.17 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

<What Cyber Essentials asks, in your own words, and why. Never copy NCSC question text. Cite NCSC sources only.>

**Fails when:** <the exact condition>.

<For a wrapper: "This check runs Maester's built-in test [ID](https://maester.dev/docs/tests/ID).">

#### Remediation action

1. <numbered steps with direct admin-portal links>

#### Evidence for the assessor

- <what to export or screenshot>

#### Related links

- <Microsoft Learn links>

<!--- Results --->
%TestResult%
```

The first line names every question in `Control`. Leave out the CE+ part when there is none.

## How a new test behaves

- **Never pass on missing data.** No objects to evaluate, a count of 0 or an empty report means skip
  (`Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason '<why and what to do>'`) or
  `-Investigate`. Never return `$true`.
- Let errors throw. Do not wrap the body in `try`/`catch`. Catch only a condition you handle, such as a
  403 you report as `-SkippedBecause NotAuthorized`.
- Read data with Maester's exported helpers: `Invoke-MtGraphRequest`, `Invoke-MtGraphSecurityQuery`,
  `Get-MtConditionalAccessPolicy`, `Get-MtExo`, `Get-MtRoleMember`, `Get-MtUser`,
  `Get-MtLicenseInformation` and `Get-MtSafeMarkdown`. Never call Maester's private functions.
- Result text: one sentence that says what was found, then a Markdown table. Pass `-Result` once.
- Thresholds are parameters. The default is the Cyber Essentials value, with a `ValidateRange`. Put a
  one-line `#` comment above each parameter.
- Bind emergency-access exclusions to the built-in setting:
  `[MaesterParameter(Setting = 'EmergencyAccessAccounts')] [object[]] $EmergencyAccessAccounts = @()`.

## Unit tests (new tests only)

- Use Pester 6.3.0. Import Maester, dot-source every `pack/helpers/*.ps1` and your test file, then call
  the function.
- Mock only the boundaries: `Invoke-MtGraphRequest`, `Invoke-MtGraphSecurityQuery`, `Get-MtExo`,
  `Invoke-MtTest`, and `Add-MtTestResultDetail` to capture output. Route mocks with `-ParameterFilter`.
- Cover: pass, fail, empty or missing data (must not pass), each skip, a thrown error, and each parameter.
- Prove your tests catch a bug: break the check briefly, see a test fail, then restore it.

## Framework files

`pack/tests/frameworks/*.json` are generated from `build/data/mapping.csv`. Do not edit them by hand.
After you change the mapping or the generator, run:

```bash
uv run python build/generate_frameworks.py
uv run --frozen ruff check build
uv run --frozen ruff format --check build
uv run --frozen pytest
```

Commit the regenerated files with your change.

## Before you open a pull request

You need PowerShell 7, Maester 3.1.0-preview21, Pester 6.3.0, PSScriptAnalyzer 1.25.0, `uv` and
[`prek`](https://github.com/j178/prek). Run `prek install` once to set up the pre-commit hooks.

From the repository root, run these and fix everything until all are clean:

```bash
pwsh -NoProfile -Command 'Import-Module Pester -RequiredVersion 6.3.0; Invoke-Pester ./tests/unit/tests/Test.MP.CE.<id>.Tests.ps1'
pwsh -NoProfile -Command 'Import-Module Pester -RequiredVersion 6.3.0; Invoke-Pester ./tests/contract -Output Detailed'
pwsh -NoProfile -Command 'Invoke-ScriptAnalyzer -Path ./pack -Recurse -Settings ./PSScriptAnalyzerSettings.psd1'
pwsh -NoProfile -Command 'Import-Module Maester; Test-MtPack ./pack | Format-List IsValid, Risk, Errors, Warnings, Findings'
prek run --all-files
```

`Test-MtPack` must report `IsValid : True` and `Risk : Low`. Pester and Maester use a lot of memory. If
your machine has little, run Pester one file at a time.

Write commit subjects in the imperative mood, in 72 characters or fewer.
