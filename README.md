# Cyber Essentials for Microsoft 365 (Maester Pack)

A read-only [Maester](https://maester.dev) pack with **44 automated checks** to assess a Microsoft 365
tenant's readiness for UK **Cyber Essentials** (v3.3) and **Cyber Essentials Plus** (v3.2).

- Covers scope and all five technical controls across Entra ID, Intune, Exchange Online, and Microsoft Defender.
- Maps every check to NCSC assessment question IDs (flagging automatic-fail questions with `-Tag AutoFail`)
  and CE+ sub-tests (`-Tag CE+`).
- Cyber Essentials is vendor-agnostic: this pack checks the Microsoft 365 controls commonly used to meet it
  and reports `Investigate` (not `Failed`) where CE allows alternative tools (such as third-party AV/email
  gateways, BYOD/MAM, or allow listing) or human judgement.
- Includes direct admin-centre remediation steps and assessor evidence guidance for every check.

### Quick start

```powershell
Install-MtPack agnivesh/maester-pack-cyber-essentials/pack
Connect-Maester -Service Graph, ExchangeOnline
Invoke-Maester -Pack CE -SkipBuiltIn -OutputMode Stream
```

See [`pack/README.md`](pack/README.md) for full usage, report navigation, and licence details.

## Repository layout

The installable pack lives in [`pack/`](pack/README.md); everything else is build tooling and tests that do
not ship.

| Path | What it is |
| --- | --- |
| `pack/` | The pack: manifest, guide, tests, helpers and the two framework files |
| `build/` | `generate_frameworks.py` builds `pack/tests/frameworks/*.json` from `build/data/mapping.csv` |
| `tests/contract/` | Rules every test must follow (taxonomy keys, framework mapping, tags, `.md` sections, wrapper attributes, Test-MtPack Low risk) |
| `tests/unit/` | Pester unit tests of helpers and new tests, with Graph mocked |
| `CONTRIBUTING.md` | How to write a test, the rules it must follow, and the checks to run |

## Develop

To add or change a test, read [`CONTRIBUTING.md`](CONTRIBUTING.md) first.

Requires PowerShell 7, Maester 3.0.0, Pester 6.3.0, PSScriptAnalyzer 1.25.0 and `uv`.

```bash
prek install                       # pre-commit hooks
uv run python build/generate_frameworks.py
uv run pytest
pwsh -c 'Invoke-Pester ./tests'
pwsh -c 'Import-Module Maester; Test-MtPack ./pack'
pwsh -c 'Import-Module Maester; Connect-Maester; Invoke-MtTest -Path ./pack'   # against a tenant
```

The framework files hold assessment question and CE+ sub-test IDs with facts only. No NCSC text is copied.

## Sources and acknowledgements

The pack is built on the NCSC's official Cyber Essentials documents, and every link in it points to them:

- [Cyber Essentials: Requirements for IT Infrastructure v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)
- [Cyber Essentials assessment questions](https://www.ncsc.gov.uk/cyberessentials/resources), whose question
  IDs (such as A7.17) the checks map to
- [Cyber Essentials Plus test specification v3.2](https://www.ncsc.gov.uk/files/cyber-essentials-plus-test-specification-v3-2.pdf)

The assessment question set is published for the NCSC by its Cyber Essentials Delivery Partner, IASME.
Cyber Essentials is a scheme of the UK National Cyber Security Centre. This pack is independent and is not
endorsed by the NCSC or IASME.
