# Cyber Essentials for Microsoft 365

Audit your Microsoft 365 tenant against UK **Cyber Essentials** (v3.3) and **Cyber Essentials Plus** (v3.2)
in a single read-only [Maester](https://maester.dev) run.

This pack runs **60 automated checks** across Entra ID, Intune, Exchange Online, Microsoft Defender, and
SharePoint Online, mapped directly to the NCSC assessment questions and CE+ sub-tests. Every check includes
step-by-step remediation instructions and the specific exports or screenshots to keep as assessor evidence.

> **Read-only and safe to run:** the pack never modifies your tenant (`Global Reader` is enough). It gives
> you an honest readiness check rather than certification—your assessor decides the final result, and
> controls outside Microsoft 365 (such as boundary firewalls, non-Microsoft cloud services, and internal
> processes) remain yours to evidence.

## What it covers

| Area | Checks | Highlights |
| --- | ---: | --- |
| **Scope & inventory** | 3 | Intune check-in freshness, default compliance behaviour, compliant-device Conditional Access |
| **Firewalls** | 2 | Windows and macOS software firewalls enforced via Intune |
| **Secure configuration** | 10 | App consent, stale and guest accounts, device lock/passcode policies, AutoPlay/AutoRun |
| **Security update management** | 9 | 14-day patching rings, overdue CVEs in Defender Vulnerability Management, supported OS versions |
| **User access control** | 21 | MFA enforcement and registration, legacy auth, separate admin accounts, PIM, LAPS, password policies |
| **Malware protection** | 15 | Defender Antivirus, ASR rules, network protection, App Control/Gatekeeper, Defender for Office 365 |

## Try it in 3 commands

```powershell
Install-MtPack agnivesh/maester-pack-cyber-essentials/pack
Connect-Maester -Service Graph, ExchangeOnline
Invoke-Maester -Pack CE -SkipBuiltIn -OutputMode Stream
```

| Targeted run | Command |
| --- | --- |
| Check automatic-fail questions first (A6.4, A6.5, A7.16, A7.17) | `Invoke-Maester -Pack CE -SkipBuiltIn -OutputMode Stream -Tag AutoFail` |
| Prepare for a Cyber Essentials Plus assessment | `Invoke-Maester -Pack CE -SkipBuiltIn -OutputMode Stream -Tag CE+` |

**Notes:**
- Use `-OutputMode Stream` on Maester 3.1: several checks invoke built-in Maester tests, which can freeze
  the full-screen dashboard part way through a run. Stream output prints progress line by line and produces
  the exact same HTML report.
- SharePoint Online is only needed for one check (`MP.CE.6014`) and requires a PnP app registration: add
  `SharePointOnline -SharePointClientId '<Client ID>'` to `Connect-Maester` (see Maester's
  [Connect-Maester](https://maester.dev/docs/connect-maester) guide). Without it, that check is skipped.

## Reading the report

- **Frameworks > Cyber Essentials** lists every assessment question alongside its checks. Questions with no
  check cannot be evidenced from the tenant alone; each has a `Coverage` fact (Enforced, Evidenced, Partial
  or Outside), and automatic-fail questions carry an `AutoFail` fact.
- **Frameworks > Cyber Essentials Plus** lists the assessor's sub-tests (1.1 to 5.1) and the checks that
  help you prepare for each.
- Each check shows its assessment question as its benchmark, any linked CE+ sub-test, and the `CE`, `CE+`,
  and `AutoFail` tags.
- Checks that wrap one of Maester's built-in tests name the underlying test and display its result text.

## Licences

Checks require the licences for the services they read: Entra ID P1 for Conditional Access and sign-in logs,
Intune for device policies, and Defender for Office 365 for email protection. Microsoft 365 Business Premium
covers most of them. The vulnerability checks (MP.CE.4002 and MP.CE.4003) require Defender for Endpoint
Plan 2 or the Defender Vulnerability Management add-on, as Defender for Business does not include advanced
hunting. Any check the tenant is not licensed for is skipped rather than passed.

---

Cyber Essentials is a scheme of the UK National Cyber Security Centre. This pack is independent and is not
endorsed by the NCSC or IASME.
