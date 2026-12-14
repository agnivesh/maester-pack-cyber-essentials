# Changelog

## 0.2.1

- Shortened `Summary` in `pack/maester-pack.guide.json` to fit within Maester's 300-character display limit without truncation.

## 0.2.0

Tightened the pack to match UK Cyber Essentials v3.3 and Cyber Essentials Plus v3.2 requirements (#3), reducing the pack from 60 to 44 checks.

### Removed
- Removed 16 CIS / M365 hardening checks that are not Cyber Essentials requirements (already available in Maester's built-in CIS tests):
  - Secure configuration: `MP.CE.3001`, `3002`, `3004`, `3005` (app consent and guest restrictions)
  - User access control: `MP.CE.5052`, `5053`, `5054`, `5056`, `5058`, `5061`, `5063` (cloud-only admins, admin licence footprint, 2–4 Global Admins, GA local admin on join, Windows LAPS, custom banned password list, PIM)
  - Malware protection: `MP.CE.6003`, `6004`, `6006`, `6011`, `6014` (1–4h Defender signature interval, PUA blocking, ASR rules in Block mode, SharePoint/OneDrive/Teams Safe Attachments and infected-file download blocking)
- Removed the `SharePointOnline` service and PnP app registration requirement from `pack/maester-pack.json`, `pack/maester-pack.guide.json`, and the READMEs.

### Changed
- Converted 11 context-dependent or alternative-path checks to report `Investigate` instead of `Failed` (keeping full M365 output and explaining why manual review or an alternative control may satisfy CE):
  - `MP.CE.1001`, `1002`, `1003` (Intune check-in freshness, default compliance, Conditional Access compliant device)
  - `MP.CE.3001` (90-day inactive member accounts)
  - `MP.CE.5005` (organisation-wide SMTP AUTH)
  - `MP.CE.6004`, `6005` (App Control for Business and macOS Gatekeeper, only required under Option B allow listing)
  - `MP.CE.6006`, `6007`, `6008`, `6010` (Defender for Office 365 policies and Defender for Endpoint onboarding, where third-party AV, email gateways, or endpoint web protection may cover the requirement)
- Added `-FailedMeansInvestigate` to `Invoke-CeBuiltInCheck` so unlicensed or disconnected built-in tests still skip cleanly while alternative-path failures report `Investigate`.
- Added a **Needs review** (`Investigate`) view to `Report.Navigation` in `pack/maester-pack.json`.
- Clarified the vendor-agnostic scope and `Failed` vs. `Investigate` semantics in `README.md`, `pack/README.md`, and `pack/maester-pack.guide.json`.
- Renumbered the remaining 44 checks contiguously within each band (`1001–1003`, `2001–2002`, `3001–3006`, `4001–4009`, `5001–5007`, `5050–5056`, `6001–6010`):
  - **3xxx:** `3003 → 3001`, `3006 → 3002`, `3007 → 3003`, `3008 → 3004`, `3009 → 3005`, `3010 → 3006`
  - **505x:** `5055 → 5052`, `5057 → 5053`, `5059 → 5054`, `5060 → 5055`, `5062 → 5056`
  - **6xxx:** `6005 → 6003`, `6007 → 6004`, `6008 → 6005`, `6009 → 6006`, `6010 → 6007`, `6012 → 6008`, `6013 → 6009`, `6015 → 6010`

## 0.1.1

Declare Maester 3.0 as the minimum version; the pack is validated on 3.0.x.

## 0.1.0

First public release.

- 60 read-only checks across Entra ID, Intune, Exchange Online, Microsoft Defender and SharePoint Online.
- Cyber Essentials v3.3 and Cyber Essentials Plus v3.2 framework files, generated from
  `build/data/mapping.csv`.
- Wrapper helper that runs Maester's built-in tests and reports their result as a Cyber Essentials check.
- Remediation steps and assessor evidence guidance for every check.
- MIT licence shipped inside the pack folder.
