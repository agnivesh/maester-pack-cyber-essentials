**Cyber Essentials:** A8.3 · **Cyber Essentials Plus:** sub-test 3.1.2

To meet the Cyber Essentials requirement to block connections to malicious websites, Safe Links
checks URLs in email, Teams and Office documents at the time of click and blocks access if the
destination is malicious, even if the site was compromised after delivery. Cyber Essentials does not
require a custom policy: in tenants with Microsoft Defender for Office 365, the **Built-in
protection** preset enables Safe Links for email, Teams and Office apps for all recipients not
covered by another Safe Links policy.

**Investigate when:** an enabled Safe Links policy (the Strict or Standard preset, or a custom policy with an
enabled rule) does not turn on Safe Links for email, Teams and Office apps, or when Built-in protection is
off and no other Safe Links policy is enabled. Confirm that endpoint or browser web protection (such as
MP.CE.6003, SmartScreen, or a third-party gateway) blocks malicious websites instead.

**Passes when:** every enabled policy turns all three on and Built-in protection is on with no exceptions,
so everyone else is covered by it. When Built-in protection has exceptions, is off, or cannot be read, the
result is Investigate: confirm the other policies cover every recipient. When Exchange Online returns neither
the Built-in protection rule nor an enabled Safe Links rule, the check is skipped.

Real-time URL scanning and **Let users click through to the original URL** are shown in the result but do
not decide it. Built-in protection lets users click through a warning page and this cannot be changed; the
Standard and Strict presets block it. Turning on a preset for all recipients is the stronger choice.

It needs Microsoft Defender for Office 365 Plan 1. Safe Links does not replace endpoint web protection;
see MP.CE.6003.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/presetSecurityPolicies), check that
   **Built-in protection** has no exclusions, or turn on the **Standard** or **Strict** preset security
   policy for all recipients.
2. In each custom [Safe Links policy](https://security.microsoft.com/safelinksv2), turn on Safe Links for
   email, Microsoft Teams and Office 365 apps. Prefer to turn off **Let users click through to the
   original URL**.

#### Evidence for the assessor

- A screenshot of **Preset security policies** showing Built-in protection and any Standard or Strict
  preset with its recipients.
- An export of the Safe Links policies and rules (`Get-SafeLinksPolicy`, `Get-SafeLinksRule`,
  `Get-ATPBuiltInProtectionRule`).
- The Safe Links URL click report.

#### Related links

- [Safe Links in Defender for Office 365](https://learn.microsoft.com/defender-office-365/safe-links-about)
- [Preset security policies](https://learn.microsoft.com/defender-office-365/preset-security-policies)
- [Recommended Safe Links policy settings](https://learn.microsoft.com/defender-office-365/recommended-settings-for-eop-and-office365#safe-links-policy-settings)
- [Get-ATPBuiltInProtectionRule](https://learn.microsoft.com/powershell/module/exchangepowershell/get-atpbuiltinprotectionrule)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
