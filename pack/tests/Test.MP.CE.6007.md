**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

To prevent malware from running as required by Cyber Essentials, Safe Attachments opens email
attachments in a sandbox before delivery and blocks any that behave maliciously, including new
threats not yet covered by signatures. During Cyber Essentials Plus, the assessor emails test malware
and fails the device if it is delivered.

**Investigate when:** the Safe Attachments policy that applies first (Strict preset, Standard preset, the
highest-priority custom policy, or Built-in protection) is off, does not block, does not use admin-only
quarantine, or does not cover every recipient. Safe Attachments is one way to prepare for CE+ sub-test
3.1.1, not a mandatory Cyber Essentials requirement if a third-party secure email gateway or endpoint
anti-malware blocks malicious attachments.

This check runs Maester's built-in test [CIS.M365.2.1.4](https://maester.dev/docs/tests/CIS.M365.2.1.4).
It needs Microsoft Defender for Office 365 Plan 1, part of Microsoft 365 Business Premium and E5.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/presetSecurityPolicies), open
   **Email & collaboration** > **Policies & rules** > **Threat policies** > **Preset security policies**.
2. Turn on the **Standard** or **Strict** preset and apply it to all recipients, or edit your custom
   [Safe Attachments policy](https://security.microsoft.com/safeattachmentv2): **Block**, quarantine policy
   **AdminOnlyAccessPolicy**, and all accepted domains as recipients.

#### Evidence for the assessor

- An export of the Safe Attachments policies and rules.
- The Defender **Threat protection status** report showing attachments blocked.

#### Related links

- [Safe Attachments in Defender for Office 365](https://learn.microsoft.com/defender-office-365/safe-attachments-about)
- [Preset security policies](https://learn.microsoft.com/defender-office-365/preset-security-policies)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
