**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

Files shared through SharePoint, OneDrive and Teams bypass email filtering, leaving a gap in malware
protection. Safe Attachments for SharePoint, OneDrive and Teams scans shared files and locks any
identified as malicious so they cannot be opened, moved or shared, supporting the Cyber Essentials
requirement to stop malware from running.

**Fails when:** `EnableATPForSPOTeamsODB` is off in the tenant's ATP policy for Office 365. The check skips
when Exchange Online returns no such policy.

This feature is part of Microsoft Defender for Office 365 Plan 1, included in Microsoft 365 Business
Premium. This check replaces Maester's built-in test
[CIS.M365.2.1.5](https://maester.dev/docs/tests/CIS.M365.2.1.5), which also requires Safe Documents.
Safe Documents needs Microsoft 365 E5 or the Defender Suite, so a Plan 1 tenant could never pass it, and
Cyber Essentials does not require it.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/safeattachmentv2), open **Email &
   collaboration** > **Policies & rules** > **Threat policies** > **Safe Attachments** > **Global settings**.
2. Turn on **Turn on Defender for Office 365 for SharePoint, OneDrive, and Microsoft Teams**, then **Save**.
   In Exchange Online PowerShell: `Set-AtpPolicyForO365 -EnableATPForSPOTeamsODB $true`.
3. Block downloads of infected files as well (MP.CE.6014).

#### Evidence for the assessor

- The output of `Get-AtpPolicyForO365 | Format-List EnableATPForSPOTeamsODB`.
- The **Threat protection status** report filtered on SharePoint, OneDrive and Teams content.

#### Related links

- [Turn on Safe Attachments for SharePoint, OneDrive, and Microsoft Teams](https://learn.microsoft.com/defender-office-365/safe-attachments-for-spo-odfb-teams-configure)
- [Defender for Office 365 service description](https://learn.microsoft.com/office365/servicedescriptions/office-365-advanced-threat-protection-service-description#feature-availability)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
