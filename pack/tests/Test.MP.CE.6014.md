**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

When Safe Attachments or built-in virus scanning identifies a malicious file in SharePoint, OneDrive
or Teams, users can still download it unless the tenant blocks infected file downloads. Blocking
downloads helps meet the Cyber Essentials requirement to prevent malware from running.

**Fails when:** `DisallowInfectedFileDownload` is off in the SharePoint Online tenant settings.

This check runs Maester's built-in test [CIS.M365.7.3.1](https://maester.dev/docs/tests/CIS.M365.7.3.1).
Pair it with Safe Attachments for SharePoint, OneDrive and Teams (MP.CE.6011), which finds the files.

#### Remediation action

1. Connect to SharePoint Online PowerShell as a SharePoint administrator.
2. Run `Set-SPOTenant -DisallowInfectedFileDownload $true`.

#### Evidence for the assessor

- The output of `Get-SPOTenant | Format-List DisallowInfectedFileDownload`.

#### Related links

- [Prevent users from downloading malicious files](https://learn.microsoft.com/defender-office-365/safe-attachments-for-spo-odfb-teams-configure#step-2-recommended-use-sharepoint-online-powershell-to-prevent-users-from-downloading-malicious-files)
- [Built-in virus protection in SharePoint, OneDrive and Teams](https://learn.microsoft.com/defender-office-365/anti-malware-protection-for-spo-odfb-teams-about)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
