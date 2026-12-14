**Cyber Essentials:** A8.1 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3, 3.2

Under Cyber Essentials, malware protection must cover the channels through which malware reaches
users, with email being the most common. During Cyber Essentials Plus, the assessor emails test
files, including executables, and fails the device if they are delivered and can be opened. The
common attachments filter in Exchange Online Protection blocks file types rarely needed for business,
such as .exe, .js and .vbs.

**Investigate when:** the default anti-malware policy has the common attachments filter off, or does not
block every file type in the CIS benchmark list. Cyber Essentials does not mandate this Exchange Online
filter if a third-party secure email gateway or endpoint anti-malware blocks malicious attachments.

This check runs Maester's built-in test [CIS.M365.2.1.2](https://maester.dev/docs/tests/CIS.M365.2.1.2).
It reads only the default policy; custom anti-malware policies that apply first are not read.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/antimalwarev2), open **Email &
   collaboration** > **Policies & rules** > **Threat policies** > **Anti-malware**.
2. Open the **Default** policy and turn on **Enable the common attachments filter**, with the default file
   types or more.
3. Apply the same setting to any custom anti-malware policy.

#### Evidence for the assessor

- An export of the anti-malware policies (`Get-MalwareFilterPolicy`).
- The result of the Cyber Essentials Plus test emails, from the quarantine or message trace.

#### Related links

- [Anti-malware policies in Exchange Online Protection](https://learn.microsoft.com/defender-office-365/anti-malware-policies-configure)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
