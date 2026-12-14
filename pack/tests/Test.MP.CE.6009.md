**Cyber Essentials:** A8.1 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3, 3.2

Exchange Online Protection quarantines messages identified as containing malware, helping satisfy the
Cyber Essentials requirement to protect email against malware. During Cyber Essentials Plus, the
assessor fails the device if test malware sent by email can be opened, so users must not be permitted
to release quarantined malware messages themselves.

**Fails when:** any enabled anti-malware policy uses a quarantine policy other than
`AdminOnlyAccessPolicy`.

This check runs Maester's built-in test [CISA.MS.EXO.10.2](https://maester.dev/docs/tests/CISA.MS.EXO.10.2).

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/antimalwarev2), open **Email &
   collaboration** > **Policies & rules** > **Threat policies** > **Anti-malware**.
2. In each enabled policy, under **Quarantine policy**, choose **AdminOnlyAccessPolicy**.
3. Agree a process for administrators to review and release quarantined messages.

#### Evidence for the assessor

- An export of the anti-malware policies (`Get-MalwareFilterPolicy`) showing the quarantine policy.
- The quarantine report showing the Cyber Essentials Plus test emails held.

#### Related links

- [Quarantine policies](https://learn.microsoft.com/defender-office-365/quarantine-policies)
- [Anti-malware protection in Exchange Online Protection](https://learn.microsoft.com/defender-office-365/anti-malware-protection-about)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
