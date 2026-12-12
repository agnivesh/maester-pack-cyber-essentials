**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

Attack surface reduction (ASR) rules block the common execution paths used by email- and
web-delivered malware: executables launched from Outlook or webmail, scripts that run downloaded
payloads, and Office macros that spawn child processes or write executables. This supports the Cyber
Essentials requirement to prevent malware from running. During Cyber Essentials Plus, the assessor
emails test files and confirms they cannot execute. Only Block mode prevents execution; Audit and
Warn modes allow them to run.

**Fails when:** any rule in `RequiredRule` is not set to Block by an assigned Intune Windows policy, or an
assigned policy sets it to Audit, Warn or Off. By default the rules are:

- Block executable content from email client and webmail
- Block JavaScript or VBScript from launching downloaded executable content
- Block all Office applications from creating child processes
- Block Office applications from creating executable content

**Investigate when:** a rule is set to Block only by policies assigned to groups, not to **All devices** or
**All users**. The result names the groups (and any excluded groups) so you can confirm they cover every
Windows device.

This check reads every assigned Intune Windows configuration policy. It replaces Maester's built-in test
[MT.1178](https://maester.dev/docs/tests/MT.1178), which passes on Audit mode and checks three rules
against credential theft, driver abuse and persistence instead. It skips when Intune does not manage
any Windows devices. Test line-of-business apps in Audit mode first; set `RequiredRule` to change the
list.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/asr),
   open **Endpoint security** > **Attack surface reduction**.
2. Create or edit a **Windows** > **Attack Surface Reduction Rules** policy and set each rule above to
   **Block**, after a period in Audit to find any business app it would stop.
3. Assign the policy to **All devices**, or confirm the groups you assign it to cover every Windows device
   in scope, and remove conflicting modes from other policies.

#### Evidence for the assessor

- An export of the attack surface reduction policy and its assignments.
- The Defender portal attack surface reduction rules report showing blocked events.

#### Related links

- [Attack surface reduction rules reference](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference)
- [Enable attack surface reduction rules](https://learn.microsoft.com/defender-endpoint/enable-attack-surface-reduction)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
