**Cyber Essentials:** A8.4, A8.5 · **Cyber Essentials Plus:** sub-test 3.2

Cyber Essentials accepts either anti-malware or application allow listing to protect devices from malware
(A8.1). These questions apply when you use allow listing: only approved, signed applications may run, and
users cannot install unsigned ones. During Cyber Essentials Plus, the assessor attempts to run an unsigned
test program on devices that rely on allow listing.

**Investigate when:** no Intune App Control for Business policy is in enforce mode with built-in controls or
an uploaded policy. If endpoint anti-malware (such as MP.CE.6001) already protects your Windows devices,
allow listing is not required.

This check runs Maester's built-in test [MT.1179](https://maester.dev/docs/tests/MT.1179). That test does
not read assignments: confirm the enforcing policy is assigned to every Windows device that relies on
allow listing. Your list of approved applications is a process you keep outside the tenant.

The check is skipped if there are no Windows devices managed by Intune, as no App Control for
Business policy is needed. Record how Windows devices outside Intune allow only approved
applications, or how anti-malware protects them.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/applicationControl),
   open **Endpoint security** > **App Control for Business**.
2. Create a policy with built-in controls (trust Windows components, apps from the managed installer and,
   if you choose, apps with good reputation), or upload your own policy.
3. Run it in audit mode to find apps it would block, then turn audit mode off and assign it to the device
   groups in scope.

#### Evidence for the assessor

- An export of the App Control policy, its mode and assignments.
- Your approved application list, and blocked-app events from the Defender portal or the device event log.

#### Related links

- [Manage App Control for Business with Intune](https://learn.microsoft.com/intune/device-configuration/endpoint-security/app-control-policy)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
