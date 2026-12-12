**Cyber Essentials:** A8.1 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3, 3.2

Cyber Essentials requires malware protection on every in-scope device. In Microsoft Defender
Antivirus, real-time protection scans files as they are opened, downloaded or run; without it, Defender
only detects malware during scheduled scans, after it may already have executed. During Cyber
Essentials Plus, the assessor verifies that anti-malware is running and attempts to open test malware
files.

**Fails when:** no assigned Intune Defender Antivirus policy turns real-time protection on, or a policy
turns it off.

This check runs Maester's built-in test [MT.1153](https://maester.dev/docs/tests/MT.1153).

The built-in test reads Intune Defender Antivirus policies for Windows and skips if there are no
Windows devices managed by Intune or Defender, or if no Defender Antivirus policy is found. It
follows two Maester settings: `DefenderEndpointPolicyFiltering` determines which policies are read
(by default, assigned policies only), and `DefenderEndpointComplianceLogic` determines how multiple
policies are combined (by default, at least one policy must set the value and none may set a weaker
one). Change these in your Maester configuration rather than in this pack. macOS devices are not
checked; record their Defender settings separately.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/antivirus),
   open **Endpoint security** > **Antivirus**.
2. Create or edit a **Windows** > **Microsoft Defender Antivirus** policy and set **Allow Realtime Monitoring**
   to **Allowed**. Turn on tamper protection in the same policy or in the Defender portal so users cannot
   switch it off.
3. Assign the policy to every Windows device group in scope.

#### Evidence for the assessor

- An export of the Defender Antivirus policy settings and assignments.
- The Intune **Antivirus agent status** report (**Reports** > **Microsoft Defender Antivirus**) showing
  real-time protection on for each device.

#### Related links

- [Configure Microsoft Defender Antivirus with Intune](https://learn.microsoft.com/defender-endpoint/use-intune-config-manager-microsoft-defender-antivirus)
- [Endpoint security antivirus policy in Intune](https://learn.microsoft.com/intune/device-configuration/endpoint-security/antivirus)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
