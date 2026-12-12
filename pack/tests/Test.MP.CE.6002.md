**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

Under Cyber Essentials, malware protection must be kept up to date in line with vendor
recommendations and prevent malware from running. For Defender Antivirus, Microsoft recommends
cloud-delivered protection, which checks unknown files against Microsoft's cloud service within
seconds so new threats are blocked before a signature update reaches the device.

**Fails when:** no assigned Intune Defender Antivirus policy turns cloud-delivered protection on, or a
policy turns it off.

This check runs Maester's built-in test [MT.1150](https://maester.dev/docs/tests/MT.1150).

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
2. In the **Windows** > **Microsoft Defender Antivirus** policy, set **Allow Cloud Protection** to
   **Allowed** and **Submit Samples Consent** to **Send safe samples automatically**.
3. Assign the policy to every Windows device group in scope.

#### Evidence for the assessor

- An export of the Defender Antivirus policy settings and assignments.
- The Defender portal device health report showing devices up to date.

#### Related links

- [Cloud protection and Microsoft Defender Antivirus](https://learn.microsoft.com/defender-endpoint/cloud-protection-microsoft-defender-antivirus)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
