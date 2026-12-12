**Cyber Essentials:** A8.2 · **Cyber Essentials Plus:** sub-tests 3.1, 3.1.1, 3.1.3

Malware protection must be updated in line with the vendor's recommendations to meet Cyber
Essentials. Configuring Defender Antivirus to check for new security intelligence (signatures) every
1 to 4 hours keeps devices current between Windows Update scans. During Cyber Essentials Plus, the
assessor may inspect signature currency directly if test files do not establish it.

**Fails when:** no assigned Intune Defender Antivirus policy sets the signature update interval to between
1 and 4 hours, or a policy sets it outside that range.

This check runs Maester's built-in test [MT.1163](https://maester.dev/docs/tests/MT.1163).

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
2. In the **Windows** > **Microsoft Defender Antivirus** policy, set **Signature Update Interval** to a
   value from 1 to 4 hours.
3. Assign the policy to every Windows device group in scope.

#### Evidence for the assessor

- An export of the Defender Antivirus policy settings and assignments.
- The Intune **Antivirus agent status** report, or `Get-MpComputerStatus` on a sample device, showing the
  signature age.

#### Related links

- [Manage Microsoft Defender Antivirus updates](https://learn.microsoft.com/defender-endpoint/microsoft-defender-antivirus-updates)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
