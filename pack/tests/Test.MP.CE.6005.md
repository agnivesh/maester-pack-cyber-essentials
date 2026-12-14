**Cyber Essentials:** A8.4 · **Cyber Essentials Plus:** sub-test 3.2

Where application allow listing is used, Cyber Essentials requires that users cannot install or run
unsigned applications. On macOS, Gatekeeper enforces this control: when restricted to the App Store
and identified developers, it blocks applications that are not signed and notarised by a known
developer.

**Investigate when:** an assigned Intune macOS policy restricts Gatekeeper (confirm it reaches every Mac in
scope, as MT.1215 passes on a single assigned policy), or when no assigned policy restricts Gatekeeper to
the App Store or identified developers (if endpoint anti-malware protects your macOS devices to meet A8.1
instead of allow listing, record that as evidence).

This check runs Maester's built-in test [MT.1215](https://maester.dev/docs/tests/MT.1215). It passes when
at least one assigned policy restricts app sources; check that the policy reaches every Mac in scope.

The check is skipped if there are no macOS devices managed by Intune, as no Gatekeeper policy is
needed. Record how Gatekeeper is set on Macs outside Intune.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMacOsMenu/~/compliance),
   open **Devices** > **macOS** > **Compliance policies**.
2. Under **System Security**, set **Allow apps downloaded from these locations** to **Mac App Store and
   identified developers** or stricter. To enforce it, not only report it, add the **System Policy Control**
   payload in a settings catalog policy.
3. Assign the policy to every macOS device group in scope.

#### Evidence for the assessor

- An export of the macOS compliance or configuration policy and its assignments.
- The compliance report showing Macs compliant with the Gatekeeper setting.

#### Related links

- [macOS compliance settings in Intune](https://learn.microsoft.com/intune/device-security/compliance/ref-macos-settings)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
