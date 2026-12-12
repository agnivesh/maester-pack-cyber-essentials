**Cyber Essentials:** A4.1.1, A4.7 · **Cyber Essentials Plus:** sub-test 1.1

Cyber Essentials requires a software firewall on every computer so that laptops on home or public Wi-Fi
are protected just as well as office machines. The firewall must block unsolicited inbound connections by
default. Windows Defender Firewall has three network profiles—domain, private, and public—and all three
must be enabled with inbound connections blocked. Enforcing this via Intune prevents local changes from
turning it off.

**Fails when:** for the domain, private, or public profile, no assigned Intune policy enables the firewall,
a policy sets the default inbound action to **Allow**, or two assigned policies conflict.

**Investigate when:** all three profiles enable the firewall but leave the default inbound action as
**Not configured** (Windows blocks inbound connections by default, but leaving it unconfigured allows a
local administrator to change it, so set it explicitly to **Block**). The result is also Investigate if the
firewall policies are assigned only to specific groups rather than **All devices** or **All users**—the
result lists included and excluded groups so you can confirm every Windows device is covered.

This check reads Windows endpoint security firewall policies, settings catalog policies, and security
baselines. It does not read Windows **Endpoint protection** device configuration profiles or Group Policy;
if you configure the firewall through those, this check will fail and you will need to verify it manually.
If an assigned firewall policy still uses the older template format, the result is Investigate.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/SecurityManagementMenu/~/firewall),
   go to **Endpoint security** > **Firewall** and select **Create Policy**.
2. Choose platform **Windows** and profile **Windows Firewall**.
3. For each of **Domain**, **Private**, and **Public**, set **Enable Firewall** to **True** and
   **Default Inbound Action** to **Block**. Leave **Default Outbound Action** as **Allow**.
4. Assign the policy to **All devices**, or confirm that your assigned groups cover every Windows device in
   scope.
5. Add any required inbound rules using a **Windows Firewall rules** policy, and record the business need
   and approver for each rule.

#### Evidence for the assessor

- An export or screenshot of the firewall policy settings and its assignments.
- The policy's device status report (**Endpoint security** > **Firewall** > the policy > **Device status**).
- On a sample device, the output of `Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction`.

#### Related links

- [Firewall policy for endpoint security](https://learn.microsoft.com/intune/device-configuration/endpoint-security/firewall)
- [Firewall CSP](https://learn.microsoft.com/windows/client-management/mdm/firewall-csp)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
