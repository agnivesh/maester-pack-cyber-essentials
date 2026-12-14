**Cyber Essentials:** A2.4.1, A2.6

Cyber Essentials treats every device that accesses organisational data as in scope, including personal
devices used by home and remote workers. Devices not managed by Intune cannot be verified against your
security controls. A Conditional Access policy requiring a compliant device keeps unmanaged devices out, so
your scope stays aligned with the devices Intune manages.

**Investigate when:** no enabled Conditional Access policy includes **Require device to be marked as
compliant** (Cyber Essentials allows BYOD and other scoping approaches such as Intune app protection / MAM),
or when at least one such policy exists. This check never passes or fails automatically.

This check runs Maester's built-in test [MT.1001](https://maester.dev/docs/tests/MT.1001), which only
verifies that an enabled policy includes the compliant-device grant. It does not check:

- which users and resources the policy targets (a policy scoped to a single user or app is enough to satisfy it);
- excluded users and groups;
- the grant operator (**Require one of the selected controls** paired with MFA still lets users sign in
  from an unmanaged device using MFA alone).

Confirm that a policy requires a compliant device for all users and all resources, excluding only
emergency-access accounts, and document any other exclusions in your scope answer.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies),
   go to **Entra ID** > **Conditional Access** > **Policies** and select **New policy**.
2. Under **Users**, include **All users** and exclude only your emergency-access accounts.
3. Under **Target resources**, include **All resources** (or at minimum Office 365).
4. Under **Grant**, select **Require device to be marked as compliant**. To allow mobile devices protected
   by app protection policies, also select **Require app protection policy** and choose
   **Require one of the selected controls**.
5. Test the policy in **Report-only** mode, review the sign-in logs, and then switch it **On**.

#### Evidence for the assessor

- An export or screenshot of the Conditional Access policy, with its users, resources and grant controls.
- The sign-in log filtered on the policy, showing unmanaged devices blocked.

#### Related links

- [Require a compliant device](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-device-compliance)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
