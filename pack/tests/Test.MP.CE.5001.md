**Cyber Essentials:** A7.17 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

Cyber Essentials requires multi-factor authentication (MFA) on every user account that signs in to a
cloud service, and a "No" to A7.17 fails the assessment. In Cyber Essentials Plus the assessor signs in as
a user from an untrusted device and expects an MFA prompt. Microsoft 365 can enforce MFA in two ways, and
either is accepted:

- **Security Defaults**, free with every tenant: every user must register for MFA and is asked for it when
  Microsoft judges the sign-in needs it (new device, new location, sensitive task).
- **Conditional Access**, which needs Microsoft Entra ID P1 (included in Microsoft 365 Business Premium, E3
  and E5): a policy that requires MFA for all users and all cloud apps at every sign-in.

**Fails when:** the tenant has Entra ID P1, Security Defaults are off, and no enabled Conditional Access
policy requires MFA for all users in all cloud apps without narrowing it (excluded apps, locations,
platforms or roles, or risk-only conditions).

**Investigate when:**

- A Conditional Access policy requiring MFA for all users exists, but every such policy excludes
  users, groups or guests beyond the emergency-access accounts named in the `EmergencyAccessAccounts`
  setting. Maester's CIS test does not read these exclusions; this check does, for the policies that
  test accepts (by the same rules), and lists them so you can confirm another policy covers each
  excluded account. A looser policy, such as one that accepts MFA or a compliant device, does not
  count. The result is also Investigate if the CIS test passes but this check cannot read back the
  policy it accepted.
- The tenant has no Entra ID P1 and Security Defaults are off. Only per-user MFA could then protect
  accounts, and this check cannot read it. Turn on Security Defaults, or export the per-user MFA
  status of every account as evidence.

This check reads the Security Defaults setting and the tenant's Entra ID licences directly, as Maester's
test [MT.1021](https://maester.dev/docs/tests/MT.1021) does. In a tenant with Entra ID P1 that does not use
Security Defaults it runs Maester's built-in test
[CIS.M365.5.2.2.2](https://maester.dev/docs/tests/CIS.M365.5.2.2.2).

#### Remediation action

Without Entra ID P1:

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/TenantOverview.ReactView),
   open **Entra ID** > **Overview** > **Properties** > **Manage security defaults**.
2. Set **Security defaults** to **Enabled** and save. Ask every user to register at
   [My Sign-Ins](https://mysignins.microsoft.com/security-info).

With Entra ID P1:

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies),
   open **Entra ID** > **Conditional Access** > **Policies** > **New policy**.
2. **Users**: include **All users**; exclude only your emergency-access accounts and, if you synchronise
   from Active Directory, the **Directory Synchronization Accounts** role.
3. **Target resources**: include **All resources**, with no exclusions.
4. **Grant**: **Require authentication strength** > **Multifactor authentication** (or **Require
   multifactor authentication**). Do not exclude trusted locations.
5. Test in **Report-only**, then set **Enable policy** to **On**. Turning on a Conditional Access policy
   requires Security Defaults to be off.

#### Evidence for the assessor

- With Security Defaults: a screenshot of **Manage security defaults** showing **Enabled**.
- With Conditional Access: an export of the policy (JSON or screenshot of users, resources and grant) and
  the list of excluded emergency-access accounts with how their use is monitored.
- The **Authentication methods** > **User registration details** report, showing every user registered.

#### Related links

- [Security defaults in Microsoft Entra ID](https://learn.microsoft.com/entra/fundamentals/security-defaults)
- [Require multifactor authentication for all users](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
