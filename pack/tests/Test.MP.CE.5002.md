**Cyber Essentials:** A7.16 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

Under Cyber Essentials, every administrator account of a cloud service must use multi-factor
authentication (MFA), and a "No" to A7.16 fails the assessment: a single administrator without MFA is
enough. In Cyber Essentials Plus the assessor repeats the sign-in test as an administrator. Microsoft 365
can enforce this in two ways, and either is accepted:

- **Security Defaults**, free with every tenant: holders of the main administrator roles (Global, Security,
  Exchange, SharePoint, User, Conditional Access and other privileged administrators) must use MFA at every
  sign-in; every other account is asked when Microsoft judges it necessary.
- **Conditional Access**, which needs Microsoft Entra ID P1: a policy that requires MFA for all users, or
  one that requires it for every administrator role, in all cloud apps.

**Fails when:** the tenant has Entra ID P1, Security Defaults are off, and no enabled Conditional Access
policy requires MFA in all cloud apps either for all users or for every administrator role CIS lists,
without narrowing it.

**Investigate when:**

- A Conditional Access policy requiring MFA for all users exists, but every such policy excludes
  users, groups or guests beyond the emergency-access accounts named in the `EmergencyAccessAccounts`
  setting (Maester's CIS test does not read these exclusions; this check does), and the
  administrator-role policy test CIS.M365.5.2.2.1 does not pass either. The result lists the
  exclusions so you can confirm another policy covers each excluded administrator. If CIS.M365.5.2.2.1
  passes, the check passes.
- The tenant has no Entra ID P1 and Security Defaults are off. Only per-user MFA could then protect
  administrators, and this check cannot read it.

This check reads the Security Defaults setting and the tenant's Entra ID licences directly, as Maester's
test [MT.1021](https://maester.dev/docs/tests/MT.1021) does. In a tenant with Entra ID P1 that does not use
Security Defaults it runs Maester's built-in tests
[CIS.M365.5.2.2.2](https://maester.dev/docs/tests/CIS.M365.5.2.2.2) (MFA for all users, which covers
administrators) then [CIS.M365.5.2.2.1](https://maester.dev/docs/tests/CIS.M365.5.2.2.1) (MFA for the
administrator roles).

#### Remediation action

Without Entra ID P1:

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/TenantOverview.ReactView),
   open **Entra ID** > **Overview** > **Properties** > **Manage security defaults**, set it to **Enabled**
   and save.

With Entra ID P1:

1. Create the all-users MFA policy described in MP.CE.5001, which covers administrators too; or
2. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies),
   open **Entra ID** > **Conditional Access** > **Policies** > **New policy**. **Users**: **Directory
   roles**, select every administrator role in use (at least those in the result below); exclude only
   emergency-access accounts. **Target resources**: **All resources**. **Grant**: **Require authentication
   strength** > **Phishing-resistant MFA** (or **Multifactor authentication**).
3. Test in **Report-only**, then set **Enable policy** to **On**.

#### Evidence for the assessor

- With Security Defaults: a screenshot of **Manage security defaults** showing **Enabled**.
- With Conditional Access: an export of the policy, and the list of directory role assignments
  (**Entra ID** > **Roles & admins**) showing every administrator is in its scope.
- A sign-in log entry for an administrator showing MFA was required and satisfied.

#### Related links

- [Security defaults in Microsoft Entra ID](https://learn.microsoft.com/entra/fundamentals/security-defaults)
- [Require phishing-resistant MFA for administrators](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
