**Cyber Essentials:** A7.17 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

Guests invited to Teams, SharePoint or apps are user accounts that can reach your cloud services, so
Cyber Essentials requires MFA for them too. Because a guest signs in with their home organisation's
credentials, the tenant holding the data must enforce MFA on them as well.

**Passes when:** Security Defaults are on, or an enabled Conditional Access policy requires MFA for all
users and all cloud apps (Maester's test [CIS.M365.5.2.2.2](https://maester.dev/docs/tests/CIS.M365.5.2.2.2));
All users includes guests.

**Fails when:** the tenant has Microsoft Entra ID P1, Security Defaults are off, and neither an all-users
policy nor a policy for every guest and external user type in all cloud apps requires MFA. Per-user MFA is
not read: if it is enforced for every guest, record that as evidence.

**Investigate when:**

- A Conditional Access policy requiring MFA for all users exists, but every such policy excludes
  users, groups or guests beyond the emergency-access accounts named in the `EmergencyAccessAccounts`
  setting. Maester's CIS test does not read these exclusions; this check does. It then runs the guest
  policy test [MT.1016](https://maester.dev/docs/tests/MT.1016) and reports its result with the list of
  exclusions, so you can confirm another policy covers each excluded account.
- The tenant has no Entra ID P1 and Security Defaults are off; or there is no all-users policy and
  only the guest policy test [MT.1016](https://maester.dev/docs/tests/MT.1016) passes. MT.1016 accepts
  a policy where MFA is one of several grants the guest can choose, and does not read excluded users or
  groups, so it cannot show on its own that every guest must use MFA.

On the all-users route this check reads the excluded users, groups and guests itself (see above); on the
MT.1016 route it does not, which is one reason that route ends in Investigate. MP.CE.5006 also lists guests
who signed in with only one factor.

Microsoft documents that Security Defaults treat B2B guest and B2B direct connect users that access the
tenant the same as its own users, so a tenant that uses them passes. This check reads the Security Defaults
setting and the tenant's Entra ID licences directly, as Maester's test
[MT.1021](https://maester.dev/docs/tests/MT.1021) does. In a tenant with Entra ID P1 that does not use
Security Defaults it runs the Conditional Access tests above.

#### Remediation action

1. Without Entra ID P1: turn on Security Defaults in the
   [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/TenantOverview.ReactView)
   (**Entra ID** > **Overview** > **Properties** > **Manage security defaults**).
2. With Entra ID P1: make sure the all-users MFA policy (MP.CE.5001) does not exclude guests, or create a
   guest policy: **Entra ID** > **Conditional Access** > **Policies** > **New policy**. **Users**: **Guest
   or external users**, every type selected. **Target resources**: **All resources**. **Grant**: **Require
   authentication strength** > **Multifactor authentication**.
3. To accept the MFA a guest already did at home, set **External Identities** > **Cross-tenant access
   settings** > **Default settings** > **Trust settings** > **Trust multifactor authentication from
   Microsoft Entra tenants**.

#### Evidence for the assessor

- With Security Defaults: a screenshot of **Manage security defaults** showing **Enabled**.
- With Conditional Access: an export of the policy that covers guests, showing its grant controls and
  that it excludes no guests.

#### Related links

- [Require MFA for guest access](https://learn.microsoft.com/entra/identity/conditional-access/policy-guests-mfa-strength)
- [Security defaults: B2B users](https://learn.microsoft.com/entra/fundamentals/security-defaults#b2b-users)

<!--- Results --->
%TestResult%
