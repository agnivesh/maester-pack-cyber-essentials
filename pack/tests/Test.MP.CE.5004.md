**Cyber Essentials:** A7.17 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

Legacy authentication protocols (Exchange ActiveSync with basic authentication, IMAP, POP, SMTP AUTH
and older Office clients) send a password and cannot prompt for a second factor. While they remain
allowed, an attacker with a password can bypass MFA, so blocking them is part of meeting the Cyber
Essentials MFA requirement.

**Fails when:** the tenant has Microsoft Entra ID P1, Security Defaults are off, and no enabled Conditional
Access policy blocks Exchange ActiveSync and other legacy clients for all users in all cloud apps.

**Investigate when:** the tenant has no Entra ID P1 and Security Defaults are off, as nothing in Entra ID
then blocks legacy authentication.

Security Defaults block legacy authentication, so a tenant that uses them passes. This check reads the Security
Defaults setting and the tenant's Entra ID licences directly, as Maester's test
[MT.1021](https://maester.dev/docs/tests/MT.1021) does. In a tenant with Entra ID P1 that does not use
Security Defaults it runs Maester's built-in test
[CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3).

#### Remediation action

1. Find what still uses legacy authentication: in the
   [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/SignInEventsV3Blade),
   open **Entra ID** > **Monitoring & health** > **Sign-in logs**, add the **Client app** filter and select
   every legacy client. Move those devices and apps to modern authentication or OAuth.
2. Without Entra ID P1: turn on Security Defaults (**Entra ID** > **Overview** > **Properties** >
   **Manage security defaults**).
3. With Entra ID P1: open **Entra ID** > **Conditional Access** > **Policies** > **New policy**. **Users**:
   **All users**, excluding only emergency-access accounts. **Target resources**: **All resources**.
   **Conditions** > **Client apps**: **Exchange ActiveSync clients** and **Other clients**. **Grant**:
   **Block access**. Test in **Report-only**, then set it **On**.

#### Evidence for the assessor

- With Security Defaults: a screenshot of **Manage security defaults** showing **Enabled**.
- With Conditional Access: an export of the blocking policy.
- The sign-in log filtered on legacy clients, showing no successful sign-in.

#### Related links

- [Block legacy authentication with Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication)
- [Security defaults in Microsoft Entra ID](https://learn.microsoft.com/entra/fundamentals/security-defaults)

<!--- Results --->
%TestResult%
