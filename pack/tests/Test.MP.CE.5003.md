**Cyber Essentials:** A7.17 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

Enforcing MFA by policy only protects users who have registered a second factor: until then, an
account can still be signed in to with a password, or the first user to sign in can register their
own method. To meet Cyber Essentials, every member account should be registered before the assessment.

**Fails when:** any member user, other than the directory synchronisation account, is not MFA capable in
the authentication methods registration report.

This check runs Maester's built-in test [CIS.M365.5.2.3.4](https://maester.dev/docs/tests/CIS.M365.5.2.3.4).
The registration report needs Microsoft Entra ID P1; without it the check is skipped.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/UserRegistrationDetails),
   open **Entra ID** > **Authentication methods** > **User registration details** and filter on
   **Multifactor authentication capable: Not capable**.
2. Ask each listed user to register at [My Sign-Ins](https://mysignins.microsoft.com/security-info), or
   give them a Temporary Access Pass to register a passkey or Microsoft Authenticator.
3. Turn on the registration campaign (**Authentication methods** > **Registration campaign**) so users who
   skip registration are prompted at their next sign-in.
4. Disable or delete unused accounts, rather than leaving them unregistered.

#### Evidence for the assessor

- An export of **User registration details** showing every member user as MFA capable.

#### Related links

- [Authentication methods activity and registration details](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-methods-activity)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
