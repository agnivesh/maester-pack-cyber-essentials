**Cyber Essentials:** A7.11

Cyber Essentials requires a technical control on password quality: MFA, a minimum length of 12
characters, or a minimum length of 8 characters combined with a block on common passwords. Entra ID
enforces an 8-character minimum and always blocks Microsoft's global list of common passwords, which
satisfies the last option on its own. Adding a custom list blocks words most likely to be guessed for
your organisation, such as its name, products and location.

**Fails when:** the custom banned password list is not enforced, or is empty. Because the global list
already meets Cyber Essentials, this check has Low severity: a failure is advice, not a gap in A7.11.

This check runs Maester's built-in test [CIS.M365.5.2.3.2](https://maester.dev/docs/tests/CIS.M365.5.2.3.2).
It is skipped without Microsoft Entra ID P1.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/PasswordProtection),
   open **Protection** > **Authentication methods** > **Password protection**.
2. Set **Enforce custom list** to **Yes**, add organisation-specific words to **Custom banned password
   list**, and save.

#### Evidence for the assessor

- A screenshot of the **Password protection** page.
- The MFA checks (MP.CE.5001 and MP.CE.5003), which meet A7.11 on their own.

#### Related links

- [Eliminate bad passwords using Microsoft Entra Password Protection](https://learn.microsoft.com/entra/identity/authentication/concept-password-ban-bad)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
