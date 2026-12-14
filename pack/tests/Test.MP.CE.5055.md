**Cyber Essentials:** A7.10

Password-based sign-ins must be protected against brute-force guessing under Cyber Essentials, using MFA,
throttling (no more than 10 guesses in 5 minutes), or account lockout after no more than 10 failed attempts.
MFA (MP.CE.5001) satisfies A7.10 on its own; Entra ID smart lockout adds password-layer protection across
cloud accounts by temporarily locking an account once failed sign-ins reach the threshold.

**Investigate when:** the smart lockout threshold is set above 10. Because MFA (MP.CE.5001) satisfies A7.10
on its own, a threshold above 10 is reported for review rather than as a Cyber Essentials failure.

This check runs Maester's built-in test [EIDSCA.PR06](https://maester.dev/docs/tests/EIDSCA.PR06), whose
fixed limit of 10 matches Cyber Essentials. When the threshold has never been changed the tenant uses
Microsoft's default of 10, and the check passes. It is skipped without Microsoft Entra ID P1, which is
needed to change the setting; smart lockout still applies at its default.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/PasswordProtection),
   open **Protection** > **Authentication methods** > **Password protection**.
2. Set **Lockout threshold** to 10 or fewer and **Lockout duration in seconds** to 60 or more, and save.
3. Lock devices after repeated failed unlock attempts as well (MP.CE.3005).

#### Evidence for the assessor

- A screenshot of the **Password protection** page showing the lockout settings.

#### Related links

- [Protect user accounts from attacks with Microsoft Entra smart lockout](https://learn.microsoft.com/entra/identity/authentication/howto-password-smart-lockout)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
