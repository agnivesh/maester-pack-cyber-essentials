**Cyber Essentials:** A7.2

Cyber Essentials requires every user to sign in with their own account rather than sharing credentials.
Every shared mailbox has an underlying user account; if sign-in to that account is enabled, users can
share its password and use it as a shared login. Because members access a shared mailbox through their
own accounts, the mailbox account itself does not need to sign in.

**Fails when:** the account behind any shared mailbox can sign in.

This check runs Maester's built-in test [CIS.M365.1.2.2](https://maester.dev/docs/tests/CIS.M365.1.2.2).
It is skipped when the tenant has no shared mailboxes.

#### Remediation action

1. In the [Microsoft 365 admin center](https://admin.microsoft.com/#/users), open each account listed.
2. Select **Block sign-in**, tick **Block this user from signing in**, and save.
3. Give people access through **Teams & groups** > **Shared mailboxes** > **Members** instead of a password.

#### Evidence for the assessor

- A list of shared mailboxes with the sign-in status of each account.

#### Related links

- [Block sign-in for the shared mailbox account](https://learn.microsoft.com/microsoft-365/admin/email/about-shared-mailboxes#block-sign-in-for-the-shared-mailbox-account)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
