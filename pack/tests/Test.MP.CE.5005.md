**Cyber Essentials:** A7.17 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

SMTP AUTH lets a device or app send mail through Exchange Online using only a username and password,
without prompting for a second factor. Disabling it across the organisation prevents mailbox passwords
from being used without MFA, as required by Cyber Essentials.

**Investigate when:** SMTP AUTH is not turned off for the organisation (`SmtpClientAuthenticationDisabled` is
not `True` in the Exchange Online transport configuration). Confirm it is disabled on every user mailbox and
that any remaining legacy relay account is documented and restricted.

This check runs Maester's built-in test [CIS.M365.6.5.4](https://maester.dev/docs/tests/CIS.M365.6.5.4).
Disabling SMTP AUTH at the organisation level and enabling it only on specific relay mailboxes is the
cleanest setup; leaving it enabled globally causes this check to report Investigate. The check reads the
organisation setting only, so mailbox exceptions are not read: record
each one, with why the device or app cannot use another method, and how the mailbox is protected (a strong,
unique password, no other use, sign-ins monitored). Cyber Essentials still expects MFA for user accounts,
so each exception is for the assessor to accept; it is not a pass.

#### Remediation action

1. Find devices and apps that send with SMTP AUTH (multifunction printers, scanners, line-of-business apps)
   with the **SMTP AUTH clients** report in the [Exchange admin center](https://admin.exchange.microsoft.com)
   (**Reports** > **Mail flow**), and move them to a connector, Microsoft 365 direct send or OAuth.
2. In the [Exchange admin center](https://admin.exchange.microsoft.com/#/settings), open **Settings** >
   **Mail flow** and select **Turn off SMTP AUTH protocol for your organization**, or run
   `Set-TransportConfig -SmtpClientAuthenticationDisabled $true`.
3. List mailboxes that still allow it with
   `Get-CASMailbox -ResultSize Unlimited | Where-Object SmtpClientAuthenticationDisabled -eq $false`, and
   remove each exception that is not needed.

#### Evidence for the assessor

- The output of `Get-TransportConfig | Format-List SmtpClientAuthenticationDisabled`.
- The `Get-CASMailbox` list of mailbox exceptions, with the reason for each.

#### Related links

- [Enable or disable SMTP AUTH in Exchange Online](https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
