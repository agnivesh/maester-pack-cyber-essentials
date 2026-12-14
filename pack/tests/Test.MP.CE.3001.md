**Cyber Essentials:** A5.2

Under Cyber Essentials, unneeded user accounts must be removed or disabled. Microsoft 365 cannot tell
directly whether an account is still required, but an enabled account with no sign-in activity for
months usually points to a leaver, a test account, or an abandoned shared login. Each one is a
credential an attacker can target without anyone noticing.

**Investigate when:** an enabled member account created more than 90 days ago has no successful sign-in in
the last 90 days. Cyber Essentials has no fixed inactivity threshold, so accounts are listed for human
review rather than reported as a failure.

The check reads the last successful sign-in, interactive or not, recorded by Microsoft Entra
(`lastSuccessfulSignInDateTime`). It does not use the last sign-in attempt, because failed attempts, such
as a password spray, would make an unused account look active. Successful sign-ins have been recorded since
December 2023. Guests are not checked here; review guest accounts separately for A5.2. Emergency-access accounts named
in the Maester `EmergencyAccessAccounts` setting are excluded. Reading sign-in activity requires
Microsoft Entra ID P1; without it, the check is skipped.

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), open **Entra ID** > **Users** >
   **All users**, add the **Last successful sign-in** column, and filter on the accounts listed below.
2. Disable each account that is no longer needed (**Edit properties** > **Settings** > uncheck
   **Account enabled**), and delete it once its data has been handed over.
3. For an account that must stay, such as a service account, record why. Note that
   only real emergency-access accounts belong in the `EmergencyAccessAccounts` setting.
4. With Entra ID Governance, schedule an access review of inactive users so future inactive accounts
   are caught.

#### Evidence for the assessor

- An export of all users with their last successful sign-in date.
- The leaver process, and a record of the accounts disabled after this check.

#### Related links

- [Manage inactive user accounts](https://learn.microsoft.com/entra/identity/monitoring-health/howto-manage-inactive-user-accounts)
- [signInActivity resource type](https://learn.microsoft.com/graph/api/resources/signinactivity)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
