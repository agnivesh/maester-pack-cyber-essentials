**Cyber Essentials:** A7.17 (automatic fail), A7.16 (automatic fail) · **Cyber Essentials Plus:** sub-test 4.1

Cyber Essentials requires MFA on every user and administrator account of a cloud service. While the
policy checks (MP.CE.5001, MP.CE.5002) verify what is configured, this check verifies what
actually happened. It inspects the Microsoft Entra sign-in log for successful interactive sign-ins where
no policy required MFA, surfacing accounts that policies miss: excluded users and groups, service and
shared accounts, and gaps in app or location scope.

**Fails when:** a successful interactive sign-in in the last 30 days (`Days`) had an authentication
requirement of single-factor, other than by an emergency-access account. Guests count unless
`IncludeGuests` is false.

**Investigate when:** the log holds no successful sign-in in the window, which is no evidence of MFA; or
Security Defaults are on, which ask for MFA only when Microsoft judges it necessary, so sign-ins they did
not challenge are recorded as single-factor.

The check reads interactive sign-ins only. Sign-ins by legacy protocols such as IMAP, POP and SMTP AUTH
can be logged as non-interactive sign-ins, which are not read here; MP.CE.5004 and MP.CE.5005 check
those protocols are blocked. A pass is evidence for the 30-day window only, not that MFA was enforced
before it or will be after.

The sign-in log needs Microsoft Entra ID P1 and keeps 30 days; without P1 the check is skipped.
Emergency-access accounts are read from the `EmergencyAccessAccounts` setting in `maester-config.json`
(groups by object Id). Document them as a deliberate exception, with how their use is monitored. A
directory synchronisation account listed here is expected when it is excluded from MFA as Microsoft
advises; record it as an exception.

**Run time:** the sign-in log is read one day at a time, because one request for 30 days can exceed
Microsoft Graph's 300-second limit. Each day takes several seconds, so expect this check to take a few
minutes; it reports its progress (a line every few seconds with `-OutputMode Stream`). Lower `Days` in
`TestSettings` for a quicker run, at the cost of a shorter evidence window.

#### Remediation action

1. For each user listed, open the
   [sign-in log](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/SignInEventsV3Blade) (**Entra ID** >
   **Monitoring & health** > **Sign-in logs**), filter on the user, and read the **Conditional Access** and
   **Authentication details** tabs to see why MFA was not required.
2. Remove the gap: add the user or group back to the MFA policy's scope, remove app or location exclusions,
   or block the legacy client the sign-in used (MP.CE.5004).
3. Replace shared or service accounts that sign in interactively with named accounts, or with workload
   identities that do not sign in as users.

#### Evidence for the assessor

- An export of the sign-in log filtered on **Authentication requirement: Single-factor authentication**
  and **Status: Success** for the last 30 days, showing no entries or only documented exceptions.
- The list of emergency-access accounts with the monitoring alert for their sign-ins.

#### Related links

- [Sign-in logs in Microsoft Entra ID](https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins)
- [List signIns (Microsoft Graph beta)](https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta)
- [Manage emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)

<!--- Results --->
%TestResult%
