**Cyber Essentials:** A5.10

Devices must be protected against brute-force guessing of the unlock password: either attempts are
throttled to at most 10 in five minutes, or the device locks after no more than 10 unsuccessful
attempts. On Intune-managed Windows devices, a device lock policy enforces this.

**Fails when:** no assigned Intune policy locks Windows devices after 10 or fewer failed unlock attempts.
These settings count, with a value from 1 to 10:

- Settings catalog **Device Lock** > **Max Device Password Failed Attempts**. When the limit is reached, a
  Windows device restarts into BitLocker recovery, so BitLocker must be on.
- Settings catalog **Local Policies Security Options** > **Interactive Logon Machine Account Lockout
  Threshold**, which also needs BitLocker. Windows treats 1 to 3 as 4.
- Device restrictions template **Password** > **Number of sign-in failures before wiping device**.

A value of 0 disables these settings. A pass requires the setting to be configured in a policy
assigned to **All devices** or **All users**.

**Investigate when:** the setting is configured only in policies assigned to specific groups (the
result lists the included and excluded groups so you can confirm they cover every Windows device), or
Intune manages Windows devices but has no Windows configuration policy at all.

The account lockout policy (**Device Lock** > **Account Lockout Policy**) is not read. New Windows 11
installs lock local accounts after 10 failed attempts by default; sign-ins with Microsoft Entra accounts are
throttled by Entra smart lockout (MP.CE.5055). If you rely on either, record it as evidence instead.

The check is skipped when there are no Windows devices managed by Intune, as no Windows policy is
needed. Record how Windows devices outside Intune limit failed unlock attempts.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com), open **Devices** > **Configuration** >
   **Create** > **New policy**, platform **Windows 10 and later**, profile type **Settings catalog**.
2. Add **Device Lock** > **Device Password Enabled** (Enabled) and **Max Device Password Failed
   Attempts**, and set it to 10 or fewer.
3. Make sure BitLocker is on and recovery keys are escrowed to Microsoft Entra ID, so a locked device can
   be recovered.
4. Assign the policy to **All devices**, or confirm the groups you assign it to cover every Windows device
   in scope.

#### Evidence for the assessor

- An export of the policy settings and assignments.
- The per-device status of the policy in Intune.

#### Related links

- [Policy CSP - DeviceLock](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-devicelock)
- [Account lockout policy](https://learn.microsoft.com/windows/security/identity-protection/account-lockout-policy)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
