**Cyber Essentials:** A7.4 · **Cyber Essentials Plus:** sub-test 5.1

Least-privilege access applies to devices as well as cloud services under Cyber Essentials. By default,
Entra ID adds the Global Administrator role to the local Administrators group of every device that joins
it, giving a cloud administrator full control over any laptop they sign in to.

**Fails when:** the device registration policy adds Global Administrators to the local Administrators
group on Microsoft Entra join.

This check runs Maester's built-in test [MT.1090](https://maester.dev/docs/tests/MT.1090).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/DeviceSettings/menuId/Devices),
   open **Identity** > **Devices** > **Device settings**.
2. Under **Local administrator settings**, set **Global administrator role is added as local administrator
   on the device during Microsoft Entra join** to **No**, and save.
3. Manage local administrators with Windows LAPS (MP.CE.5058) or Endpoint Privilege Management instead.

#### Evidence for the assessor

- A screenshot of the **Device settings** page showing the setting.

#### Related links

- [Manage local administrators on Microsoft Entra joined devices](https://learn.microsoft.com/entra/identity/devices/assign-local-admin)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
