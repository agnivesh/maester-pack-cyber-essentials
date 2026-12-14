**Cyber Essentials:** A2.6, A2.8

Cyber Essentials requires you to list every laptop, desktop, tablet, and phone in scope—along with its
operating system and version—and all of them must meet the required controls. Intune can only report and
enforce settings on devices that check in regularly. A device that has not synchronised for weeks does not
receive new policies and its last reported state may be out of date, meaning it is either no longer in use
or no longer under management.

**Investigate when:** any Intune-managed device has not checked in within the last 30 days (`StaleDays`).
Cyber Essentials has no fixed check-in window, so stale devices are listed for review rather than reported
as a failure. The result also breaks down managed devices by operating system and version to help with your
scope answer.

This check only sees devices enrolled in Intune. Personal or unmanaged devices that access organisational
data will not appear here; use MP.CE.1003 to block them, and check your own asset records to account for
them.

#### Remediation action

1. In the [Intune admin center](https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/mDMDevicesPreview),
   go to **Devices** > **All devices** and sort by **Last check-in**.
2. For each device listed below, check whether it is still in use. Ask the user to power it on and sign in,
   or select **Sync** on the device page to trigger a check-in.
3. Retire or wipe any devices that are lost, replaced, or no longer used, and remove their stale records.

#### Evidence for the assessor

- An export of **Devices** > **All devices** with the operating system, version and last check-in columns.
- The device table in this result, as the operating system and version list for questions A2.6 and A2.8.

#### Related links

- [Retire a device](https://learn.microsoft.com/intune/device-management/actions/retire)
- [Cyber Essentials requirements v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)

<!--- Results --->
%TestResult%
