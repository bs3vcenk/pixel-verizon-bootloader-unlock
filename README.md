# Original Verizon Pixel bootloader unlock (Android 10)

This repository records a bootloader unlock performed on an original Google Pixel (`sailfish`) with Verizon CID `VZW__001`, Android 10 build `QP1A.191005.007.A3`, and an October 2019 security patch. The bootloader initially reported `get_unlock_ability: 0` and rejected `fastboot flashing unlock`. After clearing Android's `no_oem_unlock` user restriction with a temporary system-identity process, the OEM unlocking switch became available. Enabling it made `get_unlock_ability: 1`; the standard unlock command then succeeded.

The host script automates only the permission change. **Unlocking erases the phone.** The script's temporary Zygote command can disrupt app launches until reboot. It clears the injected setting and reboots in a `finally` block. Use this only on a device you own and have physical access to.

## Requirements

- An original Pixel (`sailfish`) running Android 10 with a security patch before June 2024. The script checks the model, build, CID, and patch level and refuses other devices.
- USB debugging enabled and approved for the computer.
- Android Platform Tools (`adb` and `fastboot`) on the computer.
- A charged phone. Keep a reliable USB cable connected.

## Steps

1. Remove any SIM card. In Developer options, enable USB debugging and approve the computer.
2. With the phone in Android, run `python3 unlock_carrier_gate.py`. The script uses the published CVE-2024-31317 Zygote injection to start a temporary `system` process, clears `no_oem_unlock`, removes the injected setting, and reboots. It does **not** unlock the bootloader itself.
3. After the reboot, open **Settings → System → Developer options** and enable **OEM unlocking**. Enter the phone's PIN and accept its confirmation. If the switch remains disabled, stop and check the script's output.
4. Run `adb reboot bootloader`, then `fastboot flashing get_unlock_ability`. It must report `1`.
5. Run `fastboot flashing unlock`. On the phone, use Volume to select **Unlock the bootloader** and press Power. This factory-resets the phone.
6. Confirm with `fastboot getvar unlocked`. It should report `yes`. Run `fastboot reboot`.

If the script is interrupted while Android apps fail to launch, run `adb shell settings delete global hidden_api_blacklist_exemptions`, then `adb reboot`. Do this before another unlock attempt.

## What was observed

The device had working internet, but Google's check-in and an older Phone-app workaround did not enable the OEM switch. We also factory-reset it and sideloaded Google's signed December 2019 OTA before discovering the working permission change. Whether those earlier steps are necessary is unknown. The equivalent commands were exercised on this handset; the packaged script has not been run end to end on a second device. This is not a broadly verified unlock method.

The temporary process uses Android's `system_app` identity to run `pm set-user-restriction --user 0 no_oem_unlock 0`. On this Pixel, the OEM lock service uses that restriction for its carrier gate. We verified the restriction was gone after reboot, then enabled the OEM switch in Settings.

Sources: [Meta's CVE-2024-31317 analysis](https://rtx.meta.security/exploitation/2024/06/03/Android-Zygote-injection.html), [Android 10 OEM lock implementation](https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-10.0.0_r47/services/core/java/com/android/server/oemlock/PersistentDataBlockLock.java), [Android's bootloader unlock documentation](https://source.android.com/docs/core/architecture/bootloader/locking_unlocking), and the [Android 10 payload example](https://gist.github.com/ybtag/db3f3595139556c773fb94b7cbe668b5).
