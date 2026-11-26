---
description: Creating, switching, importing and exporting profiles, and compatibility with Proxifier.
---

# Profiles

Proxies, chains, rules, name resolution and advanced options are saved in a profile. WinRoute uses its own YAML format (`.yml`), stored in `%APPDATA%\WinRoute\Profiles`; the `.ppx` format used by Proxifier is only for importing and exporting.

When upgrading from an older version (0.14 or earlier), existing `.ppx` profiles are converted to `.yml` automatically on first start, and their name-resolution settings are reset to safe defaults; the original `.ppx` files are kept as a backup.

## File menu

| Command | Function |
| --- | --- |
| New Profile | Create an empty profile |
| Load Profile | Switch to another profile; takes effect immediately |
| Save Profile As... | Save the current profile under a new name |
| Manage Profiles... | Open the profile folder in File Explorer, where profiles can be renamed or deleted |
| Import Profile... | Import a `.yml` or `.ppx` file (the format is detected from the extension), including profiles exported from Proxifier |
| Export Profile... | Export to a `.yml` (default) or `.ppx` file for another computer or for Proxifier |
| Initialize Configuration... | Delete all profiles and restart WinRoute with a clean default configuration; a one-click recovery if something goes wrong |
| Autostart | Start WinRoute automatically when you sign in to Windows |
| Close WinRoute Window | Hide the main window; WinRoute keeps running in the system tray |
| Exit | Exit WinRoute and stop interception |

You can keep a separate profile for each network environment, such as home and office, and switch between them at any time.

## Compatibility with Proxifier

- On first start, if a default Proxifier 4 profile is found, WinRoute asks whether to import it.
- Settings such as the rule network interface of Proxifier 4 can be read by both applications.
- Passwords encrypted by Proxifier in "basic" mode cannot be decrypted and must be entered again after import.

## Autostart

Implemented as a scheduled task that runs with the highest privileges, so no User Account Control prompt appears at sign-in. WinRoute starts minimized to the system tray.
