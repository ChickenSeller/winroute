---
description: Refuse all inbound and outbound traffic with chosen IP addresses and ranges, whichever capture driver is in use.
---

# IP Blacklist

Toolbar: **IP Blacklist**.

The IP blacklist refuses all traffic with chosen addresses. It is enforced by Windows' own filtering platform (WFP, the engine under Windows Firewall), independently of the [network driver](./install) WinRoute uses to capture connections: it works the same with NetFilter or WinDivert, and whether capture is running or not. It applies before any [proxification rule](./rules) or proxy, and WinRoute's own connections (the relay, name resolution, the [proxy gateway](./gateway)) are bound by it too.

## Settings

### Enable

Select **Enable the IP blacklist**. This is the master switch for the feature; while it is off, the rules are kept but not enforced, so they can be prepared before it is turned on.

### Rules

Each rule in the list can be turned on or off on its own; rules can be **Add**ed, **Edit**ed, **Clone**d or **Remove**d (several at once). A rule has:

| Item | Description |
| --- | --- |
| Name | The rule's name, for grouping addresses by purpose |
| Addresses | Any number of addresses, CIDR blocks and ranges, not necessarily contiguous, IPv4 or IPv6 |
| Block | **Inbound and outbound** (default), **Outbound only** or **Inbound only** |

Addresses are separated by semicolons, commas, spaces or new lines; text after `#` on a line is a comment and is kept as written, so an existing block list can be pasted as it is:

```
203.0.113.7; 198.51.100.0/24
192.0.2.10-192.0.2.50      # scanners
2001:db8::/32
```

- A single address matches that address only.
- A CIDR block is written `address/prefix length`; an address that is not the start of its block (such as `192.168.1.5/24`) stands for the block it belongs to (`192.168.1.0/24`).
- A range is written `first-last`; both ends must be of the same family, the first not greater than the last.
- IPv4 addresses must have all four parts; shorthand such as `10.1` is not accepted.

Every item is checked when the rule is saved; invalid items are listed and must be corrected first. Pointing at the addresses in the list shows how many items the rule has and its full text.

## How rules match

A rule matches the **remote** address of the traffic, so this computer is not cut off even if its own local address falls inside a listed range. The direction is about **who starts** the traffic:

- **Outbound**: traffic this computer starts, such as connections it opens, datagrams it sends, ping.
- **Inbound**: traffic started from outside, such as connections to this computer, datagrams it receives first.

With **Inbound only** on an address, for example, this computer can still connect to it and receive its replies, but the address cannot connect to this computer.

Every protocol (TCP, UDP, ICMP and others) is covered. When the blacklist is turned on or changed, **connections already open** with a newly listed address stop as well.

## Connections forwarded through a proxy

A connection forwarded through a proxy goes, as far as this computer can see, to the proxy server; the system never sees its real target. So WinRoute's relay, proxy gateway and UDP forwarding also check the target before they connect, and refuse a target on the blacklist (outbound direction); the log shows `is blocked by the IP blacklist`.

With **Resolve hostnames through proxy**, however, the proxy resolves the name and this computer never learns the real address, so such connections are not subject to the blacklist. Names resolved on this computer are.

## Log

Traffic blocked by the blacklist is logged, with the program that sent or would receive it, the remote address and port, the matching rule, the direction and the protocol:

```
chrome.exe - 203.0.113.7:443 matching IP blacklist rule Scanners : blocked outbound TCP
(system) - 198.51.100.9:52011 matching IP blacklist rule Scanners : blocked inbound TCP
```

Blocks between the same program and remote address, with the same protocol and direction, are logged once per 10 seconds, so a program that keeps retrying does not flood the log; the blocks not logged in between are counted at the end of the next line, as in `(10 more identical blocks since the previous line, not logged separately)`. With **Log Level** or **Log to File** set to **Verbose** or **Debug**, every block is logged on its own line. Connections refused by WinRoute's relay or proxy gateway are logged as `is blocked by the IP blacklist`.

These records come from Windows' network events. If the system has network event collection turned off (it is on by default), the log says so once and blocks are not logged, though the blacklist still works; WinRoute does not change that system setting itself, and `netsh wfp set options netevents=on` turns it on.

## Notes

- The blacklist is independent of Windows Firewall: turning Windows Firewall off does not affect it. It relies on Windows' **Base Filtering Engine (BFE)** service; if that service is disabled, the blacklist cannot be turned on and the log reports the error.
- The blacklist is in force only while WinRoute runs. When WinRoute exits (crashes included), Windows removes all its filters, and nothing is left behind.
- Do not list the default gateway, the DNS servers or an upstream proxy, or this computer's own network access suffers.
- When the blacklist is turned on or changed, the log shows how many address ranges are in force.

Like the proxy gateway, the blacklist is kept in `WinRoute.ini` in the program folder. It is not part of a [profile](./profiles), so switching or importing profiles leaves it unchanged.
