---
description: Block or allow inbound and outbound traffic by IP address, range, port and protocol, whichever capture driver is in use.
---

# IP Filter

Toolbar: **IP Filter**.

The IP filter blocks or allows traffic with chosen addresses by rules. It is enforced by Windows' own filtering platform (WFP, the engine under Windows Firewall), independently of the [network driver](./install) WinRoute uses to capture connections: it works the same with NetFilter or WinDivert, and whether capture is running or not. It applies before any [proxification rule](./rules) or proxy, and WinRoute's own connections (the relay, name resolution, the [proxy gateway](./gateway)) are bound by it too.

## Settings

### Enable

Select **Enable the IP filter**. This is the master switch for the feature; while it is off, the rules are kept but not enforced, so they can be prepared before it is turned on.

### Rules

Each rule in the list can be turned on or off on its own; rules can be **Add**ed, **Edit**ed, **Clone**d or **Remove**d (several at once), and reordered with the arrows on the right. A new rule is added above the selected one. A rule has:

| Item | Description |
| --- | --- |
| Name | The rule's name |
| Action | **Block**: refuse the matching traffic; **Allow**: let it through |
| Addresses | Any number of entries, each an address, range or block, optionally with a port and a protocol; see below |
| Direction | **Inbound and outbound** (default), **Outbound only** or **Inbound only** |

### Order

Rules are matched **from the top**, and the **first rule that matches** decides; the rules below it are not consulted. Traffic no rule matches is allowed. An Allow rule therefore makes an exception within the Block rules below it:

| Order | Rule | Result |
| --- | --- | --- |
| 1 | Allow `10.0.0.5` | 10.0.0.5 can communicate |
| 2 | Block `10.0.0.0/24` | the rest of the block is refused |

With the two rules swapped, the Block rule matches first and 10.0.0.5 is refused too.

An Allow rule only exempts traffic from the Block rules below it; it does not get around Windows Firewall, which still refuses whatever it would refuse.

### Writing entries

An entry is written `address[:port[:protocol]]`; entries are separated by semicolons, commas, spaces or new lines, and text after `#` on a line is a comment, kept as written:

```
203.0.113.7                      every port, every protocol
198.51.100.0/24:443              port 443 (TCP and UDP)
198.51.100.0/24:443:tcp          port 443, TCP only
192.0.2.10-192.0.2.50:53:udp     port 53, UDP only
10.0.0.0/8:8000-9000             a port range
203.0.113.7::tcp                 every port, TCP only (port empty or *)
2001:db8::/32                    an IPv6 address or block
[2001:db8::1]:443:tcp            IPv6 in brackets before a port or protocol
```

- **Address**: a single address; a CIDR block `address/prefix length` (an address that is not the start of its block, such as `192.168.1.5/24`, stands for its block); or a range `first-last` of one family. IPv4 addresses must have all four parts.
- **Port**: one port or one range (such as `8000-9000`), 1–65535. Write separate entries for ports that are not contiguous.
- **Protocol**: `tcp`, `udp` or `all`.

Without a port and protocol, an entry matches every port and every protocol, ping and other non-TCP/UDP traffic included; with a port and `all`, it matches TCP and UDP only.

Every entry is checked when the rule is saved; invalid entries are listed and must be corrected first. Pointing at the addresses in the list shows how many entries the rule has and its full text.

## How rules match

A rule matches the **remote** address of the traffic, so this computer is not cut off even if its own local address falls inside a listed range. The direction is about **who starts** the traffic:

- **Outbound**: traffic this computer starts, such as connections it opens, datagrams it sends, ping. The port is the **remote** one.
- **Inbound**: traffic started from outside, such as connections to this computer, datagrams it receives first. The port is the **local** one being connected to.

Blocking `203.0.113.0/24:3389:tcp` for **Inbound only**, for example, keeps that block from reaching this computer's Remote Desktop, while this computer can still connect to it.

When the rules are turned on or changed, **connections already open** with a newly blocked address stop as well.

## Connections forwarded through a proxy

A connection forwarded through a proxy goes, as far as this computer can see, to the proxy server; the system never sees its real target. So WinRoute's relay, proxy gateway and UDP forwarding also check the target's address, port and protocol against the same rules before they connect, and refuse a blocked one; the log shows `is blocked by the IP filter`.

With **Resolve hostnames through proxy**, however, the proxy resolves the name and this computer never learns the real address, so such connections are not subject to the filter. Names resolved on this computer are.

## Log

Blocked traffic is logged, with the program, the remote address, the matching rule, the direction and the protocol; for inbound traffic also the local port it tried to reach:

```
chrome.exe - 203.0.113.7:443 matching IP filter rule Scanners : blocked outbound TCP
(system) - 198.51.100.9 matching IP filter rule Scanners : blocked inbound TCP to local port 3389
```

Blocks between the same program and remote address, with the same protocol and direction, are logged once per 10 seconds, so a program that keeps retrying does not flood the log; the blocks not logged in between are counted at the end of the next line, as in `(10 more identical blocks since the previous line, not logged separately)`. With **Log Level** or **Log to File** set to **Verbose** or **Debug**, every block is logged on its own line. Allowed traffic is not logged.

These records come from Windows' network events. If the system has network event collection turned off (it is on by default), the log says so once and blocks are not logged, though the filter still works; WinRoute does not change that system setting itself, and `netsh wfp set options netevents=on` turns it on.

## Notes

- The IP filter is independent of Windows Firewall: turning Windows Firewall off does not affect it. It relies on Windows' **Base Filtering Engine (BFE)** service; if that service is disabled, the filter cannot be turned on and the log reports the error.
- The filter is in force only while WinRoute runs. When WinRoute exits (crashes included), Windows removes all its filters, and nothing is left behind.
- Do not block the default gateway, the DNS servers or an upstream proxy, or this computer's own network access suffers.
- When the filter is turned on or changed, the log shows how many rules are in force.

Like the proxy gateway, the filter is kept in `WinRoute.ini` in the program folder. It is not part of a [profile](./profiles), so switching or importing profiles leaves it unchanged.
