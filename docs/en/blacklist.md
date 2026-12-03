---
description: Block or allow inbound and outbound traffic by IP address, port and protocol, whichever capture driver is in use.
---

# IP Filter

Toolbar: **IP Filter**.

Blocks or allows traffic with chosen addresses by rules. Windows' own filtering platform (WFP) enforces it, independently of WinRoute's [network driver](./install), before any [proxification rule](./rules); WinRoute's own connections and the [proxy gateway](./gateway) are bound by it too. Turning Windows Firewall off does not affect it.

## Rules

Rules apply once **Enable the IP filter** (the master switch) is on. Each rule can be turned on or off on its own and has:

| Item | Description |
| --- | --- |
| Name | The rule's name |
| Action | **Block** or **Allow** |
| Addresses | One or more records, written as below |
| Direction | **Inbound and outbound** (default), **Outbound only**, **Inbound only** |

Rules are matched **from the top**, and the **first match** decides; unmatched traffic is allowed. Reorder with the arrows; a new rule goes above the selected one. Allow rules make exceptions within the Block rules below them:

| Order | Rule | Result |
| --- | --- | --- |
| 1 | Allow `10.0.0.5` | 10.0.0.5 can communicate |
| 2 | Block `10.0.0.0/24` | the rest of the block is refused |

Allow only exempts traffic from the Block rules below; it does not get around Windows Firewall.

## Writing records

One record per line, or separated by `;`. A record is `addresses[:ports[:protocol]]`, with several addresses or ports separated by `,`:

```
203.0.113.7
198.51.100.0/24, 192.0.2.10-192.0.2.50 : 80, 443, 8000-9000 : tcp
10.0.0.0/8 : 53 : udp        # comment
203.0.113.7 :: tcp           # every port, TCP only (port empty or *)
[2001:db8::1, 2001:db8::/48] : 443
```

- **Address**: a single IP, a CIDR block (`10.0.0.0/8`) or a range (`1.2.3.4-1.2.3.200`), IPv4 or IPv6. IPv4 addresses need all four parts.
- **Port**: a port or a range, 1–65535.
- **Protocol**: `tcp`, `udp` or `all`.
- Omitted parts mean all: without ports and protocol, every protocol is matched, ping included; with ports and `all`, TCP and UDP only.
- When IPv6 addresses are followed by ports or a protocol, put the addresses in brackets.
- Spaces are ignored; text after `#` is a comment, kept as written. Invalid records are listed when the rule is saved.

## How rules match

- A rule matches the **remote** address, so this computer is not cut off when its own address falls in a range.
- **Outbound** is traffic this computer starts (connections, datagrams sent, ping), with the remote port; **inbound** is traffic started from outside, with the local port being reached. Blocking `203.0.113.0/24 : 3389 : tcp` inbound only, for example, keeps that block from reaching this computer's Remote Desktop.
- When rules are turned on or changed, open connections with newly blocked addresses stop too.
- A connection forwarded through a proxy shows the system only the proxy, so WinRoute's relay, proxy gateway and UDP forwarding check its target against the same rules, logging `is blocked by the IP filter`. With **Resolve hostnames through proxy** this computer never learns the real address, and such connections are not covered.

## Log

Blocked traffic is logged (allowed traffic is not), with the local port for inbound traffic:

```
chrome.exe - 203.0.113.7:443 matching IP filter rule Scanners : blocked outbound TCP
(system) - 198.51.100.9 matching IP filter rule Scanners : blocked inbound TCP to local port 3389
```

Blocks of the same program, remote address, protocol and direction are logged once per 10 seconds, the count of the others added to the next line; at the **Verbose** or **Debug** log level (view or file) every block is logged. The records rely on Windows' network event collection (on by default); if it is off the log says so, and `netsh wfp set options netevents=on` turns it on.

## Notes

- Relies on Windows' **Base Filtering Engine (BFE)** service; if it is disabled, the filter cannot be turned on and the log reports the error.
- In force only while WinRoute runs; when WinRoute exits (crashes included), Windows removes its filters.
- Do not block the default gateway, the DNS servers or an upstream proxy.
- Kept in `WinRoute.ini` like the proxy gateway, not in a [profile](./profiles).
