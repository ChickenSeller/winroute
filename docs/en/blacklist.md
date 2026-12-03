---
description: Drop inbound and outbound traffic to and from chosen IP addresses and ranges in the network driver.
---

# IP Blacklist

Toolbar: **IP Blacklist**.

The IP blacklist drops traffic to and from chosen addresses directly in the network driver. It applies before any [proxification rule](./rules) or proxy, and WinRoute's own connections (the relay, name resolution, the [proxy gateway](./gateway)) are bound by it too.

## Settings

### Enable

Select **Enable the IP blacklist**. This is the master switch for the feature; while it is off, the entries are kept but not enforced, so the list can be prepared before it is turned on.

### Entries

Each entry can be turned on or off on its own, and has:

| Item | Description |
| --- | --- |
| Address | A single address, a CIDR block or an address range, IPv4 or IPv6 |
| Block | **Inbound and outbound** (default), **Outbound only** or **Inbound only** |
| Comment | An optional note |

Address forms:

```
203.0.113.7
198.51.100.0/24
192.0.2.10-192.0.2.50
2001:db8::/32
```

- A single address matches that address only.
- A CIDR block is written `address/prefix length`; an address that is not the start of its block (such as `192.168.1.5/24`) stands for the block it belongs to (`192.168.1.0/24`).
- A range is written `first-last`; both ends must be of the same family, the first not greater than the last.
- IPv4 addresses must have all four parts; shorthand such as `10.1` is not accepted.

**Add...** takes several addresses at once, one per line; text after `#` on a line becomes that entry's comment, so an existing block list can be pasted as it is:

```
203.0.113.0/24      # scanner
198.51.100.9        # suspicious server
```

Select entries to **Edit...** or **Remove** them (several at once for removal). Pointing at an address in the list shows the first and last address the entry covers.

## How entries match

An entry matches the **remote** address of the traffic:

- outbound traffic (connections opened and datagrams sent by this computer): the **destination**;
- inbound traffic (connections opened and datagrams sent from outside): the **source**.

So this computer is not cut off even if its own local address falls inside a listed range.

## Notes

- Blocking is silent, in the driver: a blocked connection simply fails, and it is not logged one by one. When the blacklist is turned on or changed, the log shows how many entries are in force.
- With **Resolve hostnames through proxy**, the proxy resolves the name and this computer never sees the real address, so such connections are not subject to the blacklist. Names resolved on this computer are.
- The NetFilter driver handles TCP and UDP only; with the WinDivert backend, ICMP (such as ping) is blocked as well. See [Installation and Network Driver](./install).
- Do not list the default gateway, the DNS servers or an upstream proxy, or this computer's own network access suffers.
- With very many entries (thousands), every packet is compared against more of them, which can add some overhead.

Like the proxy gateway, the blacklist is kept in `WinRoute.ini` in the program folder. It is not part of a [profile](./profiles), so switching or importing profiles leaves it unchanged.
