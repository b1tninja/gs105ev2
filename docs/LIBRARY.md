# `gs105ev2` Python library

An independent, stdlib-only client for NETGEAR GS105Ev2-class smart
switches: NSDP (management protocol) and, as of the Ghidra firmware
investigation's Round 14-18 findings, UPnP/SSDP discovery. Protocol layout
and TLV codes come from [`NSDP-PROTOCOL.md`](NSDP-PROTOCOL.md)
(cross-checked against the community `ProSafeLinux`/`ngadmin` projects,
cited in [`research.md`](research.md), then reimplemented here); legal
framing is in [`../LEGAL.md`](../LEGAL.md).

```mermaid
flowchart LR
    CLI["gs105ev2 CLI<br/>(read-only subcommands)"]
    SCRIPT["your script<br/>import gs105ev2"]
    CLIENT["NsdpClient<br/>discover/get_*, set_* (gated)"]
    WIRE["gs105ev2.nsdp<br/>Packet/Tlv encode-decode<br/>(unit-tested, no hardware needed)"]
    UDP["UDP socket<br/>broadcast or unicast, ports 63321-63324"]
    SW["GS105Ev2 switch<br/>(NSDP-capable firmware only)"]
    UPNP["gs105ev2.upnp<br/>discover_ssdp / fetch_device_description<br/>(unit-tested, no hardware needed)"]
    MCAST["UDP multicast<br/>239.255.255.250:1900"]

    CLI --> CLIENT
    SCRIPT --> CLIENT
    SCRIPT --> UPNP
    CLIENT --> WIRE --> UDP <--> SW
    UPNP --> MCAST <-.->|"unverified: no firmware call site<br/>found into the UPnP template<br/>(GHIDRA-NOTES.md Round 15)"| SW
```

## Status / what's verified

- **Read paths** — implemented, and the wire-format encode/decode they rely
  on is **unit-tested** (`tests/test_nsdp.py`, 16 deterministic tests, no
  hardware needed). Available reads:
  - identity/config: `discover`, `get_info`, `get_version`, `get_location`,
    `get_port_count`;
  - ports: `get_port_speeds`, `get_port_stats` (per-port byte/packet/error
    counters);
  - VLAN: `get_vlan_engine` (current VLAN mode), `get_vlans_8021q`,
    `get_vlans_port_based`, `get_pvids`;
  - other switch features: `get_qos_mode`, `get_igmp_snooping`,
    `get_bandwidth_in`, `get_bandwidth_out`, `get_broadcast_bandwidth`,
    `get_port_mirror`.

  The live round-trip against an actual switch is **not yet verified** — the
  device wasn't on the LAN when this was written (see
  [`PROBE-LOG.md`](PROBE-LOG.md)). The VLAN-engine mode-byte meanings and the
  bandwidth/QoS step encodings come from the ProSafeLinux reference and are
  unconfirmed against this hardware.
- **Write paths** (`set_name`, `set_dhcp`, `set_vlan_8021q`,
  `set_vlan_port_based`, `set_pvid`, and the `reboot`/`factory_reset`
  actions) — implemented but **gated and hardware-unverified**. They require
  `NsdpClient(allow_write=True, password=...)` and are **not exposed on the
  CLI**. See
  [`../SECURITY.md`](../SECURITY.md): writes are a separate, deliberate step,
  and NSDP write auth historically had serious weaknesses
  ([`WEBUI-AUTH.md`](WEBUI-AUTH.md), [`research.md`](research.md)).
- **Big caveat:** NETGEAR removed NSDP discovery from the switch side on
  firmware **1.6.0.15+**. On a current unit, every read here may legitimately
  return nothing even though the switch is alive — that's not a library bug.

## Install

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\pip install -e .
```

stdlib only — there are no runtime dependencies. The CLI entry point is
`gs105ev2`; `pytest` and `ruff` are the only dev tools.

## CLI (read-only)

```powershell
gs105ev2 discover                               # broadcast, list every switch
gs105ev2 --broadcast 192.0.2.255 discover     # subnet-directed broadcast
gs105ev2 info    --ip 192.0.2.50              # full device info
gs105ev2 version --ip 192.0.2.50
gs105ev2 ports   --ip 192.0.2.50              # per-port link speed
gs105ev2 vlans   --ip 192.0.2.50              # 802.1Q membership
gs105ev2 pvids   --ip 192.0.2.50              # per-port default VLAN
gs105ev2 upnp-discover                        # SSDP M-SEARCH (see note below)
gs105ev2 upnp-discover --describe             # + fetch each reply's device description
```

With no running install, `python tools/nsdp_discover.py` runs discovery
directly off `src/` (zero-install wrapper).

**`upnp-discover` is answering an open firmware question, not a settled
feature.** Round 14-15 of the Ghidra investigation found a complete UPnP
root-device description XML template in firmware bank 5, but found no
static call site wiring it to a live SSDP responder — see
[`GHIDRA-NOTES.md`](GHIDRA-NOTES.md) Rounds 14-15. A no-reply result from
this command is not a bug; it may simply mean the switch doesn't actually
answer SSDP on this firmware. A reply whose `manufacturer`/`modelName`
match `NETGEAR`/`GS105Ev2` would be the first hardware confirmation that
the template is live.

## Library — reads

```python
from gs105ev2 import NsdpClient

client = NsdpClient(timeout=3.0)

for sw in client.discover():
    print(sw.model, sw.mac, sw.ip, sw.firmware)

info = client.get_info(device_ip="192.0.2.50")
print(info.name, info.dhcp)

for ps in client.get_port_speeds(device_ip="192.0.2.50"):
    print(ps.port, ps.label)          # e.g. "1 1G/full"

for v in client.get_vlans_8021q(device_ip="192.0.2.50"):
    print(v.vlan_id, v.tagged_ports, v.untagged_ports)
```

## Library — UPnP/SSDP discovery (read-only, hardware-unconfirmed)

```python
from gs105ev2 import discover_ssdp, fetch_device_description

for reply in discover_ssdp(timeout=3.0):
    print(reply.source_ip, reply.server, reply.location)
    if reply.location:
        desc = fetch_device_description(reply.location)
        print(desc.manufacturer, desc.model_name, desc.friendly_name)
```

`discover_ssdp`/`fetch_device_description`/`parse_device_description` are
unit-tested (`tests/test_upnp.py`) against hand-built SSDP replies and an
XML document shaped like the firmware's own template — no network or
hardware needed for that. The live round-trip (does a real GS105Ev2 answer
at all) is the open question this module exists to help settle; see the
CLI note above and `GHIDRA-NOTES.md` Rounds 14-18.

## Library — VLAN writes (deliberate, unverified, your own switch only)

This is the home-network-segmentation use case the project exists for, but
it is **not tested against hardware** and can lock you out of the switch.
Enable writes explicitly and pass the admin password:

```python
from gs105ev2 import NsdpClient, Vlan8021q

client = NsdpClient(allow_write=True, password="your-admin-password")
ip = "192.0.2.50"

# Put ports 1-2 on VLAN 10 untagged, port 5 tagged (uplink/trunk):
client.set_vlan_8021q(
    Vlan8021q(vlan_id=10, tagged_ports=[5], untagged_ports=[1, 2]),
    device_ip=ip,
)
# Make ports 1-2 default to VLAN 10 for untagged ingress:
client.set_pvid(1, 10, device_ip=ip)
client.set_pvid(2, 10, device_ip=ip)
```

A client built **without** `allow_write=True` raises `WriteNotAllowedError`
on any write, so the read-only default can't fire a write by accident.

Before trusting any of this against the real switch, confirm it is on
firmware that still speaks NSDP, verify each read round-trips, and change one
setting at a time with a way to recover (physical access / factory reset)
on hand.

## Port numbering

Ports are 1-based. VLAN/mirror membership is an 8-bit mask, MSB = port 1
(`ports_to_mask`/`mask_to_ports` in `gs105ev2.nsdp`); the GS105Ev2 uses only
the top 5 bits (`num_ports=5`, the client default).
