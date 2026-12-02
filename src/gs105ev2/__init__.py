"""Independent NSDP client for NETGEAR GS105Ev2-class smart switches.

Read operations are safe and the intended entry point; writes are gated and
hardware-unverified (see ``client.py`` and ``../../SECURITY.md``). This is an
independent, unofficial project — see ``../../LEGAL.md``.
"""

from __future__ import annotations

from .client import (
    NsdpClient,
    NsdpError,
    SwitchInfo,
    WriteNotAllowedError,
    discover,
)
from .nsdp import (
    Bandwidth,
    BandwidthLimit,
    LinkSpeed,
    Opcode,
    Packet,
    PortMirror,
    PortSpeed,
    PortStat,
    PortVlanBased,
    QosMode,
    Tlv,
    Vlan8021q,
    VlanEngineMode,
)
from .upnp import (
    DeviceDescription,
    SsdpResponse,
    discover_ssdp,
    fetch_device_description,
    parse_device_description,
)

__version__ = "0.1.0"

__all__ = [
    "Bandwidth",
    "BandwidthLimit",
    "DeviceDescription",
    "LinkSpeed",
    "NsdpClient",
    "NsdpError",
    "Opcode",
    "Packet",
    "PortMirror",
    "PortSpeed",
    "PortStat",
    "PortVlanBased",
    "QosMode",
    "SsdpResponse",
    "SwitchInfo",
    "Tlv",
    "Vlan8021q",
    "VlanEngineMode",
    "WriteNotAllowedError",
    "__version__",
    "discover",
    "discover_ssdp",
    "fetch_device_description",
    "parse_device_description",
]
