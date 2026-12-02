"""UPnP/SSDP discovery and device-description client.

A firmware-sourced finding (``docs/GHIDRA-NOTES.md`` Rounds 14-15) shows the
switch's firmware contains a complete UPnP root-device description XML
template (``InternetGatewayDevice``, manufacturer ``NETGEAR``, ``%s``
-templated model/serial fields). Whether that template is actually wired to
a live SSDP responder on the real device was **not confirmed** by static
analysis — no call site into it was found across seven carved firmware
images. This module exists so that, once a switch is on the LAN, a single
probe answers the open question from the firmware side: does it respond to
SSDP at all, and if so, does the description it serves match the template
found in flash.

Standard UPnP device discovery (SSDP, RFC-adjacent multicast HTTP-over-UDP)
— nothing here is switch-specific or speculative; only the "does this
particular switch use it" question is open. stdlib only, consistent with
the rest of this project.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from urllib.request import urlopen
from xml.etree import ElementTree

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
DEFAULT_SEARCH_TARGET = "upnp:rootdevice"
DEFAULT_TIMEOUT = 3.0
DEFAULT_MX = 2

_UPNP_DEVICE_NS = "urn:schemas-upnp-org:device-1-0"


@dataclass(slots=True)
class SsdpResponse:
    """One M-SEARCH reply. ``headers`` keeps every header for callers that
    want something this dataclass doesn't surface by name."""

    source_ip: str
    location: str | None
    search_target: str | None
    usn: str | None
    server: str | None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class DeviceDescription:
    """Parsed fields from a UPnP root-device description document — the
    same fields this project's firmware template (Round 14) fills in."""

    device_type: str | None = None
    friendly_name: str | None = None
    manufacturer: str | None = None
    manufacturer_url: str | None = None
    model_description: str | None = None
    model_name: str | None = None
    model_number: str | None = None
    model_url: str | None = None
    serial_number: str | None = None
    udn: str | None = None
    presentation_url: str | None = None


def _parse_ssdp_response(data: bytes, source_ip: str) -> SsdpResponse:
    headers: dict[str, str] = {}
    for line in data.decode("ascii", errors="replace").splitlines()[1:]:
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers[name.strip().upper()] = value.strip()
    return SsdpResponse(
        source_ip=source_ip,
        location=headers.get("LOCATION"),
        search_target=headers.get("ST"),
        usn=headers.get("USN"),
        server=headers.get("SERVER"),
        headers=headers,
    )


def discover_ssdp(
    *,
    search_target: str = DEFAULT_SEARCH_TARGET,
    timeout: float = DEFAULT_TIMEOUT,
    mx: int = DEFAULT_MX,
    bind_host: str = "",
) -> list[SsdpResponse]:
    """Broadcast an SSDP M-SEARCH and collect replies until ``timeout``.

    Every UPnP-capable device on the LAN segment may answer, not just a
    GS105Ev2 — callers that want just this switch should filter the result
    by ``SERVER``/``LOCATION`` or follow up with :func:`fetch_device_description`
    and check ``manufacturer``.
    """
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
        'MAN: "ssdp:discover"\r\n'
        f"MX: {mx}\r\n"
        f"ST: {search_target}\r\n"
        "\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind_host, 0))
        sock.settimeout(timeout)
        sock.sendto(request, (SSDP_ADDR, SSDP_PORT))

        responses: list[SsdpResponse] = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, (source_ip, _port) = sock.recvfrom(4096)
            except TimeoutError:
                break
            responses.append(_parse_ssdp_response(data, source_ip))
        return responses
    finally:
        sock.close()


def fetch_device_description(
    location: str, *, timeout: float = DEFAULT_TIMEOUT
) -> DeviceDescription:
    """Fetch and parse the UPnP device description document at ``location``
    (the URL an :class:`SsdpResponse` gives in ``location``).

    Only the fields this project's firmware template fills in are surfaced;
    use :mod:`xml.etree.ElementTree` directly on the raw document for
    anything else (embedded services, icon lists, ...).
    """
    with urlopen(location, timeout=timeout) as resp:
        raw = resp.read()
    return parse_device_description(raw)


def parse_device_description(raw: bytes) -> DeviceDescription:
    """Parse an already-fetched UPnP device description document.

    Split out from :func:`fetch_device_description` so the parsing logic is
    unit-testable without a network round trip — see ``tests/test_upnp.py``.
    """
    root = ElementTree.fromstring(raw)
    ns = {"d": _UPNP_DEVICE_NS}
    device = root.find("d:device", ns)
    if device is None:
        # Some implementations omit the default namespace; retry unqualified.
        device = root.find("device")
        ns = {"d": ""}

    def text(tag: str) -> str | None:
        if device is None:
            return None
        el = device.find(f"d:{tag}", ns) if ns.get("d") else device.find(tag)
        return el.text.strip() if el is not None and el.text else None

    return DeviceDescription(
        device_type=text("deviceType"),
        friendly_name=text("friendlyName"),
        manufacturer=text("manufacturer"),
        manufacturer_url=text("manufacturerURL"),
        model_description=text("modelDescription"),
        model_name=text("modelName"),
        model_number=text("modelNumber"),
        model_url=text("modelURL"),
        serial_number=text("serialNumber"),
        udn=text("UDN"),
        presentation_url=text("presentationURL"),
    )
