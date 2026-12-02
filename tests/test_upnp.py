"""Deterministic unit tests for the UPnP/SSDP client.

No hardware or network needed: SSDP response parsing is tested against a
hand-built M-SEARCH reply, and device-description parsing against an XML
document shaped like the template firmware Round 14/15 found in flash
(``docs/GHIDRA-NOTES.md``). Whether a real switch answers SSDP at all is a
separate, unverified question — see ``upnp.py``'s module docstring.
"""

from __future__ import annotations

from gs105ev2.upnp import _parse_ssdp_response, parse_device_description

SAMPLE_SSDP_REPLY = (
    b"HTTP/1.1 200 OK\r\n"
    b"CACHE-CONTROL: max-age=1800\r\n"
    b"LOCATION: http://192.0.2.50:80/description.xml\r\n"
    b"SERVER: NETGEAR/1.0 UPnP/1.0\r\n"
    b"ST: upnp:rootdevice\r\n"
    b"USN: uuid:12345678-1234-1234-1234-123456789abc::upnp:rootdevice\r\n"
    b"\r\n"
)

SAMPLE_DEVICE_DESCRIPTION = b"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" configId="1">
  <specVersion><major>1</major><minor>1</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>GS105Ev2-AABBCC</friendlyName>
    <manufacturer>NETGEAR</manufacturer>
    <manufacturerURL>http://www.netgear.com</manufacturerURL>
    <modelDescription>NETGEAR Switch</modelDescription>
    <modelName>GS105Ev2</modelName>
    <modelNumber>GS105Ev2</modelNumber>
    <modelURL>http://www.netgear.com/business/products/switches/</modelURL>
    <serialNumber>1234567890</serialNumber>
    <UDN>uuid:12345678-1234-1234-1234-123456789abc</UDN>
    <presentationURL>http://192.0.2.50/</presentationURL>
  </device>
</root>
"""


def test_parse_ssdp_response_extracts_known_headers() -> None:
    reply = _parse_ssdp_response(SAMPLE_SSDP_REPLY, source_ip="192.0.2.50")

    assert reply.source_ip == "192.0.2.50"
    assert reply.location == "http://192.0.2.50:80/description.xml"
    assert reply.server == "NETGEAR/1.0 UPnP/1.0"
    assert reply.search_target == "upnp:rootdevice"
    assert reply.usn == "uuid:12345678-1234-1234-1234-123456789abc::upnp:rootdevice"
    assert reply.headers["CACHE-CONTROL"] == "max-age=1800"


def test_parse_device_description_matches_firmware_template_fields() -> None:
    desc = parse_device_description(SAMPLE_DEVICE_DESCRIPTION)

    assert desc.device_type == "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
    assert desc.friendly_name == "GS105Ev2-AABBCC"
    assert desc.manufacturer == "NETGEAR"
    assert desc.manufacturer_url == "http://www.netgear.com"
    assert desc.model_description == "NETGEAR Switch"
    assert desc.model_name == "GS105Ev2"
    assert desc.model_number == "GS105Ev2"
    assert desc.serial_number == "1234567890"
    assert desc.udn == "uuid:12345678-1234-1234-1234-123456789abc"
    assert desc.presentation_url == "http://192.0.2.50/"
