import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.core.exceptions import AppException

CHUNK_AXML_FILE = 0x0003
CHUNK_STRING_POOL = 0x0001
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_XML_START_ELEMENT = 0x0102
CHUNK_XML_END_ELEMENT = 0x0103

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOL = 0x12
TYPE_REFERENCE = 0x01


def _clean_text(value: Any, max_len: int = 512) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()
    return text[:max_len]


@dataclass
class ParsedManifestMetadata:
    """Static metadata extracted safely from AndroidManifest.xml."""

    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    min_sdk: Optional[str] = None
    target_sdk: Optional[str] = None
    declared_permissions: List[str] = field(default_factory=list)
    activities: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    receivers: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)
    manifest_metadata: Dict[str, Any] = field(default_factory=dict)
    raw_strings: List[str] = field(default_factory=list)


def _decode_string_pool(raw: bytes, chunk_start: int, chunk_size: int) -> List[str]:
    if chunk_start + 28 > len(raw):
        return []
    string_count, _style_count, flags, strings_offset, _styles_offset = struct.unpack_from(
        "<IIIII", raw, chunk_start + 8
    )
    is_utf8 = bool(flags & (1 << 8))
    offsets_base = chunk_start + 28
    pool_data_start = chunk_start + strings_offset
    chunk_end = min(len(raw), chunk_start + chunk_size)

    strings: List[str] = []
    for idx in range(min(string_count, 50000)):
        off_pos = offsets_base + idx * 4
        if off_pos + 4 > chunk_end:
            break
        rel_off = struct.unpack_from("<I", raw, off_pos)[0]
        pos = pool_data_start + rel_off
        if pos >= chunk_end:
            strings.append("")
            continue
        if is_utf8:
            # Skip UTF-16 char len (1 or 2 bytes) then read UTF-8 byte len (1 or 2 bytes)
            if pos >= chunk_end:
                strings.append("")
                continue
            first = raw[pos]
            pos += 2 if (first & 0x80) else 1
            if pos >= chunk_end:
                strings.append("")
                continue
            byte_len = raw[pos]
            if byte_len & 0x80:
                if pos + 1 >= chunk_end:
                    strings.append("")
                    continue
                byte_len = ((byte_len & 0x7F) << 8) | raw[pos + 1]
                pos += 2
            else:
                pos += 1
            end = min(chunk_end, pos + byte_len)
            strings.append(raw[pos:end].decode("utf-8", errors="replace"))
        else:
            if pos + 2 > chunk_end:
                strings.append("")
                continue
            char_len = struct.unpack_from("<H", raw, pos)[0]
            if char_len & 0x8000:
                if pos + 4 > chunk_end:
                    strings.append("")
                    continue
                high = char_len & 0x7FFF
                low = struct.unpack_from("<H", raw, pos + 2)[0]
                char_len = (high << 16) | low
                pos += 4
            else:
                pos += 2
            byte_len = char_len * 2
            end = min(chunk_end, pos + byte_len)
            strings.append(raw[pos:end].decode("utf-16le", errors="replace"))
    return strings


def _decode_axml(raw: bytes) -> ParsedManifestMetadata:
    if len(raw) < 8:
        raise AppException(
            status_code=400,
            code="MALFORMED_APK",
            message="AndroidManifest.xml is truncated or empty.",
        )

    res_type, header_size, file_size = struct.unpack_from("<HHI", raw, 0)
    if res_type != CHUNK_AXML_FILE:
        raise ValueError("Not binary AXML")

    pos = header_size
    limit = min(len(raw), file_size)
    strings: List[str] = []
    meta_entries: Dict[str, str] = {}
    app_flags: Dict[str, Any] = {}
    parsed = ParsedManifestMetadata()

    def _s(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    while pos + 8 <= limit:
        c_type, c_hdr_size, c_size = struct.unpack_from("<HHI", raw, pos)
        if c_size < 8 or pos + c_size > limit:
            break

        if c_type == CHUNK_STRING_POOL:
            strings = _decode_string_pool(raw, pos, c_size)
        elif c_type == CHUNK_XML_START_ELEMENT and pos + 36 <= pos + c_size:
            name_idx = struct.unpack_from("<I", raw, pos + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", raw, pos + 24)
            tag_name = _s(name_idx)

            attrs: Dict[str, Any] = {}
            attr_offset = pos + 16 + attr_start
            step = max(20, attr_size)
            for i in range(min(attr_count, 256)):
                cur = attr_offset + i * step
                if cur + 20 > pos + c_size:
                    break
                _ns_idx, a_name_idx, raw_val_idx, _val_size, val_type_byte, data_val = (
                    struct.unpack_from("<IIIHBB I".replace(" ", ""), raw, cur)
                    if False
                    else (
                        *struct.unpack_from("<III", raw, cur),
                        struct.unpack_from("<H", raw, cur + 12)[0],
                        raw[cur + 15],
                        struct.unpack_from("<I", raw, cur + 16)[0],
                    )
                )
                attr_name = _s(a_name_idx)
                if not attr_name:
                    continue
                if val_type_byte == TYPE_STRING:
                    attrs[attr_name] = _s(data_val if raw_val_idx == 0xFFFFFFFF else raw_val_idx)
                elif val_type_byte == TYPE_INT_BOOL:
                    attrs[attr_name] = bool(data_val)
                elif val_type_byte == TYPE_INT_DEC:
                    attrs[attr_name] = str(struct.unpack("<i", struct.pack("<I", data_val))[0])
                elif val_type_byte == TYPE_INT_HEX:
                    attrs[attr_name] = hex(data_val)
                elif val_type_byte == TYPE_REFERENCE:
                    attrs[attr_name] = f"@0x{data_val:08x}"
                elif raw_val_idx != 0xFFFFFFFF:
                    attrs[attr_name] = _s(raw_val_idx)

            _apply_tag_attributes(tag_name, attrs, parsed, meta_entries, app_flags)

        pos += c_size

    if meta_entries:
        parsed.manifest_metadata["meta_data"] = meta_entries
    if app_flags:
        parsed.manifest_metadata["application_flags"] = app_flags
    parsed.raw_strings = [_clean_text(s, 1024) for s in strings if s]
    return parsed


def _apply_tag_attributes(
    tag_name: str,
    attrs: Dict[str, Any],
    parsed: ParsedManifestMetadata,
    meta_entries: Dict[str, str],
    app_flags: Dict[str, Any],
) -> None:
    if tag_name == "manifest":
        if "package" in attrs:
            parsed.package_name = _clean_text(attrs["package"], 255)
        if "versionName" in attrs:
            parsed.version_name = _clean_text(attrs["versionName"], 128)
        if "versionCode" in attrs:
            parsed.version_code = _clean_text(attrs["versionCode"], 64)
    elif tag_name == "uses-sdk":
        if "minSdkVersion" in attrs:
            parsed.min_sdk = _clean_text(attrs["minSdkVersion"], 32)
        if "targetSdkVersion" in attrs:
            parsed.target_sdk = _clean_text(attrs["targetSdkVersion"], 32)
    elif tag_name in {"uses-permission", "uses-permission-sdk-23", "permission"}:
        name = _clean_text(attrs.get("name"), 255)
        if name and name not in parsed.declared_permissions:
            parsed.declared_permissions.append(name)
    elif tag_name in {"activity", "activity-alias"}:
        name = _clean_text(attrs.get("name"), 255)
        if name and name not in parsed.activities:
            parsed.activities.append(name)
    elif tag_name == "service":
        name = _clean_text(attrs.get("name"), 255)
        if name and name not in parsed.services:
            parsed.services.append(name)
    elif tag_name == "receiver":
        name = _clean_text(attrs.get("name"), 255)
        if name and name not in parsed.receivers:
            parsed.receivers.append(name)
    elif tag_name == "provider":
        name = _clean_text(attrs.get("name"), 255)
        if name and name not in parsed.providers:
            parsed.providers.append(name)
    elif tag_name == "meta-data":
        m_name = _clean_text(attrs.get("name"), 255)
        m_val = _clean_text(attrs.get("value", attrs.get("resource", "")), 512)
        if m_name:
            meta_entries[m_name] = m_val
    elif tag_name == "application":
        for flag in ("label", "debuggable", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig"):
            if flag in attrs:
                app_flags[flag] = attrs[flag]


def _decode_plain_xml(raw: bytes) -> ParsedManifestMetadata:
    """Safe ElementTree fallback when an APK contains plain UTF-8 AndroidManifest.xml."""
    try:
        root = ET.fromstring(raw.decode("utf-8", errors="strict"))
    except Exception as exc:
        raise AppException(
            status_code=400,
            code="MALFORMED_APK",
            message="AndroidManifest.xml could not be parsed as binary AXML or XML.",
        ) from exc

    parsed = ParsedManifestMetadata()
    meta_entries: Dict[str, str] = {}
    app_flags: Dict[str, Any] = {}
    collected_strings: List[str] = []

    def _strip_ns(tag_or_attr: str) -> str:
        return tag_or_attr.split("}", 1)[-1]

    for elem in root.iter():
        tag_name = _strip_ns(elem.tag)
        attrs = {_strip_ns(k): v for k, v in elem.attrib.items()}
        for val in attrs.values():
            clean = _clean_text(val, 1024)
            if clean:
                collected_strings.append(clean)
        _apply_tag_attributes(tag_name, attrs, parsed, meta_entries, app_flags)

    if meta_entries:
        parsed.manifest_metadata["meta_data"] = meta_entries
    if app_flags:
        parsed.manifest_metadata["application_flags"] = app_flags
    parsed.raw_strings = collected_strings
    return parsed


def parse_android_manifest(manifest_bytes: bytes) -> ParsedManifestMetadata:
    """Parse AndroidManifest.xml safely in memory (supports binary AXML and plain XML)."""
    if not manifest_bytes:
        raise AppException(
            status_code=400,
            code="MALFORMED_APK",
            message="AndroidManifest.xml is empty.",
        )

    if len(manifest_bytes) >= 2 and struct.unpack_from("<H", manifest_bytes, 0)[0] == CHUNK_AXML_FILE:
        try:
            return _decode_axml(manifest_bytes)
        except AppException:
            raise
        except Exception as exc:
            raise AppException(
                status_code=400,
                code="MALFORMED_APK",
                message="Compiled AndroidManifest.xml AXML structure is malformed.",
            ) from exc

    if manifest_bytes.lstrip().startswith(b"<"):
        return _decode_plain_xml(manifest_bytes)

    raise AppException(
        status_code=400,
        code="MALFORMED_APK",
        message="AndroidManifest.xml header is neither valid AXML nor XML.",
    )
