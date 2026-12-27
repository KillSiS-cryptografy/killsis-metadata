#!/usr/bin/env python3
import argparse
import base64
import binascii
import collections
import datetime
import hashlib
import html
import json
import math
import os
import re
import struct
import sys
import tarfile
import time
import zipfile
import zlib
import xml.etree.ElementTree as ET

BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULTS = {
    "strings_min_length": 5,
    "max_strings": 300,
    "max_entities": 100,
    "max_embedded": 50,
    "entropy_high": 7.2,
    "entropy_medium": 6.0,
    "batch_extensions": [],
    "skip_directories": [".git", "__pycache__", "node_modules"],
    "watch_interval_seconds": 2,
    "risk_weights": {"gps": 40, "serial": 20, "author": 15, "device": 10, "software": 5, "timestamps": 5, "comments": 5, "embedded": 5},
    "risk_levels": {"high": 60, "medium": 30},
    "suspicious_path_parts": ["../", "..\\", "/etc/", "C:\\Windows\\", ".ssh", "id_rsa"],
    "signatures": {"jpeg": "ffd8ff", "png": "89504e470d0a1a0a", "gif": "47494638", "webp": "52494646", "pdf": "25504446", "zip": "504b0304", "elf": "7f454c46", "pe": "4d5a", "mp3_id3": "494433", "flac": "664c6143", "wav": "52494646", "gzip": "1f8b", "rar": "526172211a0700", "7z": "377abcaf271c"}
}

def deep_merge(base, extra):
    out = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out

def load_config(path=None):
    candidates = []
    if path:
        candidates.append(path)
    candidates.append(os.path.join(os.getcwd(), "config.json"))
    candidates.append(os.path.join(BASE, "config.json"))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            with open(candidate, "r", encoding="utf-8") as handle:
                return deep_merge(DEFAULTS, json.load(handle))
    return deep_merge(DEFAULTS, {})

def human_size(size):
    value = float(size)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if value < 1024 or unit == "TB":
            return str(round(value, 2)) + " " + unit
        value /= 1024
    return str(size)

def iso_time(epoch):
    try:
        return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None

def entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    return round(-sum((count / total) * math.log2(count / total) for count in counts.values()), 4)

def detect_type(data, path=""):
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        names = zip_names(data)
        joined = " ".join(names).lower()
        if "word/document.xml" in joined:
            return "docx"
        if "xl/workbook.xml" in joined:
            return "xlsx"
        if "ppt/presentation.xml" in joined:
            return "pptx"
        if "content.xml" in joined and "meta.xml" in joined:
            return "odt"
        return "zip"
    if data.startswith(b"ID3") or data[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "mp3"
    if data.startswith(b"fLaC"):
        return "flac"
    if len(data) > 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("latin1", "ignore").strip().lower()
        if brand.startswith("qt"):
            return "mov"
        return "mp4"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "mkv"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"Rar!"):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if len(data) > 265 and data[257:262] == b"ustar":
        return "tar"
    if ext in ("txt", "md", "log", "csv", "json", "xml", "html"):
        return "text"
    try:
        data[:4096].decode("utf-8")
        if data and b"\x00" not in data[:4096]:
            return "text"
    except UnicodeDecodeError:
        pass
    return "unknown"

def zip_names(data):
    try:
        import io
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.namelist()
    except Exception:
        return []

def extract_strings(data, cfg):
    minimum = int(cfg["strings_min_length"])
    found = []
    pattern = re.compile(rb"[\x20-\x7e]{" + str(minimum).encode() + rb",}")
    for match in pattern.finditer(data):
        found.append(match.group().decode("ascii", "ignore"))
        if len(found) >= int(cfg["max_strings"]):
            break
    if len(found) < int(cfg["max_strings"]):
        wide = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(minimum).encode() + rb",}")
        for match in wide.finditer(data):
            text = match.group().decode("utf-16le", "ignore")
            if text not in found:
                found.append(text)
            if len(found) >= int(cfg["max_strings"]):
                break
    return found

def find_entities(strings, cfg):
    joined = "\n".join(strings)
    patterns = {
        "emails": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        "urls": r"https?://[^\s\"'<>]+",
        "ips": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "usernames": r"(?<![\w.])@[A-Za-z0-9_]{2,32}\b",
        "paths": r"(?:[A-Za-z]:\\[^\s\"'<>]+|/(?:home|Users|etc|var|tmp|root)/[^\s\"'<>]*)"
    }
    out = {}
    for name, pattern in patterns.items():
        values = []
        for value in re.findall(pattern, joined):
            value = value.rstrip(").,;]")
            if value not in values:
                values.append(value)
            if len(values) >= int(cfg["max_entities"]):
                break
        out[name] = values
    return out

def embedded_files(data, cfg, main_type):
    out = []
    for name, hexsig in cfg["signatures"].items():
        try:
            sig = bytes.fromhex(hexsig)
        except ValueError:
            continue
        start = 1
        while True:
            pos = data.find(sig, start)
            if pos < 0:
                break
            if not (pos == 0 and name == main_type):
                out.append({"type": name, "offset": pos})
            if len(out) >= int(cfg["max_embedded"]):
                return out
            start = pos + 1
    return sorted(out, key=lambda item: item["offset"])

def clean_text(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "ignore")
    value = str(value).strip("\x00 \t\r\n")
    return value or None

def parse_tiff(data, base=0):
    result = {}
    if len(data) < base + 8:
        return result
    endian = data[base:base + 2]
    if endian == b"II":
        fmt = "<"
    elif endian == b"MM":
        fmt = ">"
    else:
        return result
    def u16(pos):
        return struct.unpack_from(fmt + "H", data, pos)[0]
    def u32(pos):
        return struct.unpack_from(fmt + "I", data, pos)[0]
    def value_at(tag_type, count, raw_pos):
        sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
        size = sizes.get(tag_type, 1) * count
        pos = raw_pos if size <= 4 else base + u32(raw_pos)
        if pos < 0 or pos + size > len(data):
            return None
        raw = data[pos:pos + size]
        if tag_type == 2:
            return clean_text(raw)
        if tag_type == 3:
            vals = list(struct.unpack(fmt + str(count) + "H", raw))
        elif tag_type == 4:
            vals = list(struct.unpack(fmt + str(count) + "I", raw))
        elif tag_type == 9:
            vals = list(struct.unpack(fmt + str(count) + "i", raw))
        elif tag_type in (5, 10):
            vals = []
            code = "I" if tag_type == 5 else "i"
            for i in range(count):
                num, den = struct.unpack_from(fmt + code + code, raw, i * 8)
                vals.append(num / den if den else 0)
        elif tag_type in (1, 7):
            vals = list(raw)
        else:
            return raw
        return vals[0] if len(vals) == 1 else vals
    def read_ifd(offset, names, depth=0):
        values = {}
        if depth > 3 or offset <= 0 or base + offset + 2 > len(data):
            return values, 0
        pos = base + offset
        count = u16(pos)
        pos += 2
        for i in range(count):
            entry = pos + i * 12
            if entry + 12 > len(data):
                break
            tag, tag_type, item_count = struct.unpack_from(fmt + "HHI", data, entry)
            value = value_at(tag_type, item_count, entry + 8)
            name = names.get(tag, "tag_" + str(tag))
            values[name] = value
        next_pos = pos + count * 12
        next_offset = u32(next_pos) if next_pos + 4 <= len(data) else 0
        return values, next_offset
    main_names = {256: "image_width", 257: "image_length", 258: "bits_per_sample", 259: "compression", 262: "photometric", 270: "description", 271: "make", 272: "model", 273: "strip_offsets", 274: "orientation", 277: "samples_per_pixel", 282: "x_resolution", 283: "y_resolution", 296: "resolution_unit", 305: "software", 306: "datetime", 315: "artist", 316: "host_computer", 33432: "copyright", 34665: "exif_ifd", 34853: "gps_ifd", 513: "thumbnail_offset", 514: "thumbnail_length"}
    exif_names = {33434: "exposure_time", 33437: "f_number", 34850: "exposure_program", 34855: "iso", 36867: "datetime_original", 36868: "datetime_digitized", 37377: "shutter_speed", 37378: "aperture", 37383: "metering_mode", 37385: "flash", 37386: "focal_length", 40962: "pixel_width", 40963: "pixel_height", 42016: "image_unique_id", 42033: "body_serial_number", 42036: "lens_model", 42037: "lens_serial_number", 41728: "file_source", 41729: "scene_type"}
    gps_names = {0: "gps_version", 1: "gps_lat_ref", 2: "gps_lat", 3: "gps_lon_ref", 4: "gps_lon", 5: "gps_alt_ref", 6: "gps_altitude", 7: "gps_time", 11: "gps_dop", 16: "gps_img_direction_ref", 17: "gps_img_direction", 29: "gps_date"}
    try:
        first = u32(base + 4)
        main, next_ifd = read_ifd(first, main_names)
        result.update(main)
        if isinstance(main.get("exif_ifd"), int):
            exif, _ = read_ifd(main["exif_ifd"], exif_names, 1)
            result.update(exif)
        if isinstance(main.get("gps_ifd"), int):
            gps, _ = read_ifd(main["gps_ifd"], gps_names, 1)
            result.update(gps)
        if next_ifd:
            thumb, _ = read_ifd(next_ifd, main_names, 1)
            result["thumbnail_ifd"] = thumb
            result["thumbnail_present"] = bool(thumb.get("thumbnail_offset") or thumb.get("strip_offsets"))
        lat = dms_to_decimal(result.get("gps_lat"), result.get("gps_lat_ref"))
        lon = dms_to_decimal(result.get("gps_lon"), result.get("gps_lon_ref"))
        if lat is not None and lon is not None:
            result["gps_decimal"] = {"lat": round(lat, 7), "lon": round(lon, 7)}
            result["maps_link"] = "https://www.google.com/maps?q=" + str(round(lat, 7)) + "," + str(round(lon, 7))
    except (struct.error, IndexError, OverflowError):
        result["exif_parse_error"] = True
    return result

def dms_to_decimal(values, ref):
    if not isinstance(values, (list, tuple)) or len(values) < 3:
        return None
    try:
        decimal = float(values[0]) + float(values[1]) / 60 + float(values[2]) / 3600
    except (TypeError, ValueError):
        return None
    if str(ref).upper() in ("S", "W"):
        decimal = -decimal
    return decimal

def parse_jpeg(data):
    out = {"segments": [], "comments": []}
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            nxt = data.find(b"\xff", pos)
            if nxt < 0:
                break
            pos = nxt
            continue
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):
            out["segments"].append({"marker": hex(marker), "offset": pos})
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        length = struct.unpack_from(">H", data, pos + 2)[0]
        if length < 2 or pos + 2 + length > len(data):
            break
        payload = data[pos + 4:pos + 2 + length]
        name = {0xE0: "APP0", 0xE1: "APP1", 0xE2: "APP2", 0xED: "APP13", 0xEE: "APP14", 0xFE: "COM", 0xDB: "DQT", 0xC4: "DHT", 0xC0: "SOF0", 0xC2: "SOF2"}.get(marker, hex(marker))
        segment = {"marker": name, "offset": pos, "length": length}
        out["segments"].append(segment)
        if marker in (0xC0, 0xC1, 0xC2) and len(payload) >= 6:
            out["bits"] = payload[0]
            out["height"] = struct.unpack_from(">H", payload, 1)[0]
            out["width"] = struct.unpack_from(">H", payload, 3)[0]
            out["components"] = payload[5]
        elif marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
            out["exif"] = parse_tiff(payload, 6)
        elif marker == 0xE1 and b"xmp" in payload[:64].lower():
            out["xmp_present"] = True
            out["xmp"] = clean_text(payload[:4000])
        elif marker == 0xE2 and payload.startswith(b"ICC_PROFILE"):
            out["icc_present"] = True
        elif marker == 0xFE:
            out["comments"].append(clean_text(payload))
        pos += 2 + length
    return out

def parse_png(data):
    out = {"chunks": [], "text": {}}
    pos = 8
    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8].decode("latin1")
        payload = data[pos + 8:pos + 8 + length]
        out["chunks"].append({"type": kind, "offset": pos, "length": length})
        if kind == "IHDR" and len(payload) >= 13:
            out["width"], out["height"] = struct.unpack_from(">II", payload, 0)
            out["bit_depth"] = payload[8]
            out["color_type"] = payload[9]
        elif kind in ("tEXt", "iTXt", "zTXt"):
            key, _, rest = payload.partition(b"\x00")
            value = rest
            if kind == "zTXt" and rest:
                try:
                    value = zlib.decompress(rest[1:])
                except zlib.error:
                    value = b""
            elif kind == "iTXt":
                parts = rest.split(b"\x00", 3)
                value = parts[-1] if parts else b""
                if len(rest) > 1 and rest[0] == 1:
                    try:
                        value = zlib.decompress(value)
                    except zlib.error:
                        pass
            out["text"][clean_text(key) or kind] = clean_text(value)
        elif kind == "tIME" and len(payload) >= 7:
            year, month, day, hour, minute, second = struct.unpack_from(">HBBBBB", payload, 0)
            out["modified"] = "%04d-%02d-%02dT%02d:%02d:%02d" % (year, month, day, hour, minute, second)
        elif kind == "iCCP":
            out["icc_present"] = True
        elif kind == "eXIf":
            out["exif"] = parse_tiff(payload, 0)
        pos += 12 + length
        if kind == "IEND":
            break
    return out

def parse_gif(data):
    out = {"comments": []}
    if len(data) >= 13:
        out["version"] = data[:6].decode("latin1")
        out["width"], out["height"] = struct.unpack_from("<HH", data, 6)
    pos = 13
    if len(data) > 10 and data[10] & 0x80:
        pos += 3 * (2 ** ((data[10] & 0x07) + 1))
    frames = 0
    while pos < len(data):
        marker = data[pos]
        if marker == 0x2C:
            frames += 1
            if pos + 10 > len(data):
                break
            packed = data[pos + 9]
            pos += 10
            if packed & 0x80:
                pos += 3 * (2 ** ((packed & 0x07) + 1))
            pos += 1
            while pos < len(data) and data[pos]:
                pos += data[pos] + 1
            pos += 1
        elif marker == 0x21 and pos + 2 < len(data):
            label = data[pos + 1]
            pos += 2
            chunks = []
            while pos < len(data) and data[pos]:
                chunks.append(data[pos + 1:pos + 1 + data[pos]])
                pos += data[pos] + 1
            pos += 1
            if label == 0xFE:
                out["comments"].append(clean_text(b"".join(chunks)))
            elif label == 0xFF:
                out["application"] = clean_text(b"".join(chunks)[:64])
        elif marker == 0x3B:
            break
        else:
            break
    out["frames"] = frames
    return out

def parse_webp(data):
    out = {"chunks": []}
    pos = 12
    while pos + 8 <= len(data):
        kind = data[pos:pos + 4].decode("latin1")
        length = struct.unpack_from("<I", data, pos + 4)[0]
        payload = data[pos + 8:pos + 8 + length]
        out["chunks"].append({"type": kind, "offset": pos, "length": length})
        if kind == "VP8X" and len(payload) >= 10:
            out["width"] = int.from_bytes(payload[4:7], "little") + 1
            out["height"] = int.from_bytes(payload[7:10], "little") + 1
            out["has_exif"] = bool(payload[0] & 0x08)
            out["has_xmp"] = bool(payload[0] & 0x04)
            out["has_icc"] = bool(payload[0] & 0x20)
        elif kind == "EXIF":
            out["exif"] = parse_tiff(payload, 0)
        elif kind == "ICCP":
            out["icc_present"] = True
        elif kind == "XMP ":
            out["xmp_present"] = True
        pos += 8 + length + (length % 2)
    return out

def pdf_string(raw):
    raw = raw.strip()
    if raw.startswith(b"<") and raw.endswith(b">"):
        try:
            decoded = bytes.fromhex(raw[1:-1].decode("ascii", "ignore"))
        except ValueError:
            return clean_text(raw)
        if decoded.startswith(b"\xfe\xff"):
            return clean_text(decoded[2:].decode("utf-16be", "ignore"))
        return clean_text(decoded)
    if raw.startswith(b"(") and raw.endswith(b")"):
        inner = raw[1:-1].replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
        if inner.startswith(b"\xfe\xff"):
            return clean_text(inner[2:].decode("utf-16be", "ignore"))
        return clean_text(inner)
    return clean_text(raw)

def parse_pdf(data, strings, cfg):
    out = {"metadata": {}}
    fields = ["Title", "Author", "Creator", "Producer", "Subject", "Keywords", "CreationDate", "ModDate", "Trapped"]
    for field in fields:
        pattern = re.compile(rb"/" + field.encode() + rb"\s*(\((?:\\.|[^()\\])*\)|<[0-9A-Fa-f\s]+>)")
        match = pattern.search(data)
        if match:
            out["metadata"][field.lower()] = pdf_string(match.group(1))
    out["version"] = clean_text(data[:16].splitlines()[0]) if data else None
    out["page_count_estimate"] = len(re.findall(rb"/Type\s*/Page(?![a-zA-Z])", data))
    out["javascript_present"] = bool(re.search(rb"/(JavaScript|JS)\b", data))
    out["attachments_present"] = b"/EmbeddedFile" in data or b"/Filespec" in data
    out["encrypted"] = b"/Encrypt" in data
    out["entities"] = find_entities(strings, cfg)
    return out

def xml_props(raw):
    props = {}
    if not raw:
        return props
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return props
    for elem in root.iter():
        name = elem.tag.rsplit("}", 1)[-1]
        if elem.text and elem.text.strip() and len(list(elem)) == 0:
            props[name] = elem.text.strip()
        for attr, value in elem.attrib.items():
            props[name + "@" + attr.rsplit("}", 1)[-1]] = value
    return props

def parse_office(data, kind):
    import io
    out = {"core": {}, "app": {}, "custom": {}, "media": [], "comments_present": False, "track_changes_present": False}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            out["entries"] = names
            for target, key in [("docProps/core.xml", "core"), ("docProps/app.xml", "app"), ("docProps/custom.xml", "custom"), ("meta.xml", "core")]:
                if target in names:
                    out[key].update(xml_props(archive.read(target)))
            out["media"] = [name for name in names if "/media/" in name or name.startswith("media/") or name.startswith("Pictures/")]
            out["comments_present"] = any("comments" in name.lower() for name in names)
            for name in names:
                if name.endswith(("document.xml", "content.xml")):
                    body = archive.read(name)
                    out["track_changes_present"] = bool(re.search(rb"<w:(ins|del)\b|tracked-changes", body))
            out["archive_comment"] = clean_text(archive.comment)
    except Exception as error:
        out["parse_error"] = str(error)
    return out

def decode_id3_text(raw):
    if not raw:
        return None
    encoding = raw[0]
    body = raw[1:]
    codecs = {0: "latin1", 1: "utf-16", 2: "utf-16be", 3: "utf-8"}
    return clean_text(body.decode(codecs.get(encoding, "utf-8"), "ignore"))

def parse_mp3(data):
    out = {"id3v2": {}, "id3v1": {}}
    if data.startswith(b"ID3") and len(data) >= 10:
        major = data[3]
        size = ((data[6] & 0x7f) << 21) | ((data[7] & 0x7f) << 14) | ((data[8] & 0x7f) << 7) | (data[9] & 0x7f)
        out["id3_version"] = "2." + str(major)
        pos = 10
        end = min(len(data), 10 + size)
        while pos + 10 <= end:
            frame = data[pos:pos + 4].decode("latin1")
            if not frame.strip("\x00"):
                break
            if major >= 4:
                length = ((data[pos + 4] & 0x7f) << 21) | ((data[pos + 5] & 0x7f) << 14) | ((data[pos + 6] & 0x7f) << 7) | (data[pos + 7] & 0x7f)
            else:
                length = struct.unpack_from(">I", data, pos + 4)[0]
            payload = data[pos + 10:pos + 10 + length]
            if frame.startswith("T") or frame in ("COMM", "USLT"):
                value = decode_id3_text(payload[4:] if frame in ("COMM", "USLT") and len(payload) > 4 else payload)
                if value:
                    out["id3v2"][frame] = value
            elif frame == "APIC":
                out["cover_present"] = True
            pos += 10 + length
    if len(data) >= 128 and data[-128:-125] == b"TAG":
        tag = data[-128:]
        fields = [("title", 3, 33), ("artist", 33, 63), ("album", 63, 93), ("year", 93, 97), ("comment", 97, 127)]
        for name, start, stop in fields:
            value = clean_text(tag[start:stop])
            if value:
                out["id3v1"][name] = value
    return out

def parse_flac(data):
    out = {"comments": {}}
    pos = 4
    while pos + 4 <= len(data):
        header = data[pos]
        last = bool(header & 0x80)
        kind = header & 0x7f
        length = int.from_bytes(data[pos + 1:pos + 4], "big")
        payload = data[pos + 4:pos + 4 + length]
        if kind == 0 and len(payload) >= 34:
            out["sample_rate"] = int.from_bytes(payload[10:13], "big") >> 4
            out["channels"] = ((payload[12] >> 1) & 0x07) + 1
        elif kind == 4 and len(payload) >= 8:
            vendor_len = struct.unpack_from("<I", payload, 0)[0]
            cursor = 4 + vendor_len
            if cursor + 4 <= len(payload):
                out["vendor"] = clean_text(payload[4:cursor])
                count = struct.unpack_from("<I", payload, cursor)[0]
                cursor += 4
                for i in range(count):
                    if cursor + 4 > len(payload):
                        break
                    item_len = struct.unpack_from("<I", payload, cursor)[0]
                    cursor += 4
                    item = clean_text(payload[cursor:cursor + item_len])
                    cursor += item_len
                    if item and "=" in item:
                        key, value = item.split("=", 1)
                        out["comments"][key.lower()] = value
        elif kind == 6:
            out["picture_present"] = True
        pos += 4 + length
        if last:
            break
    return out

def parse_wav(data):
    out = {"chunks": [], "info": {}}
    pos = 12
    while pos + 8 <= len(data):
        kind = data[pos:pos + 4].decode("latin1")
        length = struct.unpack_from("<I", data, pos + 4)[0]
        payload = data[pos + 8:pos + 8 + length]
        out["chunks"].append({"type": kind, "length": length})
        if kind == "fmt " and len(payload) >= 16:
            out["audio_format"], out["channels"], out["sample_rate"] = struct.unpack_from("<HHI", payload, 0)
            out["bits_per_sample"] = struct.unpack_from("<H", payload, 14)[0]
        elif kind == "LIST" and payload[:4] == b"INFO":
            cursor = 4
            while cursor + 8 <= len(payload):
                sub = payload[cursor:cursor + 4].decode("latin1")
                sub_len = struct.unpack_from("<I", payload, cursor + 4)[0]
                out["info"][sub] = clean_text(payload[cursor + 8:cursor + 8 + sub_len])
                cursor += 8 + sub_len + (sub_len % 2)
        pos += 8 + length + (length % 2)
    return out

def mp4_atoms(data, start, end, depth=0):
    atoms = []
    pos = start
    containers = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"udta", b"meta", b"ilst"}
    while pos + 8 <= end:
        size = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8]
        header = 8
        if size == 1 and pos + 16 <= end:
            size = struct.unpack_from(">Q", data, pos + 8)[0]
            header = 16
        elif size == 0:
            size = end - pos
        if size < header or pos + size > end + 8:
            break
        payload_start = pos + header + (4 if kind == b"meta" else 0)
        atom = {"type": kind.decode("latin1"), "offset": pos, "length": size}
        if kind in containers and depth < 6:
            atom["children"] = mp4_atoms(data, payload_start, min(end, pos + size), depth + 1)
        atoms.append(atom)
        pos += size
    return atoms

def flatten_atoms(atoms):
    flat = []
    for atom in atoms:
        flat.append(atom)
        flat.extend(flatten_atoms(atom.get("children", [])))
    return flat

def parse_mp4(data):
    atoms = mp4_atoms(data, 0, len(data))
    out = {"atoms": atoms}
    epoch = datetime.datetime(1904, 1, 1, tzinfo=datetime.timezone.utc)
    for atom in flatten_atoms(atoms):
        payload = data[atom["offset"] + 8:atom["offset"] + atom["length"]]
        if atom["type"] in ("mvhd", "tkhd", "mdhd") and len(payload) >= 12:
            version = payload[0]
            if version == 1 and len(payload) >= 20:
                created, modified = struct.unpack_from(">QQ", payload, 4)
            else:
                created, modified = struct.unpack_from(">II", payload, 4)
            if created:
                out["creation"] = (epoch + datetime.timedelta(seconds=created)).isoformat()
            if modified:
                out["modified"] = (epoch + datetime.timedelta(seconds=modified)).isoformat()
        elif atom["type"] in ("\xa9too", "\xa9enc", "desc", "\xa9nam", "\xa9ART"):
            value = clean_text(payload[8:] if len(payload) > 8 and payload[4:8] == b"data" else payload)
            if value:
                out.setdefault("tags", {})[atom["type"]] = value
                if atom["type"] in ("\xa9too", "\xa9enc"):
                    out["encoder"] = value
        elif atom["type"] == "\xa9xyz":
            out["gps_atom"] = clean_text(payload[8:] if len(payload) > 8 else payload)
    return out

def parse_mkv(data, strings):
    return {"ebml_present": data.startswith(b"\x1a\x45\xdf\xa3"), "segment_present": b"\x18\x53\x80\x67" in data, "tags_present": b"\x12\x54\xc3\x67" in data, "title_hint": next((item for item in strings if "title" in item.lower()), None), "partial": True}

def suspicious_path(name, cfg):
    lowered = name.lower()
    return name.startswith("/") or name.startswith("\\") or any(part.lower() in lowered for part in cfg["suspicious_path_parts"])

def parse_zip(data, cfg):
    import io
    out = {"entries": []}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            out["comment"] = clean_text(archive.comment)
            for info in archive.infolist():
                out["entries"].append({"name": info.filename, "size": info.file_size, "compressed": info.compress_size, "date": "%04d-%02d-%02dT%02d:%02d:%02d" % info.date_time, "comment": clean_text(info.comment), "suspicious_path": suspicious_path(info.filename, cfg), "nested_archive": os.path.splitext(info.filename)[1].lower() in (".zip", ".tar", ".gz", ".rar", ".7z")})
    except Exception as error:
        out["parse_error"] = str(error)
    return out

def parse_tar(path, cfg):
    out = {"entries": []}
    try:
        with tarfile.open(path, "r:*") as archive:
            for member in archive.getmembers():
                out["entries"].append({"name": member.name, "size": member.size, "date": iso_time(member.mtime), "suspicious_path": suspicious_path(member.name, cfg), "nested_archive": os.path.splitext(member.name)[1].lower() in (".zip", ".tar", ".gz", ".rar", ".7z")})
    except Exception as error:
        out["parse_error"] = str(error)
    return out

def parse_pe(data):
    out = {"sections": []}
    if len(data) < 64:
        return out
    pe_pos = struct.unpack_from("<I", data, 60)[0]
    if pe_pos + 24 > len(data) or data[pe_pos:pe_pos + 4] != b"PE\x00\x00":
        out["valid_pe"] = False
        return out
    machine, section_count, timestamp = struct.unpack_from("<HHI", data, pe_pos + 4)
    optional_size = struct.unpack_from("<H", data, pe_pos + 20)[0]
    out["valid_pe"] = True
    out["machine"] = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64", 0x1c0: "arm"}.get(machine, hex(machine))
    out["compile_timestamp"] = iso_time(timestamp)
    optional = pe_pos + 24
    magic = struct.unpack_from("<H", data, optional)[0] if optional + 2 <= len(data) else 0
    out["pe_format"] = "PE32+" if magic == 0x20b else "PE32"
    dirs = optional + (112 if magic == 0x20b else 96)
    import_rva = struct.unpack_from("<I", data, dirs + 8)[0] if dirs + 16 <= len(data) else 0
    sections_pos = optional + optional_size
    sections = []
    for i in range(section_count):
        pos = sections_pos + i * 40
        if pos + 40 > len(data):
            break
        name = clean_text(data[pos:pos + 8])
        virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, pos + 8)
        raw = data[raw_ptr:raw_ptr + raw_size]
        section = {"name": name, "virtual_size": virtual_size, "virtual_address": virtual_addr, "raw_size": raw_size, "raw_offset": raw_ptr, "entropy": entropy(raw)}
        sections.append(section)
        out["sections"].append({key: section[key] for key in ("name", "virtual_size", "raw_size", "entropy")})
    out["imports_count_hint"] = 0
    if import_rva:
        for section in sections:
            if section["virtual_address"] <= import_rva < section["virtual_address"] + max(section["virtual_size"], section["raw_size"]):
                offset = section["raw_offset"] + import_rva - section["virtual_address"]
                count = 0
                while offset + 20 <= len(data) and data[offset:offset + 20] != b"\x00" * 20 and count < 512:
                    count += 1
                    offset += 20
                out["imports_count_hint"] = count
                break
    return out

def parse_elf(data):
    out = {"sections": []}
    if len(data) < 64:
        return out
    bits = 64 if data[4] == 2 else 32
    little = data[5] != 2
    fmt = "<" if little else ">"
    out["bits"] = bits
    out["endianness"] = "little" if little else "big"
    machine = struct.unpack_from(fmt + "H", data, 18)[0]
    out["machine"] = {3: "x86", 62: "x64", 40: "arm", 183: "arm64", 243: "riscv"}.get(machine, str(machine))
    try:
        if bits == 64:
            shoff = struct.unpack_from(fmt + "Q", data, 40)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(fmt + "HHH", data, 58)
        else:
            shoff = struct.unpack_from(fmt + "I", data, 32)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(fmt + "HHH", data, 46)
        headers = []
        for i in range(min(shnum, 256)):
            pos = shoff + i * shentsize
            if bits == 64:
                name_off, kind = struct.unpack_from(fmt + "II", data, pos)
                offset, size = struct.unpack_from(fmt + "QQ", data, pos + 24)
            else:
                name_off, kind = struct.unpack_from(fmt + "II", data, pos)
                offset, size = struct.unpack_from(fmt + "II", data, pos + 16)
            headers.append((name_off, kind, offset, size))
        strings_table = b""
        if 0 <= shstrndx < len(headers):
            _, _, table_off, table_size = headers[shstrndx]
            strings_table = data[table_off:table_off + table_size]
        for name_off, kind, offset, size in headers:
            end = strings_table.find(b"\x00", name_off)
            name = clean_text(strings_table[name_off:end]) if end >= 0 else None
            out["sections"].append({"name": name, "type": kind, "size": size, "entropy": entropy(data[offset:offset + size])})
    except (struct.error, IndexError):
        out["parse_error"] = True
    return out

def collect_values(obj, keys):
    found = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key.lower() in keys and value:
                found.append(value)
            found.extend(collect_values(value, keys))
    elif isinstance(obj, list):
        for value in obj:
            found.extend(collect_values(value, keys))
    return found

def privacy_score(result, cfg):
    weights = cfg["risk_weights"]
    reasons = []
    score = 0
    checks = [
        ("gps", bool(collect_values(result, {"gps_decimal", "gps_atom", "gps_lat", "maps_link"})), "GPS location present"),
        ("serial", bool(collect_values(result, {"body_serial_number", "lens_serial_number", "image_unique_id", "serial"})), "device or image serial present"),
        ("author", bool(collect_values(result, {"artist", "author", "creator", "lastmodifiedby", "dc:creator", "cp:lastmodifiedby", "tpe1", "artist"})), "author identity present"),
        ("device", bool(collect_values(result, {"make", "model", "host_computer", "lens_model"})), "device make or model present"),
        ("software", bool(collect_values(result, {"software", "producer", "encoder", "application", "vendor"})), "software or encoder present"),
        ("timestamps", bool(collect_values(result, {"datetime", "datetime_original", "creationdate", "moddate", "creation", "modified", "created", "dcterms:created"})), "creation timestamps present"),
        ("comments", bool(collect_values(result, {"comments", "comment", "description", "xmp"})), "comments or description present"),
        ("embedded", bool(result.get("embedded")), "embedded file signatures present")
    ]
    for key, present, reason in checks:
        if present:
            points = int(weights.get(key, 0))
            score += points
            reasons.append({"factor": key, "points": points, "reason": reason})
    score = min(100, score)
    levels = cfg["risk_levels"]
    level = "high" if score >= int(levels["high"]) else "medium" if score >= int(levels["medium"]) else "low"
    return {"score": score, "level": level, "reasons": reasons}

def analyze_file(path, cfg=None):
    cfg = cfg or load_config()
    with open(path, "rb") as handle:
        data = handle.read()
    stat = os.stat(path)
    kind = detect_type(data, path)
    strings = extract_strings(data, cfg)
    result = {
        "path": os.path.abspath(path),
        "name": os.path.basename(path),
        "extension": os.path.splitext(path)[1].lower(),
        "detected_type": kind,
        "extension_matches": kind == os.path.splitext(path)[1].lower().lstrip(".") or (kind in ("docx", "xlsx", "pptx", "odt", "zip") and os.path.splitext(path)[1].lower() in (".docx", ".xlsx", ".pptx", ".odt", ".zip")),
        "size": len(data),
        "size_human": human_size(len(data)),
        "hashes": {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest()},
        "entropy": entropy(data),
        "entropy_level": "high" if entropy(data) >= float(cfg["entropy_high"]) else "medium" if entropy(data) >= float(cfg["entropy_medium"]) else "low",
        "timestamps": {"modified": iso_time(stat.st_mtime), "created_or_changed": iso_time(stat.st_ctime), "accessed": iso_time(stat.st_atime)},
        "strings": strings,
        "entities": find_entities(strings, cfg),
        "embedded": embedded_files(data, cfg, kind)
    }
    parsers = {"jpeg": lambda: parse_jpeg(data), "png": lambda: parse_png(data), "gif": lambda: parse_gif(data), "webp": lambda: parse_webp(data), "pdf": lambda: parse_pdf(data, strings, cfg), "mp3": lambda: parse_mp3(data), "flac": lambda: parse_flac(data), "wav": lambda: parse_wav(data), "mp4": lambda: parse_mp4(data), "mov": lambda: parse_mp4(data), "mkv": lambda: parse_mkv(data, strings), "zip": lambda: parse_zip(data, cfg), "tar": lambda: parse_tar(path, cfg), "pe": lambda: parse_pe(data), "elf": lambda: parse_elf(data)}
    if kind in ("docx", "xlsx", "pptx", "odt"):
        result["format"] = parse_office(data, kind)
        result["archive"] = parse_zip(data, cfg)
    elif kind in parsers:
        result["format"] = parsers[kind]()
    else:
        result["format"] = {}
    result["privacy"] = privacy_score(result, cfg)
    return result

def clean_jpeg(data):
    out = bytearray(data[:2])
    pos = 2
    removed = []
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            out.extend(data[pos:])
            break
        marker = data[pos + 1]
        if marker == 0xDA:
            out.extend(data[pos:])
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD9:
            out.extend(data[pos:pos + 2])
            pos += 2
            continue
        length = struct.unpack_from(">H", data, pos + 2)[0]
        segment = data[pos:pos + 2 + length]
        if marker in (0xE1, 0xFE, 0xED):
            removed.append({0xE1: "APP1", 0xFE: "COM", 0xED: "APP13"}[marker])
        else:
            out.extend(segment)
        pos += 2 + length
    return bytes(out), removed

def clean_png(data):
    out = bytearray(data[:8])
    pos = 8
    removed = []
    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        kind = data[pos + 4:pos + 8].decode("latin1")
        chunk = data[pos:pos + 12 + length]
        if kind in ("tEXt", "iTXt", "zTXt", "tIME", "eXIf"):
            removed.append(kind)
        else:
            out.extend(chunk)
        pos += 12 + length
        if kind == "IEND":
            break
    return bytes(out), removed

def clean_pdf(data):
    removed = []
    def blank(match):
        removed.append(match.group(1).decode("latin1"))
        return b"/" + match.group(1) + b" (" + b" " * max(0, len(match.group(2)) - 2) + b")"
    cleaned = re.sub(rb"/(Title|Author|Creator|Producer|Subject|Keywords|CreationDate|ModDate)\s*(\((?:\\.|[^()\\])*\)|<[0-9A-Fa-f\s]+>)", blank, data)
    return cleaned, removed

def scrub_xml_props(raw):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return raw
    for elem in root.iter():
        if elem.text and elem.text.strip() and len(list(elem)) == 0:
            elem.text = ""
        for attr in list(elem.attrib):
            elem.attrib[attr] = ""
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)

def clean_zip_like(data, office=False):
    import io
    source = zipfile.ZipFile(io.BytesIO(data))
    buffer = io.BytesIO()
    removed = []
    if source.comment:
        removed.append("archive_comment")
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as target:
        for info in source.infolist():
            if office and info.filename == "docProps/custom.xml":
                removed.append(info.filename)
                continue
            payload = source.read(info.filename)
            if office and info.filename in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
                payload = scrub_xml_props(payload)
                removed.append(info.filename + " values")
            new_info = zipfile.ZipInfo(info.filename, date_time=(1980, 1, 1, 0, 0, 0))
            new_info.compress_type = zipfile.ZIP_DEFLATED
            new_info.external_attr = info.external_attr
            target.writestr(new_info, payload)
    source.close()
    return buffer.getvalue(), removed

def clean_file(path, output=None, cfg=None):
    cfg = cfg or load_config()
    with open(path, "rb") as handle:
        data = handle.read()
    kind = detect_type(data, path)
    if output is None:
        root, ext = os.path.splitext(path)
        output = root + ".clean" + ext
    if os.path.abspath(output) == os.path.abspath(path):
        raise ValueError("refusing to overwrite original")
    if kind == "jpeg":
        cleaned, removed = clean_jpeg(data)
    elif kind == "png":
        cleaned, removed = clean_png(data)
    elif kind == "pdf":
        cleaned, removed = clean_pdf(data)
    elif kind in ("docx", "xlsx", "pptx", "odt"):
        cleaned, removed = clean_zip_like(data, office=True)
    elif kind == "zip":
        cleaned, removed = clean_zip_like(data)
    else:
        raise ValueError("clean not supported for type " + kind)
    parent = os.path.dirname(os.path.abspath(output))
    os.makedirs(parent, exist_ok=True)
    with open(output, "wb") as handle:
        handle.write(cleaned)
    before = analyze_file(path, cfg)
    after = analyze_file(output, cfg)
    return {"input": os.path.abspath(path), "output": os.path.abspath(output), "type": kind, "removed": removed, "privacy_before": before["privacy"], "privacy_after": after["privacy"], "verified": after["privacy"]["score"] <= before["privacy"]["score"]}

def batch_scan(folder, cfg=None, recursive=True):
    cfg = cfg or load_config()
    results = []
    extensions = [item.lower() if item.startswith(".") else "." + item.lower() for item in cfg.get("batch_extensions", [])]
    for root, dirs, files in os.walk(folder):
        dirs[:] = [name for name in dirs if name not in cfg.get("skip_directories", [])]
        for name in sorted(files):
            path = os.path.join(root, name)
            if extensions and os.path.splitext(name)[1].lower() not in extensions:
                continue
            try:
                results.append(analyze_file(path, cfg))
            except OSError as error:
                results.append({"path": path, "error": str(error)})
        if not recursive:
            break
    return results

def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for key in sorted(obj):
            name = prefix + "." + str(key) if prefix else str(key)
            out.update(flatten(obj[key], name))
    elif isinstance(obj, list):
        out[prefix] = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    else:
        out[prefix] = obj
    return out

def compare_files(left, right, cfg=None):
    cfg = cfg or load_config()
    first = flatten(analyze_file(left, cfg))
    second = flatten(analyze_file(right, cfg))
    ignored = {"path", "name", "timestamps.accessed"}
    diff = {}
    for key in sorted(set(first) | set(second)):
        if key in ignored:
            continue
        if first.get(key) != second.get(key):
            diff[key] = {"left": first.get(key), "right": second.get(key)}
    return {"left": os.path.abspath(left), "right": os.path.abspath(right), "differences": diff, "difference_count": len(diff)}

def report_markdown(results):
    lines = ["# KillSiS Metadata Report", ""]
    for item in results:
        lines.append("## " + str(item.get("name", item.get("path", "unknown"))))
        lines.append("")
        if item.get("error"):
            lines.append("Error: " + str(item["error"]))
            lines.append("")
            continue
        lines.append("- Path: `" + str(item["path"]) + "`")
        lines.append("- Type: " + str(item["detected_type"]) + " | Size: " + str(item["size_human"]) + " | Entropy: " + str(item["entropy"]))
        lines.append("- SHA256: `" + item["hashes"]["sha256"] + "`")
        lines.append("- Privacy: " + str(item["privacy"]["score"]) + "/100 (" + item["privacy"]["level"] + ")")
        for reason in item["privacy"]["reasons"]:
            lines.append("  - +" + str(reason["points"]) + " " + reason["reason"])
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(item.get("format", {}), indent=2, ensure_ascii=False, default=str)[:8000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)

def report_html(results):
    body = []
    for item in results:
        if item.get("error"):
            body.append("<section><h2>" + html.escape(str(item.get("path"))) + "</h2><p>" + html.escape(str(item["error"])) + "</p></section>")
            continue
        reasons = "".join("<li>+" + str(reason["points"]) + " " + html.escape(reason["reason"]) + "</li>" for reason in item["privacy"]["reasons"])
        body.append("<section><h2>" + html.escape(item["name"]) + "</h2><p>Type: " + html.escape(item["detected_type"]) + " | Size: " + html.escape(item["size_human"]) + " | Entropy: " + str(item["entropy"]) + "</p><p>SHA256: <code>" + item["hashes"]["sha256"] + "</code></p><p>Privacy: <b>" + str(item["privacy"]["score"]) + "/100 (" + item["privacy"]["level"] + ")</b></p><ul>" + reasons + "</ul><pre>" + html.escape(json.dumps(item.get("format", {}), indent=2, ensure_ascii=False, default=str)[:8000]) + "</pre></section>")
    return "<!doctype html><html><head><meta charset='utf-8'><title>KillSiS Metadata Report</title><style>body{background:#050505;color:#d7ffd7;font-family:monospace;margin:32px}section{border:1px solid #27632a;padding:16px;margin:16px 0}pre{white-space:pre-wrap;word-break:break-word}code{color:#fff}</style></head><body><h1>KillSiS Metadata Report</h1>" + "".join(body) + "</body></html>"

def write_report(results, output, fmt):
    if fmt == "json":
        content = json.dumps(results, indent=2, ensure_ascii=False, default=str)
    elif fmt == "html":
        content = report_html(results)
    else:
        content = report_markdown(results)
    parent = os.path.dirname(os.path.abspath(output))
    os.makedirs(parent, exist_ok=True)
    with open(output, "w", encoding="utf-8") as handle:
        handle.write(content)
    return os.path.abspath(output)

def snapshot(folder):
    state = {}
    for root, dirs, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            try:
                stat = os.stat(path)
                state[path] = (stat.st_size, stat.st_mtime)
            except OSError:
                pass
    return state

def watch_folder(folder, cfg=None, iterations=None):
    cfg = cfg or load_config()
    previous = snapshot(folder)
    print("watching " + os.path.abspath(folder) + " ctrl-c to stop")
    count = 0
    try:
        while iterations is None or count < iterations:
            time.sleep(float(cfg["watch_interval_seconds"]))
            current = snapshot(folder)
            for path in sorted(set(current) - set(previous)):
                print("new " + path)
                print(json.dumps(analyze_file(path, cfg)["privacy"], ensure_ascii=False))
            for path in sorted(set(previous) - set(current)):
                print("removed " + path)
            for path in sorted(set(current) & set(previous)):
                if current[path] != previous[path]:
                    print("changed " + path)
            previous = current
            count += 1
    except KeyboardInterrupt:
        print("stopped")
    return previous

def tiff_entry(tag, kind, count, value):
    return struct.pack("<HHI", tag, kind, count) + value

def ascii_value(text):
    raw = text.encode("ascii") + b"\x00"
    return len(raw), raw

def build_exif():
    entries = []
    extra = bytearray()
    header_len = 8
    main_count = 7
    exif_count = 3
    gps_count = 5
    main_len = 2 + main_count * 12 + 4
    exif_offset = header_len + main_len
    exif_len = 2 + exif_count * 12 + 4
    gps_offset = exif_offset + exif_len
    gps_len = 2 + gps_count * 12 + 4
    data_offset = gps_offset + gps_len
    def place(raw):
        nonlocal extra
        offset = data_offset + len(extra)
        extra.extend(raw)
        if len(raw) % 2:
            extra.extend(b"\x00")
        return struct.pack("<I", offset)
    def text_entry(tag, text):
        count, raw = ascii_value(text)
        value = raw.ljust(4, b"\x00") if len(raw) <= 4 else place(raw)
        return tiff_entry(tag, 2, count, value)
    def long_entry(tag, value):
        return tiff_entry(tag, 4, 1, struct.pack("<I", value))
    def rational_entry(tag, values):
        raw = b"".join(struct.pack("<II", num, den) for num, den in values)
        return tiff_entry(tag, 5, len(values), place(raw))
    main = [text_entry(271, "KillSiSPhone"), text_entry(272, "KS-1"), text_entry(305, "KillSiS Camera 1.0"), text_entry(306, "2026:12:27 19:26:00"), text_entry(315, "ZeroByte"), long_entry(34665, exif_offset), long_entry(34853, gps_offset)]
    exif = [text_entry(36867, "2026:12:27 19:26:00"), text_entry(42033, "KS-SERIAL-1337"), text_entry(42036, "KS Lens 24mm")]
    gps = [tiff_entry(0, 1, 4, bytes([2, 3, 0, 0])), text_entry(1, "N"), rational_entry(2, [(44, 1), (26, 1), (3000, 100)]), text_entry(3, "E"), rational_entry(4, [(26, 1), (6, 1), (0, 1)])]
    def ifd(items):
        return struct.pack("<H", len(items)) + b"".join(items) + struct.pack("<I", 0)
    return b"II" + struct.pack("<H", 42) + struct.pack("<I", 8) + ifd(main) + ifd(exif) + ifd(gps) + bytes(extra)

def png_chunk(kind, payload):
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", binascii.crc32(kind + payload) & 0xffffffff)

def make_demo(folder):
    os.makedirs(folder, exist_ok=True)
    tiny_jpeg = base64.b64decode("/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q==")
    exif_payload = b"Exif\x00\x00" + build_exif()
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif_payload) + 2) + exif_payload
    comment = b"shot by zerobyte contact zerobyte@example.com"
    com = b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment
    with open(os.path.join(folder, "sample.jpg"), "wb") as handle:
        handle.write(tiny_jpeg[:2] + app1 + com + tiny_jpeg[2:])
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    raw = b"\x00\x00\xff\x00"
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"tEXt", b"Author\x00ZeroByte") + png_chunk(b"tEXt", b"Software\x00KillSiS Paint") + png_chunk(b"tIME", struct.pack(">HBBBBB", 2026, 12, 27, 19, 26, 0)) + png_chunk(b"IDAT", zlib.compress(raw)) + png_chunk(b"IEND", b"")
    with open(os.path.join(folder, "sample.png"), "wb") as handle:
        handle.write(png)
    pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] >>\nendobj\n4 0 obj\n<< /Title (KillSiS Demo) /Author (ZeroByte) /Creator (KillSiS Writer) /Producer (KillSiS PDF) /CreationDate (D:20261227192600) /ModDate (D:20261227192600) >>\nendobj\ntrailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n"
    with open(os.path.join(folder, "sample.pdf"), "wb") as handle:
        handle.write(pdf)
    core = "<?xml version='1.0' encoding='UTF-8'?><cp:coreProperties xmlns:cp='http://schemas.openxmlformats.org/package/2006/metadata/core-properties' xmlns:dc='http://purl.org/dc/elements/1.1/' xmlns:dcterms='http://purl.org/dc/terms/'><dc:title>KillSiS Demo</dc:title><dc:creator>ZeroByte</dc:creator><cp:lastModifiedBy>KillByte</cp:lastModifiedBy><cp:revision>7</cp:revision><dcterms:created>2026-12-27T19:26:00Z</dcterms:created><dcterms:modified>2026-12-27T19:26:00Z</dcterms:modified></cp:coreProperties>"
    app = "<?xml version='1.0'?><Properties><Application>KillSiS Writer</Application><Company>KillSiS</Company></Properties>"
    document = "<?xml version='1.0'?><w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main'><w:body><w:p><w:r><w:t>demo</w:t></w:r></w:p></w:body></w:document>"
    with zipfile.ZipFile(os.path.join(folder, "sample.docx"), "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<?xml version='1.0'?><Types/>")
        archive.writestr("word/document.xml", document)
        archive.writestr("docProps/core.xml", core)
        archive.writestr("docProps/app.xml", app)
        archive.writestr("word/media/image1.png", png)
    return [os.path.join(folder, name) for name in ("sample.jpg", "sample.png", "sample.pdf", "sample.docx")]

def print_result(result):
    if result.get("error"):
        print(result["path"] + " error " + result["error"])
        return
    print(result["name"] + " | " + result["detected_type"] + " | " + result["size_human"] + " | entropy " + str(result["entropy"]) + " | privacy " + str(result["privacy"]["score"]) + "/100 " + result["privacy"]["level"])
    print("sha256 " + result["hashes"]["sha256"])
    for reason in result["privacy"]["reasons"]:
        print("  +" + str(reason["points"]) + " " + reason["reason"])
    print(json.dumps(result["format"], indent=2, ensure_ascii=False, default=str))

def doctor(cfg):
    checks = {"python": sys.version.split()[0], "config_loaded": bool(cfg), "demo_exif": bool(parse_tiff(build_exif()).get("gps_decimal")), "formats": ["jpeg", "png", "gif", "webp", "pdf", "docx", "xlsx", "pptx", "odt", "mp3", "flac", "wav", "mp4", "mov", "mkv", "zip", "tar", "pe", "elf"]}
    print(json.dumps(checks, indent=2))
    return checks

def menu(cfg):
    while True:
        print("\nKillSiS Metadata")
        print("1 analyze file")
        print("2 clean file")
        print("3 batch folder")
        print("4 compare files")
        print("5 make demo samples")
        print("6 doctor")
        print("0 exit")
        choice = input("> ").strip()
        try:
            if choice == "1":
                print_result(analyze_file(input("file: ").strip(), cfg))
            elif choice == "2":
                print(json.dumps(clean_file(input("file: ").strip(), cfg=cfg), indent=2, ensure_ascii=False))
            elif choice == "3":
                for item in batch_scan(input("folder: ").strip(), cfg):
                    print_result(item)
            elif choice == "4":
                print(json.dumps(compare_files(input("left: ").strip(), input("right: ").strip(), cfg), indent=2, ensure_ascii=False))
            elif choice == "5":
                print("\n".join(make_demo(input("folder [demo]: ").strip() or "demo")))
            elif choice == "6":
                doctor(cfg)
            elif choice == "0":
                return
        except (OSError, ValueError) as error:
            print("error: " + str(error))

def main(argv=None):
    parser = argparse.ArgumentParser(prog="killsis-metadata")
    parser.add_argument("--config")
    sub = parser.add_subparsers(dest="command")
    analyze = sub.add_parser("analyze")
    analyze.add_argument("file")
    analyze.add_argument("--json", action="store_true")
    clean = sub.add_parser("clean")
    clean.add_argument("file")
    clean.add_argument("-o", "--output")
    batch = sub.add_parser("batch")
    batch.add_argument("folder")
    batch.add_argument("--report")
    batch.add_argument("--format", choices=["md", "html", "json"], default="md")
    compare = sub.add_parser("compare")
    compare.add_argument("left")
    compare.add_argument("right")
    report = sub.add_parser("report")
    report.add_argument("target")
    report.add_argument("-o", "--output", default="metadata-report.md")
    report.add_argument("--format", choices=["md", "html", "json"], default="md")
    demo = sub.add_parser("demo")
    demo.add_argument("folder", nargs="?", default="demo")
    watch = sub.add_parser("watch")
    watch.add_argument("folder")
    sub.add_parser("doctor")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    try:
        if args.command == "analyze":
            result = analyze_file(args.file, cfg)
            if args.json:
                print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            else:
                print_result(result)
        elif args.command == "clean":
            print(json.dumps(clean_file(args.file, args.output, cfg), indent=2, ensure_ascii=False))
        elif args.command == "batch":
            results = batch_scan(args.folder, cfg)
            for item in results:
                print_result(item)
            if args.report:
                print("report " + write_report(results, args.report, args.format))
        elif args.command == "compare":
            print(json.dumps(compare_files(args.left, args.right, cfg), indent=2, ensure_ascii=False))
        elif args.command == "report":
            results = batch_scan(args.target, cfg) if os.path.isdir(args.target) else [analyze_file(args.target, cfg)]
            print(write_report(results, args.output, args.format))
        elif args.command == "demo":
            print("\n".join(make_demo(args.folder)))
        elif args.command == "watch":
            watch_folder(args.folder, cfg)
        elif args.command == "doctor":
            doctor(cfg)
        else:
            menu(cfg)
    except (OSError, ValueError) as error:
        print("error: " + str(error), file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
