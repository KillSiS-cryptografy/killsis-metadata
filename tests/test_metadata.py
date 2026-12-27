#!/usr/bin/env python3
import io
import json
import os
import struct
import sys
import tempfile
import zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import metadata as m

passed = 0
def check(name, condition):
    global passed
    assert condition, name
    passed += 1
    print("ok", name)

with tempfile.TemporaryDirectory() as folder:
    cfg = m.load_config()
    samples = m.make_demo(os.path.join(folder, "demo"))
    check("demo samples", len(samples) == 4 and all(os.path.isfile(path) for path in samples))
    jpg = m.analyze_file(samples[0], cfg)
    check("magic jpeg", jpg["detected_type"] == "jpeg")
    check("exif device", jpg["format"]["exif"]["make"] == "KillSiSPhone")
    check("exif serial", jpg["format"]["exif"]["body_serial_number"] == "KS-SERIAL-1337")
    check("gps decimal", abs(jpg["format"]["exif"]["gps_decimal"]["lat"] - 44.441667) < 0.001)
    check("maps link", "google.com/maps" in jpg["format"]["exif"]["maps_link"])
    check("privacy high", jpg["privacy"]["score"] >= 60 and jpg["privacy"]["reasons"])
    png = m.analyze_file(samples[1], cfg)
    check("png text", png["format"]["text"]["Author"] == "ZeroByte")
    check("png dims", png["format"]["width"] == 1)
    pdf = m.analyze_file(samples[2], cfg)
    check("pdf meta", pdf["format"]["metadata"]["author"] == "ZeroByte")
    check("pdf pages", pdf["format"]["page_count_estimate"] == 1)
    docx = m.analyze_file(samples[3], cfg)
    check("docx type", docx["detected_type"] == "docx")
    check("docx author", docx["format"]["core"].get("creator") == "ZeroByte")
    check("docx media", docx["format"]["media"] == ["word/media/image1.png"])
    renamed = os.path.join(folder, "fake.txt")
    with open(samples[0], "rb") as src, open(renamed, "wb") as dst:
        dst.write(src.read())
    check("magic beats extension", m.analyze_file(renamed, cfg)["detected_type"] == "jpeg")
    check("entropy zero", m.entropy(b"\x00" * 100) == 0)
    check("entropy high", m.entropy(bytes(range(256))) == 8)
    strings = m.extract_strings(b"hello zerobyte@example.com https://example.com/x 10.0.0.1 @zerobyte /home/zero/file", cfg)
    entities = m.find_entities(strings, cfg)
    check("entities", entities["emails"] and entities["urls"] and entities["ips"] and entities["paths"])
    embedded = m.embedded_files(b"abc" + b"PK\x03\x04" + b"xyz" + b"%PDF", cfg, "unknown")
    check("embedded signatures", len(embedded) == 2)
    mp3_path = os.path.join(folder, "song.mp3")
    title = b"\x03KillSiS Song"
    frame = b"TIT2" + struct.pack(">I", len(title)) + b"\x00\x00" + title
    size = len(frame)
    header = b"ID3\x03\x00\x00" + bytes([(size >> 21) & 127, (size >> 14) & 127, (size >> 7) & 127, size & 127])
    with open(mp3_path, "wb") as handle:
        handle.write(header + frame + b"\xff\xfb" + b"\x00" * 100)
    check("id3", m.analyze_file(mp3_path, cfg)["format"]["id3v2"]["TIT2"] == "KillSiS Song")
    def atom(kind, payload):
        return struct.pack(">I", len(payload) + 8) + kind + payload
    mvhd = atom(b"mvhd", b"\x00\x00\x00\x00" + struct.pack(">II", 3786825600, 3786825600) + b"\x00" * 80)
    too = atom(b"\xa9too", b"\x00\x00\x00\x01data" + b"KillSiS Encoder")
    mp4_path = os.path.join(folder, "clip.mp4")
    with open(mp4_path, "wb") as handle:
        handle.write(atom(b"ftyp", b"isom\x00\x00\x00\x00isom") + atom(b"moov", mvhd + atom(b"udta", atom(b"meta", b"\x00\x00\x00\x00" + atom(b"ilst", too)))))
    mp4 = m.analyze_file(mp4_path, cfg)
    check("mp4 creation", mp4["format"]["creation"].startswith("2023-"))
    check("mp4 encoder", mp4["format"].get("encoder") == "KillSiS Encoder")
    zip_path = os.path.join(folder, "pack.zip")
    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("../evil.txt", "x")
        archive.writestr("inner.zip", b"PK\x03\x04")
        archive.comment = b"secret comment"
    packed = m.analyze_file(zip_path, cfg)
    check("zip comment", packed["format"]["comment"] == "secret comment")
    check("zip suspicious", packed["format"]["entries"][0]["suspicious_path"])
    check("zip nested", packed["format"]["entries"][1]["nested_archive"])
    clean_jpg = m.clean_file(samples[0], os.path.join(folder, "clean.jpg"), cfg)
    after_jpg = m.analyze_file(clean_jpg["output"], cfg)
    check("clean jpeg exif gone", "exif" not in after_jpg["format"] and not after_jpg["format"]["comments"])
    check("clean jpeg score drops", clean_jpg["privacy_after"]["score"] < clean_jpg["privacy_before"]["score"])
    clean_png = m.clean_file(samples[1], os.path.join(folder, "clean.png"), cfg)
    check("clean png text gone", m.analyze_file(clean_png["output"], cfg)["format"]["text"] == {})
    clean_docx = m.clean_file(samples[3], os.path.join(folder, "clean.docx"), cfg)
    check("clean docx author gone", not m.analyze_file(clean_docx["output"], cfg)["format"]["core"].get("creator"))
    clean_pdf = m.clean_file(samples[2], os.path.join(folder, "clean.pdf"), cfg)
    check("clean pdf author blank", not m.analyze_file(clean_pdf["output"], cfg)["format"]["metadata"].get("author"))
    try:
        m.clean_file(samples[0], samples[0], cfg)
        overwrite_blocked = False
    except ValueError:
        overwrite_blocked = True
    check("never overwrite original", overwrite_blocked)
    diff = m.compare_files(samples[0], clean_jpg["output"], cfg)
    check("compare diff", diff["difference_count"] > 0)
    results = m.batch_scan(os.path.join(folder, "demo"), cfg)
    check("batch", len(results) == 4)
    for fmt, name in [("md", "report.md"), ("html", "report.html"), ("json", "report.json")]:
        path = m.write_report(results, os.path.join(folder, name), fmt)
        check("report " + fmt, os.path.getsize(path) > 100)
    check("json report valid", isinstance(json.load(open(os.path.join(folder, "report.json"))), list))
    check("doctor", m.doctor(cfg)["demo_exif"])
print(str(passed) + " tests passed")
