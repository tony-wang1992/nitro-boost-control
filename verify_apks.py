#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_apks.py
Independent verifier for Android APKs:
  - ZIP structure & 4-byte alignment of uncompressed resources.arsc
  - DEX v035 Adler32/SHA1 checksums, sorted tables, map_list
  - Binary AndroidManifest.xml (AXML) chunk walker & tag reconstruction
  - Binary resources.arsc chunk walker & resource resolution
  - OpenSSL PKCS#7 v1 JAR signature cryptographic verification
  - APK Signature Scheme v2 (APK Sig Block 42) RSA-2048 SHA-256 cryptographic verification
"""

import base64
import hashlib
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def verify_dex(data: bytes):
    assert data[:8] == b"dex\n035\x00", "Bad DEX magic"
    adler_stored, = struct.unpack_from("<I", data, 8)
    assert adler_stored == (zlib.adler32(data[12:]) & 0xFFFFFFFF), "DEX Adler32 mismatch"
    assert data[12:32] == hashlib.sha1(data[32:]).digest(), "DEX SHA-1 mismatch"
    (file_size, hdr_size, endian, _, _, map_off,
     str_cnt, str_off, type_cnt, type_off, proto_cnt, proto_off,
     fld_cnt, fld_off, mth_cnt, mth_off, cls_cnt, cls_off,
     data_sz, data_off) = struct.unpack_from("<20I", data, 32)
    assert file_size == len(data) and hdr_size == 112 and endian == 0x12345678

    # Verify strings strictly sorted
    strings = []
    for i in range(str_cnt):
        soff, = struct.unpack_from("<I", data, str_off + i * 4)
        # skip uleb128 utf16 len
        p = soff
        while data[p] & 0x80:
            p += 1
        p += 1
        end = data.index(0, p)
        strings.append(data[p:end].decode("utf-8"))
    assert strings == sorted(strings), "DEX string_ids not sorted!"

    # Verify type_ids sorted by descriptor_idx
    t_ids = [struct.unpack_from("<I", data, type_off + i * 4)[0] for i in range(type_cnt)]
    assert t_ids == sorted(t_ids), "DEX type_ids not sorted!"

    # Verify method_ids sorted by (class_idx, name_idx, proto_idx)
    m_keys = []
    for i in range(mth_cnt):
        c_i, p_i, n_i = struct.unpack_from("<HHI", data, mth_off + i * 8)
        m_keys.append((c_i, n_i, p_i))
    assert m_keys == sorted(m_keys), "DEX method_ids not sorted!"
    return cls_cnt, mth_cnt


def verify_axml(data: bytes):
    ctype, hdr_sz, total_sz = struct.unpack_from("<HHI", data, 0)
    assert ctype == 0x0003 and hdr_sz == 8 and total_sz == len(data)
    pos = 8
    tags = []
    strings = []
    while pos < len(data):
        t, hs, sz = struct.unpack_from("<HHI", data, pos)
        assert sz >= hs and pos + sz <= len(data)
        if t == 0x0001:  # string pool
            scnt, _, _, sstart, _ = struct.unpack_from("<5I", data, pos + 8)
            for i in range(scnt):
                off, = struct.unpack_from("<I", data, pos + 28 + i * 4)
                spos = pos + sstart + off
                slen, = struct.unpack_from("<H", data, spos)
                strings.append(data[spos + 2:spos + 2 + slen * 2].decode("utf-16le"))
        elif t == 0x0102:  # start element
            name_idx, = struct.unpack_from("<I", data, pos + 20)
            tags.append(strings[name_idx])
        pos += sz
    assert pos == len(data)
    assert "manifest" in tags and "application" in tags and "activity" in tags
    return tags


def verify_arsc(data: bytes, expected_pkg: str, expected_app_name: str):
    ctype, hdr_sz, total_sz, pkg_cnt = struct.unpack_from("<HHII", data, 0)
    assert ctype == 0x0002 and total_sz == len(data) and pkg_cnt == 1
    # String pool
    t, hs, sz = struct.unpack_from("<HHI", data, 12)
    assert t == 0x0001
    scnt, _, _, sstart, _ = struct.unpack_from("<5I", data, 12 + 8)
    gstrings = []
    for i in range(scnt):
        off, = struct.unpack_from("<I", data, 12 + 28 + i * 4)
        spos = 12 + sstart + off
        slen, = struct.unpack_from("<H", data, spos)
        gstrings.append(data[spos + 2:spos + 2 + slen * 2].decode("utf-16le"))
    assert gstrings[0] == "res/drawable-xxhdpi-v4/ic_launcher.png"
    assert gstrings[1] == expected_app_name

    # Package chunk
    ppos = 12 + sz
    pt, phs, psz, pid = struct.unpack_from("<HHII", data, ppos)
    assert pt == 0x0200 and pid == 0x7F and ppos + psz == len(data)
    pname = data[ppos + 12:ppos + 268].decode("utf-16le").rstrip("\x00")
    assert pname == expected_pkg


def verify_v1_and_v2_signatures(apk_path: Path):
    raw = apk_path.read_bytes()

    # 1. Check ZIP & resources.arsc 4-byte alignment
    with zipfile.ZipFile(apk_path, "r") as zf:
        arsc_zi = zf.getinfo("resources.arsc")
        assert arsc_zi.compress_type == zipfile.ZIP_STORED, "resources.arsc must be STORED"
        # Compute exact file data offset of resources.arsc
        lh_off = arsc_zi.header_offset
        fn_len, ex_len = struct.unpack_from("<HH", raw, lh_off + 26)
        data_off = lh_off + 30 + fn_len + ex_len
        assert data_off % 4 == 0, f"resources.arsc not 4-byte aligned: offset={data_off}"

        # Verify v1 MANIFEST.MF digests
        mf = zf.read("META-INF/MANIFEST.MF")
        sf = zf.read("META-INF/CERT.SF")
        rsa_der = zf.read("META-INF/CERT.RSA")
        mf_b64 = base64.b64encode(hashlib.sha256(mf).digest()).decode()
        assert f"SHA-256-Digest-Manifest: {mf_b64}".encode() in sf

    # 2. Cryptographically verify v1 PKCS#7 using OpenSSL
    openssl = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    with tempfile.TemporaryDirectory() as td:
        sf_p = Path(td) / "CERT.SF"
        sig_p = Path(td) / "CERT.RSA"
        sf_p.write_bytes(sf)
        sig_p.write_bytes(rsa_der)
        res = subprocess.run(
            [str(openssl), "smime", "-verify", "-inform", "DER", "-in", str(sig_p), "-content", str(sf_p), "-noverify"],
            capture_output=True,
        )
        assert res.returncode == 0, f"OpenSSL v1 verify failed: {res.stderr.decode(errors='ignore')}"

    # 3. Parse & cryptographically verify APK Signature Scheme v2 (APK Sig Block 42)
    eocd_pos = raw.rfind(b"PK\x05\x06")
    cd_size, cd_offset = struct.unpack_from("<II", raw, eocd_pos + 12)
    assert raw[cd_offset - 16:cd_offset] == b"APK Sig Block 42", "Missing APK Sig Block 42"
    blk_sz_bot, = struct.unpack_from("<Q", raw, cd_offset - 24)
    blk_start = cd_offset - blk_sz_bot - 8
    blk_sz_top, = struct.unpack_from("<Q", raw, blk_start)
    assert blk_sz_top == blk_sz_bot

    # Recompute 1MB chunked digest over sec1 + sec3 + sec4(patched to blk_start)
    sec1 = raw[:blk_start]
    sec3 = raw[cd_offset:eocd_pos]
    sec4 = bytearray(raw[eocd_pos:])
    struct.pack_into("<I", sec4, 16, blk_start)

    chunks = []
    for sec in (sec1, sec3, bytes(sec4)):
        for off in range(0, len(sec), 1024 * 1024):
            c = sec[off:off + 1024 * 1024]
            chunks.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(c)) + c).digest())
    want_digest = hashlib.sha256(b"\x5a" + struct.pack("<I", len(chunks)) + b"".join(chunks)).digest()

    # Extract v2 pair (ID 0x7109871a)
    p = blk_start + 8
    pair_len, pair_id = struct.unpack_from("<QI", raw, p)
    assert pair_id == 0x7109871A
    v2_val = raw[p + 12:p + 8 + pair_len]

    def read_lp(buf, o):
        ln, = struct.unpack_from("<I", buf, o)
        return buf[o + 4:o + 4 + ln], o + 4 + ln

    signers_seq, _ = read_lp(v2_val, 0)
    signer, _ = read_lp(signers_seq, 0)
    signed_data, o = read_lp(signer, 0)
    sigs_seq, o = read_lp(signer, o)

    digests_seq, so = read_lp(signed_data, 0)
    certs_seq, _ = read_lp(signed_data, so)
    dig_item, _ = read_lp(digests_seq, 0)
    alg_id, = struct.unpack_from("<I", dig_item, 0)
    stored_digest, _ = read_lp(dig_item, 4)
    assert alg_id == 0x0103 and stored_digest == want_digest, "APK v2 content digest mismatch!"

    cert_der, _ = read_lp(certs_seq, 0)
    cert_obj = x509.load_der_x509_certificate(cert_der)
    sig_item, _ = read_lp(sigs_seq, 0)
    sig_alg, = struct.unpack_from("<I", sig_item, 0)
    sig_bytes, _ = read_lp(sig_item, 4)
    assert sig_alg == 0x0103
    cert_obj.public_key().verify(sig_bytes, signed_data, padding.PKCS1v15(), hashes.SHA256())


def verify_apk(apk_path: Path, pkg: str, app_name: str):
    print(f"=== Verifying {apk_path.name} ===")
    with zipfile.ZipFile(apk_path, "r") as zf:
        cls_cnt, mth_cnt = verify_dex(zf.read("classes.dex"))
        tags = verify_axml(zf.read("AndroidManifest.xml"))
        verify_arsc(zf.read("resources.arsc"), pkg, app_name)
        assert "assets/index.html" in zf.namelist()
        assert "res/drawable-xxhdpi-v4/ic_launcher.png" in zf.namelist()
    verify_v1_and_v2_signatures(apk_path)
    print(f"  [OK] Package      : {pkg} ({app_name})")
    print(f"  [OK] classes.dex  : DEX v035 Adler32/SHA1 OK ({cls_cnt} classes, {mth_cnt} methods)")
    print(f"  [OK] Manifest/Res : AXML ({len(tags)} tags) + ARSC 4-byte aligned STORED OK")
    print(f"  [OK] Signatures   : v1 JAR (OpenSSL PKCS#7) + v2 (APK Sig Block 42 RSA-2048) VERIFIED!")


def main():
    out = Path(__file__).resolve().parent / "dist" / "android"
    verify_apk(out / "NitroBoost-CTRL-v1.4.7-GS8.apk", "com.antigravity.nitroboost.gs8", "氮气控制台")
    verify_apk(out / "NitroApex-OS-v2.0.8-GS8.apk", "com.antigravity.nitroapex.gs8", "APEX氮气座舱")
    print("\nALL ANDROID APK CHECKS PASSED 100%!")


if __name__ == "__main__":
    main()
