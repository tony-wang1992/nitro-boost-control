#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_jailbreak_packages.py
Builds ready-to-install packages for Jailbroken iPhone X (iOS 13.0 - 16.7.10: checkra1n, unc0ver,
Taurine, odysseyra1n, palera1n rootful/rootless, Dopamine, AppSync Unified, and TrollStore).

Embeds a complete Apple Ad-Hoc Code Signature (LC_CODE_SIGNATURE) containing BOTH:
  - CSSLOT_ENTITLEMENTS     (slot 5, magic 0xFADE7171): XML Plist entitlements
  - CSSLOT_DER_ENTITLEMENTS (slot 7, magic 0xFADE7172): CoreEntitlements ASN.1 DER v1 entitlements
  - CSSLOT_INFOSLOT         (slot 1)                  : Info.plist SHA-256 hash
  - CodeDirectory v2.4.0    (magic 0xFADE0C02)        : 4KB SHA-256 page hashes + execSeg flags

Entitlements are deliberately scoped to WKWebView-safe CarPlay navigation (`com.apple.developer.carplay-maps`)
WITHOUT `platform-application` (which breaks WebKit XPC sandbox on iOS 15/16).
"""

import gzip
import hashlib
import io
import plistlib
import struct
import tarfile
import zipfile
from pathlib import Path

import build_carplay_ipas as B

PAGE = 4096
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172
LC_CODE_SIGNATURE = 0x1D


def build_entitlements_dict(bundle_id: str) -> dict:
    team_id = "0000000000"
    return {
        "application-identifier": f"{team_id}.{bundle_id}",
        "com.apple.developer.carplay-maps": True,
        "com.apple.developer.team-identifier": team_id,
        "com.apple.private.security.container-required": True,
        "get-task-allow": True,
    }


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(nb)]) + nb


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def encode_core_entitlements_der(ent_dict: dict) -> bytes:
    """
    Encode dictionary into Apple CoreEntitlements v1 ASN.1 DER format:
      [APPLICATION 16 (0x70)] {
          INTEGER 1 (02 01 01),
          SET (0x31) {
              SEQUENCE (0x30) { UTF8String (0x0C) key, BOOLEAN (0x01)/UTF8String (0x0C) val } ...
          }
      }
    """
    pairs = []
    for k, v in ent_dict.items():
        k_tlv = _der_tlv(0x0C, k.encode("utf-8"))
        if isinstance(v, bool):
            v_tlv = b"\x01\x01" + (b"\xff" if v else b"\x00")
        elif isinstance(v, str):
            v_tlv = _der_tlv(0x0C, v.encode("utf-8"))
        elif isinstance(v, int):
            vb = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
            v_tlv = _der_tlv(0x02, vb)
        else:
            raise TypeError(f"Unsupported DER entitlement value: {type(v)}")
        pairs.append(_der_tlv(0x30, k_tlv + v_tlv))

    # X.690 §11.6: SET OF elements sorted in ascending lexicographical order of encoded bytes
    pairs.sort()
    version_tlv = b"\x02\x01\x01"
    set_tlv = _der_tlv(0x31, b"".join(pairs))
    return _der_tlv(0x70, version_tlv + set_tlv)


def _blob(magic: int, payload: bytes) -> bytes:
    return struct.pack(">II", magic, 8 + len(payload)) + payload


def _build_signature(
    identifier: str,
    info_plist_bytes: bytes,
    ents_xml_blob: bytes,
    ents_der_blob: bytes,
    req_blob: bytes,
    page_hashes: list,
    code_limit: int,
    text_size: int,
) -> bytes:
    ident_b = identifier.encode("utf-8") + b"\x00"
    n_special = 7  # slots -7..-1 (includes -7 DER entitlements and -5 XML entitlements)
    ident_off = 88
    hash_off = ident_off + len(ident_b) + n_special * 32
    cd_len = hash_off + len(page_hashes) * 32

    # CS_CodeDirectory v2.4.0 (0x20400), flags = CS_ADHOC (0x2), execSegFlags = CS_EXECSEG_MAIN_BINARY (0x1)
    cd = struct.pack(
        ">9I4B4I4Q",
        CSMAGIC_CODEDIRECTORY,
        cd_len,
        0x20400,
        0x00000002,
        hash_off,
        ident_off,
        n_special,
        len(page_hashes),
        code_limit,
        32, 2, 0, 12,  # SHA-256 (size=32, type=2), pageSize = 2^12 = 4096
        0, 0, 0, 0,
        0, 0, text_size, 1,
    )
    assert len(cd) == 88

    zero = b"\x00" * 32
    # Special slots stored from -7 up to -1 right before code page 0 hash:
    # [-7: DER_ENTS, -6: 0, -5: XML_ENTS, -4: 0, -3: 0, -2: REQS, -1: INFO.PLIST]
    special = (
        hashlib.sha256(ents_der_blob).digest() +  # -7 CSSLOT_DER_ENTITLEMENTS
        zero +                                    # -6 CSSLOT_REP_SPECIFIC
        hashlib.sha256(ents_xml_blob).digest() +  # -5 CSSLOT_ENTITLEMENTS
        zero +                                    # -4 CSSLOT_APPLICATION
        zero +                                    # -3 CSSLOT_RESOURCEDIR
        hashlib.sha256(req_blob).digest() +       # -2 CSSLOT_REQUIREMENTS
        hashlib.sha256(info_plist_bytes).digest() # -1 CSSLOT_INFOSLOT
    )
    cd += ident_b + special + b"".join(page_hashes)
    assert len(cd) == cd_len

    # SuperBlob with 4 indexed blobs (types 0, 2, 5, 7)
    count = 4
    base = 12 + count * 8
    off_cd = base
    off_req = off_cd + len(cd)
    off_xml = off_req + len(req_blob)
    off_der = off_xml + len(ents_xml_blob)
    total = off_der + len(ents_der_blob)

    index = struct.pack(
        ">8I",
        0, off_cd,
        2, off_req,
        5, off_xml,
        7, off_der,
    )
    sig = (
        struct.pack(">3I", CSMAGIC_EMBEDDED_SIGNATURE, total, count) +
        index + cd + req_blob + ents_xml_blob + ents_der_blob
    )
    assert len(sig) == total
    return sig


def fakesign_macho(data: bytes, identifier: str, ent_dict: dict, info_plist_bytes: bytes) -> bytes:
    buf = bytearray(data)
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", buf, 0)
    assert magic == 0xFEEDFACF

    pos = 32
    linkedit_pos = None
    text_size = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        assert cmd != LC_CODE_SIGNATURE, "already signed"
        if cmd == 0x19:
            name = bytes(buf[pos + 8:pos + 24]).rstrip(b"\x00")
            if name == b"__LINKEDIT":
                linkedit_pos = pos
            elif name == b"__TEXT":
                text_size = struct.unpack_from("<Q", buf, pos + 48)[0]
        pos += cmdsize

    cmds_end = pos
    assert cmds_end == 32 + sizeofcmds
    assert bytes(buf[cmds_end:cmds_end + 16]) == b"\x00" * 16, "no headerpad for LC_CODE_SIGNATURE"

    ents_xml = plistlib.dumps(ent_dict, fmt=plistlib.FMT_XML)
    ents_der = encode_core_entitlements_der(ent_dict)

    ents_xml_blob = _blob(CSMAGIC_ENTITLEMENTS, ents_xml)
    ents_der_blob = _blob(CSMAGIC_DER_ENTITLEMENTS, ents_der)
    req_blob = struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)

    sig_off = B.align_up(len(buf), 16)
    n_pages = (sig_off + PAGE - 1) // PAGE
    dummy = _build_signature(
        identifier, info_plist_bytes, ents_xml_blob, ents_der_blob, req_blob,
        [b"\x00" * 32] * n_pages, sig_off, text_size
    )
    sig_size = B.align_up(len(dummy), 16)

    struct.pack_into("<IIII", buf, cmds_end, LC_CODE_SIGNATURE, 16, sig_off, sig_size)
    struct.pack_into("<II", buf, 16, ncmds + 1, sizeofcmds + 16)

    vmsize, fileoff, _ = struct.unpack_from("<QQQ", buf, linkedit_pos + 32)
    new_filesize = sig_off + sig_size - fileoff
    assert new_filesize <= vmsize, "signature overflowed 16KB-aligned __LINKEDIT vmsize!"
    struct.pack_into("<Q", buf, linkedit_pos + 48, new_filesize)

    buf.extend(b"\x00" * (sig_off + sig_size - len(buf)))

    hashes = [
        hashlib.sha256(bytes(buf[i * PAGE:min((i + 1) * PAGE, sig_off)])).digest()
        for i in range(n_pages)
    ]
    sig = _build_signature(
        identifier, info_plist_bytes, ents_xml_blob, ents_der_blob, req_blob,
        hashes, sig_off, text_size
    )
    buf[sig_off:sig_off + len(sig)] = sig
    return bytes(buf)


def verify_fakesign(data: bytes, identifier: str, info_plist_bytes: bytes):
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    pos = 32
    sig_cmd = None
    linkedit = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_CODE_SIGNATURE:
            sig_cmd = struct.unpack_from("<II", data, pos + 8)
        if cmd == 0x19 and data[pos + 8:pos + 18] == b"__LINKEDIT":
            linkedit = struct.unpack_from("<QQQQ", data, pos + 24)
        pos += cmdsize

    assert pos == 32 + sizeofcmds and sig_cmd and linkedit
    off, size = sig_cmd
    assert linkedit[1] % 0x4000 == 0, "__LINKEDIT vmsize not 16KB aligned!"
    assert off % 16 == 0 and off + size == linkedit[2] + linkedit[3] == len(data)
    assert linkedit[3] <= linkedit[1]

    magic, total, count = struct.unpack_from(">III", data, off)
    assert magic == CSMAGIC_EMBEDDED_SIGNATURE and total <= size and count == 4
    blobs = {}
    for i in range(count):
        t, o = struct.unpack_from(">II", data, off + 12 + i * 8)
        blobs[t] = off + o

    assert set(blobs.keys()) == {0, 2, 5, 7}
    cd = blobs[0]
    cmagic, clen, ver, flags, hoff, ioff, nspec, ncode, climit, hsize, htype, _, psz = struct.unpack_from(
        ">9I4B", data, cd
    )
    assert cmagic == CSMAGIC_CODEDIRECTORY and ver == 0x20400 and flags == 0x2
    assert nspec == 7 and hsize == 32 and htype == 2 and psz == 12
    assert climit == off and ncode == (off + PAGE - 1) // PAGE
    assert data[cd + ioff:cd + ioff + len(identifier) + 1] == identifier.encode() + b"\x00"

    # Verify all code page SHA-256 hashes
    for i in range(ncode):
        want = hashlib.sha256(data[i * PAGE:min((i + 1) * PAGE, climit)]).digest()
        assert data[cd + hoff + i * 32:cd + hoff + (i + 1) * 32] == want, f"page {i} hash mismatch"

    # Verify XML entitlements (-5), DER entitlements (-7), and Info.plist (-1) hashes
    e_xml = blobs[5]
    emagic, elen = struct.unpack_from(">II", data, e_xml)
    assert emagic == CSMAGIC_ENTITLEMENTS
    ents = plistlib.loads(data[e_xml + 8:e_xml + elen])
    assert ents.get("com.apple.developer.carplay-maps") is True
    assert ents.get("com.apple.private.security.container-required") is True
    assert "platform-application" not in ents, "platform-application breaks WKWebView on iOS 15/16!"
    assert data[cd + hoff - 5 * 32:cd + hoff - 4 * 32] == hashlib.sha256(data[e_xml:e_xml + elen]).digest()

    e_der = blobs[7]
    dmagic, dlen = struct.unpack_from(">II", data, e_der)
    assert dmagic == CSMAGIC_DER_ENTITLEMENTS and data[e_der + 8] == 0x70
    assert data[cd + hoff - 7 * 32:cd + hoff - 6 * 32] == hashlib.sha256(data[e_der:e_der + dlen]).digest()
    assert data[cd + hoff - 1 * 32:cd + hoff] == hashlib.sha256(info_plist_bytes).digest()


def app_files(v: dict, macho: bytes, info_bytes: bytes, root: Path) -> dict:
    return {
        v["exec"]: (macho, 0o755),
        "Info.plist": (info_bytes, 0o644),
        "PkgInfo": (b"APPL????", 0o644),
        "index.html": ((root / v["html"]).read_bytes(), 0o644),
        "AppIcon60x60@2x.png": (B.render_app_icon(120, v["icon"]), 0o644),
        "AppIcon60x60@3x.png": (B.render_app_icon(180, v["icon"]), 0o644),
        "AppIcon76x76@2x~ipad.png": (B.render_app_icon(152, v["icon"]), 0o644),
    }


def write_ipa(path: Path, v: dict, files: dict):
    app = f"Payload/{v['exec']}.app"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        B.zip_add_dir(zf, "Payload")
        B.zip_add_dir(zf, app)
        for name, (data, mode) in files.items():
            B.zip_add_bytes(zf, f"{app}/{name}", data, mode=0o100000 | mode)


def _tar_dir(tf, name):
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.uid = ti.gid = 0
    ti.uname, ti.gname = "root", "wheel"
    ti.mtime = 1796688000
    tf.addfile(ti)


def _tar_file(tf, name, data, mode):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    ti.uid = ti.gid = 0
    ti.uname, ti.gname = "root", "wheel"
    ti.mtime = 1796688000
    tf.addfile(ti, io.BytesIO(data))


def _targz(builder) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        builder(tf)
    return gzip.compress(raw.getvalue(), 9, mtime=0)


def _ar_member(name: str, data: bytes) -> bytes:
    hdr = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
    assert len(hdr) == 60
    return hdr + data + (b"\n" if len(data) % 2 else b"")


def write_deb(path: Path, v: dict, files: dict, rootless: bool, ents_xml: bytes):
    prefix = "/var/jb" if rootless else ""
    app_path = f"{prefix}/Applications/{v['exec']}.app"
    arch = "iphoneos-arm64" if rootless else "iphoneos-arm"

    ents_xml_str = ents_xml.decode("utf-8")
    postinst = f"""#!/bin/sh
export PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/local/bin:$PATH
APP="{app_path}"
chmod 755 "$APP/{v['exec']}"
# Re-sign with device-native Procursus ldid when available so iOS LaunchServices
# immediately indexes com.apple.developer.carplay-maps & container-required entitlements.
if command -v ldid >/dev/null 2>&1; then
  TMP_ENT="/tmp/{v['exec']}_ent.plist"
  cat > "$TMP_ENT" << 'NITRO_ENT_EOF'
{ents_xml_str}NITRO_ENT_EOF
  ldid -S"$TMP_ENT" -I"{v['bundle']}" "$APP/{v['exec']}" >/dev/null 2>&1 || true
  rm -f "$TMP_ENT"
fi
if command -v uicache >/dev/null 2>&1; then
  uicache -p "$APP" >/dev/null 2>&1 || uicache -a >/dev/null 2>&1 || true
fi
killall -9 CarPlay >/dev/null 2>&1 || true
exit 0
""".encode()

    prerm = f"""#!/bin/sh
export PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:$PATH
case "$1" in
  remove|purge)
    command -v uicache >/dev/null 2>&1 && uicache -u "{app_path}" >/dev/null 2>&1 || true ;;
esac
exit 0
""".encode()

    size_kb = sum(len(d) for d, _ in files.values()) // 1024 + 1
    control = (
        f"Package: {v['bundle']}\n"
        f"Name: {v['name_ascii']}\n"
        f"Version: {v['ver']}\n"
        f"Architecture: {arch}\n"
        f"Section: Utilities\n"
        f"Priority: optional\n"
        f"Maintainer: Antigravity <noreply@example.com>\n"
        f"Author: Antigravity\n"
        f"Installed-Size: {size_kb}\n"
        f"Description: {v['desc']}\n"
    ).encode()

    def control_builder(tf):
        _tar_dir(tf, "./")
        _tar_file(tf, "./control", control, 0o644)
        _tar_file(tf, "./postinst", postinst, 0o755)
        _tar_file(tf, "./prerm", prerm, 0o755)

    def data_builder(tf):
        _tar_dir(tf, "./")
        cur = "."
        for p in app_path.strip("/").split("/"):
            cur += "/" + p
            _tar_dir(tf, cur + "/")
        for name, (data, mode) in files.items():
            _tar_file(tf, f"./{app_path.strip('/')}/{name}", data, mode)

    deb = (
        b"!<arch>\n" +
        _ar_member("debian-binary", b"2.0\n") +
        _ar_member("control.tar.gz", _targz(control_builder)) +
        _ar_member("data.tar.gz", _targz(data_builder))
    )
    path.write_bytes(deb)


def verify_deb(path: Path, v: dict, rootless: bool, info_bytes: bytes):
    raw = path.read_bytes()
    assert raw[:8] == b"!<arch>\n"
    pos = 8
    members = {}
    while pos < len(raw):
        name = raw[pos:pos + 16].decode().strip()
        size = int(raw[pos + 48:pos + 58].decode().strip())
        assert raw[pos + 58:pos + 60] == b"`\n"
        members[name] = raw[pos + 60:pos + 60 + size]
        pos += 60 + size + (size % 2)
    assert list(members) == ["debian-binary", "control.tar.gz", "data.tar.gz"]

    ctl = tarfile.open(fileobj=io.BytesIO(members["control.tar.gz"]), mode="r:gz")
    control = ctl.extractfile("./control").read().decode()
    assert f"Architecture: {'iphoneos-arm64' if rootless else 'iphoneos-arm'}" in control
    assert ctl.getmember("./postinst").mode == 0o755

    dat = tarfile.open(fileobj=io.BytesIO(members["data.tar.gz"]), mode="r:gz")
    base = ("./var/jb" if rootless else ".") + f"/Applications/{v['exec']}.app/"
    ex = dat.getmember(base + v["exec"])
    assert ex.mode == 0o755 and ex.uid == 0
    verify_fakesign(dat.extractfile(ex).read(), v["bundle"], info_bytes)


def main():
    root = Path(__file__).resolve().parent
    out = root / "dist" / "jailbreak"
    out.mkdir(parents=True, exist_ok=True)

    # Clean old outputs in dist/jailbreak if any
    for old_f in out.glob("*"):
        if old_f.is_file():
            old_f.unlink()

    variants = [
        dict(
            exec="NitroBoostCtrl",
            bundle="com.antigravity.nitroboost.ctrl.jb",
            display="氮气控制台",
            name_ascii="Nitro Boost CTRL (CarPlay)",
            desc="Nitro boost HUD v1.4.7 locked landscape with native CarPlay entitlement for jailbroken iPhone X",
            ver="1.4.7",
            build="147",
            html="index.html",
            icon="v1",
            tag="NitroBoost-CTRL-v1.4.7",
        ),
        dict(
            exec="NitroApexOS",
            bundle="com.antigravity.nitroapex.os.jb",
            display="APEX氮气座舱",
            name_ascii="Nitro APEX Cockpit (CarPlay)",
            desc="Nitro APEX cockpit v2.0.8 adaptive head-unit UI with native CarPlay entitlement for jailbroken iPhone X",
            ver="2.0.8",
            build="208",
            html="nitro-apex-cockpit.html",
            icon="v2",
            tag="NitroApex-OS-v2.0.8",
        ),
    ]

    base_macho = B.build_ios_arm64_binary()
    for v in variants:
        ent_dict = build_entitlements_dict(v["bundle"])
        ents_xml = plistlib.dumps(ent_dict, fmt=plistlib.FMT_XML)
        info_bytes = B.build_info_plist(v["exec"], v["bundle"], v["display"], v["ver"], v["build"])

        signed = fakesign_macho(base_macho, v["bundle"], ent_dict, info_bytes)
        verify_fakesign(signed, v["bundle"], info_bytes)
        files = app_files(v, signed, info_bytes, root)

        ipa = out / f"{v['tag']}-iPhoneX-JB.ipa"
        tipa = out / f"{v['tag']}-iPhoneX-TrollStore.tipa"
        write_ipa(ipa, v, files)
        tipa.write_bytes(ipa.read_bytes())

        d_rootless = out / f"{v['tag']}-iPhoneX-JB-rootless.deb"
        d_rootful = out / f"{v['tag']}-iPhoneX-JB-rootful.deb"
        write_deb(d_rootless, v, files, True, ents_xml)
        write_deb(d_rootful, v, files, False, ents_xml)

        verify_deb(d_rootless, v, True, info_bytes)
        verify_deb(d_rootful, v, False, info_bytes)
        with zipfile.ZipFile(ipa) as zf:
            verify_fakesign(zf.read(f"Payload/{v['exec']}.app/{v['exec']}"), v["bundle"], info_bytes)

        print(f"[OK] {v['tag']}: XML+DER CarPlay fakesign verified -> IPA + TIPA + rootless/rootful DEB")

    print("\nJailbreak iPhone X packages generated in:", out)
    for p in sorted(out.iterdir()):
        print(f"  - {p.name:<48} ({p.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
