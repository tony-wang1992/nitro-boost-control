#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_ipas.py
Independent validator for unsigned iOS + CarPlay ARM64 .ipa bundles.
Checks ZIP UNIX attributes, Info.plist scenes, PNG chunks, Mach-O 16KB segments,
codesign/zsign __LINKEDIT strict invariants, dyld bind bytecode, symtab/indirectsymtab,
and ARM64 instruction targets & stub->GOT mappings.
"""

import plistlib
import struct
import zipfile
import zlib
from pathlib import Path


def read_uleb128(data: bytes, idx: int):
    result = 0
    shift = 0
    while True:
        b = data[idx]
        idx += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, idx


def verify_png(data: bytes, expected_size: int):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "Invalid PNG header"
    pos = 8
    idat_chunks = []
    w = h = 0
    while pos < len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        cdata = data[pos + 8:pos + 8 + length]
        crc_actual, = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
        crc_calc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        assert crc_actual == crc_calc, f"PNG CRC mismatch in {ctype}"
        if ctype == b"IHDR":
            w, h, bit_depth, color_type, _, _, _ = struct.unpack(">IIBBBBB", cdata)
            assert (w, h) == (expected_size, expected_size), f"Expected {expected_size}x{expected_size}, got {w}x{h}"
            assert bit_depth == 8 and color_type == 6
        elif ctype == b"IDAT":
            idat_chunks.append(cdata)
        elif ctype == b"IEND":
            break
        pos += 12 + length
    raw = zlib.decompress(b"".join(idat_chunks))
    assert len(raw) == h * (1 + w * 4), "Decompressed PNG scanline byte count mismatch"


def verify_macho_arm64(bin_data: bytes) -> dict:
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack(
        "<IIIIIIII", bin_data[:32]
    )
    assert magic == 0xFEEDFACF, f"Bad Mach-O magic: {hex(magic)}"
    assert cputype == 0x0100000C, f"Not CPU_TYPE_ARM64: {hex(cputype)}"
    assert filetype == 2, f"Not MH_EXECUTE: {filetype}"
    assert (flags & 0x00200085) == 0x00200085, f"Missing PIE/DYLDLINK/TWOLEVEL flags: {hex(flags)}"

    pos = 32
    segments = {}
    sections = {}
    dylibs = []
    dyld_info = None
    symtab_cmd = None
    dysymtab_cmd = None
    main_off = None

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", bin_data[pos:pos + 8])
        assert cmdsize % 8 == 0, f"Load command {hex(cmd)} not 8-byte aligned ({cmdsize})"
        payload = bin_data[pos:pos + cmdsize]

        if cmd == 0x19:  # LC_SEGMENT_64
            _, _, segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = struct.unpack(
                "<II16sQQQQiiII", payload[:72]
            )
            sname = segname.rstrip(b"\x00").decode()
            segments[sname] = {
                "vmaddr": vmaddr, "vmsize": vmsize,
                "fileoff": fileoff, "filesize": filesize,
                "maxprot": maxprot, "initprot": initprot,
            }
            for s_i in range(nsects):
                sp = payload[72 + s_i * 80:72 + (s_i + 1) * 80]
                sectname, seg_n, addr, size, offset, align, _, _, sflags, res1, res2, _ = struct.unpack(
                    "<16s16sQQIIIIIIII", sp
                )
                sec_key = f"{sname},{sectname.rstrip(b'\x00').decode()}"
                sections[sec_key] = {
                    "addr": addr, "size": size, "offset": offset,
                    "align": align, "flags": sflags, "res1": res1, "res2": res2,
                }
        elif cmd in (0x0C, 0x80000018):  # LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
            str_off, = struct.unpack("<I", payload[8:12])
            dpath = payload[str_off:].split(b"\x00", 1)[0].decode()
            dylibs.append((dpath, cmd == 0x80000018))
        elif cmd == 0x80000022:  # LC_DYLD_INFO_ONLY
            dyld_info = struct.unpack("<IIIIIIIIIIII", payload)
        elif cmd == 0x02:        # LC_SYMTAB
            symtab_cmd = struct.unpack("<IIIIII", payload)
        elif cmd == 0x0B:        # LC_DYSYMTAB
            dysymtab_cmd = struct.unpack("<20I", payload)
        elif cmd == 0x80000028:  # LC_MAIN
            _, _, main_off, _ = struct.unpack("<IIQQ", payload)

        pos += cmdsize

    assert pos == 32 + sizeofcmds, "sizeofcmds mismatch"

    # 1. Verify 16KB page alignment & strict codesign/zsign __LINKEDIT invariant
    for sname in ("__TEXT", "__DATA", "__LINKEDIT"):
        seg = segments[sname]
        assert seg["vmaddr"] % 0x4000 == 0, f"{sname} vmaddr not 16KB aligned"
        assert seg["vmsize"] % 0x4000 == 0, f"{sname} vmsize not 16KB aligned"
        assert seg["fileoff"] % 0x4000 == 0, f"{sname} fileoff not 16KB aligned"

    le = segments["__LINKEDIT"]
    assert le["fileoff"] + le["filesize"] == len(bin_data), (
        f"__LINKEDIT end ({le['fileoff'] + le['filesize']}) != file size ({len(bin_data)})"
    )
    assert le["maxprot"] == 1 and le["initprot"] == 1, "__LINKEDIT must be read-only (prot=1)"

    # Simulate zsign / ldid self-signing across realistic signature sizes (1.5KB .. 16KB)
    for sig_sz in (1500, 6500, 9500, 12500, 16000):
        new_le_fsize = le["filesize"] + sig_sz
        zsign_vmsize = le["vmsize"]
        if zsign_vmsize < new_le_fsize:
            zsign_vmsize = (new_le_fsize + 4095) & ~4095  # zsign's 4KB align bug path
        assert zsign_vmsize % 0x4000 == 0, f"zsign 16KB page fault at sig_sz={sig_sz}: vmsize={hex(zsign_vmsize)}"
        assert ((new_le_fsize + 0x3FFF) & ~0x3FFF) == zsign_vmsize, "round_page_16KB(filesize) != vmsize after sign"

    # Verify strict contiguous symtab -> indirectsymtab -> strtab -> EOF required by ldid / codesign_allocate
    _, _, symoff, nsyms, stroff, strsize = symtab_cmd
    indirectsymoff = dysymtab_cmd[14]
    nindirectsyms = dysymtab_cmd[15]
    assert indirectsymoff == symoff + nsyms * 16, "Gap between symtab and indirectsymtab"
    assert stroff == indirectsymoff + nindirectsyms * 4, "Gap between indirectsymtab and strtab"
    assert stroff + strsize == len(bin_data), "strtab does not reach exact end of __LINKEDIT"

    # 2. Verify headerpad >= 2048 bytes for codesign / zsign / Sideloadly
    text_sec = sections["__TEXT,__text"]
    headerpad = text_sec["offset"] - (32 + sizeofcmds)
    assert headerpad >= 2048, f"Insufficient headerpad: {headerpad} bytes"

    # 3. Simulate dyld BIND_OPCODE_* interpreter
    _, _, _, _, bind_off, bind_size, _, _, _, _, exp_off, exp_size = dyld_info
    bdata = bin_data[bind_off:bind_off + bind_size]
    bi = 0
    bound_slots = {}
    cur_ord = 0
    cur_sym = ""
    cur_seg = 0
    cur_off = 0
    while bi < len(bdata):
        op = bdata[bi] & 0xF0
        imm = bdata[bi] & 0x0F
        bi += 1
        if op == 0x00:  # DONE
            break
        elif op == 0x50:  # SET_TYPE_IMM
            assert imm == 1
        elif op == 0x10:  # SET_DYLIB_ORDINAL_IMM
            assert 1 <= imm <= len(dylibs)
            cur_ord = imm
        elif op == 0x40:  # SET_SYMBOL_TRAILING_FLAGS_IMM
            end = bdata.index(0, bi)
            cur_sym = bdata[bi:end].decode()
            bi = end + 1
        elif op == 0x70:  # SET_SEGMENT_AND_OFFSET_ULEB
            cur_seg = imm
            cur_off, bi = read_uleb128(bdata, bi)
        elif op == 0x90:  # DO_BIND
            assert cur_seg == 2, "Expected bind in segment 2 (__DATA)"
            bound_slots[cur_off] = (cur_ord, cur_sym)
            cur_off += 8
        else:
            raise AssertionError(f"Unexpected bind opcode: {hex(op | imm)}")

    got_sec = sections["__DATA,__got"]
    expected_got_count = got_sec["size"] // 8
    assert len(bound_slots) == expected_got_count, "Unbound GOT slots!"

    # 4. Verify ARM64 instructions in __text and __stubs
    t_off = text_sec["offset"]
    t_size = text_sec["size"]
    t_va = text_sec["addr"]
    stubs_sec = sections["__TEXT,__stubs"]
    s_off = stubs_sec["offset"]
    s_size = stubs_sec["size"]
    s_va = stubs_sec["addr"]

    assert t_off <= main_off < t_off + t_size, "LC_MAIN outside __text"

    # Decode every instruction in __text to verify no 0x00000000 UDF and all BL targets valid
    words = struct.unpack(f"<{t_size // 4}I", bin_data[t_off:t_off + t_size])
    for idx, w in enumerate(words):
        assert w != 0, f"Unresolved 0x00000000 instruction at __text+{idx*4}"
        pc = t_va + idx * 4
        # Check BL / B (top 6 bits 100101 or 000101)
        top6 = (w >> 26) & 0x3F
        if top6 in (0b100101, 0b000101):
            imm26 = w & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 -= (1 << 26)
            target = pc + (imm26 << 2)
            in_text = (t_va <= target < t_va + t_size)
            in_stubs = (s_va <= target < s_va + s_size) and ((target - s_va) % 12 == 0)
            assert in_text or in_stubs, f"Branch at {hex(pc)} jumps to invalid VA {hex(target)}"

    # Decode every 12-byte stub in __stubs and verify ADRP + LDR lands on exact __got[i]
    num_stubs = s_size // 12
    for i in range(num_stubs):
        w_adrp, w_ldr, w_br = struct.unpack("<3I", bin_data[s_off + i * 12:s_off + (i + 1) * 12])
        assert (w_adrp & 0x9F00001F) == (0x90000000 | 16), "Invalid stub ADRP X16"
        immlo = (w_adrp >> 29) & 0x3
        immhi = (w_adrp >> 5) & 0x7FFFF
        imm21 = (immhi << 2) | immlo
        if imm21 & (1 << 20):
            imm21 -= (1 << 21)
        stub_pc = s_va + i * 12
        page_va = (stub_pc & ~0xFFF) + (imm21 << 12)
        ldr_off = ((w_ldr >> 10) & 0xFFF) * 8
        target_got_va = page_va + ldr_off
        expected_got_va = got_sec["addr"] + i * 8
        assert target_got_va == expected_got_va, f"Stub {i} targets {hex(target_got_va)} != {hex(expected_got_va)}"
        assert w_br == 0xD61F0200, "Invalid stub BR X16"

    return {
        "headerpad": headerpad,
        "text_insns": len(words),
        "stubs": num_stubs,
        "bound_symbols": [sym for _, sym in bound_slots.values()],
        "dylibs": [d for d, _ in dylibs],
    }


def verify_ipa(ipa_path: Path, expected_bundle_id: str, expected_exec: str, expect_carplay: bool = True):
    print(f"=== Verifying {ipa_path.name} ===")
    assert ipa_path.exists(), f"Missing {ipa_path}"
    with zipfile.ZipFile(ipa_path, "r") as zf:
        names = zf.namelist()
        for n in names:
            assert "\\" not in n, f"Backslash in ZIP path: {n}"

        app_prefix = f"Payload/{expected_exec}.app/"
        exec_entry = f"{app_prefix}{expected_exec}"
        assert exec_entry in names, f"Missing executable {exec_entry}"
        assert f"{app_prefix}Entitlements.plist" not in names, "Unprovisioned Entitlements.plist must NOT be inside .app!"

        # Check UNIX +x permission on executable
        exec_zi = zf.getinfo(exec_entry)
        unix_mode = (exec_zi.external_attr >> 16) & 0o777
        assert exec_zi.create_system == 3 and unix_mode == 0o755, f"Bad exec perms: {oct(unix_mode)}"

        # Check Info.plist
        info = plistlib.loads(zf.read(f"{app_prefix}Info.plist"))
        assert info["CFBundleIdentifier"] == expected_bundle_id
        assert info["CFBundleExecutable"] == expected_exec
        scenes = info["UIApplicationSceneManifest"]["UISceneConfigurations"]
        assert "UIWindowSceneSessionRoleApplication" in scenes
        assert "UIWindowSceneSessionRoleExternalDisplayNonInteractive" in scenes
        if expect_carplay:
            assert "CPTemplateApplicationSceneSessionRoleApplication" in scenes
            cp_cfg = scenes["CPTemplateApplicationSceneSessionRoleApplication"][0]
            assert cp_cfg["UISceneClassName"] == "CPTemplateApplicationScene"
            assert cp_cfg["UISceneDelegateClassName"] == "NitroCarPlaySceneDelegate"
        else:
            assert "CPTemplateApplicationSceneSessionRoleApplication" not in scenes
            assert "MKDirectionsApplicationSupportedModes" not in info

        # Check embedded HTML & CarPlay hooks
        html = zf.read(f"{app_prefix}index.html").decode("utf-8")
        assert "window.__carplayAction" in html, "Missing CarPlay JS bridge"
        assert "html.carplay-screen" in html, "Missing CarPlay CSS layout"

        # Check Retina PNG icons
        verify_png(zf.read(f"{app_prefix}AppIcon60x60@2x.png"), 120)
        verify_png(zf.read(f"{app_prefix}AppIcon60x60@3x.png"), 180)
        verify_png(zf.read(f"{app_prefix}AppIcon76x76@2x~ipad.png"), 152)

        # Check Mach-O ARM64 binary
        m_stats = verify_macho_arm64(zf.read(exec_entry))
        has_cp_dylib = any("CarPlay.framework" in d for d in m_stats["dylibs"])
        assert has_cp_dylib == expect_carplay, f"CarPlay dylib linkage mismatch: {has_cp_dylib} != {expect_carplay}"
        print(f"  [OK] Bundle ID      : {expected_bundle_id}")
        print(f"  [OK] UNIX Perms     : 0755 on {exec_entry}")
        print(f"  [OK] Mach-O ARM64   : {m_stats['text_insns']} instructions, {m_stats['stubs']} PLT stubs, headerpad={m_stats['headerpad']}B")
        if expect_carplay:
            print(f"  [OK] CarPlay Scenes : Phone + CPTemplateApplicationScene + ExternalDisplay")
        else:
            print(f"  [OK] Standard Scenes: Phone + ExternalDisplay (NoCarPlay clean self-sign)")
        print(f"  [OK] Retina Icons   : 120x120, 152x152, 180x180 PNG CRC & zlib verified")


def main():
    dist = Path(__file__).resolve().parent / "dist"
    verify_ipa(
        dist / "NitroBoost-CTRL-v1.4.7-CarPlay-Unsigned.ipa",
        "com.antigravity.nitroboost.ctrl",
        "NitroBoostCtrl",
        expect_carplay=True,
    )
    verify_ipa(
        dist / "NitroApex-OS-v2.0.8-CarPlay-Unsigned.ipa",
        "com.antigravity.nitroapex.os",
        "NitroApexOS",
        expect_carplay=True,
    )
    verify_ipa(
        dist / "NitroBoost-CTRL-v1.4.7-NoCarPlay-Unsigned.ipa",
        "com.antigravity.nitroboost.ctrl.nocp",
        "NitroBoostCtrl",
        expect_carplay=False,
    )
    verify_ipa(
        dist / "NitroApex-OS-v2.0.8-NoCarPlay-Unsigned.ipa",
        "com.antigravity.nitroapex.os.nocp",
        "NitroApexOS",
        expect_carplay=False,
    )
    print("\nALL CHECKS PASSED 100%!")


if __name__ == "__main__":
    main()
