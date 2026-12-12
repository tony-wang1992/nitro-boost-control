#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_android_apks.py
Pure-Python Android APK Builder & v1+v2 Signer for GAC Trumpchi 2nd-Gen GS8 (14.6" 1920x1080 ADiGO Head Unit)
and Android 7.0 - 15.0 devices.

Generates:
  1. Dalvik Executable v035 (classes.dex):
     - com.antigravity.nitro.MainActivity (fullscreen immersive sticky, FLAG_KEEP_SCREEN_ON, dark #05080c,
       JS + DOM localStorage + Web Audio autoplay + Geolocation enabled, loads file:///android_asset/index.html)
     - com.antigravity.nitro.GeoChromeClient (auto-grants WebView geolocation for car GPS speed!)
  2. Binary AndroidManifest.xml (AXML) with sensorLandscape, hardwareAccelerated, location & wakelock permissions.
  3. Binary resources.arsc (stored uncompressed & 4-byte aligned per Android 11+ requirement) + 180x180 PNG icon.
  4. Full APK Signature Scheme v1 (JAR SHA-256 + OpenSSL PKCS#7 DER) AND APK Signature Scheme v2 (RSA-2048 SHA-256).
"""

import base64
import datetime
import hashlib
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

import build_carplay_ipas as B


def align4(n: int) -> int:
    return (n + 3) & ~3


def uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            b |= 0x80
        out.append(b)
        if not val:
            break
    return bytes(out)


# ============================================================================
# 1. Dalvik Executable (classes.dex v035) Compiler
# ============================================================================

def build_classes_dex() -> bytes:
    """
    Compile com.antigravity.nitro.MainActivity & com.antigravity.nitro.GeoChromeClient into valid DEX v035.
    """
    # All strings used in DEX
    STRINGS = sorted(set([
        "Landroid/app/Activity;",
        "Landroid/os/Bundle;",
        "Landroid/view/View;",
        "Landroid/view/Window;",
        "Landroid/webkit/GeolocationPermissions$Callback;",
        "Landroid/webkit/WebChromeClient;",
        "Landroid/webkit/WebSettings;",
        "Landroid/webkit/WebView;",
        "Landroid/webkit/WebViewClient;",
        "Landroid/content/Context;",
        "Lcom/antigravity/nitro/GeoChromeClient;",
        "Lcom/antigravity/nitro/MainActivity;",
        "Ljava/lang/String;",
        "I",
        "V",
        "Z",
        "VI",
        "VL",
        "VLL",
        "VLZZ",
        "VZ",
        "ZI",
        "<init>",
        "addFlags",
        "file:///android_asset/index.html",
        "getDecorView",
        "getSettings",
        "getWindow",
        "invoke",
        "loadUrl",
        "onCreate",
        "onGeolocationPermissionsShowPrompt",
        "onWindowFocusChanged",
        "requestWindowFeature",
        "setAllowFileAccess",
        "setBackgroundColor",
        "setContentView",
        "setDomStorageEnabled",
        "setGeolocationEnabled",
        "setJavaScriptEnabled",
        "setLoadWithOverviewMode",
        "setMediaPlaybackRequiresUserGesture",
        "setSystemUiVisibility",
        "setUseWideViewPort",
        "setWebChromeClient",
        "setWebViewClient",
        "wv",
    ]))
    str_idx = {s: i for i, s in enumerate(STRINGS)}

    # Types sorted by string_id index
    TYPES = sorted([
        "I",
        "Landroid/app/Activity;",
        "Landroid/content/Context;",
        "Landroid/os/Bundle;",
        "Landroid/view/View;",
        "Landroid/view/Window;",
        "Landroid/webkit/GeolocationPermissions$Callback;",
        "Landroid/webkit/WebChromeClient;",
        "Landroid/webkit/WebSettings;",
        "Landroid/webkit/WebView;",
        "Landroid/webkit/WebViewClient;",
        "Lcom/antigravity/nitro/GeoChromeClient;",
        "Lcom/antigravity/nitro/MainActivity;",
        "Ljava/lang/String;",
        "V",
        "Z",
    ], key=lambda t: str_idx[t])
    type_idx = {t: i for i, t in enumerate(TYPES)}

    # Protos: (shorty, return_type, tuple_of_param_types)
    PROTOS_RAW = [
        ("V", "V", ()),
        ("L", "Landroid/view/Window;", ()),
        ("L", "Landroid/view/View;", ()),
        ("L", "Landroid/webkit/WebSettings;", ()),
        ("ZI", "Z", ("I",)),
        ("VI", "V", ("I",)),
        ("VZ", "V", ("Z",)),
        ("VL", "V", ("Landroid/os/Bundle;",)),
        ("VL", "V", ("Landroid/content/Context;",)),
        ("VL", "V", ("Landroid/view/View;",)),
        ("VL", "V", ("Ljava/lang/String;",)),
        ("VL", "V", ("Landroid/webkit/WebViewClient;",)),
        ("VL", "V", ("Landroid/webkit/WebChromeClient;",)),
        ("VLL", "V", ("Ljava/lang/String;", "Landroid/webkit/GeolocationPermissions$Callback;")),
        ("VLZZ", "V", ("Ljava/lang/String;", "Z", "Z")),
    ]
    # Add missing "L" shorty string if needed!
    if "L" not in str_idx:
        STRINGS = sorted(set(STRINGS) | {"L"})
        str_idx = {s: i for i, s in enumerate(STRINGS)}
        TYPES = sorted(TYPES, key=lambda t: str_idx[t])
        type_idx = {t: i for i, t in enumerate(TYPES)}

    def proto_sort_key(p):
        return (type_idx[p[1]], tuple(type_idx[x] for x in p[2]))

    PROTOS = sorted(PROTOS_RAW, key=proto_sort_key)
    proto_idx = {p: i for i, p in enumerate(PROTOS)}

    # Fields: (class_type, field_type, name)
    FIELDS = sorted([
        ("Lcom/antigravity/nitro/MainActivity;", "Landroid/webkit/WebView;", "wv"),
    ], key=lambda f: (type_idx[f[0]], str_idx[f[2]], type_idx[f[1]]))
    field_idx = {f: i for i, f in enumerate(FIELDS)}

    # Methods: (class_type, name, proto_tuple)
    METHODS_RAW = [
        ("Landroid/app/Activity;", "<init>", ("V", "V", ())),
        ("Landroid/app/Activity;", "getWindow", ("L", "Landroid/view/Window;", ())),
        ("Landroid/app/Activity;", "onCreate", ("VL", "V", ("Landroid/os/Bundle;",))),
        ("Landroid/app/Activity;", "onWindowFocusChanged", ("VZ", "V", ("Z",))),
        ("Landroid/app/Activity;", "requestWindowFeature", ("ZI", "Z", ("I",))),
        ("Landroid/app/Activity;", "setContentView", ("VL", "V", ("Landroid/view/View;",))),
        ("Landroid/view/View;", "setSystemUiVisibility", ("VI", "V", ("I",))),
        ("Landroid/view/Window;", "addFlags", ("VI", "V", ("I",))),
        ("Landroid/view/Window;", "getDecorView", ("L", "Landroid/view/View;", ())),
        ("Landroid/webkit/GeolocationPermissions$Callback;", "invoke", ("VLZZ", "V", ("Ljava/lang/String;", "Z", "Z"))),
        ("Landroid/webkit/WebChromeClient;", "<init>", ("V", "V", ())),
        ("Landroid/webkit/WebSettings;", "setAllowFileAccess", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebSettings;", "setDomStorageEnabled", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebSettings;", "setGeolocationEnabled", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebSettings;", "setJavaScriptEnabled", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebSettings;", "setLoadWithOverviewMode", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebSettings;", "setMediaPlaybackRequiresUserGesture", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebSettings;", "setUseWideViewPort", ("VZ", "V", ("Z",))),
        ("Landroid/webkit/WebView;", "<init>", ("VL", "V", ("Landroid/content/Context;",))),
        ("Landroid/webkit/WebView;", "getSettings", ("L", "Landroid/webkit/WebSettings;", ())),
        ("Landroid/webkit/WebView;", "loadUrl", ("VL", "V", ("Ljava/lang/String;",))),
        ("Landroid/webkit/WebView;", "setBackgroundColor", ("VI", "V", ("I",))),
        ("Landroid/webkit/WebView;", "setWebChromeClient", ("VL", "V", ("Landroid/webkit/WebChromeClient;",))),
        ("Landroid/webkit/WebView;", "setWebViewClient", ("VL", "V", ("Landroid/webkit/WebViewClient;",))),
        ("Landroid/webkit/WebViewClient;", "<init>", ("V", "V", ())),
        ("Lcom/antigravity/nitro/GeoChromeClient;", "<init>", ("V", "V", ())),
        ("Lcom/antigravity/nitro/GeoChromeClient;", "onGeolocationPermissionsShowPrompt",
         ("VLL", "V", ("Ljava/lang/String;", "Landroid/webkit/GeolocationPermissions$Callback;"))),
        ("Lcom/antigravity/nitro/MainActivity;", "<init>", ("V", "V", ())),
        ("Lcom/antigravity/nitro/MainActivity;", "onCreate", ("VL", "V", ("Landroid/os/Bundle;",))),
        ("Lcom/antigravity/nitro/MainActivity;", "onWindowFocusChanged", ("VZ", "V", ("Z",))),
    ]
    METHODS = sorted(METHODS_RAW, key=lambda m: (type_idx[m[0]], str_idx[m[1]], proto_idx[m[2]]))
    meth_idx = {m: i for i, m in enumerate(METHODS)}

    def M(cls, name, proto):
        return meth_idx[(cls, name, proto)]

    # --- Dalvik bytecode helpers ---
    def op_ret_void():
        return [0x000E]

    def op_const4(va, val):
        return [0x0012 | (va << 8) | ((val & 0xF) << 12)]

    def op_const16(va, val):
        return [0x0013 | (va << 8), val & 0xFFFF]

    def op_const32(va, val):
        return [0x0014 | (va << 8), val & 0xFFFF, (val >> 16) & 0xFFFF]

    def op_const_str(va, s):
        return [0x001A | (va << 8), str_idx[s]]

    def op_new_inst(va, t):
        return [0x0022 | (va << 8), type_idx[t]]

    def op_move_res_obj(va):
        return [0x000C | (va << 8)]

    def op_if_eqz(va, rel_units):
        return [0x0038 | (va << 8), rel_units & 0xFFFF]

    def op_iput_obj(va, vb, fld):
        return [0x005B | (va << 8) | (vb << 12), field_idx[fld]]

    def op_invoke(opcode, mid, regs):
        n = len(regs)
        assert 1 <= n <= 5
        r = list(regs) + [0] * (5 - n)
        w0 = opcode | (n << 12) | (r[4] << 8)
        w2 = r[0] | (r[1] << 4) | (r[2] << 8) | (r[3] << 12)
        return [w0, mid, w2]

    # --- Assemble each method's code_item ---
    # 1) GeoChromeClient.<init>()
    code_geo_init = (1, 1, 1,
                     op_invoke(0x70, M("Landroid/webkit/WebChromeClient;", "<init>", ("V", "V", ())), [0]) +
                     op_ret_void())

    # 2) GeoChromeClient.onGeolocationPermissionsShowPrompt(String origin [v3], Callback cb [v4])
    code_geo_prompt = (5, 3, 4,
                       op_const4(0, 1) +   # v0 = true
                       op_const4(1, 0) +   # v1 = false
                       op_invoke(0x72, M("Landroid/webkit/GeolocationPermissions$Callback;", "invoke",
                                         ("VLZZ", "V", ("Ljava/lang/String;", "Z", "Z"))), [4, 3, 0, 1]) +
                       op_ret_void())

    # 3) MainActivity.<init>()
    code_act_init = (1, 1, 1,
                     op_invoke(0x70, M("Landroid/app/Activity;", "<init>", ("V", "V", ())), [0]) +
                     op_ret_void())

    # 4) MainActivity.onCreate(Bundle [v5]), this = v4
    # v0=win/webview, v1=decor/settings/client, v2=const/flags, v3=const/url
    oc = []
    oc += op_invoke(0x6F, M("Landroid/app/Activity;", "onCreate", ("VL", "V", ("Landroid/os/Bundle;",))), [4, 5])
    # requestWindowFeature(1)
    oc += op_const4(2, 1)
    oc += op_invoke(0x6E, M("Landroid/app/Activity;", "requestWindowFeature", ("ZI", "Z", ("I",))), [4, 2])
    # win = getWindow() -> v0
    oc += op_invoke(0x6E, M("Landroid/app/Activity;", "getWindow", ("L", "Landroid/view/Window;", ())), [4])
    oc += op_move_res_obj(0)
    # if (win != null) { win.addFlags(1152); decor = win.getDecorView(); if (decor != null) decor.setSystemUiVisibility(5894); }
    win_branch_pos = len(oc)
    oc += op_if_eqz(0, 0)  # placeholder
    oc += op_const16(2, 0x0480)  # FLAG_KEEP_SCREEN_ON | FLAG_FULLSCREEN = 1152
    oc += op_invoke(0x6E, M("Landroid/view/Window;", "addFlags", ("VI", "V", ("I",))), [0, 2])
    oc += op_invoke(0x6E, M("Landroid/view/Window;", "getDecorView", ("L", "Landroid/view/View;", ())), [0])
    oc += op_move_res_obj(1)
    decor_branch_pos = len(oc)
    oc += op_if_eqz(1, 0)  # placeholder
    oc += op_const16(2, 0x1706)  # IMMERSIVE_STICKY | FULLSCREEN | HIDE_NAVIGATION | LAYOUT_*
    oc += op_invoke(0x6E, M("Landroid/view/View;", "setSystemUiVisibility", ("VI", "V", ("I",))), [1, 2])
    after_win = len(oc)
    oc[win_branch_pos + 1] = (after_win - win_branch_pos) & 0xFFFF
    oc[decor_branch_pos + 1] = (after_win - decor_branch_pos) & 0xFFFF

    # WebView w = new WebView(this) -> v0
    oc += op_new_inst(0, "Landroid/webkit/WebView;")
    oc += op_invoke(0x70, M("Landroid/webkit/WebView;", "<init>", ("VL", "V", ("Landroid/content/Context;",))), [0, 4])
    oc += op_iput_obj(0, 4, ("Lcom/antigravity/nitro/MainActivity;", "Landroid/webkit/WebView;", "wv"))

    # w.setBackgroundColor(0xFF05080C)
    oc += op_const32(2, 0xFF05080C)
    oc += op_invoke(0x6E, M("Landroid/webkit/WebView;", "setBackgroundColor", ("VI", "V", ("I",))), [0, 2])

    # WebSettings s = w.getSettings() -> v1
    oc += op_invoke(0x6E, M("Landroid/webkit/WebView;", "getSettings", ("L", "Landroid/webkit/WebSettings;", ())), [0])
    oc += op_move_res_obj(1)
    oc += op_const4(2, 1)  # true
    oc += op_const4(3, 0)  # false
    for mname, reg in (
        ("setJavaScriptEnabled", 2),
        ("setDomStorageEnabled", 2),
        ("setAllowFileAccess", 2),
        ("setGeolocationEnabled", 2),
        ("setUseWideViewPort", 2),
        ("setLoadWithOverviewMode", 2),
        ("setMediaPlaybackRequiresUserGesture", 3),
    ):
        oc += op_invoke(0x6E, M("Landroid/webkit/WebSettings;", mname, ("VZ", "V", ("Z",))), [1, reg])

    # w.setWebViewClient(new WebViewClient())
    oc += op_new_inst(1, "Landroid/webkit/WebViewClient;")
    oc += op_invoke(0x70, M("Landroid/webkit/WebViewClient;", "<init>", ("V", "V", ())), [1])
    oc += op_invoke(0x6E, M("Landroid/webkit/WebView;", "setWebViewClient", ("VL", "V", ("Landroid/webkit/WebViewClient;",))), [0, 1])

    # w.setWebChromeClient(new GeoChromeClient())
    oc += op_new_inst(1, "Lcom/antigravity/nitro/GeoChromeClient;")
    oc += op_invoke(0x70, M("Lcom/antigravity/nitro/GeoChromeClient;", "<init>", ("V", "V", ())), [1])
    oc += op_invoke(0x6E, M("Landroid/webkit/WebView;", "setWebChromeClient", ("VL", "V", ("Landroid/webkit/WebChromeClient;",))), [0, 1])

    # setContentView(w); w.loadUrl("file:///android_asset/index.html");
    oc += op_invoke(0x6E, M("Landroid/app/Activity;", "setContentView", ("VL", "V", ("Landroid/view/View;",))), [4, 0])
    oc += op_const_str(3, "file:///android_asset/index.html")
    oc += op_invoke(0x6E, M("Landroid/webkit/WebView;", "loadUrl", ("VL", "V", ("Ljava/lang/String;",))), [0, 3])
    oc += op_ret_void()
    code_act_onCreate = (6, 2, 2, oc)

    # 5) MainActivity.onWindowFocusChanged(boolean hasFocus [v3]), this = v2
    wf = []
    wf += op_invoke(0x6F, M("Landroid/app/Activity;", "onWindowFocusChanged", ("VZ", "V", ("Z",))), [2, 3])
    wf_f_pos = len(wf)
    wf += op_if_eqz(3, 0)
    wf += op_invoke(0x6E, M("Landroid/app/Activity;", "getWindow", ("L", "Landroid/view/Window;", ())), [2])
    wf += op_move_res_obj(0)
    wf_w_pos = len(wf)
    wf += op_if_eqz(0, 0)
    wf += op_invoke(0x6E, M("Landroid/view/Window;", "getDecorView", ("L", "Landroid/view/View;", ())), [0])
    wf += op_move_res_obj(1)
    wf_d_pos = len(wf)
    wf += op_if_eqz(1, 0)
    wf += op_const16(0, 0x1706)
    wf += op_invoke(0x6E, M("Landroid/view/View;", "setSystemUiVisibility", ("VI", "V", ("I",))), [1, 0])
    wf_end = len(wf)
    wf[wf_f_pos + 1] = (wf_end - wf_f_pos) & 0xFFFF
    wf[wf_w_pos + 1] = (wf_end - wf_w_pos) & 0xFFFF
    wf[wf_d_pos + 1] = (wf_end - wf_d_pos) & 0xFFFF
    wf += op_ret_void()
    code_act_focus = (4, 2, 2, wf)

    # --- Layout DEX sections ---
    header_size = 112
    str_ids_off = header_size
    type_ids_off = str_ids_off + len(STRINGS) * 4
    proto_ids_off = type_ids_off + len(TYPES) * 4
    field_ids_off = proto_ids_off + len(PROTOS) * 12
    meth_ids_off = field_ids_off + len(FIELDS) * 8
    class_defs_off = meth_ids_off + len(METHODS) * 8
    data_off = align4(class_defs_off + 2 * 32)  # 2 classes

    data = bytearray()

    def cur_off():
        return data_off + len(data)

    def pad4():
        while len(data) % 4:
            data.append(0)

    # 1) Type lists (for protos with parameters)
    pad4()
    type_lists_start = cur_off()
    type_list_offs = {}
    unique_param_lists = []
    for p in PROTOS:
        if p[2] and p[2] not in type_list_offs:
            pad4()
            type_list_offs[p[2]] = cur_off()
            unique_param_lists.append(p[2])
            data.extend(struct.pack("<I", len(p[2])))
            for t in p[2]:
                data.extend(struct.pack("<H", type_idx[t]))
    type_lists_count = len(unique_param_lists)

    # 2) String data items
    str_data_start = cur_off()
    str_data_offs = []
    for s in STRINGS:
        str_data_offs.append(cur_off())
        raw = s.encode("utf-8")
        data.extend(uleb128(len(s)))
        data.extend(raw + b"\x00")

    # 3) Code items (4-byte aligned)
    pad4()
    code_items_start = cur_off()
    code_map = {}

    def emit_code(key, item):
        pad4()
        regs, ins, outs, words = item
        code_map[key] = cur_off()
        data.extend(struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(words)))
        data.extend(struct.pack(f"<{len(words)}H", *words))

    emit_code("geo_init", code_geo_init)
    emit_code("geo_prompt", code_geo_prompt)
    emit_code("act_init", code_act_init)
    emit_code("act_onCreate", code_act_onCreate)
    emit_code("act_focus", code_act_focus)

    # 4) Class data items
    class_data_start = cur_off()

    def emit_class_data(instance_fields, direct_methods, virtual_methods) -> int:
        off = cur_off()
        data.extend(uleb128(0))  # static_fields_size
        data.extend(uleb128(len(instance_fields)))
        data.extend(uleb128(len(direct_methods)))
        data.extend(uleb128(len(virtual_methods)))
        prev = 0
        for fid, access in sorted(instance_fields, key=lambda x: x[0]):
            data.extend(uleb128(fid - prev))
            data.extend(uleb128(access))
            prev = fid
        for mlist in (direct_methods, virtual_methods):
            prev = 0
            for mid, access, coff in sorted(mlist, key=lambda x: x[0]):
                data.extend(uleb128(mid - prev))
                data.extend(uleb128(access))
                data.extend(uleb128(coff))
                prev = mid
        return off

    geo_cd_off = emit_class_data(
        [],
        [(M("Lcom/antigravity/nitro/GeoChromeClient;", "<init>", ("V", "V", ())), 0x10001, code_map["geo_init"])],
        [(M("Lcom/antigravity/nitro/GeoChromeClient;", "onGeolocationPermissionsShowPrompt",
            ("VLL", "V", ("Ljava/lang/String;", "Landroid/webkit/GeolocationPermissions$Callback;"))),
          0x0001, code_map["geo_prompt"])],
    )
    act_cd_off = emit_class_data(
        [(field_idx[("Lcom/antigravity/nitro/MainActivity;", "Landroid/webkit/WebView;", "wv")], 0x0002)],
        [(M("Lcom/antigravity/nitro/MainActivity;", "<init>", ("V", "V", ())), 0x10001, code_map["act_init"])],
        [
            (M("Lcom/antigravity/nitro/MainActivity;", "onCreate", ("VL", "V", ("Landroid/os/Bundle;",))),
             0x0004, code_map["act_onCreate"]),
            (M("Lcom/antigravity/nitro/MainActivity;", "onWindowFocusChanged", ("VZ", "V", ("Z",))),
             0x0001, code_map["act_focus"]),
        ],
    )

    # 5) Map list (4-byte aligned)
    pad4()
    map_off = cur_off()
    map_items = [
        (0x0000, 1, 0),                             # HEADER_ITEM
        (0x0001, len(STRINGS), str_ids_off),        # STRING_ID_ITEM
        (0x0002, len(TYPES), type_ids_off),         # TYPE_ID_ITEM
        (0x0003, len(PROTOS), proto_ids_off),       # PROTO_ID_ITEM
        (0x0004, len(FIELDS), field_ids_off),       # FIELD_ID_ITEM
        (0x0005, len(METHODS), meth_ids_off),       # METHOD_ID_ITEM
        (0x0006, 2, class_defs_off),                # CLASS_DEF_ITEM
        (0x1001, type_lists_count, type_lists_start),
        (0x2002, len(STRINGS), str_data_start),
        (0x2001, 5, code_items_start),
        (0x2000, 2, class_data_start),
        (0x1000, 1, map_off),                       # MAP_LIST
    ]
    data.extend(struct.pack("<I", len(map_items)))
    for mtype, msize, moff in map_items:
        data.extend(struct.pack("<HHII", mtype, 0, msize, moff))
    pad4()

    # Build top tables
    out = bytearray()
    out.extend(b"\x00" * header_size)
    for so in str_data_offs:
        out.extend(struct.pack("<I", so))
    for t in TYPES:
        out.extend(struct.pack("<I", str_idx[t]))
    for p in PROTOS:
        poff = type_list_offs.get(p[2], 0)
        out.extend(struct.pack("<III", str_idx[p[0]], type_idx[p[1]], poff))
    for f in FIELDS:
        out.extend(struct.pack("<HHI", type_idx[f[0]], type_idx[f[1]], str_idx[f[2]]))
    for m in METHODS:
        out.extend(struct.pack("<HHI", type_idx[m[0]], proto_idx[m[2]], str_idx[m[1]]))

    # class_defs: GeoChromeClient & MainActivity
    for cls_t, sup_t, cd_off in (
        ("Lcom/antigravity/nitro/GeoChromeClient;", "Landroid/webkit/WebChromeClient;", geo_cd_off),
        ("Lcom/antigravity/nitro/MainActivity;", "Landroid/app/Activity;", act_cd_off),
    ):
        out.extend(struct.pack(
            "<IIIIIIII",
            type_idx[cls_t], 0x0001, type_idx[sup_t],
            0, 0xFFFFFFFF, 0, cd_off, 0
        ))
    while len(out) < data_off:
        out.append(0)
    out.extend(data)

    file_size = len(out)
    data_size = len(data)
    struct.pack_into(
        "<8sI20sIIIIIIIIIIIIIIIIIIII",
        out, 0,
        b"dex\n035\x00", 0, b"\x00" * 20,
        file_size, header_size, 0x12345678,
        0, 0, map_off,
        len(STRINGS), str_ids_off,
        len(TYPES), type_ids_off,
        len(PROTOS), proto_ids_off,
        len(FIELDS), field_ids_off,
        len(METHODS), meth_ids_off,
        2, class_defs_off,
        data_size, data_off
    )
    out[12:32] = hashlib.sha1(out[32:]).digest()
    struct.pack_into("<I", out, 8, zlib.adler32(out[12:]) & 0xFFFFFFFF)
    return bytes(out)


# ============================================================================
# 2. Binary resources.arsc & Binary AndroidManifest.xml (AXML)
# ============================================================================

def pack_string_pool_utf16(strings: list) -> bytes:
    offsets = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        enc = s.encode("utf-16le")
        n = len(s)
        assert n < 0x8000
        blob.extend(struct.pack("<H", n))
        blob.extend(enc + b"\x00\x00")
    while len(blob) % 4:
        blob.append(0)
    header_size = 28
    strings_start = header_size + len(strings) * 4
    chunk_size = strings_start + len(blob)
    hdr = struct.pack("<HHIIIIII", 0x0001, header_size, chunk_size, len(strings), 0, 0, strings_start, 0)
    return hdr + struct.pack(f"<{len(offsets)}I", *offsets) + bytes(blob)


def build_resources_arsc(pkg_name: str, app_name: str) -> bytes:
    """Minimal valid resources.arsc defining @drawable/ic_launcher (0x7F010000) & @string/app_name (0x7F020000)."""
    icon_path = "res/drawable-xxhdpi-v4/ic_launcher.png"
    global_pool = pack_string_pool_utf16([icon_path, app_name])
    type_pool = pack_string_pool_utf16(["drawable", "string"])
    key_pool = pack_string_pool_utf16(["ic_launcher", "app_name"])

    def make_type_pair(type_id: int, key_idx: int, global_str_idx: int) -> bytes:
        # RES_TABLE_TYPE_SPEC_TYPE (0x0202)
        spec = struct.pack("<HHIBBHII", 0x0202, 16, 20, type_id, 0, 0, 1, 0)
        # RES_TABLE_TYPE_TYPE (0x0201) with 64-byte ResTable_config (default config)
        cfg = struct.pack("<I", 64) + b"\x00" * 60
        type_hdr_size = 20 + len(cfg)  # 84
        entries_start = type_hdr_size + 4  # 88 (1 entry offset = 0)
        entry = struct.pack("<HHII", 8, 0, key_idx, 0)[:8] + struct.pack("<HBB I", 8, 0, 0x03, global_str_idx)
        # Wait: ResTable_entry is 8 bytes: uint16 size=8, uint16 flags=0, uint32 key_idx!
        entry = struct.pack("<HHI", 8, 0, key_idx) + struct.pack("<HBBI", 8, 0, 0x03, global_str_idx)
        t_size = entries_start + len(entry)
        thdr = struct.pack("<HHIBBHII", 0x0201, type_hdr_size, t_size, type_id, 0, 0, 1, entries_start)
        return spec + thdr + cfg + struct.pack("<I", 0) + entry

    t1 = make_type_pair(1, 0, 0)  # drawable/ic_launcher -> 0x7F010000
    t2 = make_type_pair(2, 1, 1)  # string/app_name      -> 0x7F020000

    # RES_TABLE_PACKAGE_TYPE (0x0200), header = 288 bytes
    pkg_hdr_size = 288
    pkg_name_u16 = pkg_name.encode("utf-16le").ljust(256, b"\x00")[:256]
    type_strings_off = pkg_hdr_size
    key_strings_off = type_strings_off + len(type_pool)
    pkg_body = type_pool + key_pool + t1 + t2
    pkg_size = pkg_hdr_size + len(pkg_body)
    pkg_hdr = struct.pack(
        "<HHII256sIIIII",
        0x0200, pkg_hdr_size, pkg_size, 0x7F, pkg_name_u16,
        type_strings_off, 2, key_strings_off, 2, 0
    )
    pkg_chunk = pkg_hdr + pkg_body

    table_size = 12 + len(global_pool) + len(pkg_chunk)
    return struct.pack("<HHII", 0x0002, 12, table_size, 1) + global_pool + pkg_chunk


def build_binary_manifest(pkg_name: str, version_code: int, version_name: str) -> bytes:
    """Compile AndroidManifest.xml into canonical Android Binary XML (AXML)."""
    ANDROID_NS = "http://schemas.android.com/apk/res/android"
    ATTR_RES = [
        ("theme", 0x01010000),
        ("label", 0x01010001),
        ("icon", 0x01010002),
        ("name", 0x01010003),
        ("exported", 0x01010010),
        ("launchMode", 0x0101001D),
        ("screenOrientation", 0x0101001E),
        ("configChanges", 0x0101001F),
        ("minSdkVersion", 0x0101020C),
        ("versionCode", 0x0101021B),
        ("versionName", 0x0101021C),
        ("targetSdkVersion", 0x01010270),
        ("hardwareAccelerated", 0x010102D3),
    ]
    strings = [name for name, _ in ATTR_RES]
    res_ids = [rid for _, rid in ATTR_RES]
    str_map = {s: i for i, s in enumerate(strings)}

    def S(text: str) -> int:
        if text not in str_map:
            str_map[text] = len(strings)
            strings.append(text)
        return str_map[text]

    # Pre-register strings
    ns_prefix = S("android")
    ns_uri = S(ANDROID_NS)
    S("package")
    S(pkg_name)
    S(version_name)
    for t in (
        "manifest", "uses-sdk", "uses-permission", "application", "activity",
        "intent-filter", "action", "category",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.WAKE_LOCK",
        "com.antigravity.nitro.MainActivity",
        "android.intent.action.MAIN",
        "android.intent.category.LAUNCHER",
    ):
        S(t)

    # Value type constants (Res_value)
    T_REF = 0x01
    T_STR = 0x03
    T_INT_DEC = 0x10
    T_INT_HEX = 0x11
    T_BOOL = 0x12

    chunks = bytearray()
    line_no = [1]

    def start_ns():
        chunks.extend(struct.pack("<HHIIIII", 0x0100, 16, 24, line_no[0], 0xFFFFFFFF, ns_prefix, ns_uri))

    def end_ns():
        chunks.extend(struct.pack("<HHIIIII", 0x0101, 16, 24, line_no[0], 0xFFFFFFFF, ns_prefix, ns_uri))

    def start_tag(tag_name: str, attrs: list):
        """attrs: list of (use_android_ns, attr_name, val_type, val_data, raw_str_or_None)"""
        line_no[0] += 1
        # Sort attributes by Android resource ID ascending (canonical aapt2 order)
        res_lookup = dict(ATTR_RES)
        sorted_attrs = sorted(attrs, key=lambda a: (0 if a[0] else 1, res_lookup.get(a[1], 0xFFFFFFFF), a[1]))
        attr_bytes = bytearray()
        for use_ns, aname, vtype, vdata, raw_s in sorted_attrs:
            ns_i = ns_uri if use_ns else 0xFFFFFFFF
            raw_i = S(raw_s) if raw_s is not None else 0xFFFFFFFF
            attr_bytes.extend(struct.pack("<IIIHBBI", ns_i, S(aname), raw_i, 8, 0, vtype, vdata))
        csize = 36 + len(attr_bytes)
        chunks.extend(struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102, 16, csize, line_no[0], 0xFFFFFFFF,
            0xFFFFFFFF, S(tag_name),
            20, 20, len(sorted_attrs), 0, 0, 0
        ))
        chunks.extend(attr_bytes)

    def end_tag(tag_name: str):
        line_no[0] += 1
        chunks.extend(struct.pack("<HHIIIII", 0x0103, 16, 24, line_no[0], 0xFFFFFFFF, 0xFFFFFFFF, S(tag_name)))

    start_ns()
    start_tag("manifest", [
        (False, "package", T_STR, S(pkg_name), pkg_name),
        (True, "versionCode", T_INT_DEC, version_code, None),
        (True, "versionName", T_STR, S(version_name), version_name),
    ])
    start_tag("uses-sdk", [
        (True, "minSdkVersion", T_INT_DEC, 24, None),
        (True, "targetSdkVersion", T_INT_DEC, 30, None),
    ])
    end_tag("uses-sdk")

    for perm in (
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.WAKE_LOCK",
    ):
        start_tag("uses-permission", [(True, "name", T_STR, S(perm), perm)])
        end_tag("uses-permission")

    start_tag("application", [
        (True, "label", T_REF, 0x7F020000, None),
        (True, "icon", T_REF, 0x7F010000, None),
        (True, "hardwareAccelerated", T_BOOL, 0xFFFFFFFF, None),
        (True, "theme", T_REF, 0x01030007, None),  # @android:style/Theme.NoTitleBar.Fullscreen
    ])
    start_tag("activity", [
        (True, "name", T_STR, S("com.antigravity.nitro.MainActivity"), "com.antigravity.nitro.MainActivity"),
        (True, "exported", T_BOOL, 0xFFFFFFFF, None),
        (True, "launchMode", T_INT_DEC, 2, None),           # singleTask
        (True, "screenOrientation", T_INT_DEC, 6, None),    # sensorLandscape (locked landscape!)
        (True, "configChanges", T_INT_HEX, 0x0FB0, None),
    ])
    start_tag("intent-filter", [])
    start_tag("action", [(True, "name", T_STR, S("android.intent.action.MAIN"), "android.intent.action.MAIN")])
    end_tag("action")
    start_tag("category", [(True, "name", T_STR, S("android.intent.category.LAUNCHER"), "android.intent.category.LAUNCHER")])
    end_tag("category")
    end_tag("intent-filter")
    end_tag("activity")
    end_tag("application")
    end_tag("manifest")
    end_ns()

    spool = pack_string_pool_utf16(strings)
    rmap = struct.pack("<HHI", 0x0180, 8, 8 + len(res_ids) * 4) + struct.pack(f"<{len(res_ids)}I", *res_ids)
    body = spool + rmap + bytes(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


# ============================================================================
# 3. RSA-2048 Key/Cert + APK Signature Scheme v1 (JAR) & v2 (APK Sig Block 42)
# ============================================================================

def get_or_create_signing_key(key_dir: Path):
    key_path = key_dir / "nitro_android_release.key.pem"
    cert_path = key_dir / "nitro_android_release.cert.pem"
    if key_path.exists() and cert_path.exists():
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return priv, cert, key_path, cert_path

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Antigravity Nitro GS8 HUD"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Antigravity"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650 * 2))
        .sign(priv, hashes.SHA256())
    )
    key_path.write_bytes(priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return priv, cert, key_path, cert_path


def sign_v1_pkcs7(sf_bytes: bytes, key_path: Path, cert_path: Path) -> bytes:
    openssl = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    with tempfile.TemporaryDirectory() as td:
        sf_file = Path(td) / "CERT.SF"
        out_file = Path(td) / "CERT.RSA"
        sf_file.write_bytes(sf_bytes)
        subprocess.run(
            [
                str(openssl), "smime", "-sign", "-binary",
                "-in", str(sf_file),
                "-signer", str(cert_path),
                "-inkey", str(key_path),
                "-outform", "DER",
                "-noattr",
                "-md", "sha256",
                "-out", str(out_file),
            ],
            check=True,
            capture_output=True,
        )
        return out_file.read_bytes()


def write_aligned_zip(out_path: Path, entries: list):
    """
    entries: list of (arcname, data_bytes, compress_bool, align_bytes_or_0)
    Writes a standard ZIP where stored entries (e.g. resources.arsc) are 4-byte aligned.
    """
    with zipfile.ZipFile(out_path, "w") as zf:
        for arcname, data, compress, align in entries:
            zi = zipfile.ZipInfo(arcname, date_time=(2026, 12, 8, 11, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
            if align and not compress:
                # Local file header size = 30 + len(filename) + len(extra)
                cur_offset = zf.fp.tell()
                data_start = cur_offset + 30 + len(arcname.encode("utf-8"))
                pad = (align - (data_start % align)) % align
                if pad:
                    zi.extra = b"\x00" * pad
            zf.writestr(zi, data)


def _lp(data: bytes) -> bytes:
    """APK Sig Scheme v2 uint32-length-prefixed byte sequence."""
    return struct.pack("<I", len(data)) + data


def apply_apk_v2_signature(apk_path: Path, priv_key, cert):
    """
    Insert APK Signature Scheme v2 block (APK Sig Block 42, ID 0x7109871a, RSA-PKCS1-v1.5-SHA256 0x0103)
    directly before ZIP Central Directory and update EOCD cd_offset.
    """
    raw = apk_path.read_bytes()
    eocd_pos = raw.rfind(b"PK\x05\x06")
    assert eocd_pos != -1, "EOCD not found"
    cd_size, cd_offset = struct.unpack_from("<II", raw, eocd_pos + 12)
    assert cd_offset + cd_size == eocd_pos

    sec1 = raw[:cd_offset]
    sec3 = raw[cd_offset:eocd_pos]
    sec4 = bytearray(raw[eocd_pos:])

    # Compute APK v2 1MB-chunked SHA-256 content digest
    chunk_sz = 1024 * 1024
    chunk_digests = []
    # For digest computation, EOCD cd_offset must be set to cd_offset (already is!)
    for section in (sec1, sec3, bytes(sec4)):
        for off in range(0, len(section), chunk_sz):
            chunk = section[off:off + chunk_sz]
            h = hashlib.sha256()
            h.update(b"\xa5" + struct.pack("<I", len(chunk)))
            h.update(chunk)
            chunk_digests.append(h.digest())

    top_h = hashlib.sha256()
    top_h.update(b"\x5a" + struct.pack("<I", len(chunk_digests)))
    for d in chunk_digests:
        top_h.update(d)
    content_digest = top_h.digest()

    ALG_RSA_PKCS1_SHA256 = 0x0103
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    pub_der = priv_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    digests_seq = _lp(struct.pack("<I", ALG_RSA_PKCS1_SHA256) + _lp(content_digest))
    certs_seq = _lp(cert_der)
    signed_data = _lp(digests_seq) + _lp(certs_seq) + _lp(b"")

    sig_bytes = priv_key.sign(signed_data, padding.PKCS1v15(), hashes.SHA256())
    sigs_seq = _lp(struct.pack("<I", ALG_RSA_PKCS1_SHA256) + _lp(sig_bytes))

    signer = _lp(signed_data) + _lp(sigs_seq) + _lp(pub_der)
    v2_value = _lp(_lp(signer))

    pair = struct.pack("<Q", 4 + len(v2_value)) + struct.pack("<I", 0x7109871A) + v2_value
    # Pad signing block to 4096-byte alignment (optional best practice; keep clean multiple of 8)
    block_size_of_block = len(pair) + 8 + 16  # pairs + uint64 size + 16-byte magic
    signing_block = (
        struct.pack("<Q", block_size_of_block) +
        pair +
        struct.pack("<Q", block_size_of_block) +
        b"APK Sig Block 42"
    )

    new_cd_offset = cd_offset + len(signing_block)
    struct.pack_into("<I", sec4, 16, new_cd_offset)

    apk_path.write_bytes(sec1 + signing_block + sec3 + bytes(sec4))


def build_signed_apk(
    out_apk: Path,
    pkg_name: str,
    app_name: str,
    ver_code: int,
    ver_name: str,
    html_path: Path,
    icon_variant: str,
    dex_bytes: bytes,
    priv_key,
    cert,
    key_path: Path,
    cert_path: Path,
):
    manifest_xml = build_binary_manifest(pkg_name, ver_code, ver_name)
    arsc_bytes = build_resources_arsc(pkg_name, app_name)
    icon_png = B.render_app_icon(180, icon_variant)
    html_bytes = html_path.read_bytes()

    payload_files = [
        ("AndroidManifest.xml", manifest_xml, True, 0),
        ("classes.dex", dex_bytes, True, 0),
        ("resources.arsc", arsc_bytes, False, 4),  # Uncompressed + 4-byte aligned for Android 11+
        ("res/drawable-xxhdpi-v4/ic_launcher.png", icon_png, False, 4),
        ("assets/index.html", html_bytes, True, 0),
    ]

    # Build v1 JAR MANIFEST.MF & CERT.SF
    mf_header = b"Manifest-Version: 1.0\r\nCreated-By: Antigravity Android Builder\r\n\r\n"
    mf_sections = []
    sf_sections = []

    for name, data, _, _ in payload_files:
        d_b64 = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
        sec = f"Name: {name}\r\nSHA-256-Digest: {d_b64}\r\n\r\n".encode("utf-8")
        mf_sections.append(sec)
        sec_hash = base64.b64encode(hashlib.sha256(sec).digest()).decode("ascii")
        sf_sections.append(f"Name: {name}\r\nSHA-256-Digest: {sec_hash}\r\n\r\n".encode("utf-8"))

    manifest_mf = mf_header + b"".join(mf_sections)
    mf_digest = base64.b64encode(hashlib.sha256(manifest_mf).digest()).decode("ascii")
    sf_header = (
        f"Signature-Version: 1.0\r\n"
        f"Created-By: Antigravity Android Builder\r\n"
        f"SHA-256-Digest-Manifest: {mf_digest}\r\n"
        f"X-Android-APK-Signed: 2\r\n\r\n"
    ).encode("utf-8")
    cert_sf = sf_header + b"".join(sf_sections)
    cert_rsa = sign_v1_pkcs7(cert_sf, key_path, cert_path)

    all_entries = payload_files + [
        ("META-INF/MANIFEST.MF", manifest_mf, True, 0),
        ("META-INF/CERT.SF", cert_sf, True, 0),
        ("META-INF/CERT.RSA", cert_rsa, True, 0),
    ]
    write_aligned_zip(out_apk, all_entries)
    apply_apk_v2_signature(out_apk, priv_key, cert)


def main():
    root = Path(__file__).resolve().parent
    out = root / "dist" / "android"
    out.mkdir(parents=True, exist_ok=True)

    print("[1/3] Compiling Dalvik DEX v035 (MainActivity + GeoChromeClient)...")
    dex_bytes = build_classes_dex()
    print(f"      classes.dex size: {len(dex_bytes)} bytes")

    priv, cert, key_path, cert_path = get_or_create_signing_key(out)

    for old_apk in out.glob("*.apk"):
        old_apk.unlink()

    ver_v1, code_v1 = "1.4.7", 147
    ver_v2, code_v2 = "2.0.8", 208

    apk_v1 = out / f"NitroBoost-CTRL-v{ver_v1}-GS8.apk"
    print(f"[2/3] Building & v1+v2 signing -> {apk_v1.name}...")
    build_signed_apk(
        out_apk=apk_v1,
        pkg_name="com.antigravity.nitroboost.gs8",
        app_name="氮气控制台",
        ver_code=code_v1,
        ver_name=ver_v1,
        html_path=root / "index.html",
        icon_variant="v1",
        dex_bytes=dex_bytes,
        priv_key=priv, cert=cert, key_path=key_path, cert_path=cert_path,
    )

    apk_v2 = out / f"NitroApex-OS-v{ver_v2}-GS8.apk"
    print(f"[3/3] Building & v1+v2 signing -> {apk_v2.name}...")
    build_signed_apk(
        out_apk=apk_v2,
        pkg_name="com.antigravity.nitroapex.gs8",
        app_name="APEX氮气座舱",
        ver_code=code_v2,
        ver_name=ver_v2,
        html_path=root / "nitro-apex-cockpit.html",
        icon_variant="v2",
        dex_bytes=dex_bytes,
        priv_key=priv, cert=cert, key_path=key_path, cert_path=cert_path,
    )

    print("\nDONE! Signed Android APKs for GAC GS8 generated:")
    for p in (apk_v1, apk_v2):
        print(f"  - {p} ({p.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
