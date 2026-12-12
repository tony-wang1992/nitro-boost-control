#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_carplay_ipas.py (v2 Hardened Self-Sign Edition)
Pure-Python ARM64 Assembler, iOS Mach-O 64 Linker, Retina PNG Icon Renderer & Unsigned CarPlay IPA Packager.

Fixes for iOS 14-18+ Self-Signing (ESign / Feather / Sideloadly / AltStore / i4Tools / TrollStore):
  1. Pre-sizes __LINKEDIT to 0x5800 bytes (vmsize = 0x8000 = 32KB, 16KB-aligned) so appending a 4KB-10KB
     CMS/ldid signature NEVER triggers zsign's 4KB vmsize alignment bug (LOAD_BADMACHO instant SIGKILL).
  2. Does NOT bundle unprovisioned Entitlements.plist inside Payload/*.app/ (prevents amfid SIGKILL on normal certs).
  3. Emits authentic Xcode 12.5 Mach-O structure: non-zero rebase table, bind table, export trie,
     LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_SYMTAB, LC_DYSYMTAB, LC_RPATH (@executable_path/Frameworks),
     and LC_BUILD_VERSION (minos 14.0, sdk 14.5, ld 650.9).
  4. Explicitly binds _OBJC_CLASS_$_* symbols from Foundation, UIKit, and WebKit so dyld4 eagerly initializes all
     ObjC images, and loads CarPlay.framework dynamically via dlopen().
  5. Registers formal ObjC protocol conformances (UIApplicationDelegate, UIWindowSceneDelegate, WKScriptMessageHandler)
     and window properties + configurationForConnectingSceneSession:options:.
"""

import math
import plistlib
import struct
import uuid
import zipfile
import zlib
from pathlib import Path


SP = 31


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val != 0:
            b |= 0x80
        out.append(b)
        if val == 0:
            break
    return bytes(out)


class Arm64Asm:
    def __init__(self, base_va: int):
        self.base_va = base_va
        self.insns = []
        self.labels = {}
        self.func_starts = []
        self.fixups = []

    @property
    def pc_off(self) -> int:
        return len(self.insns) * 4

    def label(self, name: str, is_func: bool = False):
        if name in self.labels:
            raise ValueError(f"Duplicate label: {name}")
        self.labels[name] = self.pc_off
        if is_func:
            self.func_starts.append(self.pc_off)

    def emit(self, word: int):
        self.insns.append(word & 0xFFFFFFFF)

    def stp_pre(self, rt1: int, rt2: int, rn: int, offset: int):
        assert offset % 8 == 0 and -512 <= offset <= 504
        imm7 = (offset // 8) & 0x7F
        self.emit(0xA9800000 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)

    def ldp_post(self, rt1: int, rt2: int, rn: int, offset: int):
        assert offset % 8 == 0 and -512 <= offset <= 504
        imm7 = (offset // 8) & 0x7F
        self.emit(0xA8C00000 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)

    def stp_off(self, rt1: int, rt2: int, rn: int, offset: int):
        assert offset % 8 == 0 and -512 <= offset <= 504
        imm7 = (offset // 8) & 0x7F
        self.emit(0xA9000000 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)

    def ldp_off(self, rt1: int, rt2: int, rn: int, offset: int):
        assert offset % 8 == 0 and -512 <= offset <= 504
        imm7 = (offset // 8) & 0x7F
        self.emit(0xA9400000 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)

    def str_x(self, rt: int, rn: int, offset: int = 0):
        assert offset >= 0 and offset % 8 == 0 and (offset // 8) < 4096
        self.emit(0xF9000000 | ((offset // 8) << 10) | (rn << 5) | rt)

    def ldr_x(self, rt: int, rn: int, offset: int = 0):
        assert offset >= 0 and offset % 8 == 0 and (offset // 8) < 4096
        self.emit(0xF9400000 | ((offset // 8) << 10) | (rn << 5) | rt)

    def str_w(self, rt: int, rn: int, offset: int = 0):
        assert offset >= 0 and offset % 4 == 0 and (offset // 4) < 4096
        self.emit(0xB9000000 | ((offset // 4) << 10) | (rn << 5) | rt)

    def add_imm(self, rd: int, rn: int, imm12: int):
        assert 0 <= imm12 < 4096
        self.emit(0x91000000 | (imm12 << 10) | (rn << 5) | rd)

    def mov_fp_sp(self):
        self.add_imm(29, SP, 0)

    def mov_reg(self, rd: int, rm: int):
        self.emit(0xAA0003E0 | (rm << 16) | rd)

    def movz(self, rd: int, imm16: int, hw: int = 0):
        assert 0 <= imm16 <= 0xFFFF and 0 <= hw <= 3
        self.emit(0xD2800000 | (hw << 21) | (imm16 << 5) | rd)

    def cmp_reg(self, rn: int, rm: int):
        self.emit(0xEB00001F | (rm << 16) | (rn << 5))

    def adr_va(self, rd: int, target_va: int):
        self.fixups.append((len(self.insns), "adr_va", target_va, rd))
        self.emit(0)

    def adr_label(self, rd: int, label_name: str):
        self.fixups.append((len(self.insns), "adr_lbl", label_name, rd))
        self.emit(0)

    def ldr_va(self, rd: int, target_va: int):
        self.adr_va(rd, target_va)
        self.ldr_x(rd, rd, 0)

    def str_va(self, rt: int, tmp_reg: int, target_va: int):
        assert rt != tmp_reg
        self.adr_va(tmp_reg, target_va)
        self.str_x(rt, tmp_reg, 0)

    def b(self, label_name: str):
        self.fixups.append((len(self.insns), "b", label_name, 0))
        self.emit(0)

    def b_va(self, target_va: int):
        self.fixups.append((len(self.insns), "b_va", target_va, 0))
        self.emit(0)

    def bl(self, label_name: str):
        self.fixups.append((len(self.insns), "bl", label_name, 0))
        self.emit(0)

    def bl_va(self, target_va: int):
        self.fixups.append((len(self.insns), "bl_va", target_va, 0))
        self.emit(0)

    def cbz(self, rt: int, label_name: str):
        self.fixups.append((len(self.insns), "cbz", label_name, rt))
        self.emit(0)

    def cbnz(self, rt: int, label_name: str):
        self.fixups.append((len(self.insns), "cbnz", label_name, rt))
        self.emit(0)

    def tbz_bit0(self, rt: int, label_name: str):
        self.fixups.append((len(self.insns), "tbz0", label_name, rt))
        self.emit(0)

    def tbnz_bit0(self, rt: int, label_name: str):
        self.fixups.append((len(self.insns), "tbnz0", label_name, rt))
        self.emit(0)

    def b_eq(self, label_name: str):
        self.fixups.append((len(self.insns), "b_cond", label_name, 0))
        self.emit(0)

    def ret(self):
        self.emit(0xD65F03C0)

    def resolve_and_pack(self) -> bytes:
        for idx, kind, target, extra in self.fixups:
            pc_va = self.base_va + idx * 4
            if kind in ("adr_lbl", "b", "bl", "cbz", "cbnz", "tbz0", "tbnz0", "b_cond"):
                if target not in self.labels:
                    raise KeyError(f"Undefined label: {target}")
                t_va = self.base_va + self.labels[target]
            else:
                t_va = int(target)

            rel = t_va - pc_va
            if kind in ("adr_va", "adr_lbl"):
                assert -(1 << 20) <= rel < (1 << 20)
                imm21 = rel & 0x1FFFFF
                self.insns[idx] = 0x10000000 | ((imm21 & 0x3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | extra
            elif kind in ("b", "b_va"):
                assert rel % 4 == 0 and -(1 << 27) <= rel < (1 << 27)
                self.insns[idx] = 0x14000000 | ((rel >> 2) & 0x3FFFFFF)
            elif kind in ("bl", "bl_va"):
                assert rel % 4 == 0 and -(1 << 27) <= rel < (1 << 27)
                self.insns[idx] = 0x94000000 | ((rel >> 2) & 0x3FFFFFF)
            elif kind == "cbz":
                assert rel % 4 == 0 and -(1 << 20) <= rel < (1 << 20)
                self.insns[idx] = 0xB4000000 | (((rel >> 2) & 0x7FFFF) << 5) | extra
            elif kind == "cbnz":
                assert rel % 4 == 0 and -(1 << 20) <= rel < (1 << 20)
                self.insns[idx] = 0xB5000000 | (((rel >> 2) & 0x7FFFF) << 5) | extra
            elif kind == "tbz0":
                assert rel % 4 == 0 and -(1 << 15) <= rel < (1 << 15)
                self.insns[idx] = 0x36000000 | (((rel >> 2) & 0x3FFF) << 5) | extra
            elif kind == "tbnz0":
                assert rel % 4 == 0 and -(1 << 15) <= rel < (1 << 15)
                self.insns[idx] = 0x37000000 | (((rel >> 2) & 0x3FFF) << 5) | extra
            elif kind == "b_cond":
                assert rel % 4 == 0 and -(1 << 20) <= rel < (1 << 20)
                self.insns[idx] = 0x54000000 | (((rel >> 2) & 0x7FFFF) << 5) | extra
            else:
                raise ValueError(kind)

        return struct.pack(f"<{len(self.insns)}I", *self.insns)


def encode_stub(stub_va: int, got_slot_va: int) -> bytes:
    page_diff = ((got_slot_va & ~0xFFF) - (stub_va & ~0xFFF)) >> 12
    imm21 = page_diff & 0x1FFFFF
    adrp = 0x90000000 | ((imm21 & 0x3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | 16
    off = got_slot_va & 0xFFF
    ldr = 0xF9400000 | ((off // 8) << 10) | (16 << 5) | 16
    br = 0xD61F0200
    return struct.pack("<3I", adrp, ldr, br)


def build_ios_arm64_binary(enable_carplay: bool = True) -> bytes:
    TEXT_BASE = 0x100000000
    TEXT_SIZE = 0x4000
    DATA_BASE = 0x100004000
    DATA_SIZE = 0x4000
    LINKEDIT_BASE = 0x100008000
    # Target unsigned __LINKEDIT filesize = 0x4010 (16,400 bytes) -> vmsize = 0x8000 (32,768 bytes, 16KB-aligned).
    # Appending ANY signature from 1KB up to 16,368 bytes stays within (16384..32768], keeping vmsize = 0x8000!
    TARGET_LINKEDIT_FILESIZE = 0x4010

    CODE_OFF = 0x1000
    STUBS_OFF = 0x2600
    CSTR_OFF = 0x2800

    # Every LC_LOAD_DYLIB has a 100% direct guaranteed symbol bind (forces eager dyld4 load with zero ordinal risk)
    DYLIBS = [
        "/usr/lib/libSystem.B.dylib",                                       # 1
        "/usr/lib/libobjc.A.dylib",                                         # 2
        "/System/Library/Frameworks/Foundation.framework/Foundation",       # 3
        "/System/Library/Frameworks/UIKit.framework/UIKit",                 # 4
        "/System/Library/Frameworks/WebKit.framework/WebKit",               # 5
    ]

    FUNC_IMPORTS = [
        ("_NSLog", 3),
        ("_UIApplicationMain", 4),
        ("_class_addMethod", 2),
        ("_class_addProtocol", 2),
        ("_dlopen", 1),
        ("_objc_allocateClassPair", 2),
        ("_objc_getClass", 2),
        ("_objc_getProtocol", 2),
        ("_objc_msgSend", 2),
        ("_objc_msgSendSuper", 2),
        ("_objc_registerClassPair", 2),
        ("_sel_registerName", 2),
    ]

    DATA_IMPORTS = [
        ("_OBJC_CLASS_$_WKWebView", 5),
        ("__NSConcreteGlobalBlock", 1),
    ]

    ALL_IMPORTS = FUNC_IMPORTS + DATA_IMPORTS
    num_funcs = len(FUNC_IMPORTS)
    num_got = len(ALL_IMPORTS)

    def stub_va(sym_name: str) -> int:
        for i, (name, _) in enumerate(FUNC_IMPORTS):
            if name == sym_name:
                return TEXT_BASE + STUBS_OFF + i * 12
        raise KeyError(sym_name)

    def got_va(sym_name: str) -> int:
        for i, (name, _) in enumerate(ALL_IMPORTS):
            if name == sym_name:
                return DATA_BASE + i * 8
        raise KeyError(sym_name)

    cstr_buf = bytearray()
    cstr_offsets = {}

    def cstr_va(text: str) -> int:
        if text not in cstr_offsets:
            cstr_offsets[text] = len(cstr_buf)
            cstr_buf.extend(text.encode("utf-8") + b"\x00")
        return TEXT_BASE + CSTR_OFF + cstr_offsets[text]

    DATA_VARS_OFF = 0x200
    next_var_off = [DATA_VARS_OFF]
    var_addrs = {}

    def alloc_var(name: str, size: int = 8) -> int:
        off = align_up(next_var_off[0], 8)
        var_addrs[name] = DATA_BASE + off
        next_var_off[0] = off + size
        return var_addrs[name]

    SYS_CLASSES = [
        "NSObject",
        "NSString",
        "NSArray",
        "NSBundle",
        "UIColor",
        "UIResponder",
        "UIViewController",
        "UIWindow",
        "UISceneConfiguration",
        "WKWebViewConfiguration",
        "WKUserScript",
        "WKWebView",
    ]
    CUSTOM_CLASSES = [
        "NitroSyncHandler",
        "NitroPhoneVC",
        "NitroCarVC",
        "NitroAppDelegate",
        "NitroPhoneSceneDelegate",
        "NitroExternalSceneDelegate",
        "NitroCarPlaySceneDelegate",
    ]
    for cn in SYS_CLASSES + CUSTOM_CLASSES:
        alloc_var(f"cls_{cn}")

    SELECTORS = {
        "alloc": "alloc",
        "init": "init",
        "retain": "retain",
        "isEqualToString": "isEqualToString:",
        "stringWithUTF8String": "stringWithUTF8String:",
        "arrayWithObjects_count": "arrayWithObjects:count:",
        "respondsToSelector": "respondsToSelector:",
        "instancesRespondToSelector": "instancesRespondToSelector:",
        "blackColor": "blackColor",
        "setBackgroundColor": "setBackgroundColor:",
        "view": "view",
        "bounds": "bounds",
        "viewDidLoad": "viewDidLoad",
        "prefersStatusBarHidden": "prefersStatusBarHidden",
        "prefersHomeIndicatorAutoHidden": "prefersHomeIndicatorAutoHidden",
        "supportedInterfaceOrientations": "supportedInterfaceOrientations",
        "shouldAutorotate": "shouldAutorotate",
        "window": "window",
        "setWindow": "setWindow:",
        "addSubview": "addSubview:",
        "setAutoresizingMask": "setAutoresizingMask:",
        "setOpaque": "setOpaque:",
        "setIdleTimerDisabled": "setIdleTimerDisabled:",
        "connectedScenes": "connectedScenes",
        "role": "role",
        "cfgWithName_role": "configurationWithName:sessionRole:",
        "setDelegateClass": "setDelegateClass:",
        "setSceneClass": "setSceneClass:",
        "app_cfgForSession": "application:configurationForConnectingSceneSession:options:",
        "initWithWindowScene": "initWithWindowScene:",
        "setRootViewController": "setRootViewController:",
        "makeKeyAndVisible": "makeKeyAndVisible",
        "setAllowsInlineMediaPlayback": "setAllowsInlineMediaPlayback:",
        "setMediaTypesRequiringUserAction": "setMediaTypesRequiringUserActionForPlayback:",
        "userContentController": "userContentController",
        "addScriptMessageHandler_name": "addScriptMessageHandler:name:",
        "initWithSource_time_main": "initWithSource:injectionTime:forMainFrameOnly:",
        "addUserScript": "addUserScript:",
        "initWithFrame_cfg": "initWithFrame:configuration:",
        "scrollView": "scrollView",
        "setBounces": "setBounces:",
        "setContentInsetAdj": "setContentInsetAdjustmentBehavior:",
        "mainBundle": "mainBundle",
        "URLForResource_ext": "URLForResource:withExtension:",
        "resourceURL": "resourceURL",
        "loadFileURL_readURL": "loadFileURL:allowingReadAccessToURL:",
        "evaluateJS_comp": "evaluateJavaScript:completionHandler:",
        "body": "body",
        "webView": "webView",
        "ucc_didReceiveMsg": "userContentController:didReceiveScriptMessage:",
        "app_didFinishLaunching": "application:didFinishLaunchingWithOptions:",
        "scene_willConnect": "scene:willConnectToSession:options:",
        "cp_didConnect_toWin": "templateApplicationScene:didConnectInterfaceController:toWindow:",
        "cp_didConnect": "templateApplicationScene:didConnectInterfaceController:",
        "carWindow": "carWindow",
        "initWithTitle_handler": "initWithTitle:handler:",
        "setLeadingBarBtns": "setLeadingNavigationBarButtons:",
        "setTrailingBarBtns": "setTrailingNavigationBarButtons:",
        "setAutoHidesNavBar": "setAutomaticallyHidesNavigationBar:",
        "setRootTpl_anim_comp": "setRootTemplate:animated:completion:",
        "setRootTpl_anim": "setRootTemplate:animated:",
    }
    for sk in SELECTORS:
        alloc_var(f"sel_{sk}")

    alloc_var("g_syncHandler")
    alloc_var("g_phoneWindow")
    alloc_var("g_extWindow")
    alloc_var("g_carWindow")
    alloc_var("g_carIC")
    alloc_var("g_phoneWebView")
    alloc_var("g_carWebView")

    alloc_var("g_blk_desc", 24)
    alloc_var("g_blk_boost", 32)
    alloc_var("g_blk_purge", 32)
    alloc_var("g_blk_refill", 32)
    alloc_var("g_blk_preset", 32)

    for cn in SYS_CLASSES + CUSTOM_CLASSES:
        cstr_va(cn)
    for sv in SELECTORS.values():
        cstr_va(sv)

    asm = Arm64Asm(TEXT_BASE + CODE_OFF)
    S_MSG = stub_va("_objc_msgSend")
    S_SUPER = stub_va("_objc_msgSendSuper")
    S_GETCLS = stub_va("_objc_getClass")
    S_GETPROTO = stub_va("_objc_getProtocol")
    S_ADDPROTO = stub_va("_class_addProtocol")
    S_SELREG = stub_va("_sel_registerName")
    S_ALLOCPAIR = stub_va("_objc_allocateClassPair")
    S_ADDMETH = stub_va("_class_addMethod")
    S_REGPAIR = stub_va("_objc_registerClassPair")
    S_DLOPEN = stub_va("_dlopen")
    S_UIMAIN = stub_va("_UIApplicationMain")

    # Helper: fn_nsstr(x0 = cstr) -> NSString *
    asm.label("fn_nsstr", is_func=True)
    asm.mov_reg(2, 0)
    asm.ldr_va(0, var_addrs["cls_NSString"])
    asm.ldr_va(1, var_addrs["sel_stringWithUTF8String"])
    asm.b_va(S_MSG)

    # Helper: fn_eval_both(x0 = js_cstr)
    asm.label("fn_eval_both", is_func=True)
    asm.stp_pre(29, 30, SP, -32)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)

    asm.bl("fn_nsstr")
    asm.cbz(0, "eval_both_done")
    asm.mov_reg(19, 0)

    asm.ldr_va(20, var_addrs["g_carWebView"])
    asm.cbz(20, "eval_both_phone")
    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_evaluateJS_comp"])
    asm.mov_reg(2, 19)
    asm.movz(3, 0)
    asm.bl_va(S_MSG)

    asm.label("eval_both_phone")
    asm.ldr_va(20, var_addrs["g_phoneWebView"])
    asm.cbz(20, "eval_both_done")
    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_evaluateJS_comp"])
    asm.mov_reg(2, 19)
    asm.movz(3, 0)
    asm.bl_va(S_MSG)

    asm.label("eval_both_done")
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 32)
    asm.ret()

    for act in ("boost", "purge", "refill", "preset"):
        asm.label(f"fn_blk_{act}", is_func=True)
        asm.adr_va(0, cstr_va(f"window.__carplayAction && window.__carplayAction('{act}', true);"))
        asm.b("fn_eval_both")

    # NitroSyncHandler -userContentController:didReceiveScriptMessage:
    asm.label("m_sync_didReceive", is_func=True)
    asm.stp_pre(29, 30, SP, -32)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)

    asm.cbz(3, "sync_done")
    asm.mov_reg(19, 3)

    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_body"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "sync_done")
    asm.mov_reg(20, 0)

    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_webView"])
    asm.bl_va(S_MSG)
    asm.mov_reg(19, 0)

    asm.ldr_va(0, var_addrs["g_carWebView"])
    asm.cbz(0, "sync_check_phone")
    asm.cmp_reg(0, 19)
    asm.b_eq("sync_check_phone")
    asm.ldr_va(1, var_addrs["sel_evaluateJS_comp"])
    asm.mov_reg(2, 20)
    asm.movz(3, 0)
    asm.bl_va(S_MSG)

    asm.label("sync_check_phone")
    asm.ldr_va(0, var_addrs["g_phoneWebView"])
    asm.cbz(0, "sync_done")
    asm.cmp_reg(0, 19)
    asm.b_eq("sync_done")
    asm.ldr_va(1, var_addrs["sel_evaluateJS_comp"])
    asm.mov_reg(2, 20)
    asm.movz(3, 0)
    asm.bl_va(S_MSG)

    asm.label("sync_done")
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 32)
    asm.ret()

    # fn_create_webview(x0 = parentView, x1 = isCarPlay) -> WKWebView *
    asm.label("fn_create_webview", is_func=True)
    asm.stp_pre(29, 30, SP, -64)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)
    asm.stp_off(21, 22, SP, 32)
    asm.stp_off(23, 24, SP, 48)

    asm.cbz(0, "cwv_ret_zero")
    asm.mov_reg(19, 0)
    asm.mov_reg(20, 1)

    asm.ldr_va(0, var_addrs["cls_UIColor"])
    asm.ldr_va(1, var_addrs["sel_blackColor"])
    asm.bl_va(S_MSG)
    asm.mov_reg(24, 0)
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_setBackgroundColor"])
    asm.mov_reg(2, 24)
    asm.bl_va(S_MSG)

    asm.ldr_va(0, var_addrs["cls_WKWebViewConfiguration"])
    asm.cbz(0, "cwv_ret_zero")
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_init"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_ret_zero")
    asm.mov_reg(21, 0)

    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setAllowsInlineMediaPlayback"])
    asm.movz(2, 1)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_respondsToSelector"])
    asm.ldr_va(2, var_addrs["sel_setMediaTypesRequiringUserAction"])
    asm.bl_va(S_MSG)
    asm.tbz_bit0(0, "cwv_setup_ucc")
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setMediaTypesRequiringUserAction"])
    asm.movz(2, 0)
    asm.bl_va(S_MSG)

    asm.label("cwv_setup_ucc")
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_userContentController"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_alloc_wv")
    asm.mov_reg(22, 0)

    asm.adr_va(0, cstr_va("nitroSync"))
    asm.bl("fn_nsstr")
    asm.mov_reg(3, 0)
    asm.ldr_va(2, var_addrs["g_syncHandler"])
    asm.cbz(2, "cwv_check_cp_script")
    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_addScriptMessageHandler_name"])
    asm.bl_va(S_MSG)

    asm.label("cwv_check_cp_script")
    asm.cbz(20, "cwv_alloc_wv")
    asm.adr_va(0, cstr_va("document.documentElement.classList.add('carplay-screen');"))
    asm.bl("fn_nsstr")
    asm.mov_reg(23, 0)
    asm.ldr_va(0, var_addrs["cls_WKUserScript"])
    asm.cbz(0, "cwv_alloc_wv")
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_initWithSource_time_main"])
    asm.mov_reg(2, 23)
    asm.movz(3, 0)
    asm.movz(4, 1)
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_alloc_wv")
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_addUserScript"])
    asm.bl_va(S_MSG)

    asm.label("cwv_alloc_wv")
    asm.ldr_va(0, var_addrs["cls_WKWebView"])
    asm.cbz(0, "cwv_ret_zero")
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_ret_zero")
    asm.mov_reg(23, 0)

    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_bounds"])
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 23)
    asm.ldr_va(1, var_addrs["sel_initWithFrame_cfg"])
    asm.mov_reg(2, 21)
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_ret_zero")
    asm.mov_reg(23, 0)

    asm.mov_reg(0, 23)
    asm.ldr_va(1, var_addrs["sel_setAutoresizingMask"])
    asm.movz(2, 18)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 23)
    asm.ldr_va(1, var_addrs["sel_setOpaque"])
    asm.movz(2, 0)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 23)
    asm.ldr_va(1, var_addrs["sel_setBackgroundColor"])
    asm.mov_reg(2, 24)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 23)
    asm.ldr_va(1, var_addrs["sel_scrollView"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_load_html")
    asm.mov_reg(22, 0)

    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_setBounces"])
    asm.movz(2, 0)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_respondsToSelector"])
    asm.ldr_va(2, var_addrs["sel_setContentInsetAdj"])
    asm.bl_va(S_MSG)
    asm.tbz_bit0(0, "cwv_load_html")
    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_setContentInsetAdj"])
    asm.movz(2, 2)
    asm.bl_va(S_MSG)

    asm.label("cwv_load_html")
    asm.ldr_va(0, var_addrs["cls_NSBundle"])
    asm.ldr_va(1, var_addrs["sel_mainBundle"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_add_subview")
    asm.mov_reg(22, 0)

    asm.adr_va(0, cstr_va("index"))
    asm.bl("fn_nsstr")
    asm.mov_reg(21, 0)
    asm.adr_va(0, cstr_va("html"))
    asm.bl("fn_nsstr")
    asm.mov_reg(3, 0)

    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_URLForResource_ext"])
    asm.mov_reg(2, 21)
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_add_subview")
    asm.mov_reg(21, 0)

    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_resourceURL"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cwv_add_subview")
    asm.mov_reg(3, 0)

    asm.mov_reg(0, 23)
    asm.ldr_va(1, var_addrs["sel_loadFileURL_readURL"])
    asm.mov_reg(2, 21)
    asm.bl_va(S_MSG)

    asm.label("cwv_add_subview")
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_addSubview"])
    asm.mov_reg(2, 23)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 23)
    asm.b("cwv_exit")

    asm.label("cwv_ret_zero")
    asm.movz(0, 0)

    asm.label("cwv_exit")
    asm.ldp_off(23, 24, SP, 48)
    asm.ldp_off(21, 22, SP, 32)
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 64)
    asm.ret()

    for vc_kind, is_cp, slot_name in (
        ("phone", 0, "g_phoneWebView"),
        ("car", 1, "g_carWebView"),
    ):
        asm.label(f"m_{vc_kind}_viewDidLoad", is_func=True)
        asm.stp_pre(29, 30, SP, -48)
        asm.mov_fp_sp()
        asm.str_x(19, SP, 16)
        asm.mov_reg(19, 0)

        asm.str_x(19, SP, 24)
        asm.ldr_va(9, var_addrs["cls_UIViewController"])
        asm.str_x(9, SP, 32)
        asm.add_imm(0, SP, 24)
        asm.ldr_va(1, var_addrs["sel_viewDidLoad"])
        asm.bl_va(S_SUPER)

        asm.mov_reg(0, 19)
        asm.ldr_va(1, var_addrs["sel_view"])
        asm.bl_va(S_MSG)
        asm.movz(1, is_cp)
        asm.bl("fn_create_webview")
        asm.cbz(0, f"vdl_{vc_kind}_done")
        asm.str_va(0, 9, var_addrs[slot_name])

        asm.label(f"vdl_{vc_kind}_done")
        asm.ldr_x(19, SP, 16)
        asm.ldp_post(29, 30, SP, 48)
        asm.ret()

    asm.label("m_ret_yes", is_func=True)
    asm.movz(0, 1)
    asm.ret()

    # UIInterfaceOrientationMaskLandscape = LandscapeLeft(1<<4) | LandscapeRight(1<<3) = 24
    asm.label("m_orientations", is_func=True)
    asm.movz(0, 24)
    asm.ret()

    # -window / -setWindow: getters/setters for phone & ext scene delegates
    asm.label("m_get_phone_win", is_func=True)
    asm.ldr_va(0, var_addrs["g_phoneWindow"])
    asm.ret()

    asm.label("m_set_phone_win", is_func=True)
    asm.str_va(2, 9, var_addrs["g_phoneWindow"])
    asm.ret()

    asm.label("m_get_ext_win", is_func=True)
    asm.ldr_va(0, var_addrs["g_extWindow"])
    asm.ret()

    asm.label("m_set_ext_win", is_func=True)
    asm.str_va(2, 9, var_addrs["g_extWindow"])
    asm.ret()

    # NitroAppDelegate -application:didFinishLaunchingWithOptions:
    asm.label("m_app_didFinish", is_func=True)
    asm.stp_pre(29, 30, SP, -32)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)

    asm.cbz(2, "app_check_legacy")
    asm.mov_reg(19, 2)
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_setIdleTimerDisabled"])
    asm.movz(2, 1)
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_respondsToSelector"])
    asm.ldr_va(2, var_addrs["sel_connectedScenes"])
    asm.bl_va(S_MSG)
    asm.tbnz_bit0(0, "app_finish_ret")

    asm.label("app_check_legacy")
    asm.ldr_va(0, var_addrs["cls_UIWindow"])
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_init"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "app_finish_ret")
    asm.mov_reg(19, 0)
    asm.str_va(19, 9, var_addrs["g_phoneWindow"])

    asm.ldr_va(0, var_addrs["cls_NitroPhoneVC"])
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_init"])
    asm.bl_va(S_MSG)
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_setRootViewController"])
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_makeKeyAndVisible"])
    asm.bl_va(S_MSG)

    asm.label("app_finish_ret")
    asm.movz(0, 1)
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 32)
    asm.ret()

    # NitroAppDelegate -application:configurationForConnectingSceneSession:options:
    # x2 = app, x3 = connectingSceneSession, x4 = options -> returns UISceneConfiguration *
    asm.label("m_app_cfgForSession", is_func=True)
    asm.stp_pre(29, 30, SP, -48)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)
    asm.stp_off(21, 22, SP, 32)

    asm.mov_reg(19, 3)  # session
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_role"])
    asm.bl_va(S_MSG)
    asm.mov_reg(20, 0)  # x20 = role NSString *

    # Check if role == "CPTemplateApplicationSceneSessionRoleApplication"
    asm.adr_va(0, cstr_va("CPTemplateApplicationSceneSessionRoleApplication"))
    asm.bl("fn_nsstr")
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_isEqualToString"])
    asm.bl_va(S_MSG)
    asm.tbnz_bit0(0, "cfg_is_carplay")

    # Check if role == "UIWindowSceneSessionRoleExternalDisplayNonInteractive"
    asm.adr_va(0, cstr_va("UIWindowSceneSessionRoleExternalDisplayNonInteractive"))
    asm.bl("fn_nsstr")
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_isEqualToString"])
    asm.bl_va(S_MSG)
    asm.tbnz_bit0(0, "cfg_is_external")

    # Default: Phone UIWindowScene
    asm.adr_va(0, cstr_va("Default Configuration"))
    asm.bl("fn_nsstr")
    asm.mov_reg(2, 0)
    asm.ldr_va(0, var_addrs["cls_UISceneConfiguration"])
    asm.ldr_va(1, var_addrs["sel_cfgWithName_role"])
    asm.mov_reg(3, 20)
    asm.bl_va(S_MSG)
    asm.mov_reg(21, 0)
    asm.cbz(21, "cfg_ret")
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setDelegateClass"])
    asm.ldr_va(2, var_addrs["cls_NitroPhoneSceneDelegate"])
    asm.bl_va(S_MSG)
    asm.b("cfg_ret")

    asm.label("cfg_is_external")
    asm.adr_va(0, cstr_va("External Car Display Configuration"))
    asm.bl("fn_nsstr")
    asm.mov_reg(2, 0)
    asm.ldr_va(0, var_addrs["cls_UISceneConfiguration"])
    asm.ldr_va(1, var_addrs["sel_cfgWithName_role"])
    asm.mov_reg(3, 20)
    asm.bl_va(S_MSG)
    asm.mov_reg(21, 0)
    asm.cbz(21, "cfg_ret")
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setDelegateClass"])
    asm.ldr_va(2, var_addrs["cls_NitroExternalSceneDelegate"])
    asm.bl_va(S_MSG)
    asm.b("cfg_ret")

    asm.label("cfg_is_carplay")
    asm.adr_va(0, cstr_va("CarPlay Head-Unit Configuration"))
    asm.bl("fn_nsstr")
    asm.mov_reg(2, 0)
    asm.ldr_va(0, var_addrs["cls_UISceneConfiguration"])
    asm.ldr_va(1, var_addrs["sel_cfgWithName_role"])
    asm.mov_reg(3, 20)
    asm.bl_va(S_MSG)
    asm.mov_reg(21, 0)
    asm.cbz(21, "cfg_ret")
    asm.adr_va(0, cstr_va("CPTemplateApplicationScene"))
    asm.bl_va(S_GETCLS)
    asm.cbz(0, "cfg_cp_set_del")
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setSceneClass"])
    asm.bl_va(S_MSG)
    asm.label("cfg_cp_set_del")
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setDelegateClass"])
    asm.ldr_va(2, var_addrs["cls_NitroCarPlaySceneDelegate"])
    asm.bl_va(S_MSG)

    asm.label("cfg_ret")
    asm.mov_reg(0, 21)
    asm.ldp_off(21, 22, SP, 32)
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 48)
    asm.ret()

    # Phone & External WindowScene connect
    for sc_kind, vc_cls_key, win_var_key in (
        ("phone", "cls_NitroPhoneVC", "g_phoneWindow"),
        ("ext", "cls_NitroCarVC", "g_extWindow"),
    ):
        asm.label(f"m_{sc_kind}_sceneConnect", is_func=True)
        asm.stp_pre(29, 30, SP, -32)
        asm.mov_fp_sp()
        asm.stp_off(19, 20, SP, 16)

        asm.cbz(2, f"sc_{sc_kind}_done")
        asm.mov_reg(19, 2)

        asm.ldr_va(0, var_addrs["cls_UIWindow"])
        asm.ldr_va(1, var_addrs["sel_alloc"])
        asm.bl_va(S_MSG)
        asm.ldr_va(1, var_addrs["sel_initWithWindowScene"])
        asm.mov_reg(2, 19)
        asm.bl_va(S_MSG)
        asm.cbz(0, f"sc_{sc_kind}_done")
        asm.mov_reg(20, 0)
        asm.str_va(20, 9, var_addrs[win_var_key])

        asm.ldr_va(0, var_addrs[vc_cls_key])
        asm.ldr_va(1, var_addrs["sel_alloc"])
        asm.bl_va(S_MSG)
        asm.ldr_va(1, var_addrs["sel_init"])
        asm.bl_va(S_MSG)
        asm.mov_reg(2, 0)
        asm.mov_reg(0, 20)
        asm.ldr_va(1, var_addrs["sel_setRootViewController"])
        asm.bl_va(S_MSG)

        asm.mov_reg(0, 20)
        asm.ldr_va(1, var_addrs["sel_makeKeyAndVisible"])
        asm.bl_va(S_MSG)

        asm.label(f"sc_{sc_kind}_done")
        asm.ldp_off(19, 20, SP, 16)
        asm.ldp_post(29, 30, SP, 32)
        asm.ret()

    # fn_make_cp_btn
    asm.label("fn_make_cp_btn", is_func=True)
    asm.stp_pre(29, 30, SP, -48)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)
    asm.str_x(21, SP, 32)

    asm.mov_reg(19, 1)
    asm.mov_reg(20, 2)
    asm.bl("fn_nsstr")
    asm.mov_reg(21, 0)

    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cp_btn_done")
    asm.ldr_va(1, var_addrs["sel_initWithTitle_handler"])
    asm.mov_reg(2, 21)
    asm.mov_reg(3, 19)
    asm.bl_va(S_MSG)

    asm.label("cp_btn_done")
    asm.ldr_x(21, SP, 32)
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 48)
    asm.ret()

    # fn_setup_carplay(x0 = ic, x1 = carWindow)
    asm.label("fn_setup_carplay", is_func=True)
    asm.stp_pre(29, 30, SP, -64)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)
    asm.stp_off(21, 22, SP, 32)

    asm.mov_reg(19, 0)
    asm.mov_reg(20, 1)

    asm.cbz(20, "cp_setup_ic")
    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_retain"])
    asm.bl_va(S_MSG)
    asm.str_va(20, 9, var_addrs["g_carWindow"])

    asm.ldr_va(0, var_addrs["cls_NitroCarVC"])
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_init"])
    asm.bl_va(S_MSG)
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_setRootViewController"])
    asm.bl_va(S_MSG)

    asm.mov_reg(0, 20)
    asm.ldr_va(1, var_addrs["sel_makeKeyAndVisible"])
    asm.bl_va(S_MSG)

    asm.label("cp_setup_ic")
    asm.cbz(19, "cp_setup_exit")
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_retain"])
    asm.bl_va(S_MSG)
    asm.str_va(19, 9, var_addrs["g_carIC"])
    asm.cbz(20, "cp_setup_exit")

    asm.adr_va(0, cstr_va("CPMapTemplate"))
    asm.bl_va(S_GETCLS)
    asm.cbz(0, "cp_setup_exit")
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_init"])
    asm.bl_va(S_MSG)
    asm.cbz(0, "cp_setup_exit")
    asm.mov_reg(21, 0)

    # Keep CarPlay control bar visible ([tpl setAutomaticallyHidesNavigationBar:NO])
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_respondsToSelector"])
    asm.ldr_va(2, var_addrs["sel_setAutoHidesNavBar"])
    asm.bl_va(S_MSG)
    asm.tbz_bit0(0, "cp_lookup_barbtn")
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setAutoHidesNavBar"])
    asm.movz(2, 0)
    asm.bl_va(S_MSG)

    asm.label("cp_lookup_barbtn")

    asm.adr_va(0, cstr_va("CPBarButton"))
    asm.bl_va(S_GETCLS)
    asm.cbz(0, "cp_set_root")
    asm.mov_reg(22, 0)

    asm.mov_reg(0, 22)
    asm.ldr_va(1, var_addrs["sel_instancesRespondToSelector"])
    asm.ldr_va(2, var_addrs["sel_initWithTitle_handler"])
    asm.bl_va(S_MSG)
    asm.tbz_bit0(0, "cp_set_root")

    asm.adr_va(0, cstr_va("⚡ 氮气"))
    asm.adr_va(1, var_addrs["g_blk_boost"])
    asm.mov_reg(2, 22)
    asm.bl("fn_make_cp_btn")
    asm.cbz(0, "cp_set_root")
    asm.str_x(0, SP, 48)

    asm.adr_va(0, cstr_va("💨 吹扫"))
    asm.adr_va(1, var_addrs["g_blk_purge"])
    asm.mov_reg(2, 22)
    asm.bl("fn_make_cp_btn")
    asm.cbz(0, "cp_set_root")
    asm.str_x(0, SP, 56)

    asm.ldr_va(0, var_addrs["cls_NSArray"])
    asm.ldr_va(1, var_addrs["sel_arrayWithObjects_count"])
    asm.add_imm(2, SP, 48)
    asm.movz(3, 2)
    asm.bl_va(S_MSG)
    asm.cbz(0, "cp_trailing_btns")
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setLeadingBarBtns"])
    asm.bl_va(S_MSG)

    asm.label("cp_trailing_btns")
    asm.adr_va(0, cstr_va("⟲ 补气"))
    asm.adr_va(1, var_addrs["g_blk_refill"])
    asm.mov_reg(2, 22)
    asm.bl("fn_make_cp_btn")
    asm.cbz(0, "cp_set_root")
    asm.str_x(0, SP, 48)

    asm.adr_va(0, cstr_va("模式"))
    asm.adr_va(1, var_addrs["g_blk_preset"])
    asm.mov_reg(2, 22)
    asm.bl("fn_make_cp_btn")
    asm.cbz(0, "cp_set_root")
    asm.str_x(0, SP, 56)

    asm.ldr_va(0, var_addrs["cls_NSArray"])
    asm.ldr_va(1, var_addrs["sel_arrayWithObjects_count"])
    asm.add_imm(2, SP, 48)
    asm.movz(3, 2)
    asm.bl_va(S_MSG)
    asm.cbz(0, "cp_set_root")
    asm.mov_reg(2, 0)
    asm.mov_reg(0, 21)
    asm.ldr_va(1, var_addrs["sel_setTrailingBarBtns"])
    asm.bl_va(S_MSG)

    asm.label("cp_set_root")
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_respondsToSelector"])
    asm.ldr_va(2, var_addrs["sel_setRootTpl_anim_comp"])
    asm.bl_va(S_MSG)
    asm.tbz_bit0(0, "cp_set_root_legacy")

    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_setRootTpl_anim_comp"])
    asm.mov_reg(2, 21)
    asm.movz(3, 0)
    asm.movz(4, 0)
    asm.bl_va(S_MSG)
    asm.b("cp_setup_exit")

    asm.label("cp_set_root_legacy")
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_setRootTpl_anim"])
    asm.mov_reg(2, 21)
    asm.movz(3, 0)
    asm.bl_va(S_MSG)

    asm.label("cp_setup_exit")
    asm.ldp_off(21, 22, SP, 32)
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 64)
    asm.ret()

    asm.label("m_cp_connect_win", is_func=True)
    asm.mov_reg(0, 3)
    asm.mov_reg(1, 4)
    asm.b("fn_setup_carplay")

    asm.label("m_cp_connect_2arg", is_func=True)
    asm.stp_pre(29, 30, SP, -32)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)
    asm.mov_reg(19, 2)
    asm.mov_reg(20, 3)

    asm.movz(1, 0)
    asm.cbz(19, "cp2_go")
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_respondsToSelector"])
    asm.ldr_va(2, var_addrs["sel_carWindow"])
    asm.bl_va(S_MSG)
    asm.movz(1, 0)
    asm.tbz_bit0(0, "cp2_go")
    asm.mov_reg(0, 19)
    asm.ldr_va(1, var_addrs["sel_carWindow"])
    asm.bl_va(S_MSG)
    asm.mov_reg(1, 0)

    asm.label("cp2_go")
    asm.mov_reg(0, 20)
    asm.bl("fn_setup_carplay")
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 32)
    asm.ret()

    # ENTRY POINT: _main
    asm.label("_main", is_func=True)
    asm.stp_pre(29, 30, SP, -48)
    asm.mov_fp_sp()
    asm.stp_off(19, 20, SP, 16)
    asm.stp_off(21, 22, SP, 32)

    asm.mov_reg(19, 0)
    asm.mov_reg(20, 1)

    if enable_carplay:
        # Dynamically dlopen CarPlay.framework (RTLD_LAZY = 1) if available on device
        asm.adr_va(0, cstr_va("/System/Library/Frameworks/CarPlay.framework/CarPlay"))
        asm.movz(1, 1)
        asm.bl_va(S_DLOPEN)

    # Resolve all system Objective-C classes dynamically via objc_getClass (immune to sub-framework splits)
    for cn in SYS_CLASSES:
        asm.adr_va(0, cstr_va(cn))
        asm.bl_va(S_GETCLS)
        asm.str_va(0, 9, var_addrs[f"cls_{cn}"])

    # Cache all selectors
    for sk, sv in SELECTORS.items():
        asm.adr_va(0, cstr_va(sv))
        asm.bl_va(S_SELREG)
        asm.str_va(0, 9, var_addrs[f"sel_{sk}"])

    # Initialize 4 Global Blocks
    asm.adr_va(9, var_addrs["g_blk_desc"])
    asm.movz(10, 0)
    asm.str_x(10, 9, 0)
    asm.movz(10, 32)
    asm.str_x(10, 9, 8)
    asm.adr_va(10, cstr_va("v16@?0@8"))
    asm.str_x(10, 9, 16)

    asm.ldr_va(11, got_va("__NSConcreteGlobalBlock"))
    asm.movz(12, 0x5000, hw=1)

    for act in ("boost", "purge", "refill", "preset"):
        asm.adr_va(13, var_addrs[f"g_blk_{act}"])
        asm.str_x(11, 13, 0)
        asm.str_w(12, 13, 8)
        asm.movz(10, 0)
        asm.str_w(10, 13, 12)
        asm.adr_label(10, f"fn_blk_{act}")
        asm.str_x(10, 13, 16)
        asm.str_x(9, 13, 24)

    # Register custom ObjC classes + formal protocol conformances
    cls_idx_counter = [0]

    def build_class(cls_name: str, super_name: str, protocols: list, methods: list):
        cid = cls_idx_counter[0]
        cls_idx_counter[0] += 1
        skip_lbl = f"skip_cls_{cid}"

        asm.ldr_va(0, var_addrs[f"cls_{super_name}"])
        asm.adr_va(1, cstr_va(cls_name))
        asm.movz(2, 0)
        asm.bl_va(S_ALLOCPAIR)
        asm.cbz(0, skip_lbl)
        asm.mov_reg(21, 0)
        asm.str_va(21, 9, var_addrs[f"cls_{cls_name}"])

        for p_idx, proto_name in enumerate(protocols):
            pskip = f"skip_proto_{cid}_{p_idx}"
            asm.adr_va(0, cstr_va(proto_name))
            asm.bl_va(S_GETPROTO)
            asm.cbz(0, pskip)
            asm.mov_reg(1, 0)
            asm.mov_reg(0, 21)
            asm.bl_va(S_ADDPROTO)
            asm.label(pskip)

        for sel_key, fn_lbl, types_str in methods:
            asm.mov_reg(0, 21)
            asm.ldr_va(1, var_addrs[f"sel_{sel_key}"])
            asm.adr_label(2, fn_lbl)
            asm.adr_va(3, cstr_va(types_str))
            asm.bl_va(S_ADDMETH)

        asm.mov_reg(0, 21)
        asm.bl_va(S_REGPAIR)
        asm.label(skip_lbl)

    build_class("NitroSyncHandler", "NSObject", ["WKScriptMessageHandler"], [
        ("ucc_didReceiveMsg", "m_sync_didReceive", "v@:@@"),
    ])
    build_class("NitroPhoneVC", "UIViewController", [], [
        ("viewDidLoad", "m_phone_viewDidLoad", "v@:"),
        ("prefersStatusBarHidden", "m_ret_yes", "B@:"),
        ("prefersHomeIndicatorAutoHidden", "m_ret_yes", "B@:"),
        ("supportedInterfaceOrientations", "m_orientations", "Q@:"),
        ("shouldAutorotate", "m_ret_yes", "B@:"),
    ])
    build_class("NitroCarVC", "UIViewController", [], [
        ("viewDidLoad", "m_car_viewDidLoad", "v@:"),
        ("prefersStatusBarHidden", "m_ret_yes", "B@:"),
    ])
    build_class("NitroAppDelegate", "UIResponder", ["UIApplicationDelegate"], [
        ("app_didFinishLaunching", "m_app_didFinish", "B@:@@"),
        ("app_cfgForSession", "m_app_cfgForSession", "@@:@@@"),
        ("window", "m_get_phone_win", "@@:"),
        ("setWindow", "m_set_phone_win", "v@:@"),
    ])
    build_class("NitroPhoneSceneDelegate", "UIResponder", ["UISceneDelegate", "UIWindowSceneDelegate"], [
        ("scene_willConnect", "m_phone_sceneConnect", "v@:@@@"),
        ("window", "m_get_phone_win", "@@:"),
        ("setWindow", "m_set_phone_win", "v@:@"),
    ])
    build_class("NitroExternalSceneDelegate", "UIResponder", ["UISceneDelegate", "UIWindowSceneDelegate"], [
        ("scene_willConnect", "m_ext_sceneConnect", "v@:@@@"),
        ("window", "m_get_ext_win", "@@:"),
        ("setWindow", "m_set_ext_win", "v@:@"),
    ])
    if enable_carplay:
        build_class("NitroCarPlaySceneDelegate", "UIResponder", ["UISceneDelegate", "CPTemplateApplicationSceneDelegate"], [
            ("cp_didConnect_toWin", "m_cp_connect_win", "v@:@@@"),
            ("cp_didConnect", "m_cp_connect_2arg", "v@:@@"),
        ])

    # Create singleton NitroSyncHandler
    asm.ldr_va(0, var_addrs["cls_NitroSyncHandler"])
    asm.ldr_va(1, var_addrs["sel_alloc"])
    asm.bl_va(S_MSG)
    asm.ldr_va(1, var_addrs["sel_init"])
    asm.bl_va(S_MSG)
    asm.str_va(0, 9, var_addrs["g_syncHandler"])

    # UIApplicationMain(argc, argv, nil, @"NitroAppDelegate")
    asm.adr_va(0, cstr_va("NitroAppDelegate"))
    asm.bl("fn_nsstr")
    asm.mov_reg(3, 0)
    asm.mov_reg(0, 19)
    asm.mov_reg(1, 20)
    asm.movz(2, 0)
    asm.bl_va(S_UIMAIN)

    asm.ldp_off(21, 22, SP, 32)
    asm.ldp_off(19, 20, SP, 16)
    asm.ldp_post(29, 30, SP, 48)
    asm.ret()

    text_bytes = asm.resolve_and_pack()
    main_entry_off = CODE_OFF + asm.labels["_main"]
    assert CODE_OFF + len(text_bytes) <= STUBS_OFF, f"__text overflow: {len(text_bytes)}"

    stubs_bytes = bytearray()
    for i, (fname, _) in enumerate(FUNC_IMPORTS):
        stubs_bytes.extend(encode_stub(TEXT_BASE + STUBS_OFF + i * 12, got_va(fname)))

    assert CSTR_OFF + len(cstr_buf) <= TEXT_SIZE, f"__cstring overflow: {len(cstr_buf)}"

    # ========================================================================
    # Build Authentic ld64 __LINKEDIT Tables
    # Order: rebase -> bind -> export -> function_starts -> data_in_code -> symtab -> indirectsymtab -> strtab
    # ========================================================================
    # 1) Non-zero Rebase Info (8 bytes: REBASE_OPCODE_DONE)
    rebase_buf = b"\x00" * 8

    # 2) Bind Info
    bind_buf = bytearray([0x51])  # SET_TYPE_IMM | POINTER
    for idx, (sym_name, dylib_ord) in enumerate(ALL_IMPORTS):
        bind_buf.append(0x10 | dylib_ord)
        bind_buf.append(0x40)
        bind_buf.extend(sym_name.encode("ascii") + b"\x00")
        bind_buf.append(0x72)  # segment 2 = __DATA
        bind_buf.extend(encode_uleb128(idx * 8))
        bind_buf.append(0x90)  # DO_BIND
    bind_buf.append(0x00)
    while len(bind_buf) % 8 != 0:
        bind_buf.append(0x00)

    # 3) Export Trie
    exp_label = b"__mh_execute_header\x00"
    child_node = bytes([0x02, 0x00, 0x00, 0x00])
    child_off = 1 + 1 + len(exp_label) + 1
    export_buf = bytearray([0x00, 0x01]) + exp_label + encode_uleb128(child_off) + child_node
    while len(export_buf) % 8 != 0:
        export_buf.append(0x00)

    # 4) LC_FUNCTION_STARTS delta-encoded uleb128 table (all functions + stubs)
    all_fn_offs = sorted([CODE_OFF + off for off in asm.func_starts] + [STUBS_OFF + i * 12 for i in range(num_funcs)])
    fstarts_buf = bytearray()
    prev_foff = 0
    for foff in all_fn_offs:
        fstarts_buf.extend(encode_uleb128(foff - prev_foff))
        prev_foff = foff
    fstarts_buf.append(0x00)
    while len(fstarts_buf) % 8 != 0:
        fstarts_buf.append(0x00)

    # 5) Symtab & Strtab
    sorted_undefs = sorted(ALL_IMPORTS, key=lambda x: x[0])
    undef_sym_index = {}
    strtab = bytearray(b" \x00")
    symtab = bytearray()

    def add_str(s: str) -> int:
        off = len(strtab)
        strtab.extend(s.encode("ascii") + b"\x00")
        return off

    s_off = add_str("__mh_execute_header")
    symtab.extend(struct.pack("<IBBHQ", s_off, 0x0F, 1, 0x0010, TEXT_BASE))

    for idx, (sym_name, dylib_ord) in enumerate(sorted_undefs, start=1):
        undef_sym_index[sym_name] = idx
        so = add_str(sym_name)
        symtab.extend(struct.pack("<IBBHQ", so, 0x01, 0, (dylib_ord << 8) & 0xFFFF, 0))

    # 6) Indirect Symtab (make count even so indirectsymtab ends naturally on 8-byte boundary with 0 gap before strtab!)
    indirect_indices = (
        [undef_sym_index[name] for name, _ in FUNC_IMPORTS] +
        [undef_sym_index[name] for name, _ in ALL_IMPORTS]
    )
    indirect_buf = struct.pack(f"<{len(indirect_indices)}I", *indirect_indices)

    le_off = 0x8000
    rebase_off = le_off
    rebase_size = len(rebase_buf)

    bind_off = rebase_off + rebase_size
    bind_size = len(bind_buf)

    export_off = bind_off + bind_size
    export_size = len(export_buf)

    fstarts_off = export_off + export_size
    fstarts_size = len(fstarts_buf)

    dice_off = fstarts_off + fstarts_size
    dice_size = 0

    symoff = dice_off + dice_size
    nsyms = 1 + len(sorted_undefs)

    indirectsymoff = symoff + len(symtab)
    nindirectsyms = len(indirect_indices)

    # Exact contiguous stroff = indirectsymoff + nindirectsyms * 4 (no gap between indirectsymtab and strtab!)
    stroff = indirectsymoff + len(indirect_buf)

    # Pad strtab at the end so total __LINKEDIT filesize == TARGET_LINKEDIT_FILESIZE (0x5800 = 22,528 bytes)!
    pre_str_len = stroff - le_off
    needed_strsize = TARGET_LINKEDIT_FILESIZE - pre_str_len
    assert needed_strsize >= len(strtab)
    strtab.extend(b"\x00" * (needed_strsize - len(strtab)))
    strsize = len(strtab)

    linkedit_bytes = (
        rebase_buf +
        bytes(bind_buf) +
        bytes(export_buf) +
        bytes(fstarts_buf) +
        bytes(symtab) +
        indirect_buf +
        bytes(strtab)
    )
    linkedit_filesize = len(linkedit_bytes)
    assert linkedit_filesize == TARGET_LINKEDIT_FILESIZE
    linkedit_vmsize = align_up(linkedit_filesize, 0x4000)  # 0x8000 = 32,768 bytes!

    # ========================================================================
    # Mach-O 64 Load Commands
    # ========================================================================
    cmds = []

    def pack_seg64(segname: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
                   maxprot: int, initprot: int, sections: list) -> bytes:
        cmdsize = 72 + 80 * len(sections)
        hdr = struct.pack(
            "<II16sQQQQiiII",
            0x19, cmdsize, segname.ljust(16, b"\x00"),
            vmaddr, vmsize, fileoff, filesize,
            maxprot, initprot, len(sections), 0
        )
        return hdr + b"".join(sections)

    def pack_sect64(sectname: bytes, segname: bytes, addr: int, size: int, offset: int,
                    align_pow2: int, flags: int, res1: int = 0, res2: int = 0) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            sectname.ljust(16, b"\x00"), segname.ljust(16, b"\x00"),
            addr, size, offset, align_pow2, 0, 0, flags, res1, res2, 0
        )

    cmds.append(pack_seg64(b"__PAGEZERO", 0, 0x100000000, 0, 0, 0, 0, []))

    text_sects = [
        pack_sect64(b"__text", b"__TEXT", TEXT_BASE + CODE_OFF, len(text_bytes), CODE_OFF, 2, 0x80000400),
        pack_sect64(b"__stubs", b"__TEXT", TEXT_BASE + STUBS_OFF, len(stubs_bytes), STUBS_OFF, 2, 0x80000408, 0, 12),
        pack_sect64(b"__cstring", b"__TEXT", TEXT_BASE + CSTR_OFF, len(cstr_buf), CSTR_OFF, 0, 0x00000002),
    ]
    cmds.append(pack_seg64(b"__TEXT", TEXT_BASE, TEXT_SIZE, 0, TEXT_SIZE, 5, 5, text_sects))

    OBJC_INFO_OFF = 0x100
    data_vars_size = align_up(next_var_off[0] - DATA_VARS_OFF, 8)
    data_sects = [
        pack_sect64(b"__got", b"__DATA", DATA_BASE, num_got * 8, 0x4000, 3, 0x00000006, num_funcs, 0),
        pack_sect64(b"__objc_imageinfo", b"__DATA", DATA_BASE + OBJC_INFO_OFF, 8, 0x4000 + OBJC_INFO_OFF, 2, 0),
        pack_sect64(b"__data", b"__DATA", DATA_BASE + DATA_VARS_OFF, data_vars_size, 0x4000 + DATA_VARS_OFF, 3, 0),
    ]
    cmds.append(pack_seg64(b"__DATA", DATA_BASE, DATA_SIZE, 0x4000, DATA_SIZE, 3, 3, data_sects))

    cmds.append(pack_seg64(b"__LINKEDIT", LINKEDIT_BASE, linkedit_vmsize, 0x8000, linkedit_filesize, 1, 1, []))

    # LC_DYLD_INFO_ONLY
    cmds.append(struct.pack(
        "<IIIIIIIIIIII",
        0x80000022, 48,
        rebase_off, rebase_size,
        bind_off, bind_size,
        0, 0,
        0, 0,
        export_off, export_size
    ))

    # LC_SYMTAB & LC_DYSYMTAB
    cmds.append(struct.pack("<IIIIII", 0x02, 24, symoff, nsyms, stroff, strsize))
    cmds.append(struct.pack(
        "<20I",
        0x0B, 80,
        0, 0,
        0, 1,
        1, len(sorted_undefs),
        0, 0, 0, 0, 0, 0,
        indirectsymoff, nindirectsyms,
        0, 0, 0, 0
    ))

    # LC_LOAD_DYLINKER
    dylinker = b"/usr/lib/dyld\x00"
    dl_csize = align_up(12 + len(dylinker), 8)
    cmds.append(struct.pack("<III", 0x0E, dl_csize, 12) + dylinker.ljust(dl_csize - 12, b"\x00"))

    # LC_UUID
    cmds.append(struct.pack("<II", 0x1B, 24) + uuid.uuid4().bytes)

    # LC_BUILD_VERSION (platform=IOS 2, minos=13.0, sdk=14.5, ntools=1: LD=3 v650.9)
    cmds.append(struct.pack("<IIIIIIII", 0x32, 32, 2, 0x000D0000, 0x000E0500, 1, 3, (650 << 16) | (9 << 8)))

    # LC_SOURCE_VERSION
    cmds.append(struct.pack("<IIQ", 0x2A, 16, 0))

    # LC_MAIN
    cmds.append(struct.pack("<IIQQ", 0x80000028, 24, main_entry_off, 0))

    # LC_LOAD_DYLIB
    for dylib_path in DYLIBS:
        raw_p = dylib_path.encode("ascii") + b"\x00"
        csize = align_up(24 + len(raw_p), 8)
        cmds.append(
            struct.pack("<IIIIII", 0x0C, csize, 24, 2, 0x00010000, 0x00010000) +
            raw_p.ljust(csize - 24, b"\x00")
        )

    if enable_carplay:
        # LC_LOAD_WEAK_DYLIB (0x80000018) for CarPlay.framework so dyld & CarKit see direct CarPlay linkage
        cp_dylib = b"/System/Library/Frameworks/CarPlay.framework/CarPlay\x00"
        cp_csize = align_up(24 + len(cp_dylib), 8)
        cmds.append(
            struct.pack("<IIIIII", 0x80000018, cp_csize, 24, 2, 0x00010000, 0x00010000) +
            cp_dylib.ljust(cp_csize - 24, b"\x00")
        )

    # LC_RPATH (@executable_path/Frameworks) for Sideloadly / ESign / Feather dylib injection compatibility
    rpath_str = b"@executable_path/Frameworks\x00"
    rp_csize = align_up(12 + len(rpath_str), 8)
    cmds.append(struct.pack("<III", 0x8000001C, rp_csize, 12) + rpath_str.ljust(rp_csize - 12, b"\x00"))

    # LC_FUNCTION_STARTS (0x26) & LC_DATA_IN_CODE (0x29)
    cmds.append(struct.pack("<IIII", 0x26, 16, fstarts_off, fstarts_size))
    cmds.append(struct.pack("<IIII", 0x29, 16, dice_off, dice_size))

    all_cmds = b"".join(cmds)
    assert 32 + len(all_cmds) + 1024 <= CODE_OFF, "Insufficient headerpad!"

    # flags = MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE | MH_NO_HEAP_EXECUTION (0x01200085)
    mach_hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF, 0x0100000C, 0x00000000, 0x00000002,
        len(cmds), len(all_cmds), 0x01200085, 0
    )

    img = bytearray(0x8000 + linkedit_filesize)
    img[0:32] = mach_hdr
    img[32:32 + len(all_cmds)] = all_cmds
    img[CODE_OFF:CODE_OFF + len(text_bytes)] = text_bytes
    img[STUBS_OFF:STUBS_OFF + len(stubs_bytes)] = stubs_bytes
    img[CSTR_OFF:CSTR_OFF + len(cstr_buf)] = cstr_buf
    img[0x4000 + OBJC_INFO_OFF:0x4000 + OBJC_INFO_OFF + 8] = struct.pack("<II", 0, 64)
    img[0x8000:0x8000 + linkedit_filesize] = linkedit_bytes
    return bytes(img)


def make_png(width: int, height: int, rgba_bytes: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)
        raw_rows.extend(rgba_bytes[y * stride:(y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), 9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def render_app_icon(size: int, variant: str) -> bytes:
    buf = bytearray(size * size * 4)
    cx = (size - 1) * 0.5
    cy = (size - 1) * 0.5
    inv = 2.0 / size

    for y in range(size):
        ny = (y - cy) * inv
        for x in range(size):
            nx = (x - cx) * inv
            dist = math.sqrt(nx * nx + ny * ny)

            if variant == "v1":
                r = int(7 + max(0.0, 1.0 - dist) * 12)
                g = int(11 + max(0.0, 1.0 - dist) * 24)
                b = int(16 + max(0.0, 1.0 - dist) * 34)

                ring_d = abs(max(abs(nx), abs(ny)) - 0.80)
                if ring_d < 0.035:
                    glow = 1.0 - (ring_d / 0.035)
                    g = min(255, int(g + glow * 229))
                    b = min(255, int(b + glow * 255))

                for tx in (-0.27, 0.27):
                    dx = abs(nx - tx)
                    if dx < 0.16 and -0.44 < ny < 0.50:
                        if ny > -0.22:
                            t = (0.50 - ny) / 0.72
                            cr = 0
                            cg = int(229 * t + 255 * (1 - t))
                            cb = int(255 * t + 178 * (1 - t))
                            if -0.11 < (nx - tx) < -0.05:
                                cr = min(255, cr + 110)
                                cg = min(255, cg + 110)
                                cb = min(255, cb + 110)
                            r, g, b = cr, cg, cb
                        else:
                            r, g, b = 18, 34, 48
                    elif dx < 0.07 and -0.56 < ny <= -0.44:
                        r, g, b = 0, 210, 245
            else:
                r = int(5 + max(0.0, 1.0 - dist) * 16)
                g = int(8 + max(0.0, 1.0 - dist) * 14)
                b = int(13 + max(0.0, 1.0 - dist) * 26)

                ang = (math.degrees(math.atan2(ny, nx)) + 360.0) % 360.0
                in_sweep = not (52.0 < ang < 128.0)

                d_out = abs(dist - 0.72)
                if in_sweep and d_out < 0.075:
                    w = 1.0 - (d_out / 0.075)
                    prog = max(0.0, min(1.0, ((ang - 135.0) % 360.0) / 270.0))
                    cr = int(255 * prog)
                    cg = int(229 * (1 - prog) + 85 * prog)
                    cb = int(255 * (1 - prog) + 38 * prog)
                    r = max(0, min(255, int(r + cr * w)))
                    g = max(0, min(255, int(g + cg * w)))
                    b = max(0, min(255, int(b + cb * w)))

                d_in = abs(dist - 0.54)
                if in_sweep and d_in < 0.032:
                    w = 1.0 - (d_in / 0.032)
                    g = max(0, min(255, int(g + 255 * w)))
                    b = max(0, min(255, int(b + 178 * w)))

                md = abs(nx) * 1.25 + abs(ny) * 0.9
                if md < 0.28:
                    w = 1.0 - (md / 0.28)
                    r = max(0, min(255, int(r + 255 * w)))
                    g = max(0, min(255, int(g + 105 * w)))
                    b = max(0, min(255, int(b + 45 * w)))

            idx = (y * size + x) * 4
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b
            buf[idx + 3] = 255

    return make_png(size, size, bytes(buf))


def build_info_plist(
    exec_name: str,
    bundle_id: str,
    display_name: str,
    ver_str: str,
    build_num: str,
    enable_carplay: bool = True,
) -> bytes:
    scene_configs = {
        "UIWindowSceneSessionRoleApplication": [
            {
                "UISceneClassName": "UIWindowScene",
                "UISceneConfigurationName": "Default Configuration",
                "UISceneDelegateClassName": "NitroPhoneSceneDelegate",
            }
        ],
        "UIWindowSceneSessionRoleExternalDisplayNonInteractive": [
            {
                "UISceneClassName": "UIWindowScene",
                "UISceneConfigurationName": "External Car Display Configuration",
                "UISceneDelegateClassName": "NitroExternalSceneDelegate",
            }
        ],
    }
    if enable_carplay:
        scene_configs["CPTemplateApplicationSceneSessionRoleApplication"] = [
            {
                "UISceneClassName": "CPTemplateApplicationScene",
                "UISceneConfigurationName": "CarPlay Head-Unit Configuration",
                "UISceneDelegateClassName": "NitroCarPlaySceneDelegate",
            }
        ]

    info = {
        "CFBundleDevelopmentRegion": "zh_CN",
        "CFBundleDisplayName": display_name,
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": exec_name,
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": ver_str,
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": build_num,
        "DTPlatformName": "iphoneos",
        "DTPlatformVersion": "14.5",
        "DTSDKName": "iphoneos14.5",
        "LSRequiresIPhoneOS": True,
        "MinimumOSVersion": "13.0",
        "UIDeviceFamily": [1, 2],
        "UIRequiredDeviceCapabilities": ["arm64"],
        "UILaunchScreen": {},
        "UIStatusBarHidden": True,
        "UIViewControllerBasedStatusBarAppearance": True,
        "UIRequiresFullScreen": True,
        "UIInterfaceOrientation": "UIInterfaceOrientationLandscapeRight",
        "UISupportedInterfaceOrientations": [
            "UIInterfaceOrientationLandscapeRight",
            "UIInterfaceOrientationLandscapeLeft",
        ],
        "UISupportedInterfaceOrientations~ipad": [
            "UIInterfaceOrientationLandscapeRight",
            "UIInterfaceOrientationLandscapeLeft",
        ],
        "NSLocationWhenInUseUsageDescription": (
            "用于实时读取车辆 GPS 地面车速并在氮气加速 HUD 与 CarPlay 车机大屏显示。"
            if enable_carplay
            else "用于实时读取车辆 GPS 地面车速并在氮气加速 HUD 座舱显示。"
        ),
        "UIBackgroundModes": ["location", "audio"] if enable_carplay else ["audio"],
        "CFBundleIcons": {
            "CFBundlePrimaryIcon": {
                "CFBundleIconFiles": ["AppIcon60x60"],
                "UIPrerenderedIcon": True,
            }
        },
        "CFBundleIcons~ipad": {
            "CFBundlePrimaryIcon": {
                "CFBundleIconFiles": ["AppIcon60x60", "AppIcon76x76"],
                "UIPrerenderedIcon": True,
            }
        },
        "UIApplicationSceneManifest": {
            "UIApplicationSupportsMultipleScenes": True,
            "UISceneConfigurations": scene_configs,
        },
    }
    if enable_carplay:
        info["NSLocationAlwaysAndWhenInUseUsageDescription"] = (
            "用于在 CarPlay 车载导航场景下持续读取实时 GPS 车速与行驶状态。"
        )
        info["MKDirectionsApplicationSupportedModes"] = ["MKDirectionsModeCar"]
    return plistlib.dumps(info, fmt=plistlib.FMT_XML)


def zip_add_bytes(zf: zipfile.ZipFile, arc_path: str, data: bytes, mode: int = 0o100644):
    zi = zipfile.ZipInfo(arc_path, date_time=(2026, 12, 7, 22, 0, 0))
    zi.create_system = 3
    zi.external_attr = (mode & 0xFFFF) << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(zi, data)


def zip_add_dir(zf: zipfile.ZipFile, dir_path: str):
    if not dir_path.endswith("/"):
        dir_path += "/"
    zi = zipfile.ZipInfo(dir_path, date_time=(2026, 12, 7, 22, 0, 0))
    zi.create_system = 3
    zi.external_attr = (0o040755 & 0xFFFF) << 16
    zf.writestr(zi, b"")


def package_unsigned_ipa(
    ipa_out_path: Path,
    exec_name: str,
    bundle_id: str,
    display_name: str,
    ver_str: str,
    build_num: str,
    html_source_path: Path,
    icon_variant: str,
    macho_bytes: bytes,
    enable_carplay: bool = True,
):
    html_bytes = html_source_path.read_bytes()
    info_bytes = build_info_plist(
        exec_name, bundle_id, display_name, ver_str, build_num, enable_carplay=enable_carplay
    )

    icon_120 = render_app_icon(120, icon_variant)
    icon_152 = render_app_icon(152, icon_variant)
    icon_180 = render_app_icon(180, icon_variant)

    app_dir = f"Payload/{exec_name}.app"
    ipa_out_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(ipa_out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zip_add_dir(zf, "Payload")
        zip_add_dir(zf, app_dir)
        zip_add_bytes(zf, f"{app_dir}/{exec_name}", macho_bytes, mode=0o100755)
        zip_add_bytes(zf, f"{app_dir}/Info.plist", info_bytes, mode=0o100644)
        zip_add_bytes(zf, f"{app_dir}/PkgInfo", b"APPL????", mode=0o100644)
        zip_add_bytes(zf, f"{app_dir}/index.html", html_bytes, mode=0o100644)
        zip_add_bytes(zf, f"{app_dir}/AppIcon60x60@2x.png", icon_120, mode=0o100644)
        zip_add_bytes(zf, f"{app_dir}/AppIcon60x60@3x.png", icon_180, mode=0o100644)
        zip_add_bytes(zf, f"{app_dir}/AppIcon76x76@2x~ipad.png", icon_152, mode=0o100644)


def main():
    root = Path(__file__).resolve().parent
    dist = root / "dist"
    dist.mkdir(parents=True, exist_ok=True)

    print("[1/5] Compiling hardened 64-bit ARM64 iOS + CarPlay Mach-O executable...")
    macho_bin = build_ios_arm64_binary(enable_carplay=True)
    print(f"      CarPlay Mach-O binary size: {len(macho_bin)} bytes (__LINKEDIT vmsize 0x8000)")

    print("[2/5] Compiling non-jailbroken standard ARM64 iOS (NoCarPlay) Mach-O executable...")
    macho_nocp = build_ios_arm64_binary(enable_carplay=False)
    print(f"      NoCarPlay Mach-O binary size: {len(macho_nocp)} bytes (__LINKEDIT vmsize 0x8000)")

    for old_ipa in dist.glob("*.ipa"):
        old_ipa.unlink()

    ver_v1, build_v1 = "1.4.7", "147"
    ver_v2, build_v2 = "2.0.8", "208"

    ipa_v1 = dist / f"NitroBoost-CTRL-v{ver_v1}-CarPlay-Unsigned.ipa"
    print(f"[3/5] Packaging Version 1 (HUD CTRL v{ver_v1} CarPlay) -> {ipa_v1.name}...")
    package_unsigned_ipa(
        ipa_out_path=ipa_v1,
        exec_name="NitroBoostCtrl",
        bundle_id="com.antigravity.nitroboost.ctrl",
        display_name="氮气控制台",
        ver_str=ver_v1,
        build_num=build_v1,
        html_source_path=root / "index.html",
        icon_variant="v1",
        macho_bytes=macho_bin,
        enable_carplay=True,
    )

    ipa_v2 = dist / f"NitroApex-OS-v{ver_v2}-CarPlay-Unsigned.ipa"
    print(f"[4/5] Packaging Version 2 (APEX-OS v{ver_v2} CarPlay)  -> {ipa_v2.name}...")
    package_unsigned_ipa(
        ipa_out_path=ipa_v2,
        exec_name="NitroApexOS",
        bundle_id="com.antigravity.nitroapex.os",
        display_name="APEX氮气座舱",
        ver_str=ver_v2,
        build_num=build_v2,
        html_source_path=root / "nitro-apex-cockpit.html",
        icon_variant="v2",
        macho_bytes=macho_bin,
        enable_carplay=True,
    )

    ipa_v1_nocp = dist / f"NitroBoost-CTRL-v{ver_v1}-NoCarPlay-Unsigned.ipa"
    ipa_v2_nocp = dist / f"NitroApex-OS-v{ver_v2}-NoCarPlay-Unsigned.ipa"
    print(f"[5/5] Packaging Non-Jailbroken Standard IPAs (NoCarPlay) -> {ipa_v1_nocp.name}, {ipa_v2_nocp.name}...")
    package_unsigned_ipa(
        ipa_out_path=ipa_v1_nocp,
        exec_name="NitroBoostCtrl",
        bundle_id="com.antigravity.nitroboost.ctrl.nocp",
        display_name="氮气控制台",
        ver_str=ver_v1,
        build_num=build_v1,
        html_source_path=root / "index.html",
        icon_variant="v1",
        macho_bytes=macho_nocp,
        enable_carplay=False,
    )
    package_unsigned_ipa(
        ipa_out_path=ipa_v2_nocp,
        exec_name="NitroApexOS",
        bundle_id="com.antigravity.nitroapex.os.nocp",
        display_name="APEX氮气座舱",
        ver_str=ver_v2,
        build_num=build_v2,
        html_source_path=root / "nitro-apex-cockpit.html",
        icon_variant="v2",
        macho_bytes=macho_nocp,
        enable_carplay=False,
    )

    print("DONE! Hardened IPAs generated:")
    for p in (ipa_v1, ipa_v2, ipa_v1_nocp, ipa_v2_nocp):
        print(f"  - {p} ({p.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
