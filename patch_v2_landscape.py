#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Patch nitro-apex-cockpit.html into a fixed-landscape, scaled-stage layout (idempotent-safe)."""
from pathlib import Path

p = Path(__file__).resolve().parent / "nitro-apex-cockpit.html"
html = p.read_text(encoding="utf-8")

if 'id="stageAnchor"' in html:
    raise SystemExit("Already patched.")

# ---------- 1. Replace every responsive/media block with fixed-landscape stage CSS ----------
start_marker = "    /* ==================== 多端响应式与 CarPlay 车机屏幕优化 ==================== */"
end_marker = "  </style>"
si = html.index(start_marker)
ei = html.index(end_marker, si)

NEW_CSS = r"""    /* ==================== 固定横屏缩放舞台（所有屏幕比例统一排版，零换行、零裁切、零重叠） ==================== */
    html, body {
      width: 100%;
      height: 100%;
      overflow: hidden;
      touch-action: manipulation;
    }

    body {
      position: fixed;
      inset: 0;
      display: block;
      padding: 0;
    }

    #safeProbe {
      position: fixed;
      top: env(safe-area-inset-top, 0px);
      right: env(safe-area-inset-right, 0px);
      bottom: env(safe-area-inset-bottom, 0px);
      left: env(safe-area-inset-left, 0px);
      pointer-events: none;
      visibility: hidden;
    }

    .stage-anchor {
      position: fixed;
      left: 50%;
      top: 50%;
      z-index: 2;
      transform-origin: center center;
      will-change: transform;
    }

    .cockpit {
      width: 1040px;
      height: 480px;
      max-width: none;
      display: flex;
      flex-direction: column;
      padding: 11px 16px 9px;
      backdrop-filter: none;
      -webkit-backdrop-filter: none;
    }

    .top-bar {
      flex-shrink: 0;
      height: 40px;
      padding-bottom: 8px;
      margin-bottom: 9px;
      white-space: nowrap;
    }

    .f1-rev-bar {
      max-width: 400px;
    }

    .deck-grid {
      flex: 1;
      min-height: 0;
      grid-template-columns: 262px 1fr 318px;
      gap: 12px;
    }

    .wing-panel,
    .center-stage {
      min-height: 0;
      padding: 10px 11px;
      gap: 7px;
    }

    .wing-hdr {
      flex-shrink: 0;
      white-space: nowrap;
      font-size: 10px;
      letter-spacing: 0.1em;
      padding-bottom: 6px;
    }

    /* 左翼：双瓶 + 汇流排 + 预设，纵向严格预算 */
    .tanks-stage {
      min-height: 0;
      gap: 8px;
    }

    .tank-unit {
      min-height: 0;
      padding: 7px 7px 6px;
      gap: 5px;
    }

    .t-top,
    .t-bot {
      white-space: nowrap;
      flex-shrink: 0;
    }

    .t-id {
      font-size: 10.5px;
      letter-spacing: 0.02em;
    }

    .t-badge {
      font-size: 8.5px;
      padding: 1px 4px;
    }

    .t-pct {
      font-size: 17px;
    }

    .cylinder-wrap {
      flex: 1;
      min-height: 0;
    }

    .cylinder {
      min-height: 0;
    }

    .manifold-flow {
      flex-shrink: 0;
      padding: 5px 9px 7px;
    }

    .pipe-svg {
      height: 22px;
    }

    .res-meta {
      white-space: nowrap;
      font-size: 10px;
    }

    .quick-presets {
      flex-shrink: 0;
      gap: 6px;
    }

    .qp-btn {
      padding: 4px 3px;
      font-size: 11px;
      white-space: nowrap;
    }

    /* 中置：表盘直径按纵向预算锁定 262px，中心读数严格收于内环内 */
    .stage-top-hud,
    .stage-bot-hud {
      flex-shrink: 0;
      white-space: nowrap;
    }

    .dial-box {
      width: 262px;
      flex-shrink: 0;
      margin: 0;
    }

    .dial-center {
      margin-top: 4px;
    }

    .gear-ring-badge {
      font-size: 10.5px;
      padding: 1px 8px;
      margin-bottom: 3px;
      letter-spacing: 0.1em;
      white-space: nowrap;
    }

    .spd-hero {
      font-size: 60px;
    }

    .spd-unit-row {
      margin-top: 2px;
      white-space: nowrap;
    }

    .spd-unit {
      font-size: 13px;
    }

    .rpm-readout {
      font-size: 10.5px;
    }

    .stage-bot-hud {
      gap: 7px;
      padding-top: 6px;
    }

    .mini-kpi {
      padding: 4px 5px;
    }

    .mini-kpi span {
      font-size: 9px;
      letter-spacing: 0.04em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .mini-kpi b {
      font-size: 12.5px;
    }

    /* 右翼：示波器 + 四维遥测 + 扳机，纵向严格预算 */
    .right-wing {
      justify-content: space-between;
    }

    .scope-card {
      flex-shrink: 0;
      padding: 5px 8px 5px;
    }

    .scope-legend {
      white-space: nowrap;
      margin-bottom: 3px;
    }

    #scope {
      height: 38px;
    }

    .telem-grid {
      flex-shrink: 0;
      gap: 7px;
    }

    .t-box {
      padding: 5px 8px;
      gap: 2px;
      white-space: nowrap;
    }

    .t-val {
      font-size: 16px;
      line-height: 1.1;
    }

    .trigger-deck {
      flex-shrink: 0;
      gap: 7px;
    }

    .trig-mode-row {
      white-space: nowrap;
    }

    .tm-btn {
      white-space: nowrap;
      padding: 3px 8px;
    }

    .master-trigger {
      height: 50px;
      font-size: 16px;
      letter-spacing: 0.14em;
      white-space: nowrap;
    }

    .master-trigger small {
      font-size: 8.5px;
      margin-top: 2px;
    }

    .aux-btn {
      height: 38px;
      font-size: 11px;
      white-space: nowrap;
    }

    /* 底部：2 行完整日志 + 快捷键，固定高度不压缩 */
    .bottom-ribbon {
      flex-shrink: 0;
      height: 42px;
      margin-top: 8px;
      padding: 4px 12px;
      grid-template-columns: 1fr auto;
      gap: 14px;
    }

    .ecu-log {
      height: 34px;
      max-height: 34px;
      line-height: 16px;
      gap: 2px;
      justify-content: center;
    }

    .ecu-line {
      flex-shrink: 0;
      height: 16px;
      line-height: 16px;
    }

    .hotkeys {
      white-space: nowrap;
      flex-wrap: nowrap;
      gap: 8px;
      font-size: 10px;
    }

    .tuning-drawer {
      top: 50px;
      max-height: calc(100% - 62px);
      -webkit-overflow-scrolling: touch;
    }

    html.carplay-screen .hotkeys,
    html.carplay-screen #fsBtn {
      display: none !important;
    }
"""
html = html[:si] + NEW_CSS + html[ei:]

# ---------- 2. Wrap cockpit in scaled stage anchor + safe-area probe ----------
html = html.replace("<body>\n", '<body>\n  <div id="safeProbe" aria-hidden="true"></div>\n', 1)
html = html.replace('  <main class="cockpit" id="cockpit">',
                    '  <div class="stage-anchor" id="stageAnchor">\n  <main class="cockpit" id="cockpit">', 1)
assert html.count("</main>") == 1
html = html.replace("</main>", "</main>\n  </div>", 1)

# ---------- 3. Shorten labels that previously wrapped ----------
html = html.replace("<span>TRIGGER MODE // 扳机逻辑</span>", "<span>TRIGGER // 扳机逻辑</span>", 1)
html = html.replace("<span>纵向过载 G-FORCE</span>", "<span>纵向过载 G</span>", 1)
html = html.replace("<span>目标设定 TARGET</span>", "<span>目标 TARGET</span>", 1)
html = html.replace("<span>历史极速 V-MAX ↺</span>", "<span>极速 V-MAX ↺</span>", 1)
html = html.replace("<span>CRYO TANKS // 氮气反应舱</span>", "<span>CRYO TANKS // 反应舱</span>", 1)
html = html.replace("<span>TELEMETRY &amp; IGNITION</span>", "<span>TELEMETRY // 遥测</span>", 1)
html = html.replace("const MAX_LOGS = 3;", "const MAX_LOGS = 2;", 1)
html = html.replace("'λ 0.82 RICH' : (S.heating ? 'WARMING' : 'λ 1.00 STOICH')",
                    "'λ0.82 RICH' : (S.heating ? 'WARMING' : 'λ1.00 OK')", 1)

# ---------- 4. Inject fitStage() scaling engine into JS ----------
FIT_JS = r"""      /* ==================== 固定横屏全比例无损自适应缩放引擎 ==================== */
      const STAGE_H = 480;
      const STAGE_MIN_W = 980;
      const STAGE_MAX_W = 1400;
      let stageScale = 1;

      function fitStage() {
        const anchor = document.getElementById('stageAnchor');
        const probe = document.getElementById('safeProbe');
        if (!anchor || !probe) return;
        const vw = window.innerWidth;
        const vh = window.innerHeight;
        const pr = probe.getBoundingClientRect();
        const safeL = Math.max(0, pr.left);
        const safeT = Math.max(0, pr.top);
        const safeR = Math.max(0, vw - pr.right);
        const safeB = Math.max(0, vh - pr.bottom);
        const padX = Math.max(10, Math.round(Math.max(safeL, safeR) * 0.72));
        const padT = Math.max(6, Math.round(safeT * 0.8));
        const padB = Math.max(6, Math.round(safeB * 0.55));

        const portrait = vh > vw * 1.05;
        const availW = Math.max(320, portrait ? vh - padT - padB - 12 : vw - padX * 2);
        const availH = Math.max(240, portrait ? vw - padX * 2 : vh - padT - padB);

        stageScale = Math.min(availW / STAGE_MIN_W, availH / STAGE_H);
        const stageW = Math.round(Math.min(STAGE_MAX_W, Math.max(STAGE_MIN_W, availW / stageScale)));
        const stageH = Math.round(Math.min(560, Math.max(STAGE_H, availH / stageScale)));
        el.cockpit.style.width = `${stageW}px`;
        el.cockpit.style.height = `${stageH}px`;
        anchor.style.transform = portrait
          ? `translate(-50%, -50%) rotate(90deg) scale(${stageScale.toFixed(4)})`
          : `translate(-50%, -50%) scale(${stageScale.toFixed(4)})`;
      }

      function resizeAll() {
        fitStage();
"""
assert html.count("      function resizeAll() {\n") == 1
html = html.replace("      function resizeAll() {\n", FIT_JS, 1)

p.write_text(html, encoding="utf-8")
print("Patched nitro-apex-cockpit.html for fixed landscape stage.")
