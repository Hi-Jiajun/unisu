#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Executable ArkUI ViewPU + Box-Model Layout + BiometricGate ATL3 + EntryAbility
 * + N-API IPC Test Suite for UniSUManager.hap (com.uniohos.unisu).
 *
 * Loads real manager-app/entry/src/main/ets/*.ets sources directly via Node's
 * native TypeScript stripping + module.registerHooks, mocking only @ohos:* and
 * @app:com.uniohos.unisu/entry/unisu_mgr_napi runtime boundaries.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { registerHooks } from "node:module";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const args = process.argv.slice(2);
function getArg(flag, fallback = "") {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
}

const ETS_ROOT = path.resolve(
  getArg("--ets-root", path.resolve(__dirname, "../manager-app/entry/src/main/ets"))
);
assert.ok(fs.existsSync(ETS_ROOT), `Missing ets root: ${ETS_ROOT}`);

/* ==================== Global Mock Runtime State ==================== */

const mockRt = {
  authResultCode: 12500000,
  authThrow: false,
  authStartThrow: false,
  authDefer: false,
  authNeverResolve: false,
  pendingAuthResolver: null,
  authMissingApi: false,
  authRequests: [],
  cryptoThrow: false,
  hilogLines: [],
  napiCalls: [],
  statusOverrideRaw: null,
  persistedScopeText: null,
  persistedScopeErrorCode: 0,
  napiState: {
    ok: true,
    status: "ok",
    error_code: 0,
    mounts_available: true,
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 2,
    active_mounts: 3,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 7,
  },
  napiRc: 0,
  namedRoutes: [],
};

function resetMocks() {
  mockRt.authResultCode = 12500000;
  mockRt.authThrow = false;
  mockRt.authStartThrow = false;
  mockRt.authDefer = false;
  mockRt.authNeverResolve = false;
  mockRt.pendingAuthResolver = null;
  mockRt.authMissingApi = false;
  mockRt.authRequests.length = 0;
  mockRt.cryptoThrow = false;
  mockRt.hilogLines.length = 0;
  mockRt.napiCalls.length = 0;
  mockRt.statusOverrideRaw = null;
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = 0;
  mockRt.staleBridge = false;
  mockRt.partialBridgeVer = null;
  mockRt.napiRc = 0;
  mockRt.napiState = {
    ok: true,
    status: "ok",
    error_code: 0,
    mounts_available: true,
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 2,
    active_mounts: 3,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 7,
  };
}

globalThis.__unisuTestRt = mockRt;

const appStorageMap = new Map();
globalThis.AppStorage = {
  setOrCreate(k, v) { appStorageMap.set(k, v); },
  get(k) { return appStorageMap.get(k); },
};
globalThis.px2vp = (px) => px / 4.0;

/* ==================== Strict ArkUI ViewPU Tree & Box-Model Recorder ==================== */

const renderLog = {
  stack: [],
  roots: [],
  nodes: [],
  scrollClip: false,
  scrollAlign: null,
  buttons: [],
  texts: [],
  lastRootBg: null,
  deletedIds: [],
};

function resetRenderLog() {
  renderLog.stack.length = 0;
  renderLog.roots.length = 0;
  renderLog.nodes.length = 0;
  renderLog.scrollClip = false;
  renderLog.scrollAlign = null;
  renderLog.buttons.length = 0;
  renderLog.texts.length = 0;
  renderLog.lastRootBg = null;
}

function attachNode(node) {
  if (renderLog.stack.length > 0) {
    renderLog.stack.at(-1).children.push(node);
  } else {
    renderLog.roots.push(node);
  }
  renderLog.stack.push(node);
  renderLog.nodes.push(node);
}

function makeContainerProxy(kind) {
  return {
    create(opts) {
      const node = { kind, opts: opts || {}, props: {}, children: [], onClick: null };
      attachNode(node);
    },
    createWithChild(opts) {
      const node = { kind, opts: opts || {}, props: {}, children: [], onClick: null };
      attachNode(node);
      renderLog.buttons.push(node);
    },
    pop() {
      const top = renderLog.stack.pop();
      assert.ok(top, `Underflow pop() for ${kind}`);
      assert.equal(top.kind, kind, `Mismatched pop(): expected ${top.kind}, got ${kind}`);
    },
    width(v) { renderLog.stack.at(-1).props.width = v; },
    height(v) { renderLog.stack.at(-1).props.height = v; },
    padding(v) { renderLog.stack.at(-1).props.padding = v; },
    backgroundColor(v) {
      const top = renderLog.stack.at(-1);
      top.props.backgroundColor = v;
      if (renderLog.nodes.length === 1) renderLog.lastRootBg = v;
    },
    border(v) { renderLog.stack.at(-1).props.border = v; },
    borderRadius(v) { renderLog.stack.at(-1).props.borderRadius = v; },
    alignItems(v) { renderLog.stack.at(-1).props.alignItems = v; },
    layoutWeight(v) { renderLog.stack.at(-1).props.layoutWeight = v; },
    flexShrink(v) { renderLog.stack.at(-1).props.flexShrink = v; },
    constraintSize(v) { renderLog.stack.at(-1).props.constraintSize = v; },
    visibility(v) { renderLog.stack.at(-1).props.visibility = v; },
    align(v) {
      const top = renderLog.stack.at(-1);
      assert.equal(top.kind, "Scroll", "align() expected on Scroll");
      top.props.align = v;
      renderLog.scrollAlign = v;
    },
    clip(v) {
      const top = renderLog.stack.at(-1);
      top.props.clip = v;
      if (top.kind === "Scroll") renderLog.scrollClip = Boolean(v);
    },
    scrollBar(v) { renderLog.stack.at(-1).props.scrollBar = v; },
    edgeEffect(v) { renderLog.stack.at(-1).props.edgeEffect = v; },
    onClick(fn) { renderLog.stack.at(-1).onClick = fn; },
  };
}

globalThis.Column = makeContainerProxy("Column");
globalThis.Row = makeContainerProxy("Row");
globalThis.Scroll = makeContainerProxy("Scroll");
globalThis.Button = makeContainerProxy("Button");
globalThis.Text = {
  create(val) {
    const node = { kind: "Text", text: String(val), props: {}, children: [] };
    attachNode(node);
    renderLog.texts.push(node);
  },
  pop() {
    const top = renderLog.stack.pop();
    assert.ok(top && top.kind === "Text", `Mismatched Text.pop(), top=${top ? top.kind : "none"}`);
  },
  width(v) { renderLog.stack.at(-1).props.width = v; },
  layoutWeight(v) { renderLog.stack.at(-1).props.layoutWeight = v; },
  flexShrink(v) { renderLog.stack.at(-1).props.flexShrink = v; },
  fontSize(v) { renderLog.stack.at(-1).props.fontSize = v; },
  fontWeight(v) { renderLog.stack.at(-1).props.fontWeight = v; },
  fontColor(v) { renderLog.stack.at(-1).props.fontColor = v; },
  maxLines(v) { renderLog.stack.at(-1).props.maxLines = v; },
  textOverflow(v) { renderLog.stack.at(-1).props.textOverflow = v; },
  maxFontScale(v) { renderLog.stack.at(-1).props.maxFontScale = v; },
  wordBreak(v) { renderLog.stack.at(-1).props.wordBreak = v; },
  visibility(v) { renderLog.stack.at(-1).props.visibility = v; },
};

globalThis.HorizontalAlign = { Start: 0, Center: 1, End: 2 };
globalThis.VerticalAlign = { Top: 0, Center: 1, Bottom: 2 };
globalThis.FlexAlign = { Start: 0, Center: 1, End: 2, SpaceBetween: 3 };
globalThis.FontWeight = { Normal: 400, Medium: 500, Bold: 700 };
globalThis.Visibility = { Visible: 0, Hidden: 1, None: 2 };
globalThis.ButtonType = { Capsule: 0, Circle: 1, Normal: 2 };
globalThis.TextOverflow = { None: 0, Clip: 1, Ellipsis: 2 };
globalThis.WordBreak = { NORMAL: 0, BREAK_ALL: 1, BREAK_WORD: 2 };
globalThis.Alignment = { TopStart: 0, Top: 1, Center: 4 };
globalThis.BarState = { Off: 0, Auto: 1, On: 2 };
globalThis.EdgeEffect = { Spring: 0, Fade: 1, None: 2 };

let nextElmtId = 1;
globalThis.SubscriberManager = {
  Get() {
    return {
      delete(id) { renderLog.deletedIds.push(id); },
    };
  },
};

globalThis.ObservedPropertySimplePU = class ObservedPropertySimplePU {
  constructor(val, owner, name) {
    this._val = val;
    this._owner = owner;
    this._name = name;
  }
  get() { return this._val; }
  set(v) { this._val = v; }
  purgeDependencyOnElmtId(_id) {}
  aboutToBeDeleted() {}
};

globalThis.ViewPU = class ViewPU {
  constructor(parent, localStorage, elmtId = -1, extraInfo = undefined) {
    this.__parent = parent;
    this.__localStorage = localStorage;
    this.__id = elmtId >= 0 ? elmtId : nextElmtId++;
    this.__extraInfo = extraInfo;
    this.__finalized = false;
  }
  id__() { return this.__id; }
  finalizeConstruction() { this.__finalized = true; }
  observeComponentCreation2(fn, _ctor) { fn(nextElmtId++, true); }
  updateDirtyElements() {}
  aboutToBeDeletedInternal() {}
};

globalThis.registerNamedRoute = (builder, _name, spec) => {
  mockRt.namedRoutes.push({ builder, spec });
};

/* ==================== Box-Model Geometry & Truncation Checker ==================== */

function padObj(p) {
  if (typeof p === "number") return { left: p, right: p, top: p, bottom: p };
  if (p && typeof p === "object") {
    return {
      left: Number(p.left || 0),
      right: Number(p.right || 0),
      top: Number(p.top || 0),
      bottom: Number(p.bottom || 0),
    };
  }
  return { left: 0, right: 0, top: 0, bottom: 0 };
}

function borderH(b) {
  if (!b || typeof b !== "object") return 0;
  if (typeof b.width === "number") return b.width * 2;
  if (b.width && typeof b.width === "object") {
    return Number(b.width.left || 0) + Number(b.width.right || 0);
  }
  return 0;
}

function estimateTextWidthVp(node, sysFontScale) {
  const baseFp = Number(node.props.fontSize || 14);
  const maxSc = Number(node.props.maxFontScale || sysFontScale);
  const effFp = baseFp * Math.min(sysFontScale, maxSc);
  const weightMul = (node.props.fontWeight === globalThis.FontWeight.Bold)
    ? 0.59
    : (node.props.fontWeight === globalThis.FontWeight.Medium ? 0.56 : 0.53);
  let w = 0;
  for (const ch of String(node.text || "")) {
    w += ch.charCodeAt(0) > 0x7f ? effFp * 1.0 : effFp * weightMul;
  }
  return w;
}

function intrinsicButtonWidthVp(btn, sysFontScale) {
  const pad = padObj(btn.props.padding);
  const minW = Number(btn.props.constraintSize?.minWidth || 0);
  let inner = 0;
  for (const ch of btn.children) {
    if (ch.kind === "Text") {
      inner = Math.max(inner, estimateTextWidthVp(ch, sysFontScale));
    } else if (ch.kind === "Column") {
      for (const t of ch.children) {
        if (t.kind === "Text") inner = Math.max(inner, estimateTextWidthVp(t, sysFontScale));
      }
    }
  }
  return Math.max(minW, inner + pad.left + pad.right + borderH(btn.props.border));
}

function auditLayoutTree(node, availW, sysFontScale, defects, ctxPath) {
  if (node.props.visibility === globalThis.Visibility.None) return;
  const pad = padObj(node.props.padding);
  const bh = borderH(node.props.border);
  const innerW = Math.max(0, availW - pad.left - pad.right - bh);

  if (node.kind === "Button") {
    for (const ch of node.children) {
      if (ch.kind === "Text") {
        const tw = estimateTextWidthVp(ch, sysFontScale);
        if (tw > innerW + 0.5) {
          defects.push(`${ctxPath}: Button "${ch.text}" textWidth=${tw.toFixed(1)}vp > innerW=${innerW.toFixed(1)}vp`);
        }
      } else if (ch.kind === "Column") {
        for (const t of ch.children) {
          if (t.kind === "Text") {
            const tw = estimateTextWidthVp(t, sysFontScale);
            if (tw > innerW + 0.5) {
              defects.push(`${ctxPath}: NavButton "${t.text}" textWidth=${tw.toFixed(1)}vp > innerW=${innerW.toFixed(1)}vp`);
            }
          }
        }
      }
    }
    return;
  }

  if (node.kind === "Row") {
    const visChildren = node.children.filter((c) => c.props.visibility !== globalThis.Visibility.None);
    const space = Number(node.opts.space || 0);
    const gaps = visChildren.length > 1 ? space * (visChildren.length - 1) : 0;
    let fixedSum = 0;
    let totalWeight = 0;
    const widths = new Map();
    for (const ch of visChildren) {
      const lw = Number(ch.props.layoutWeight || 0);
      if (lw > 0) {
        totalWeight += lw;
      } else if (ch.kind === "Button") {
        const bw = intrinsicButtonWidthVp(ch, sysFontScale);
        widths.set(ch, bw);
        fixedSum += bw;
      } else if (ch.kind === "Text") {
        const tw = estimateTextWidthVp(ch, sysFontScale);
        widths.set(ch, tw);
        fixedSum += tw;
      } else {
        widths.set(ch, innerW);
        fixedSum += innerW;
      }
    }
    const rem = innerW - gaps - fixedSum;
    if (rem < -0.5) {
      defects.push(`${ctxPath}: Row horizontal overflow (fixed+gaps=${(fixedSum + gaps).toFixed(1)}vp > innerW=${innerW.toFixed(1)}vp)`);
    }
    for (const ch of visChildren) {
      const lw = Number(ch.props.layoutWeight || 0);
      const cw = lw > 0 ? Math.max(0, (Math.max(0, rem) * lw) / totalWeight) : (widths.get(ch) || 0);
      if (ch.kind === "Text" && ch.props.maxLines === 1 && ch.text === "UniSU Manager") {
        const tw = estimateTextWidthVp(ch, sysFontScale);
        if (tw > cw + 0.5) {
          defects.push(`${ctxPath}: Header title "${ch.text}" truncated (need=${tw.toFixed(1)}vp > got=${cw.toFixed(1)}vp)`);
        }
      }
      auditLayoutTree(ch, cw, sysFontScale, defects, `${ctxPath}>${ch.kind}`);
    }
    return;
  }

  for (const ch of node.children) {
    const cw = ch.props.width === "100%" ? innerW : innerW;
    auditLayoutTree(ch, cw, sysFontScale, defects, `${ctxPath}>${ch.kind}`);
  }
}

/* ==================== Module Loader Hooks (.ets -> TS + @ohos/@app Mocks) ==================== */

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@ohos:") || specifier.startsWith("@app:")) {
      return { url: `mock://${encodeURIComponent(specifier)}`, shortCircuit: true };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && context.parentURL?.startsWith("file://")) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const base = path.resolve(parentDir, specifier);
      for (const ext of ["", ".ets", ".ts"]) {
        const cand = base + ext;
        if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
          return { url: pathToFileURL(cand).href, shortCircuit: true };
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.startsWith("mock://")) {
      const spec = decodeURIComponent(url.slice("mock://".length));
      if (spec === "@ohos:app.ability.UIAbility") {
        return {
          format: "module",
          shortCircuit: true,
          source: "export default class UIAbility { constructor() { this.context = { config: { colorMode: 0 } }; } }\n",
        };
      }
      if (spec === "@ohos:hilog") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export default {
              info(d, t, m, ...a) { globalThis.__unisuTestRt.hilogLines.push({ lvl: "I", d, t, m, a }); },
              error(d, t, m, ...a) { globalThis.__unisuTestRt.hilogLines.push({ lvl: "E", d, t, m, a }); }
            };
          `,
        };
      }
      if (spec === "@ohos:userIAM.userAuth") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export default {
              UserAuthType: { PIN: 1, FACE: 2, FINGERPRINT: 4 },
              AuthTrustLevel: { ATL1: 10000, ATL2: 20000, ATL3: 30000, ATL4: 40000 },
              UserAuthResultCode: { SUCCESS: 12500000, CANCELED: 12500003 },
              getUserAuthInstance(authParam, widgetParam) {
                const rt = globalThis.__unisuTestRt;
                if (rt.authMissingApi) return null;
                if (rt.authThrow) throw new Error("mock_userauth_throw");
                const entry = { authParam, widgetParam, offCalled: false, cancelCalled: false };
                rt.authRequests.push(entry);
                let cb = null;
                return {
                  on(ev, handler) { if (ev === "result") cb = handler; },
                  off(ev) { if (ev === "result") entry.offCalled = true; },
                  cancel() { entry.cancelCalled = true; },
                  start() {
                    if (rt.authStartThrow) throw new Error("mock_start_throw");
                    if (rt.authNeverResolve || rt.authDefer) {
                      rt.pendingAuthResolver = () => {
                        if (cb && typeof cb.onResult === "function") cb.onResult({ result: rt.authResultCode });
                      };
                      return;
                    }
                    if (cb && typeof cb.onResult === "function") {
                      cb.onResult({ result: rt.authResultCode });
                    }
                  }
                };
              }
            };
          `,
        };
      }
      if (spec === "@ohos:security.cryptoFramework") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export default {
              createRandom() {
                if (globalThis.__unisuTestRt.cryptoThrow) throw new Error("mock_crypto_err");
                return {
                  generateRandomSync(len) {
                    const data = new Uint8Array(len);
                    for (let i = 0; i < len; i++) data[i] = (i * 13 + 7) & 0xff;
                    return { data };
                  }
                };
              }
            };
          `,
        };
      }
      if (spec === "@app:com.uniohos.unisu/entry/unisu_mgr_napi") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            const rt = globalThis.__unisuTestRt;
            function validScopeText(txt) {
              if (!txt || txt.length > 2048) return false;
              const lines = txt.split(/\\r?\\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#"));
              let hasPos = false;
              for (const l of lines) {
                if (l.startsWith("deny_bundle:")) {
                  const v = l.slice(12);
                  if (!/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(v) || !v.includes(".")) return false;
                } else if (l.startsWith("deny_uid:")) {
                  if (!/^\\d+$/.test(l.slice(9))) return false;
                } else if (l.startsWith("bundle:")) {
                  const v = l.slice(7);
                  if (v !== "*" && (!/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(v) || !v.includes("."))) return false;
                  hasPos = true;
                } else if (l.startsWith("uid:")) {
                  if (!/^\\d+$/.test(l.slice(4))) return false;
                  hasPos = true;
                } else if (l.startsWith("cert_sha256:")) {
                  if (!/^[0-9a-fA-F]{64}$/.test(l.slice(12))) return false;
                  hasPos = true;
                } else if (l.includes(":")) {
                  return false;
                } else if (l === "*") {
                  hasPos = true;
                } else if (/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(l) && l.includes(".")) {
                  hasPos = true;
                } else {
                  return false;
                }
              }
              return hasPos;
            }
            export default {
              get bridgeVersion() {
                if (rt.partialBridgeVer !== null) return rt.partialBridgeVer;
                return rt.staleBridge ? undefined : "3.0.0";
              },
              get getStatusJson() {
                if (rt.staleBridge || rt.partialBridgeVer !== null) return undefined;
                return () => {
                  rt.napiCalls.push({ fn: "getStatusJson", args: [] });
                  if (rt.statusOverrideRaw !== null) return rt.statusOverrideRaw;
                  return JSON.stringify(rt.napiState);
                };
              },
              setHdcMode(mode, ttlSec, maxSessions) {
                rt.napiCalls.push({ fn: "setHdcMode", args: [mode, ttlSec, maxSessions] });
                if (rt.napiRc === 0) {
                  const names = ["off", "ttl", "boot", "permanent"];
                  rt.napiState.hdc_mode = names[mode] || "unknown";
                  rt.napiState.hdc_remaining_ms = ttlSec * 1000;
                }
                return rt.napiRc;
              },
              upsertProfile(uid, bundleName, allowSu, unmountModules, capsHex) {
                rt.napiCalls.push({ fn: "upsertProfile", args: [uid, bundleName, allowSu, unmountModules, capsHex] });
                if (rt.napiRc === 0) rt.napiState.active_profiles += 1;
                return rt.napiRc;
              },
              setModuleEnabled(moduleId, enabled) {
                rt.napiCalls.push({ fn: "setModuleEnabled", args: [moduleId, enabled] });
                return rt.napiRc;
              },
              getModuleScope(moduleId) {
                rt.napiCalls.push({ fn: "getModuleScope", args: [moduleId] });
                if (rt.persistedScopeErrorCode !== 0) {
                  return JSON.stringify({
                    ok: false,
                    exists: false,
                    error_code: rt.persistedScopeErrorCode,
                    scope_text: ""
                  });
                }
                if (rt.persistedScopeText === null) {
                  return JSON.stringify({ ok: true, exists: false, error_code: 0, scope_text: "" });
                }
                return JSON.stringify({
                  ok: true,
                  exists: true,
                  error_code: 0,
                  scope_text: rt.persistedScopeText
                });
              },
              mergeModuleScope(moduleId, enableBundles, disableBundles) {
                rt.napiCalls.push({ fn: "mergeModuleScope", args: [moduleId, enableBundles, disableBundles] });
                if (rt.persistedScopeErrorCode !== 0) return rt.persistedScopeErrorCode;
                if (rt.napiRc !== 0) return rt.napiRc;
                const hardEx = new Set(["init", "samgr", "accesstoken_service", "storage_daemon", "foundation", "ueventd", "param_watcher"]);
                const parseList = (txt, rejectHard) => {
                  const out = [];
                  for (const raw of String(txt || "").split(/\\r?\\n/)) {
                    const s = raw.trim();
                    if (!s) continue;
                    if (!/^[A-Za-z][A-Za-z0-9._-]{2,120}$/.test(s) || !s.includes(".")) return null;
                    if (rejectHard && hardEx.has(s)) return null;
                    out.push(s);
                  }
                  return out;
                };
                const enList = parseList(enableBundles, true);
                const disList = parseList(disableBundles, false);
                if (enList === null || disList === null) return -22;
                const disSet = new Set(disList);
                const seenSet = new Set();
                const outLines = [];
                if (rt.persistedScopeText !== null) {
                  for (const raw of String(rt.persistedScopeText).split(/\\r?\\n/)) {
                    const s = raw.trim();
                    if (!s) continue;
                    let bn = null;
                    if (!s.startsWith("#")) {
                      if (s.startsWith("bundle:") && s !== "bundle:*") bn = s.slice(7).trim();
                      else if (!s.includes(":") && s !== "*") bn = s;
                    }
                    if (bn !== null) {
                      if (hardEx.has(bn) || disSet.has(bn)) continue;
                      outLines.push(s);
                      seenSet.add(bn);
                    } else {
                      outLines.push(s);
                    }
                  }
                }
                for (const b of enList) {
                  if (disSet.has(b) || seenSet.has(b)) continue;
                  outLines.push(b);
                  seenSet.add(b);
                }
                const merged = outLines.length > 0 ? (outLines.join("\\n") + "\\n") : "";
                if (!validScopeText(merged)) return -22;
                rt.persistedScopeText = merged;
                return 0;
              },
              setModuleScope(moduleId, scopeText) {
                rt.napiCalls.push({ fn: "setModuleScope", args: [moduleId, scopeText] });
                if (!validScopeText(scopeText)) return -22;
                if (rt.napiRc === 0) rt.persistedScopeText = scopeText;
                return rt.napiRc;
              },
              verifyHap(hapPath, rootCaPath, requireRootCa, nowEpoch) {
                rt.napiCalls.push({ fn: "verifyHap", args: [hapPath, rootCaPath, requireRootCa, nowEpoch] });
                return JSON.stringify({ ok: Boolean(requireRootCa && rootCaPath), anchor_verified: true });
              }
            };
          `,
        };
      }
      throw new Error(`Unexpected external import: ${spec}`);
    }
    if (url.startsWith("file://") && url.endsWith(".ets")) {
      const src = fs.readFileSync(fileURLToPath(url), "utf-8");
      return { format: "module-typescript", shortCircuit: true, source: src };
    }
    return nextLoad(url, context);
  },
});

/* ==================== Test Execution ==================== */

const safeBus = await import(pathToFileURL(path.join(ETS_ROOT, "model/SafeAreaBus.ets")).href);
const bioMod = await import(pathToFileURL(path.join(ETS_ROOT, "security/BiometricGate.ets")).href);
const entryMod = await import(pathToFileURL(path.join(ETS_ROOT, "entryability/EntryAbility.ets")).href);
const indexMod = await import(pathToFileURL(path.join(ETS_ROOT, "pages/Index.ets")).href);

const { BiometricGate, AuthCancelToken } = bioMod;
const EntryAbility = entryMod.default;
const { Index } = indexMod;

let passed = 0;

async function runCase(name, fn) {
  resetMocks();
  resetRenderLog();
  safeBus.setDarkMode(true);
  safeBus.updateSafeArea(48, 16, 0, 0);
  await fn();
  passed += 1;
  console.log(`[PASS] ${name}`);
}

await runCase("TEST_1_REGISTER_NAMED_ROUTE_AND_DEFAULT_OLED_DARK", async () => {
  assert.equal(mockRt.namedRoutes.length, 1);
  const route = mockRt.namedRoutes[0];
  assert.equal(route.spec.bundleName, "com.uniohos.unisu");
  assert.equal(route.spec.moduleName, "entry");
  assert.equal(route.spec.pagePath, "pages/Index");
  assert.equal(route.spec.moduleType, "followWithHap");
  assert.equal(safeBus.getDarkMode(), true);
  assert.equal(safeBus.getThemePalette(true).pageBg, "#000000");

  const page = route.builder();
  assert.ok(page instanceof Index);
  assert.equal(page.__localStorage, undefined, "ViewPU super() must not receive params {} as localStorage");
  page.aboutToAppear();
  page.initialRender();
  assert.equal(renderLog.stack.length, 0, "Unclosed ArkUI component stack");
  assert.equal(renderLog.roots.length, 1);
  assert.equal(renderLog.lastRootBg, "#000000", "Root background must default to OLED pure black");
  assert.equal(renderLog.scrollClip, true, "Scroll must clip under fixed safe-area header");
  assert.equal(renderLog.scrollAlign, globalThis.Alignment.TopStart, "Scroll must align TopStart");
  // Header bar and bottom nav bar must have flexShrink(0)
  const rootCol = renderLog.roots[0];
  assert.equal(rootCol.children.length, 3, "Root Column must contain Header + Scroll + BottomNav");
  assert.equal(rootCol.children[0].props.flexShrink, 0, "Header bar must not shrink");
  assert.equal(rootCol.children[2].props.flexShrink, 0, "Bottom nav bar must not shrink");
  assert.ok(renderLog.buttons.length >= 12, `Expected >=12 buttons, got ${renderLog.buttons.length}`);
  page.aboutToBeDeleted();
  assert.ok(renderLog.deletedIds.includes(page.id__()), "SubscriberManager.delete must be called");
});

await runCase("TEST_2_ENTRY_ABILITY_SAFE_AREA_CUTOUT_AND_BIDIRECTIONAL_THEME", async () => {
  const ab = new EntryAbility();
  let avoidCb = null;
  let offCalled = false;
  let bgApplied = "";
  let fullScreenCalled = false;
  let barProps = null;
  let loadedPage = "";

  const mockWin = {
    setWindowLayoutFullScreen(v) { fullScreenCalled = v; return Promise.resolve(); },
    setWindowBackgroundColor(c) { bgApplied = c; },
    setWindowSystemBarProperties(p) { barProps = p; return Promise.resolve(); },
    getWindowAvoidArea(type) {
      if (type === 0) return { visible: true, topRect: { height: 140 }, bottomRect: { height: 0 } };
      if (type === 1) return { visible: true, topRect: { top: 20, height: 148 }, leftRect: { left: 0, width: 120 } };
      if (type === 4) return { visible: true, bottomRect: { height: 96 } };
      return { visible: false };
    },
    on(ev, cb) { if (ev === "avoidAreaChange") avoidCb = cb; },
    off(ev, cb) { if (ev === "avoidAreaChange" && cb === avoidCb) offCalled = true; },
  };
  const mockStage = {
    getMainWindow(cb) { cb(null, mockWin); },
    loadContent(p, cb) { loadedPage = p; cb(null); },
  };

  ab.onCreate({}, {});
  ab.onWindowStageCreate(mockStage);
  await Promise.resolve();

  assert.equal(loadedPage, "pages/Index");
  assert.equal(fullScreenCalled, true);
  assert.equal(bgApplied, "#000000");
  assert.equal(barProps.statusBarContentColor, "#F2F5FA");
  assert.equal(safeBus.getSafeTopVp(), 50); // ceil((20+148)/4)+8 = 50
  assert.equal(safeBus.getSafeBottomVp(), 28); // ceil(96/4)+4 = 28
  assert.equal(safeBus.getSafeLeftVp(), 34); // ceil(120/4)+4 = 34

  // In-app UI theme toggle MUST sync native window background + status bar icon color
  safeBus.setDarkMode(false);
  assert.equal(bgApplied, "#F1F3F5");
  assert.equal(barProps.statusBarContentColor, "#182431");
  safeBus.setDarkMode(true);
  assert.equal(bgApplied, "#000000");
  assert.equal(barProps.statusBarContentColor, "#F2F5FA");

  // System onConfigurationUpdate also syncs both palette & window
  ab.onConfigurationUpdate({ colorMode: 1 });
  assert.equal(safeBus.getDarkMode(), false);
  assert.equal(bgApplied, "#F1F3F5");
  ab.onConfigurationUpdate({ colorMode: 0 });
  assert.equal(safeBus.getDarkMode(), true);
  assert.equal(bgApplied, "#000000");

  ab.onDestroy();
  assert.equal(offCalled, true);
  // After onDestroy, setDarkMode must NOT touch detached window
  bgApplied = "UNCHANGED";
  safeBus.setDarkMode(false);
  assert.equal(bgApplied, "UNCHANGED");
});

await runCase("TEST_3_BIOMETRIC_GATE_ATL3_PASS_CANCEL_AND_START_THROW_CLEANUP", async () => {
  // 1. Success path with ATL3 + [FINGERPRINT, PIN] + 16B challenge
  const ok = await BiometricGate.authenticateForPrivilegedAction("Confirm HDC Direct Root (PERMANENT)");
  assert.equal(ok, true);
  assert.equal(mockRt.authRequests.length, 1);
  const req = mockRt.authRequests[0];
  assert.equal(req.authParam.authTrustLevel, 30000);
  assert.deepEqual(req.authParam.authType, [4, 1]);
  assert.ok(req.authParam.challenge instanceof Uint8Array);
  assert.equal(req.authParam.challenge.length, 16);
  assert.equal(req.widgetParam.title, "Confirm HDC Direct Root (PERMANENT)");
  assert.equal(req.offCalled, true);

  // 2. Canceled path -> false + listener detached
  mockRt.authResultCode = 12500003;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("Cancel Check"), false);
  assert.equal(mockRt.authRequests.at(-1).offCalled, true);

  // 3. cryptoFramework exception fallback still generates valid 16B Uint8Array challenge
  mockRt.authResultCode = 12500000;
  mockRt.cryptoThrow = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("Fallback Rand"), true);
  assert.equal(mockRt.authRequests.at(-1).authParam.challenge.length, 16);

  // 4. Synchronous instance.start() throw MUST still detach result listener and return false
  mockRt.cryptoThrow = false;
  mockRt.authStartThrow = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("Start Throw Check"), false);
  assert.equal(mockRt.authRequests.at(-1).offCalled, true, "start() throw leaked userAuth result listener");

  // 5. getUserAuthInstance exception / null instance -> fail-closed false
  mockRt.authStartThrow = false;
  mockRt.authThrow = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("Throw Check"), false);
  mockRt.authThrow = false;
  mockRt.authMissingApi = true;
  assert.equal(await BiometricGate.authenticateForPrivilegedAction("Null Instance"), false);
});

await runCase("TEST_4_INDEX_HDC_GATE_PROFILES_MODULES_SCOPE_AND_ERROR_PRESERVATION", async () => {
  const page = new Index(undefined, {});
  page.aboutToAppear();

  // OFF bypasses biometric prompt and calls setHdcMode(0, 0, 0)
  await page.switchHdcMode(0, 0, "OFF");
  assert.equal(mockRt.authRequests.length, 0);
  assert.deepEqual(mockRt.napiCalls.find((c) => c.fn === "setHdcMode").args, [0, 0, 0]);

  // Error status preservation: when setHdcMode returns -13 AND getStatusJson() returns "{}"
  mockRt.napiRc = -13;
  mockRt.statusOverrideRaw = "{}";
  await page.switchHdcMode(0, 0, "OFF");
  assert.equal(page.__statusText.get(), "HDC mode failed: -13", "refreshStatus() clobbered real IPC error code");
  mockRt.napiRc = 0;
  mockRt.statusOverrideRaw = null;

  // PERMANENT with biometric canceled MUST NOT call setHdcMode
  mockRt.napiCalls.length = 0;
  mockRt.authResultCode = 12500003;
  await page.switchHdcMode(3, 0, "PERMANENT");
  assert.equal(mockRt.authRequests.length, 1);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 0);

  // TTL 900s with biometric ATL3 SUCCESS calls setHdcMode(1, 900, 0)
  mockRt.authResultCode = 12500000;
  await page.switchHdcMode(1, 900, "TTL 900s");
  assert.deepEqual(mockRt.napiCalls.find((c) => c.fn === "setHdcMode").args, [1, 900, 0]);

  // App Profile allowSu=true with biometric canceled MUST NOT call upsertProfile
  mockRt.napiCalls.length = 0;
  mockRt.authResultCode = 12500003;
  await page.applyProfile(0);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  // Mid-auth profile mutation lock: toggling SU while biometric prompt is in-flight must be ignored
  mockRt.authResultCode = 12500000;
  mockRt.authDefer = true;
  const inflight = page.applyProfile(0);
  page.toggleProfileSu(0);
  assert.equal(page.__profileSuObs[0].get(), true, "toggleProfileSu must be locked while ATL3 prompt is active");
  mockRt.pendingAuthResolver();
  await inflight;
  mockRt.authDefer = false;
  assert.deepEqual(
    mockRt.napiCalls.find((c) => c.fn === "upsertProfile").args,
    [2000, "com.ohos.shell", true, false, "0x1ffffffffff"]
  );

  // App Profile error preservation when kernel node offline
  mockRt.napiRc = -13;
  mockRt.statusOverrideRaw = "{}";
  await page.applyProfile(1); // allowSu=false -> no biometric prompt
  assert.equal(page.__statusText.get(), "Profile update error: -13");
  mockRt.napiRc = 0;
  mockRt.statusOverrideRaw = null;

  // Module toggle calls setModuleEnabled
  page.toggleModule(0, false);
  assert.deepEqual(
    mockRt.napiCalls.find((c) => c.fn === "setModuleEnabled").args,
    ["unisu_font_pack", false]
  );

  // Empty ArkPosed scope MUST fail-closed cleanly on UI side (never sending "\n" -> -EINVAL)
  mockRt.napiCalls.length = 0;
  page.toggleScopeEntry(0); // disable com.uniohos.demo.target -> 0 enabled
  page.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.ok(page.__statusText.get().includes("non-system bundle"));
  page.toggleScopeEntry(0); // re-enable com.uniohos.demo.target

  // ArkPosed scope sync calls locked mergeModuleScope (never full-overwrite setModuleScope) and excludes core services
  page.scopeData.push({ bundleName: "samgr", enabled: true });
  page.__scopeEnabledObs.push(new globalThis.ObservedPropertySimplePU(true, page, "sTest"));
  page.syncArkPosedScope();
  const scopeCall = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(scopeCall, "syncArkPosedScope must call locked mergeModuleScope");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0, "UI must not full-overwrite via setModuleScope");
  assert.equal(scopeCall.args[0], "arkposed_core");
  assert.ok(scopeCall.args[1].includes("com.uniohos.demo.target"));
  assert.ok(!scopeCall.args[1].includes("samgr"), "Hard-excluded system service must never enter scope");
  assert.ok(page.__statusText.get().includes("synced (1 apps)"));

  // verifyHap bridge
  const vj = JSON.parse(page.verifyPackageIntegrity("/data/app/a.hap", "/data/ca.der", true, 1796515200));
  assert.equal(vj.ok, true);

  // Verify rendered UI button clicks work (tab switch + theme toggle)
  resetRenderLog();
  page.initialRender();
  const darkBtn = renderLog.buttons.find((b) => b.children.some((c) => c.kind === "Text" && c.text === "Dark"));
  assert.ok(darkBtn && typeof darkBtn.onClick === "function", "Header Dark/Light toggle button missing");
  darkBtn.onClick();
  assert.equal(safeBus.getDarkMode(), false);
  assert.equal(page.__darkMode.get(), false);
  safeBus.setDarkMode(true);

  const tab2Btn = renderLog.buttons.find((b) =>
    b.children.some((c) => c.kind === "Column" && c.children.some((t) => t.text === "Modules"))
  );
  assert.ok(tab2Btn && typeof tab2Btn.onClick === "function", "Modules nav tab button missing");
  tab2Btn.onClick();
  assert.equal(page.__currentTab.get(), 2);

  // Verify aboutToDisappear -> aboutToAppear idempotent listener re-attachment
  page.aboutToDisappear();
  page.aboutToAppear();
  safeBus.updateSafeArea(62, 24, 12, 0);
  assert.equal(page.__safeTopVp.get(), 62);
  safeBus.setDarkMode(false);
  assert.equal(page.__darkMode.get(), false);
  safeBus.setDarkMode(true);
  assert.equal(page.__darkMode.get(), true);

  page.aboutToBeDeleted();
});

await runCase("TEST_5_BOX_MODEL_LAYOUT_360VP_NARROW_LANDSCAPE_AND_ELDERCARE_175X", async () => {
  const viewports = [
    { name: "360x800@1.0x", widthVp: 360, fontScale: 1.0, leftVp: 0, rightVp: 0 },
    { name: "360x800@1.75x_eldercare", widthVp: 360, fontScale: 1.75, leftVp: 0, rightVp: 0 },
    { name: "320x700@1.1x_narrow", widthVp: 320, fontScale: 1.1, leftVp: 0, rightVp: 0 },
    { name: "800x360@1.25x_landscape_cutout", widthVp: 800, fontScale: 1.25, leftVp: 34, rightVp: 0 },
  ];
  const page = new Index(undefined, {});
  page.aboutToAppear();
  const defects = [];

  for (const vp of viewports) {
    safeBus.updateSafeArea(48, 24, vp.leftVp, vp.rightVp);
    for (let tab = 0; tab < 4; ++tab) {
      page.__currentTab.set(tab);
      resetRenderLog();
      page.initialRender();
      assert.equal(renderLog.stack.length, 0, `Unclosed stack at ${vp.name} tab=${tab}`);
      assert.equal(renderLog.roots.length, 1);
      auditLayoutTree(renderLog.roots[0], vp.widthVp, vp.fontScale, defects, `${vp.name}[tab${tab}]`);
    }
  }
  assert.deepEqual(defects, [], `Box-model layout defects detected:\n${defects.join("\n")}`);
  page.aboutToBeDeleted();
});

await runCase("TEST_6_BRIDGE_UNAVAILABLE_AND_KMOD_OFFLINE_TRUTHFUL_STATE", async () => {
  // 1. Live native bridge loaded (bridgeVersion="3.0.0") but kernel policy offline (error JSON / "{}")
  mockRt.staleBridge = false;
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -13,
    error_stage: "open_ctl",
  });
  const pageOff = new Index(undefined, {});
  pageOff.aboutToAppear();
  assert.equal(pageOff.__queryErrorText.get(), "Kernel policy node offline or unauthorized");
  assert.equal(pageOff.__statusText.get(), "Ready", "Query error must not pollute user action feedback");
  assert.equal(pageOff.__statusState.get(), "error");
  assert.equal(pageOff.__statusErrorCode.get(), -13);
  assert.equal(pageOff.__bridgeVer.get(), "3.0.0");
  assert.equal(pageOff.__kmodFlags.get(), 0, "offline kernel must not display synthetic kmod_flags 0xf");
  resetRenderLog();
  pageOff.initialRender();
  const textsOff = [];
  (function collect(n) {
    if (!n) return;
    if (n.kind === "Text") textsOff.push(n.text);
    for (const c of (n.children || [])) collect(c);
  })(renderLog.roots[0]);
  assert.ok(textsOff.some((t) => t === "Kernel policy node offline or unauthorized"), `missing query error banner: ${textsOff.join(" ; ")}`);
  assert.ok(textsOff.some((t) => t.includes("Telemetry: UNAVAILABLE")), `missing unavailable banner: ${textsOff.join(" ; ")}`);
  assert.ok(textsOff.some((t) => t.includes("Flags: N/A | Bridge: v3.0.0 [UNAVAILABLE]")), `unexpected textsOff: ${textsOff.join(" ; ")}`);
  assert.ok(textsOff.some((t) => t.includes("Profiles: N/A | Mounts: N/A")), `offline failure silently rendered zeros: ${textsOff.join(" ; ")}`);
  assert.ok(textsOff.some((t) => t.includes("HDC Direct Root: UNAVAILABLE")), `offline HDC silently rendered OFF: ${textsOff.join(" ; ")}`);
  pageOff.aboutToBeDeleted();

  // 2. Stale/mismatched module (e.g. zlib without getStatusJson/bridgeVersion) -> truthful offline version
  mockRt.staleBridge = true;
  mockRt.statusOverrideRaw = null;
  const pageStale = new Index(undefined, {});
  pageStale.aboutToAppear();
  assert.equal(pageStale.__queryErrorText.get(), "Native bridge unavailable");
  assert.equal(pageStale.__statusText.get(), "Ready");
  assert.equal(pageStale.__statusState.get(), "error");
  assert.equal(pageStale.__bridgeVer.get(), "unavailable");
  resetRenderLog();
  pageStale.initialRender();
  const textsStale = [];
  (function collect(n) {
    if (!n) return;
    if (n.kind === "Text") textsStale.push(n.text);
    for (const c of (n.children || [])) collect(c);
  })(renderLog.roots[0]);
  assert.ok(textsStale.some((t) => t === "Native bridge unavailable"));
  assert.ok(textsStale.some((t) => t.includes("Bridge: offline")), `stale bridge lied about version: ${textsStale.join(" ; ")}`);
  assert.ok(!textsStale.some((t) => t.includes("Bridge: v3.0.0")));
  pageStale.aboutToBeDeleted();
  mockRt.staleBridge = false;

  // 3. Partial/foreign module exposing bridgeVersion string without getStatusJson -> must NOT contradict banner
  mockRt.partialBridgeVer = "9.9.9";
  const pagePartial = new Index(undefined, {});
  pagePartial.aboutToAppear();
  assert.equal(pagePartial.__queryErrorText.get(), "Native bridge unavailable");
  assert.equal(pagePartial.__statusText.get(), "Ready");
  assert.equal(pagePartial.__bridgeVer.get(), "unavailable");
  resetRenderLog();
  pagePartial.initialRender();
  const textsPartial = [];
  (function collect(n) {
    if (!n) return;
    if (n.kind === "Text") textsPartial.push(n.text);
    for (const c of (n.children || [])) collect(c);
  })(renderLog.roots[0]);
  assert.ok(textsPartial.some((t) => t.includes("Bridge: offline")), `partial bridge lied: ${textsPartial.join(" ; ")}`);
  assert.ok(!textsPartial.some((t) => t.includes("9.9.9")));
  pagePartial.aboutToBeDeleted();
  mockRt.partialBridgeVer = null;
});

function collectAllRenderedTexts(root) {
  const out = [];
  (function walk(n) {
    if (!n) return;
    if (n.kind === "Text") out.push(n.text);
    for (const c of (n.children || [])) walk(c);
  })(root);
  return out;
}

await runCase("TEST_7_P1_15_STATUS_ERROR_STALE_CACHE_AND_PARTIAL_MOUNT_FAILURE", async () => {
  // 1. Initial load succeeds -> LIVE state with genuine values
  mockRt.napiState = {
    ok: true,
    status: "ok",
    error_code: 0,
    mounts_available: true,
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 2,
    active_mounts: 3,
    hdc_mode: "ttl",
    hdc_remaining_ms: 45000,
    safe_mode: 0,
    audit_count: 7,
  };
  const page = new Index(undefined, {});
  page.aboutToAppear();
  assert.equal(page.__statusState.get(), "ok");
  assert.equal(page.__mountsAvailable.get(), true);
  assert.equal(page.__queryErrorText.get(), "");
  // Record an independent user action feedback and verify query failures/recoveries never clobber it
  page.toggleModule(0, false);
  const expectedActionMsg = "Module unisu_font_pack: disabled (reboot to apply)";
  assert.equal(page.__statusText.get(), expectedActionMsg);
  resetRenderLog();
  page.initialRender();
  let texts = collectAllRenderedTexts(renderLog.roots[0]);
  assert.ok(texts.some((t) => t === "Telemetry: LIVE"));
  assert.ok(texts.some((t) => t.includes("Profiles: 2 | Mounts: 3")));
  assert.ok(texts.some((t) => t === expectedActionMsg));
  assert.ok(!texts.some((t) => t.includes("[STALE]")));

  // 2. Subsequent query fails at GET_MOUNT_AT -> transitions to STALE CACHE, never fabricates Mounts: 0
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -5,
    error_stage: "get_mount_at",
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 2,
    active_mounts: null,
    mounts_available: false,
    hdc_mode: "ttl",
    hdc_remaining_ms: 45000,
    safe_mode: 0,
    audit_count: 7,
  });
  page.refreshStatus();
  assert.equal(page.__statusState.get(), "stale");
  assert.equal(page.__statusErrorCode.get(), -5);
  assert.equal(page.__statusErrorDetail.get(), "get_mount_at");
  assert.equal(page.__mountsAvailable.get(), false);
  assert.ok(page.__queryErrorText.get().includes("stale snapshot"));
  assert.equal(page.__statusText.get(), expectedActionMsg, "Query error must not overwrite user action feedback");
  resetRenderLog();
  page.initialRender();
  texts = collectAllRenderedTexts(renderLog.roots[0]);
  assert.ok(texts.some((t) => t.includes("Telemetry: STALE CACHE (err -5, get_mount_at)")), `got: ${texts.join(" ; ")}`);
  assert.ok(texts.some((t) => t.includes("Status query failed (get_mount_at, err -5); showing stale snapshot")));
  assert.ok(texts.some((t) => t.includes("Profiles: 2 | Mounts: N/A") && t.includes("[STALE]")), `got: ${texts.join(" ; ")}`);
  assert.ok(texts.some((t) => t.includes("HDC Direct Root: TTL") && t.includes("[STALE]")));
  assert.ok(texts.some((t) => t === expectedActionMsg));

  // 3. Recovery (stale -> ok) with genuine 0 mounts -> returns to LIVE, clears stale error text completely
  mockRt.statusOverrideRaw = null;
  mockRt.napiState.active_mounts = 0;
  page.refreshStatus();
  assert.equal(page.__statusState.get(), "ok");
  assert.equal(page.__mountsAvailable.get(), true);
  assert.equal(page.__queryErrorText.get(), "", "Recovered LIVE status must clear stale query error text");
  assert.equal(page.__statusText.get(), expectedActionMsg, "Recovery must preserve independent user action feedback");
  resetRenderLog();
  page.initialRender();
  texts = collectAllRenderedTexts(renderLog.roots[0]);
  assert.ok(texts.some((t) => t === "Telemetry: LIVE"));
  assert.ok(texts.some((t) => t.includes("Profiles: 2 | Mounts: 0") && !t.includes("[STALE]")));
  assert.ok(texts.some((t) => t === expectedActionMsg));
  assert.ok(!texts.some((t) => t.includes("stale snapshot")), `Stale error text lingered alongside LIVE: ${texts.join(" ; ")}`);
  assert.ok(!texts.some((t) => t.includes("Status query failed")), `Query failure lingered alongside LIVE: ${texts.join(" ; ")}`);
  assert.ok(!texts.some((t) => t.includes("offline") || t.includes("UNAVAILABLE") || t.includes("[STALE]")));
  page.aboutToBeDeleted();

  // 4. Recovery (error -> ok): start offline/error, verify UNAVAILABLE + offline notice, then recover cleanly
  mockRt.statusOverrideRaw = JSON.stringify({
    ok: false,
    status: "error",
    error_code: -13,
    error_stage: "open_ctl",
  });
  const pageRec = new Index(undefined, {});
  pageRec.aboutToAppear();
  assert.equal(pageRec.__statusState.get(), "error");
  assert.equal(pageRec.__queryErrorText.get(), "Kernel policy node offline or unauthorized");
  assert.equal(pageRec.__statusText.get(), "Ready");
  pageRec.toggleModule(1, false);
  const recActionMsg = "Module arkposed_core: disabled (reboot to apply)";
  assert.equal(pageRec.__statusText.get(), recActionMsg);
  resetRenderLog();
  pageRec.initialRender();
  texts = collectAllRenderedTexts(renderLog.roots[0]);
  assert.ok(texts.some((t) => t.includes("Telemetry: UNAVAILABLE")));
  assert.ok(texts.some((t) => t === "Kernel policy node offline or unauthorized"));
  assert.ok(texts.some((t) => t === recActionMsg));

  mockRt.statusOverrideRaw = null;
  mockRt.napiState.active_mounts = 4;
  pageRec.refreshStatus();
  assert.equal(pageRec.__statusState.get(), "ok");
  assert.equal(pageRec.__queryErrorText.get(), "", "error -> ok recovery must clear offline query error text");
  assert.equal(pageRec.__statusText.get(), recActionMsg);
  resetRenderLog();
  pageRec.initialRender();
  texts = collectAllRenderedTexts(renderLog.roots[0]);
  assert.ok(texts.some((t) => t === "Telemetry: LIVE"));
  assert.ok(texts.some((t) => t.includes("Profiles: 2 | Mounts: 4") && !t.includes("[STALE]")));
  assert.ok(texts.some((t) => t === recActionMsg));
  assert.ok(!texts.some((t) => t.includes("Kernel policy node offline")), `Offline error lingered with LIVE: ${texts.join(" ; ")}`);
  assert.ok(!texts.some((t) => t.includes("UNAVAILABLE") || t.includes("offline") || t.includes("stale snapshot")));
  pageRec.aboutToBeDeleted();
});

await runCase("TEST_8_P1_16_SCOPE_LOAD_AND_DIFFERENTIAL_MERGE_PRESERVES_EXTRA_RULES", async () => {
  // Pre-seed persisted spawnisk/scope.conf with rich extra entries NOT present in UI static sample list
  mockRt.persistedScopeText = [
    "# custom user scope",
    "bundle:com.vendor.extra",
    "uid:20020999",
    "deny_bundle:com.vendor.bank",
    "com.custom.keep.app",
    "",
  ].join("\n");

  const page = new Index(undefined, {});
  page.aboutToAppear();

  // Sample entry com.uniohos.demo.target is NOT in persisted file, so UI MUST sync it to false
  assert.equal(page.__scopeEnabledObs[0].get(), false);
  assert.equal(page.__scopeEnabledObs[1].get(), false);
  assert.equal(page.__extraScopeCount.get(), 4, "4 external persisted rules must be tracked");

  // User edits ONLY 1 entry (enables com.example.cleanapp) and saves via locked mergeModuleScope
  mockRt.napiCalls.length = 0;
  page.toggleScopeEntry(1);
  assert.equal(page.__scopeEnabledObs[1].get(), true);
  page.syncArkPosedScope();

  const save1 = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(save1, "mergeModuleScope must be invoked");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0, "Must never call full-overwrite setModuleScope");
  assert.equal(save1.args[0], "arkposed_core");
  assert.equal(save1.args[1], "com.example.cleanapp\n");
  assert.equal(save1.args[2], "");
  const written1 = mockRt.persistedScopeText;
  assert.ok(written1.includes("# custom user scope\n"), "Comment rule lost");
  assert.ok(written1.includes("bundle:com.vendor.extra\n"), "Extra bundle: rule lost");
  assert.ok(written1.includes("uid:20020999\n"), "Extra uid: rule lost");
  assert.ok(written1.includes("deny_bundle:com.vendor.bank\n"), "Extra deny_bundle: rule lost");
  assert.ok(written1.includes("com.custom.keep.app\n"), "Extra bare bundle lost");
  assert.ok(written1.includes("com.example.cleanapp\n"), "Edited bundle not added");
  assert.ok(!written1.includes("com.uniohos.demo.target"), "Unedited static sample bundle leaked into config");

  // User disables com.example.cleanapp again -> all extra rules MUST remain 100% intact
  mockRt.napiCalls.length = 0;
  page.toggleScopeEntry(1);
  page.syncArkPosedScope();
  const save2 = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(save2);
  assert.equal(save2.args[1], "");
  assert.equal(save2.args[2], "com.example.cleanapp\n");
  const written2 = mockRt.persistedScopeText;
  assert.ok(written2.includes("bundle:com.vendor.extra\n"));
  assert.ok(written2.includes("uid:20020999\n"));
  assert.ok(written2.includes("deny_bundle:com.vendor.bank\n"));
  assert.ok(written2.includes("com.custom.keep.app\n"));
  assert.ok(!written2.includes("com.example.cleanapp"));

  // Concurrent Client A & Client B interleaved UI updates MUST preserve BOTH clients' edits
  const pageA = new Index(undefined, {});
  const pageB = new Index(undefined, {});
  pageA.aboutToAppear();
  pageB.aboutToAppear();
  mockRt.napiCalls.length = 0;
  pageA.toggleScopeEntry(0); // Client A enables com.uniohos.demo.target
  pageB.toggleScopeEntry(1); // Client B enables com.example.cleanapp
  pageA.syncArkPosedScope();
  pageB.syncArkPosedScope(); // Client B saves WITHOUT reloading first -> locked native merge preserves A's edit!
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 2);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  const mergedConc = mockRt.persistedScopeText;
  assert.ok(mergedConc.includes("# custom user scope\n"));
  assert.ok(mergedConc.includes("bundle:com.vendor.extra\n"));
  assert.ok(mergedConc.includes("uid:20020999\n"));
  assert.ok(mergedConc.includes("deny_bundle:com.vendor.bank\n"));
  assert.ok(mergedConc.includes("com.custom.keep.app\n"));
  assert.ok(mergedConc.includes("com.uniohos.demo.target\n"), "Client A edit was clobbered by Client B");
  assert.ok(mergedConc.includes("com.example.cleanapp\n"), "Client B edit missing");
  // Client B refreshed from persisted state after merge -> now sees Client A's edit too
  assert.equal(pageB.__scopeEnabledObs[0].get(), true);
  assert.equal(pageB.__scopeEnabledObs[1].get(), true);
  pageA.aboutToBeDeleted();
  pageB.aboutToBeDeleted();

  // Fail-closed: if native merge fails reading persisted scope (-13), file stays untouched and UI surfaces error
  const beforeFail = mockRt.persistedScopeText;
  mockRt.napiCalls.length = 0;
  mockRt.persistedScopeErrorCode = -13;
  page.toggleScopeEntry(0);
  page.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.equal(mockRt.persistedScopeText, beforeFail);
  assert.ok(page.__statusText.get().includes("ArkPosed scope error: -13"));

  page.aboutToBeDeleted();
});

await runCase("TEST_9_P1_17_BIOMETRIC_TIMEOUT_DISAPPEAR_CLEANUP_AND_REENTRANCY", async () => {
  // 1. Direct BiometricGate bounded timeout cleans timer, cancels native auth, detaches listener
  mockRt.authNeverResolve = true;
  let observedStatus = "";
  const t0 = Date.now();
  const timedOutOk = await BiometricGate.authenticateForPrivilegedAction("Timeout Check", {
    timeoutMs: 35,
    onStatus: (st) => { observedStatus = st; },
  });
  const elapsed = Date.now() - t0;
  assert.equal(timedOutOk, false);
  assert.equal(observedStatus, "timeout");
  assert.ok(elapsed >= 20 && elapsed < 2000, `Unexpected timeout duration: ${elapsed}ms`);
  assert.equal(mockRt.authRequests.length, 1);
  assert.equal(mockRt.authRequests[0].cancelCalled, true, "Timeout must cancel native userAuth instance");
  assert.equal(mockRt.authRequests[0].offCalled, true, "Timeout must detach result listener");
  // Late callback after timeout MUST be safely ignored
  mockRt.authResultCode = 12500000;
  if (mockRt.pendingAuthResolver) mockRt.pendingAuthResolver();

  // 2. Pre-canceled AuthCancelToken short-circuits without creating userAuth instance
  mockRt.authRequests.length = 0;
  const preTok = new AuthCancelToken();
  preTok.cancel();
  let preStatus = "";
  assert.equal(
    await BiometricGate.authenticateForPrivilegedAction("Pre-canceled", {
      cancelToken: preTok,
      onStatus: (st) => { preStatus = st; },
    }),
    false
  );
  assert.equal(preStatus, "disposed");
  assert.equal(mockRt.authRequests.length, 0);

  // 3. Index timeout converges __authBusy back to false and prevents stuck UI
  const page = new Index(undefined, {});
  page.aboutToAppear();
  page.setAuthTimeoutMs(35);
  mockRt.napiCalls.length = 0;
  mockRt.authNeverResolve = true;
  await page.switchHdcMode(3, 0, "PERMANENT");
  assert.equal(page.__authBusy.get(), false, "__authBusy must reset after timeout");
  assert.equal(page.__statusText.get(), "Biometric ATL3 check timed out");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 0);

  // 4. Reentrancy guard: duplicate triggers during in-flight auth only issue 1 userAuth & 1 IPC
  mockRt.authNeverResolve = false;
  mockRt.authDefer = true;
  mockRt.authResultCode = 12500000;
  mockRt.authRequests.length = 0;
  mockRt.napiCalls.length = 0;
  page.setAuthTimeoutMs(5000);
  const p1 = page.switchHdcMode(2, 0, "BOOT");
  const p2 = page.switchHdcMode(3, 0, "PERMANENT");
  const p3 = page.applyProfile(0);
  assert.equal(mockRt.authRequests.length, 1, "Concurrent duplicate triggers must not spawn multiple prompts");
  assert.equal(page.__authBusy.get(), true);
  mockRt.pendingAuthResolver();
  await Promise.all([p1, p2, p3]);
  assert.equal(page.__authBusy.get(), false);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 1);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);

  // 5. aboutToDisappear() during in-flight auth cancels auth, detaches listeners, & ignores late SUCCESS
  mockRt.authDefer = true;
  mockRt.authRequests.length = 0;
  mockRt.napiCalls.length = 0;
  const statusBeforeDisappear = page.__statusText.get();
  const pDisappear = page.switchHdcMode(3, 0, "PERMANENT");
  assert.equal(mockRt.authRequests.length, 1);
  assert.equal(page.__authBusy.get(), true);
  const lateResolve1 = mockRt.pendingAuthResolver;

  page.aboutToDisappear();
  assert.equal(mockRt.authRequests[0].cancelCalled, true, "aboutToDisappear must cancel active auth");
  assert.equal(mockRt.authRequests[0].offCalled, true, "aboutToDisappear must detach auth listener");
  assert.equal(page.__authBusy.get(), false, "aboutToDisappear must clear __authBusy");

  // SafeArea / DarkMode broadcasts after disappear must not mutate disappeared page
  const topBefore = page.__safeTopVp.get();
  safeBus.updateSafeArea(99, 99, 0, 0);
  assert.equal(page.__safeTopVp.get(), topBefore);

  // Late SUCCESS callback after disappear MUST NOT invoke setHdcMode or mutate status
  mockRt.authResultCode = 12500000;
  if (lateResolve1) lateResolve1();
  await pDisappear;
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setHdcMode").length, 0);
  assert.equal(page.__statusText.get(), statusBeforeDisappear);

  // 6. Re-appear works cleanly, then aboutToBeDeleted() blocks ALL post-destruction state mutations
  page.aboutToAppear();
  mockRt.authRequests.length = 0;
  mockRt.napiCalls.length = 0;
  const pDel = page.applyProfile(0);
  assert.equal(mockRt.authRequests.length, 1);
  const lateResolve2 = mockRt.pendingAuthResolver;
  page.aboutToBeDeleted();

  let postDeleteMutations = 0;
  for (const obs of page.obsList) {
    obs.set = () => { postDeleteMutations += 1; };
  }
  if (lateResolve2) lateResolve2();
  await pDel;
  assert.equal(mockRt.authRequests[0].cancelCalled, true);
  assert.equal(mockRt.authRequests[0].offCalled, true);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "upsertProfile").length, 0);
  assert.equal(postDeleteMutations, 0, "Destroyed page received state mutation from dangling auth Promise");
});

await runCase("TEST_10_P1_16_FIRST_LOAD_FAILURE_RECOVERY_NO_DEFAULT_CLOBBER", async () => {
  // Initial scope read fails (-13 EACCES) -> page enters explicit 'load_failed' state
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = -13;

  const pageB = new Index(undefined, {});
  pageB.aboutToAppear();
  assert.equal(pageB.__scopeLoadState.get(), "load_failed", "Failed initial load must enter load_failed state");
  assert.ok(
    pageB.__scopeLoadErrorText.get().includes("load failed") &&
    pageB.__scopeLoadErrorText.get().includes("-13"),
    `Missing explicit scope load error banner: ${pageB.__scopeLoadErrorText.get()}`
  );

  // Render ArkPosed tab and verify load failure error is visible on page
  pageB.__currentTab.set(3);
  resetRenderLog();
  pageB.initialRender();
  const failTexts = collectAllRenderedTexts(renderLog.roots[0]);
  assert.ok(failTexts.some((t) => t.includes("ArkPosed scope load failed (err -13)")));

  // Direct save while load_failed MUST be rejected without invoking mergeModuleScope/setModuleScope
  mockRt.napiCalls.length = 0;
  pageB.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.equal(mockRt.persistedScopeText, null, "Unedited default com.uniohos.demo.target must never be written on load_failed");
  assert.ok(pageB.__statusText.get().includes("reload before saving"));

  // Even after user edits another bundle while load_failed, save MUST stay blocked until reload succeeds
  pageB.toggleScopeEntry(1); // enable com.example.cleanapp
  mockRt.napiCalls.length = 0;
  pageB.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.equal(mockRt.persistedScopeText, null);

  // Concurrent client creates spawnisk/scope.conf WITHOUT com.uniohos.demo.target, and I/O recovers
  mockRt.persistedScopeErrorCode = 0;
  mockRt.persistedScopeText = [
    "# peer client config",
    "uid:20020777",
    "bundle:com.peer.trusted.app",
    "",
  ].join("\n");

  // Page B reloads to recover -> transitions to 'loaded', clears load error, syncs unedited default to false,
  // while preserving user's explicit edit on com.example.cleanapp
  assert.equal(pageB.loadArkPosedScope(), true);
  assert.equal(pageB.__scopeLoadState.get(), "loaded");
  assert.equal(pageB.__scopeLoadErrorText.get(), "");
  assert.equal(pageB.__scopeEnabledObs[0].get(), false, "Unedited default entry must reflect disk absence");
  assert.equal(pageB.__scopeEnabledObs[1].get(), true, "Explicit user edit must be preserved across reload recovery");

  // Saving after reload submits ONLY the explicit user edit (com.example.cleanapp)
  mockRt.napiCalls.length = 0;
  pageB.syncArkPosedScope();
  const mergeCall = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(mergeCall, "Recovered save must use locked mergeModuleScope");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.equal(mergeCall.args[1], "com.example.cleanapp\n");
  assert.equal(mergeCall.args[2], "");

  // Disk preserves concurrent client's config + Page B's edit, and NEVER writes com.uniohos.demo.target
  const finalDisk = mockRt.persistedScopeText;
  assert.ok(finalDisk.includes("# peer client config\n"));
  assert.ok(finalDisk.includes("uid:20020777\n"));
  assert.ok(finalDisk.includes("bundle:com.peer.trusted.app\n"));
  assert.ok(finalDisk.includes("com.example.cleanapp\n"));
  assert.ok(!finalDisk.includes("com.uniohos.demo.target"), "Unedited default leaked after load failure recovery");

  pageB.aboutToBeDeleted();
});

await runCase("TEST_11_P1_16_ABSENT_CONCURRENT_CREATION_NO_DEFAULT_WRITEBACK", async () => {
  // Page B loads when spawnisk/scope.conf is confirmed absent (-ENOENT -> ok:true, exists:false)
  mockRt.persistedScopeText = null;
  mockRt.persistedScopeErrorCode = 0;

  const pageB = new Index(undefined, {});
  pageB.aboutToAppear();
  assert.equal(pageB.__scopeLoadState.get(), "absent", "Confirmed ENOENT must enter explicit absent state");
  assert.equal(pageB.__scopeLoadErrorText.get(), "");

  // Saving with zero user edits in absent state must NOT write unedited default com.uniohos.demo.target
  mockRt.napiCalls.length = 0;
  pageB.syncArkPosedScope();
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "mergeModuleScope").length, 0);
  assert.equal(mockRt.persistedScopeText, null);

  // Concurrent client now creates spawnisk/scope.conf EXCLUDING com.uniohos.demo.target
  mockRt.persistedScopeText = [
    "# created concurrently by client A",
    "deny_bundle:com.vendor.bank",
    "com.peer.concurrent.app",
    "",
  ].join("\n");

  // Page B edits ONLY com.example.cleanapp (never touching com.uniohos.demo.target) and saves
  mockRt.napiCalls.length = 0;
  pageB.toggleScopeEntry(1);
  pageB.syncArkPosedScope();
  const mergeCall = mockRt.napiCalls.find((c) => c.fn === "mergeModuleScope");
  assert.ok(mergeCall, "Absent-state save must invoke locked mergeModuleScope");
  assert.equal(mockRt.napiCalls.filter((c) => c.fn === "setModuleScope").length, 0);
  assert.equal(mergeCall.args[0], "arkposed_core");
  assert.equal(mergeCall.args[1], "com.example.cleanapp\n", "Only user-edited bundle may be enabled");
  assert.equal(mergeCall.args[2], "");

  // Native merge preserves concurrent client's config + Page B's edit and NEVER re-injects com.uniohos.demo.target
  const finalDisk = mockRt.persistedScopeText;
  assert.ok(finalDisk.includes("# created concurrently by client A\n"));
  assert.ok(finalDisk.includes("deny_bundle:com.vendor.bank\n"));
  assert.ok(finalDisk.includes("com.peer.concurrent.app\n"));
  assert.ok(finalDisk.includes("com.example.cleanapp\n"));
  assert.ok(
    !finalDisk.includes("com.uniohos.demo.target"),
    `Unedited default com.uniohos.demo.target was written back over concurrent creation:\n${finalDisk}`
  );
  // After reload, Page B transitions to 'loaded' and accurately reflects disk state
  assert.equal(pageB.__scopeLoadState.get(), "loaded");
  assert.equal(pageB.__scopeEnabledObs[0].get(), false);
  assert.equal(pageB.__scopeEnabledObs[1].get(), true);

  pageB.aboutToBeDeleted();
});

console.log(`UNISU_MANAGER_ARKTS_UI_TESTS_PASS=${passed}`);
