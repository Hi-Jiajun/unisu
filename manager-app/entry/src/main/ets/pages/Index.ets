// SPDX-License-Identifier: Apache-2.0
/*
 * Index.ets - Four-Tab HarmonyOS NEXT Stage UI (ArkUI ViewPU) for UniSU,
 * Spawnisk & ArkPosed:
 *   Tab 0: Overview & 4-Mode HDC Direct Root Gate (ATL3 biometric protected)
 *   Tab 1: 4D App Profiles (SU / Umount / Caps)
 *   Tab 2: Systemless Modules
 *   Tab 3: ArkPosed Per-App Scope Isolation (API 101)
 *
 * Pure es2abc-compilable ArkUI ViewPU with OLED dark theme default and
 * four-edge cutout / navigation-bar safe-area adaptation.
 */
import mgrNapi from "@app:com.uniohos.unisu/entry/unisu_mgr_napi";
import { BiometricGate, AuthCancelToken, DEFAULT_AUTH_TIMEOUT_MS } from "../security/BiometricGate";
import type { AuthStatus } from "../security/BiometricGate";
import {
  getSafeTopVp,
  getSafeBottomVp,
  getSafeLeftVp,
  getSafeRightVp,
  getDarkMode,
  setDarkMode,
  getThemePalette,
  addSafeAreaListener,
  removeSafeAreaListener,
  addDarkModeListener,
  removeDarkModeListener
} from "../model/SafeAreaBus";
import type { ThemePalette } from "../model/SafeAreaBus";

declare const ViewPU: any;
declare const ObservedPropertySimplePU: any;
declare const SubscriberManager: any;
declare const Column: any;
declare const Row: any;
declare const Scroll: any;
declare const Text: any;
declare const Button: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
declare const FlexAlign: any;
declare const FontWeight: any;
declare const Visibility: any;
declare const ButtonType: any;
declare const TextOverflow: any;
declare const WordBreak: any;
declare const Alignment: any;
declare const BarState: any;
declare const EdgeEffect: any;
declare const registerNamedRoute: any;

if (typeof ViewPU !== "undefined" && !("finalizeConstruction" in ViewPU.prototype)) {
  Reflect.set(ViewPU.prototype, "finalizeConstruction", function () {});
}

export type StatusQueryState = "ok" | "error" | "stale";
export type ScopeLoadState = "loaded" | "absent" | "load_failed";
export type ScopeEditIntent = "enable" | "disable";

export interface StatusSnapshot {
  ok?: boolean;
  status?: string;
  error_code?: number;
  error_stage?: string;
  mounts_available?: boolean;
  abi_version: number;
  kmod_flags: number;
  active_profiles: number;
  active_mounts: number | null;
  hdc_mode: string;
  hdc_remaining_ms: number;
  safe_mode: number;
  audit_count: number;
}

interface PersistedScopeReadResult {
  available: boolean;
  ok: boolean;
  exists: boolean;
  lines: string[];
  errorCode: number;
}

export interface AppProfileItem {
  uid: number;
  bundleName: string;
  allowSu: boolean;
  unmountModules: boolean;
  capsHex: string;
}

export interface ModuleItem {
  id: string;
  kind: string;
  enabled: boolean;
}

export interface ScopeEntry {
  bundleName: string;
  enabled: boolean;
}

const HARD_EXCLUDED_SERVICES: string[] = [
  "init",
  "samgr",
  "accesstoken_service",
  "storage_daemon"
];

const HDC_MODE_ITEMS: Array<{ mode: number; ttlSec: number; label: string; shortLabel: string }> = [
  { mode: 0, ttlSec: 0, label: "OFF", shortLabel: "OFF" },
  { mode: 1, ttlSec: 900, label: "TTL 900s", shortLabel: "TTL 15m" },
  { mode: 2, ttlSec: 0, label: "BOOT", shortLabel: "BOOT" },
  { mode: 3, ttlSec: 0, label: "PERMANENT", shortLabel: "PERM" }
];

const TAB_SPECS: Array<{ idx: number; tag: string; title: string }> = [
  { idx: 0, tag: "OV", title: "Overview" },
  { idx: 1, tag: "PR", title: "Profiles" },
  { idx: 2, tag: "MD", title: "Modules" },
  { idx: 3, tag: "AP", title: "ArkPosed" }
];

function defaultSnapshot(): StatusSnapshot {
  return {
    abi_version: 2,
    kmod_flags: 0,
    active_profiles: 0,
    active_mounts: 0,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 0
  };
}

function isHardExcludedTarget(name: string): boolean {
  const clean = name.trim();
  if (clean.length === 0) return true;
  for (let i = 0; i < HARD_EXCLUDED_SERVICES.length; ++i) {
    if (HARD_EXCLUDED_SERVICES[i] === clean) {
      return true;
    }
  }
  return false;
}

function parseScopeRuleBundle(trimmedLine: string): string | null {
  if (trimmedLine.length === 0 || trimmedLine.startsWith("#")) {
    return null;
  }
  if (trimmedLine.startsWith("bundle:")) {
    const val = trimmedLine.slice(7).trim();
    if (val.length === 0 || val === "*") {
      return null;
    }
    return val;
  }
  if (trimmedLine.indexOf(":") >= 0 || trimmedLine === "*") {
    return null;
  }
  return trimmedLine;
}

function isPositiveScopeLine(trimmedLine: string): boolean {
  if (trimmedLine.length === 0 || trimmedLine.startsWith("#")) {
    return false;
  }
  if (trimmedLine.startsWith("deny_bundle:") || trimmedLine.startsWith("deny_uid:")) {
    return false;
  }
  const bn = parseScopeRuleBundle(trimmedLine);
  if (bn !== null) {
    return !isHardExcludedTarget(bn);
  }
  return true;
}

function isFiniteNum(v: any): boolean {
  return typeof v === "number" && Number.isFinite(v);
}

export class Index extends ViewPU {
  private obsList: any[];
  private safeAreaCb: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeCb: ((dark: boolean) => void) | undefined = undefined;

  private pageAlive: boolean = true;
  private pageDeleted: boolean = false;
  private pageEpoch: number = 1;
  private activeAuthToken: AuthCancelToken | undefined = undefined;
  private activeAuthSeq: number = 0;
  private authTimeoutMs: number = DEFAULT_AUTH_TIMEOUT_MS;
  private hasValidSnapshot: boolean = false;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;

  private __currentTab: any;
  private __statusText: any;
  private __queryErrorText: any;
  private __statusState: any;
  private __statusErrorCode: any;
  private __statusErrorDetail: any;
  private __mountsAvailable: any;
  private __bridgeVer: any;
  private __abiVersion: any;
  private __kmodFlags: any;
  private __activeProfiles: any;
  private __activeMounts: any;
  private __hdcMode: any;
  private __hdcRemainingMs: any;
  private __safeMode: any;
  private __auditCount: any;
  private __authBusy: any;

  private profilesData: AppProfileItem[];
  private __profileSuObs: any[];
  private __profileUmountObs: any[];

  private modulesData: ModuleItem[];
  private __moduleEnabledObs: any[];

  private scopeData: ScopeEntry[];
  private __scopeEnabledObs: any[];
  private __extraScopeCount: any;
  private __scopeLoadState: any;
  private __scopeLoadErrorText: any;
  private userEditedScopeEntries: Record<string, ScopeEditIntent>;
  private scopeLoadState: ScopeLoadState;
  private scopeLoadErrorCode: number;
  private persistedScopeLines: string[];

  constructor(
    parent: any,
    params: any,
    __localStorage?: any,
    elmtId: number = -1,
    paramsLambda?: any,
    extraInfo?: any
  ) {
    super(parent, __localStorage, elmtId, extraInfo);
    if (typeof paramsLambda === "function") {
      (this as any).paramsGenerator_ = paramsLambda;
    }

    this.obsList = [];
    this.__safeTopVp = this.mkObs(getSafeTopVp(), "safeTopVp");
    this.__safeBottomVp = this.mkObs(getSafeBottomVp(), "safeBottomVp");
    this.__safeLeftVp = this.mkObs(getSafeLeftVp(), "safeLeftVp");
    this.__safeRightVp = this.mkObs(getSafeRightVp(), "safeRightVp");
    this.__darkMode = this.mkObs(getDarkMode(), "darkMode");

    this.__currentTab = this.mkObs(0, "currentTab");
    this.__statusText = this.mkObs("Ready", "statusText");
    this.__queryErrorText = this.mkObs("", "queryErrorText");
    this.__statusState = this.mkObs("error", "statusState");
    this.__statusErrorCode = this.mkObs(0, "statusErrorCode");
    this.__statusErrorDetail = this.mkObs("not_loaded", "statusErrorDetail");
    this.__mountsAvailable = this.mkObs(false, "mountsAvailable");

    let bVer = "unavailable";
    try {
      if (mgrNapi && typeof mgrNapi.getStatusJson === "function" &&
          typeof mgrNapi.bridgeVersion === "string" && mgrNapi.bridgeVersion.length > 0) {
        bVer = mgrNapi.bridgeVersion;
      }
    } catch (_eVer) {
    }
    this.__bridgeVer = this.mkObs(bVer, "bridgeVer");

    const snap = defaultSnapshot();
    this.__abiVersion = this.mkObs(snap.abi_version, "abiVersion");
    this.__kmodFlags = this.mkObs(snap.kmod_flags, "kmodFlags");
    this.__activeProfiles = this.mkObs(snap.active_profiles, "activeProfiles");
    this.__activeMounts = this.mkObs(snap.active_mounts, "activeMounts");
    this.__hdcMode = this.mkObs(snap.hdc_mode, "hdcMode");
    this.__hdcRemainingMs = this.mkObs(snap.hdc_remaining_ms, "hdcRemainingMs");
    this.__safeMode = this.mkObs(snap.safe_mode, "safeMode");
    this.__auditCount = this.mkObs(snap.audit_count, "auditCount");
    this.__authBusy = this.mkObs(false, "authBusy");

    this.profilesData = [
      { uid: 2000, bundleName: "com.ohos.shell", allowSu: true, unmountModules: false, capsHex: "0x1ffffffffff" },
      { uid: 20020100, bundleName: "com.example.cleanapp", allowSu: false, unmountModules: true, capsHex: "0x0" }
    ];
    this.__profileSuObs = [];
    this.__profileUmountObs = [];
    for (let i = 0; i < this.profilesData.length; ++i) {
      this.__profileSuObs.push(this.mkObs(this.profilesData[i].allowSu, "profSu" + String(i)));
      this.__profileUmountObs.push(this.mkObs(this.profilesData[i].unmountModules, "profUm" + String(i)));
    }

    this.modulesData = [
      { id: "unisu_font_pack", kind: "Systemless Leaf", enabled: true },
      { id: "arkposed_core", kind: "Spawnisk + ArkPosed", enabled: true }
    ];
    this.__moduleEnabledObs = [];
    for (let j = 0; j < this.modulesData.length; ++j) {
      this.__moduleEnabledObs.push(this.mkObs(this.modulesData[j].enabled, "modEn" + String(j)));
    }

    this.scopeData = [
      { bundleName: "com.uniohos.demo.target", enabled: true },
      { bundleName: "com.example.cleanapp", enabled: false }
    ];
    this.__scopeEnabledObs = [];
    for (let k = 0; k < this.scopeData.length; ++k) {
      this.__scopeEnabledObs.push(this.mkObs(this.scopeData[k].enabled, "scopeEn" + String(k)));
    }
    this.__extraScopeCount = this.mkObs(0, "extraScopeCount");
    this.__scopeLoadState = this.mkObs("load_failed", "scopeLoadState");
    this.__scopeLoadErrorText = this.mkObs("", "scopeLoadErrorText");
    this.userEditedScopeEntries = {};
    this.scopeLoadState = "load_failed";
    this.scopeLoadErrorCode = 0;
    this.persistedScopeLines = [];

    this.safeAreaCb = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
      if (!this.pageAlive || this.pageDeleted) return;
      this.__safeTopVp.set(topVp);
      this.__safeBottomVp.set(botVp);
      this.__safeLeftVp.set(leftVp);
      this.__safeRightVp.set(rightVp);
    };
    addSafeAreaListener(this.safeAreaCb);

    this.darkModeCb = (dark: boolean) => {
      if (!this.pageAlive || this.pageDeleted) return;
      this.__darkMode.set(dark);
    };
    addDarkModeListener(this.darkModeCb);

    this.setInitiallyProvidedValue(params);
    if (typeof (this as any).finalizeConstruction === "function") {
      (this as any).finalizeConstruction();
    }
  }

  private mkObs(initVal: any, name: string): any {
    const p = new ObservedPropertySimplePU(initVal, this, name);
    this.obsList.push(p);
    return p;
  }

  private pal(): ThemePalette {
    return getThemePalette(Boolean(this.__darkMode.get()));
  }

  setInitiallyProvidedValue(_params: any): void {}
  updateStateVars(_params: any): void {}

  purgeVariableDependenciesOnElmtId(rmElmtId: number): void {
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].purgeDependencyOnElmtId(rmElmtId);
    }
  }

  public setAuthTimeoutMs(timeoutMs: number): void {
    if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      this.authTimeoutMs = timeoutMs;
    }
  }

  private cleanupActiveAuthAndListeners(isDeleting: boolean): void {
    this.pageAlive = false;
    if (isDeleting) {
      this.pageDeleted = true;
    }
    this.pageEpoch += 1;
    removeSafeAreaListener(this.safeAreaCb);
    removeDarkModeListener(this.darkModeCb);
    if (this.activeAuthToken) {
      const tok = this.activeAuthToken;
      this.activeAuthToken = undefined;
      tok.cancel();
    }
    if (!isDeleting) {
      this.__authBusy.set(false);
    }
  }

  aboutToAppear(): void {
    if (this.pageDeleted) return;
    this.pageAlive = true;
    this.pageEpoch += 1;
    if (this.safeAreaCb) {
      addSafeAreaListener(this.safeAreaCb);
    }
    if (this.darkModeCb) {
      addDarkModeListener(this.darkModeCb);
    }
    this.refreshStatus();
    const scopeOk = this.loadArkPosedScope();
    if (!scopeOk && this.scopeLoadState === "load_failed") {
      this.__scopeLoadErrorText.set(
        "ArkPosed scope load failed (err " + String(this.scopeLoadErrorCode) + "); reload before saving"
      );
    }
  }

  aboutToDisappear(): void {
    this.cleanupActiveAuthAndListeners(false);
  }

  aboutToBeDeleted(): void {
    this.cleanupActiveAuthAndListeners(true);
    for (let i = 0; i < this.obsList.length; ++i) {
      this.obsList[i].aboutToBeDeleted();
    }
    if (typeof SubscriberManager !== "undefined" && SubscriberManager.Get) {
      SubscriberManager.Get().delete(this.id__());
    }
    this.aboutToBeDeletedInternal();
  }

  rerender(): void {
    this.updateDirtyElements();
  }

  private markStatusQueryFailed(errCode: number, errDetail: string, msg?: string): void {
    if (this.pageDeleted) return;
    const nextState: StatusQueryState = this.hasValidSnapshot ? "stale" : "error";
    this.__statusState.set(nextState);
    this.__statusErrorCode.set(errCode);
    this.__statusErrorDetail.set(errDetail);
    if (msg && msg.length > 0) {
      this.__queryErrorText.set(msg);
    } else if (nextState === "stale") {
      this.__queryErrorText.set("Status query failed (" + errDetail + ", err " + String(errCode) + "); showing stale snapshot");
    } else {
      this.__queryErrorText.set("Kernel policy node offline or unauthorized");
    }
  }

  public refreshStatus(_preserveStatusOnError: boolean = false): void {
    if (this.pageDeleted) return;
    try {
      if (!mgrNapi || typeof mgrNapi.getStatusJson !== "function") {
        this.__bridgeVer.set("unavailable");
        this.markStatusQueryFailed(
          -38,
          "bridge_unavailable",
          this.hasValidSnapshot ? "Native bridge unavailable (showing stale snapshot)" : "Native bridge unavailable"
        );
        return;
      }
      const raw = String(mgrNapi.getStatusJson() || "");
      if (raw.length > 2) {
        const parsed = JSON.parse(raw) as Partial<StatusSnapshot>;
        if (parsed && typeof parsed === "object") {
          if (parsed.ok === false || parsed.status === "error") {
            const code = isFiniteNum(parsed.error_code) ? Number(parsed.error_code) : -5;
            const stage = (typeof parsed.error_stage === "string" && parsed.error_stage.length > 0)
              ? parsed.error_stage
              : "query_failed";
            if (parsed.mounts_available === false) {
              this.__mountsAvailable.set(false);
            }
            this.markStatusQueryFailed(code, stage);
            return;
          }
          const complete =
            isFiniteNum(parsed.abi_version) &&
            isFiniteNum(parsed.kmod_flags) &&
            isFiniteNum(parsed.active_profiles) &&
            isFiniteNum(parsed.active_mounts) &&
            typeof parsed.hdc_mode === "string" && parsed.hdc_mode.length > 0 &&
            isFiniteNum(parsed.hdc_remaining_ms) &&
            isFiniteNum(parsed.safe_mode) &&
            isFiniteNum(parsed.audit_count) &&
            parsed.mounts_available !== false;
          if (complete) {
            if (typeof mgrNapi.bridgeVersion === "string" && mgrNapi.bridgeVersion.length > 0) {
              this.__bridgeVer.set(mgrNapi.bridgeVersion);
            }
            this.__abiVersion.set(Number(parsed.abi_version));
            this.__kmodFlags.set(Number(parsed.kmod_flags));
            this.__activeProfiles.set(Number(parsed.active_profiles));
            this.__activeMounts.set(Number(parsed.active_mounts));
            this.__hdcMode.set(String(parsed.hdc_mode));
            this.__hdcRemainingMs.set(Number(parsed.hdc_remaining_ms));
            this.__safeMode.set(Number(parsed.safe_mode));
            this.__auditCount.set(Number(parsed.audit_count));
            this.hasValidSnapshot = true;
            this.__mountsAvailable.set(true);
            this.__statusState.set("ok");
            this.__statusErrorCode.set(0);
            this.__statusErrorDetail.set("");
            this.__queryErrorText.set("");
            return;
          }
          this.markStatusQueryFailed(-74, "incomplete_snapshot");
          return;
        }
      }
      this.markStatusQueryFailed(-5, "empty_response");
    } catch (_e) {
      this.markStatusQueryFailed(-5, "parse_error");
    }
  }

  public async switchHdcMode(mode: number, ttlSec: number, label: string): Promise<void> {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    if (mode !== 0) {
      const token = new AuthCancelToken();
      const reqEpoch = this.pageEpoch;
      const reqSeq = ++this.activeAuthSeq;
      let authStatus: AuthStatus = "canceled";
      this.activeAuthToken = token;
      this.__authBusy.set(true);
      let passed = false;
      try {
        passed = await BiometricGate.authenticateForPrivilegedAction(
          "Confirm HDC Direct Root (" + label + ")",
          {
            timeoutMs: this.authTimeoutMs,
            cancelToken: token,
            onStatus: (st: AuthStatus) => { authStatus = st; }
          }
        );
      } catch (_eAuth) {
        passed = false;
        authStatus = "error";
      }
      if (this.activeAuthToken === token) {
        this.activeAuthToken = undefined;
      }
      const stillValid = this.pageAlive && !this.pageDeleted &&
                         this.pageEpoch === reqEpoch && this.activeAuthSeq === reqSeq &&
                         !token.isCanceled();
      if (!stillValid) {
        return;
      }
      this.__authBusy.set(false);
      if (!passed) {
        this.__statusText.set(
          authStatus === "timeout" ? "Biometric ATL3 check timed out" : "Biometric ATL3 check canceled"
        );
        return;
      }
    }
    if (!this.pageAlive || this.pageDeleted) return;
    try {
      const rc = mgrNapi.setHdcMode(mode, ttlSec, 0);
      this.__statusText.set(rc === 0 ? ("HDC mode updated: " + label) : ("HDC mode failed: " + String(rc)));
    } catch (_eSet) {
      this.__statusText.set("HDC mode IPC failed");
    }
    this.refreshStatus(true);
  }

  public toggleProfileSu(idx: number): void {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    if (idx < 0 || idx >= this.profilesData.length) return;
    const next = !Boolean(this.__profileSuObs[idx].get());
    this.profilesData[idx].allowSu = next;
    this.__profileSuObs[idx].set(next);
  }

  public toggleProfileUmount(idx: number): void {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    if (idx < 0 || idx >= this.profilesData.length) return;
    const next = !Boolean(this.__profileUmountObs[idx].get());
    this.profilesData[idx].unmountModules = next;
    this.__profileUmountObs[idx].set(next);
  }

  public async applyProfile(idx: number): Promise<void> {
    if (!this.pageAlive || this.pageDeleted) return;
    if (idx < 0 || idx >= this.profilesData.length) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    const item = this.profilesData[idx];
    const allowSu = Boolean(this.__profileSuObs[idx].get());
    const unmountModules = Boolean(this.__profileUmountObs[idx].get());
    item.allowSu = allowSu;
    item.unmountModules = unmountModules;

    if (allowSu) {
      const token = new AuthCancelToken();
      const reqEpoch = this.pageEpoch;
      const reqSeq = ++this.activeAuthSeq;
      let authStatus: AuthStatus = "canceled";
      this.activeAuthToken = token;
      this.__authBusy.set(true);
      let passed = false;
      try {
        passed = await BiometricGate.authenticateForPrivilegedAction(
          "Authorize SU for " + item.bundleName,
          {
            timeoutMs: this.authTimeoutMs,
            cancelToken: token,
            onStatus: (st: AuthStatus) => { authStatus = st; }
          }
        );
      } catch (_eAuth) {
        passed = false;
        authStatus = "error";
      }
      if (this.activeAuthToken === token) {
        this.activeAuthToken = undefined;
      }
      const stillValid = this.pageAlive && !this.pageDeleted &&
                         this.pageEpoch === reqEpoch && this.activeAuthSeq === reqSeq &&
                         !token.isCanceled();
      if (!stillValid) {
        return;
      }
      this.__authBusy.set(false);
      if (!passed) {
        this.__statusText.set(
          authStatus === "timeout" ? "Biometric ATL3 check timed out" : "Biometric ATL3 check canceled"
        );
        return;
      }
    }
    if (!this.pageAlive || this.pageDeleted) return;
    try {
      const rc = mgrNapi.upsertProfile(item.uid, item.bundleName, allowSu, unmountModules, item.capsHex);
      this.__statusText.set(
        rc === 0 ? ("Updated profile: " + item.bundleName) : ("Profile update error: " + String(rc))
      );
    } catch (_eProf) {
      this.__statusText.set("Profile IPC failed");
    }
    this.refreshStatus(true);
  }

  public toggleModule(idx: number, nextState: boolean): void {
    if (this.pageDeleted) return;
    if (idx < 0 || idx >= this.modulesData.length) return;
    const item = this.modulesData[idx];
    try {
      const rc = mgrNapi.setModuleEnabled(item.id, nextState);
      if (rc === 0) {
        item.enabled = nextState;
        this.__moduleEnabledObs[idx].set(nextState);
        this.__statusText.set(
          "Module " + item.id + ": " + (nextState ? "enabled" : "disabled (reboot to apply)")
        );
      } else {
        this.__statusText.set("Module toggle failed: " + String(rc));
      }
    } catch (_eMod) {
      this.__statusText.set("Module toggle IPC failed");
    }
  }

  private readPersistedScopeFromBridge(): PersistedScopeReadResult {
    try {
      if (!mgrNapi || typeof mgrNapi.getModuleScope !== "function") {
        /* Fail-closed: never overwrite persisted scope without loading real existing rules first */
        return { available: false, ok: false, exists: false, lines: [], errorCode: -38 };
      }
      const raw = String(mgrNapi.getModuleScope("arkposed_core") || "");
      if (raw.length === 0) {
        return { available: true, ok: false, exists: false, lines: [], errorCode: -5 };
      }
      const parsed = JSON.parse(raw) as { ok?: boolean; exists?: boolean; error_code?: number; scope_text?: string };
      if (!parsed || typeof parsed !== "object" || parsed.ok !== true) {
        const code = (parsed && isFiniteNum(parsed.error_code)) ? Number(parsed.error_code) : -5;
        return { available: true, ok: false, exists: false, lines: [], errorCode: code };
      }
      if (!parsed.exists) {
        return { available: true, ok: true, exists: false, lines: [], errorCode: 0 };
      }
      const txt = typeof parsed.scope_text === "string" ? parsed.scope_text : "";
      const split = txt.split(/\r?\n/);
      const lines: string[] = [];
      for (let i = 0; i < split.length; ++i) {
        const trimmed = split[i].trim();
        if (trimmed.length > 0) {
          lines.push(trimmed);
        }
      }
      return { available: true, ok: true, exists: true, lines, errorCode: 0 };
    } catch (_eRead) {
      return { available: true, ok: false, exists: false, lines: [], errorCode: -5 };
    }
  }

  private countExtraPersistedRules(lines: string[]): number {
    const known: Record<string, boolean> = {};
    for (let i = 0; i < this.scopeData.length; ++i) {
      known[this.scopeData[i].bundleName] = true;
    }
    let extra = 0;
    for (let i = 0; i < lines.length; ++i) {
      const trimmed = lines[i].trim();
      if (trimmed.length === 0 || trimmed.startsWith("#")) continue;
      const bn = parseScopeRuleBundle(trimmed);
      if (bn === null || !known[bn]) {
        extra += 1;
      }
    }
    return extra;
  }

  public loadArkPosedScope(): boolean {
    if (this.pageDeleted) return false;
    const disk = this.readPersistedScopeFromBridge();
    if (!disk.ok) {
      this.scopeLoadState = "load_failed";
      this.scopeLoadErrorCode = disk.errorCode;
      this.__scopeLoadState.set("load_failed");
      this.__scopeLoadErrorText.set(
        "ArkPosed scope load failed (err " + String(disk.errorCode) + "); reload before saving"
      );
      return false;
    }
    this.scopeLoadErrorCode = 0;
    this.__scopeLoadErrorText.set("");
    this.persistedScopeLines = disk.lines.slice();
    this.__extraScopeCount.set(disk.exists ? this.countExtraPersistedRules(disk.lines) : 0);
    if (!disk.exists) {
      this.scopeLoadState = "absent";
      this.__scopeLoadState.set("absent");
      return true;
    }
    this.scopeLoadState = "loaded";
    this.__scopeLoadState.set("loaded");
    const enabledOnDisk: Record<string, boolean> = {};
    for (let i = 0; i < disk.lines.length; ++i) {
      const bn = parseScopeRuleBundle(disk.lines[i]);
      if (bn !== null && !isHardExcludedTarget(bn)) {
        enabledOnDisk[bn] = true;
      }
    }
    for (let i = 0; i < this.scopeData.length; ++i) {
      const bn = this.scopeData[i].bundleName;
      if (Object.prototype.hasOwnProperty.call(this.userEditedScopeEntries, bn)) {
        const userEn = this.userEditedScopeEntries[bn] === "enable";
        this.scopeData[i].enabled = userEn;
        this.__scopeEnabledObs[i].set(userEn);
        continue;
      }
      const eff = Boolean(enabledOnDisk[bn]);
      this.scopeData[i].enabled = eff;
      this.__scopeEnabledObs[i].set(eff);
    }
    return true;
  }

  public toggleScopeEntry(idx: number): void {
    if (this.pageDeleted) return;
    if (idx < 0 || idx >= this.scopeData.length) return;
    const next = !Boolean(this.__scopeEnabledObs[idx].get());
    const bn = this.scopeData[idx].bundleName;
    this.scopeData[idx].enabled = next;
    this.__scopeEnabledObs[idx].set(next);
    this.userEditedScopeEntries[bn] = next ? "enable" : "disable";
  }

  public syncArkPosedScope(): void {
    if (this.pageDeleted) return;
    if (!mgrNapi || typeof mgrNapi.mergeModuleScope !== "function") {
      this.__statusText.set("ArkPosed scope bridge unavailable");
      return;
    }

    if (this.scopeLoadState === "load_failed") {
      const errMsg = "ArkPosed scope load failed (err " + String(this.scopeLoadErrorCode) + "); reload before saving";
      this.__scopeLoadErrorText.set(errMsg);
      this.__statusText.set(errMsg);
      return;
    }

    const enableList: string[] = [];
    const disableList: string[] = [];
    const seenEnable: Record<string, boolean> = {};
    const seenDisable: Record<string, boolean> = {};

    /*
     * P1-16: Submit strictly user-edited intent deltas in both 'loaded' and 'absent'
     * states. Never auto-include unedited UI sample defaults (e.g. com.uniohos.demo.target),
     * so concurrent scope.conf creation by another client cannot be overwritten with defaults.
     */
    const editedKeys = Object.keys(this.userEditedScopeEntries);
    for (let i = 0; i < editedKeys.length; ++i) {
      const bn = editedKeys[i];
      const intent = this.userEditedScopeEntries[bn];
      if (intent === "enable") {
        if (!isHardExcludedTarget(bn) && !seenEnable[bn]) {
          enableList.push(bn);
          seenEnable[bn] = true;
        }
      } else if (intent === "disable" && !seenDisable[bn]) {
        disableList.push(bn);
        seenDisable[bn] = true;
      }
    }

    if (this.scopeLoadState === "absent") {
      if (enableList.length === 0) {
        this.__statusText.set("Scope requires >=1 non-system bundle (or disable arkposed_core in Modules)");
        return;
      }
    } else if (enableList.length === 0 && disableList.length === 0) {
      this.__statusText.set("ArkPosed scope up to date");
      return;
    }

    const enablePayload = enableList.length > 0 ? (enableList.join("\n") + "\n") : "";
    const disablePayload = disableList.length > 0 ? (disableList.join("\n") + "\n") : "";
    try {
      /*
       * P1-16: Delegate read + differential merge + atomic commit into a single
       * flock-serialized native N-API transaction (spawnisk/scope.conf).
       */
      const rc = mgrNapi.mergeModuleScope("arkposed_core", enablePayload, disablePayload);
      if (rc === 0) {
        this.userEditedScopeEntries = {};
        const reloaded = this.loadArkPosedScope();
        if (!reloaded) {
          this.__statusText.set(
            "ArkPosed scope saved; reload failed (err " + String(this.scopeLoadErrorCode) + ")"
          );
          return;
        }
        let syncedPos = 0;
        for (let i = 0; i < this.persistedScopeLines.length; ++i) {
          if (isPositiveScopeLine(this.persistedScopeLines[i])) {
            syncedPos += 1;
          }
        }
        if (syncedPos === 0) {
          syncedPos = enableList.length;
        }
        this.__statusText.set("ArkPosed scope synced (" + String(syncedPos) + " apps)");
      } else {
        this.__statusText.set("ArkPosed scope error: " + String(rc));
      }
    } catch (_eScope) {
      this.__statusText.set("ArkPosed scope IPC failed");
    }
  }

  public verifyPackageIntegrity(
    hapPath: string,
    rootCaPath: string,
    requireRootCa: boolean,
    nowEpoch: number
  ): string {
    try {
      if (mgrNapi && typeof mgrNapi.verifyHap === "function") {
        return String(mgrNapi.verifyHap(hapPath, rootCaPath, requireRootCa, nowEpoch) || "{\"ok\":false}");
      }
    } catch (_eVer) {
    }
    return "{\"ok\":false}";
  }

  private renderPillButton(
    labelGetter: () => string,
    bgGetter: () => string,
    fgGetter: () => string,
    onClick: () => void,
    useWeight: boolean,
    minW: number = 0,
    padH: number = 4,
    fullWidth: boolean = false
  ): void {
    this.observeComponentCreation2(() => {
      Button.createWithChild({ type: ButtonType.Normal });
      if (fullWidth) {
        Button.width("100%");
      } else if (useWeight) {
        Button.layoutWeight(1);
      } else {
        Button.flexShrink(0);
      }
      if (minW > 0) {
        Button.constraintSize({ minWidth: minW });
      }
      Button.height(34);
      Button.padding({ left: padH, right: padH, top: 0, bottom: 0 });
      Button.backgroundColor(bgGetter());
      Button.borderRadius(17);
      Button.onClick(() => { onClick(); });
    }, Button);
    this.observeComponentCreation2(() => {
      Text.create(labelGetter());
      Text.fontSize(11.5);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(fgGetter());
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();
    Button.pop();
  }

  private renderNavTab(idx: number, tag: string, title: string): void {
    this.observeComponentCreation2(() => {
      Button.createWithChild({ type: ButtonType.Normal });
      Button.layoutWeight(1);
      Button.height(46);
      Button.padding({ left: 2, right: 2, top: 4, bottom: 4 });
      Button.backgroundColor(
        this.__currentTab.get() === idx ? this.pal().accentSoft : "#00000000"
      );
      Button.borderRadius(12);
      Button.onClick(() => {
        this.__currentTab.set(idx);
      });
    }, Button);

    this.observeComponentCreation2(() => {
      Column.create({ space: 2 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create(tag);
      Text.fontSize(11);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.__currentTab.get() === idx ? this.pal().accent : this.pal().textMuted);
      Text.maxLines(1);
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(title);
      Text.fontSize(11);
      Text.fontWeight(this.__currentTab.get() === idx ? FontWeight.Bold : FontWeight.Normal);
      Text.fontColor(this.__currentTab.get() === idx ? this.pal().accent : this.pal().textSecondary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    Column.pop();
    Button.pop();
  }

  private renderOverviewTab(): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 0 ? Visibility.Visible : Visibility.None);
    }, Column);

    /* Kernel Governance Telemetry Card */
    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(18);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("UniSU Native Kernel Governance");
      Text.fontSize(17);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxFontScale(1.3);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const st = String(this.__statusState.get());
      const errCode = Number(this.__statusErrorCode.get());
      const errDetail = String(this.__statusErrorDetail.get());
      const stateLabel = st === "ok"
        ? "Telemetry: LIVE"
        : (st === "stale"
          ? ("Telemetry: STALE CACHE (err " + String(errCode) + ", " + errDetail + ")")
          : ("Telemetry: UNAVAILABLE (err " + String(errCode) + ", " + errDetail + ")"));
      Text.create(stateLabel);
      Text.fontSize(12);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(
        st === "ok" ? this.pal().success : (st === "stale" ? this.pal().warn : this.pal().danger)
      );
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const st = String(this.__statusState.get());
      const bVerStr = String(this.__bridgeVer.get());
      const bDisp = bVerStr === "unavailable" ? "offline" : ("v" + bVerStr);
      const line = st === "error"
        ? ("ABI N/A | Flags: N/A | Bridge: " + bDisp + " [UNAVAILABLE]")
        : ("ABI v" + String(this.__abiVersion.get()) +
           " | Flags: 0x" + Number(this.__kmodFlags.get()).toString(16) +
           " | Bridge: " + bDisp + (st === "stale" ? " [STALE]" : ""));
      Text.create(line);
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const st = String(this.__statusState.get());
      const mAvail = Boolean(this.__mountsAvailable.get());
      const metricsLine = st === "error"
        ? "Profiles: N/A | Mounts: N/A | SafeMode: N/A | Audits: N/A"
        : ("Profiles: " + String(this.__activeProfiles.get()) +
           " | Mounts: " + (mAvail ? String(this.__activeMounts.get()) : "N/A") +
           " | SafeMode: " + String(this.__safeMode.get()) +
           " | Audits: " + String(this.__auditCount.get()) +
           (st === "stale" ? " [STALE]" : ""));
      Text.create(metricsLine);
      Text.fontSize(13);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const st = String(this.__statusState.get());
      const remSec = Math.floor(Number(this.__hdcRemainingMs.get()) / 1000);
      const hdcLine = st === "error"
        ? "HDC Direct Root: UNAVAILABLE"
        : ("HDC Direct Root: " + String(this.__hdcMode.get()).toUpperCase() +
           (remSec > 0 ? (" (" + String(remSec) + "s left)") : "") +
           (st === "stale" ? " [STALE]" : ""));
      Text.create(hdcLine);
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(
        st === "error"
          ? this.pal().danger
          : (st === "stale"
            ? this.pal().warn
            : (String(this.__hdcMode.get()) === "off" ? this.pal().success : this.pal().warn))
      );
    }, Text);
    Text.pop();

    Column.pop();

    /* 4-Mode HDC Direct Root Control Card (ATL3 Protected) */
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(18);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("HDC Direct Root Gate (ATL3 Biometric Protected)");
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("Non-OFF modes require hardware fingerprint or PIN ATL3 authentication.");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Row.create({ space: 5 });
      Row.width("100%");
    }, Row);

    for (let m = 0; m < HDC_MODE_ITEMS.length; ++m) {
      const spec = HDC_MODE_ITEMS[m];
      const matchName = spec.mode === 0 ? "off" : (spec.mode === 1 ? "ttl" : (spec.mode === 2 ? "boot" : "permanent"));
      this.renderPillButton(
        () => spec.shortLabel,
        () => {
          const isCur = String(this.__statusState.get()) !== "error" &&
                        String(this.__hdcMode.get()) === matchName;
          if (!isCur) return this.pal().pillInactiveBg;
          return spec.mode === 3 ? this.pal().danger : (spec.mode === 0 ? this.pal().success : this.pal().accent);
        },
        () => (String(this.__statusState.get()) !== "error" &&
               String(this.__hdcMode.get()) === matchName ? "#FFFFFF" : this.pal().textPrimary),
        () => { this.switchHdcMode(spec.mode, spec.ttlSec, spec.label); },
        true,
        0,
        3
      );
    }

    Row.pop();
    Column.pop();
    Column.pop();
  }

  private renderProfilesTab(): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 1 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("4D App Privilege Profiles");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
    }, Text);
    Text.pop();

    for (let i = 0; i < this.profilesData.length; ++i) {
      const idx = i;
      const item = this.profilesData[idx];

      this.observeComponentCreation2(() => {
        Column.create({ space: 8 });
        Column.width("100%");
        Column.padding(14);
        Column.backgroundColor(this.pal().cardBg);
        Column.borderRadius(16);
        Column.border({ width: 1, color: this.pal().cardBorder });
        Column.alignItems(HorizontalAlign.Start);
      }, Column);

      this.observeComponentCreation2(() => {
        Text.create(item.bundleName);
        Text.fontSize(15);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(this.pal().textPrimary);
        Text.wordBreak(WordBreak.BREAK_ALL);
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        Text.create(
          "UID " + String(item.uid) +
          " | SU=" + String(this.__profileSuObs[idx].get()) +
          " | Umount=" + String(this.__profileUmountObs[idx].get()) +
          " | Caps=" + item.capsHex
        );
        Text.fontSize(12);
        Text.fontColor(this.pal().textSecondary);
        Text.wordBreak(WordBreak.BREAK_WORD);
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        Row.create({ space: 5 });
        Row.width("100%");
      }, Row);

      this.renderPillButton(
        () => (this.__profileSuObs[idx].get() ? "SU: ON" : "SU: OFF"),
        () => (this.__profileSuObs[idx].get() ? this.pal().dangerSoft : this.pal().pillInactiveBg),
        () => (this.__profileSuObs[idx].get() ? this.pal().danger : this.pal().textSecondary),
        () => { this.toggleProfileSu(idx); },
        true,
        0,
        4
      );

      this.renderPillButton(
        () => (this.__profileUmountObs[idx].get() ? "Umount: ON" : "Umount: OFF"),
        () => (this.__profileUmountObs[idx].get() ? this.pal().accentSoft : this.pal().pillInactiveBg),
        () => (this.__profileUmountObs[idx].get() ? this.pal().accent : this.pal().textSecondary),
        () => { this.toggleProfileUmount(idx); },
        true,
        0,
        4
      );

      this.renderPillButton(
        () => "Apply",
        () => this.pal().accent,
        () => "#FFFFFF",
        () => { this.applyProfile(idx); },
        false,
        58,
        8
      );

      Row.pop();
      Column.pop();
    }

    Column.pop();
  }

  private renderModulesTab(): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 2 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("Systemless Leaf Modules");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
    }, Text);
    Text.pop();

    for (let j = 0; j < this.modulesData.length; ++j) {
      const idx = j;
      const mod = this.modulesData[idx];

      this.observeComponentCreation2(() => {
        Row.create({ space: 10 });
        Row.width("100%");
        Row.padding(14);
        Row.backgroundColor(this.pal().cardBg);
        Row.borderRadius(16);
        Row.border({ width: 1, color: this.pal().cardBorder });
        Row.alignItems(VerticalAlign.Center);
      }, Row);

      this.observeComponentCreation2(() => {
        Column.create({ space: 4 });
        Column.layoutWeight(1);
        Column.flexShrink(1);
        Column.alignItems(HorizontalAlign.Start);
      }, Column);

      this.observeComponentCreation2(() => {
        Text.create(mod.id);
        Text.fontSize(15);
        Text.fontWeight(FontWeight.Medium);
        Text.fontColor(this.pal().textPrimary);
        Text.wordBreak(WordBreak.BREAK_ALL);
      }, Text);
      Text.pop();

      this.observeComponentCreation2(() => {
        Text.create(mod.kind);
        Text.fontSize(12);
        Text.fontColor(this.pal().textSecondary);
      }, Text);
      Text.pop();

      Column.pop();

      this.renderPillButton(
        () => (this.__moduleEnabledObs[idx].get() ? "Enabled" : "Disabled"),
        () => (this.__moduleEnabledObs[idx].get() ? this.pal().success : this.pal().pillInactiveBg),
        () => (this.__moduleEnabledObs[idx].get() ? "#FFFFFF" : this.pal().textSecondary),
        () => { this.toggleModule(idx, !Boolean(this.__moduleEnabledObs[idx].get())); },
        false,
        82
      );

      Row.pop();
    }

    Column.pop();
  }

  private renderArkPosedTab(): void {
    this.observeComponentCreation2(() => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 3 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2(() => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(18);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2(() => {
      Text.create("ArkPosed Per-App Scope Isolation (API 101)");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create("Core system services (init, samgr, accesstoken_service, storage_daemon) are hard-excluded.");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const extraCnt = Number(this.__extraScopeCount.get());
      Text.create(
        extraCnt > 0
          ? ("Preserved external persisted rules: " + String(extraCnt) + " (differential merge active)")
          : "Differential merge preserves any rules outside this list."
      );
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const sErr = String(this.__scopeLoadErrorText.get());
      Text.create(sErr);
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(this.pal().danger);
      Text.wordBreak(WordBreak.BREAK_WORD);
      Text.visibility(sErr.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    for (let k = 0; k < this.scopeData.length; ++k) {
      const idx = k;
      const entry = this.scopeData[idx];

      this.observeComponentCreation2(() => {
        Row.create({ space: 8 });
        Row.width("100%");
        Row.padding({ top: 8, bottom: 8 });
        Row.border({ width: { top: 1 }, color: this.pal().divider });
        Row.alignItems(VerticalAlign.Center);
      }, Row);

      this.observeComponentCreation2(() => {
        Text.create("Scoped Bundle: " + entry.bundleName);
        Text.layoutWeight(1);
        Text.flexShrink(1);
        Text.fontSize(13);
        Text.fontColor(this.pal().textPrimary);
        Text.wordBreak(WordBreak.BREAK_ALL);
      }, Text);
      Text.pop();

      this.renderPillButton(
        () => (this.__scopeEnabledObs[idx].get() ? "In Scope" : "Excluded"),
        () => (this.__scopeEnabledObs[idx].get() ? this.pal().accentSoft : this.pal().pillInactiveBg),
        () => (this.__scopeEnabledObs[idx].get() ? this.pal().accent : this.pal().textMuted),
        () => { this.toggleScopeEntry(idx); },
        false,
        82
      );

      Row.pop();
    }

    this.renderPillButton(
      () => "Sync Scope to Spawnisk",
      () => this.pal().accent,
      () => "#FFFFFF",
      () => { this.syncArkPosedScope(); },
      false,
      0,
      10,
      true
    );

    Column.pop();
    Column.pop();
  }

  initialRender(): void {
    this.observeComponentCreation2(() => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(this.pal().pageBg);
    }, Column);

    /* 1. Fixed Safe-Area Header Bar (Respects Cutout + Status Bar) */
    this.observeComponentCreation2(() => {
      Column.create({ space: 6 });
      Column.width("100%");
      Column.flexShrink(0);
      Column.padding({
        top: this.__safeTopVp.get(),
        left: 14 + this.__safeLeftVp.get(),
        right: 14 + this.__safeRightVp.get(),
        bottom: 10
      });
      Column.backgroundColor(this.pal().headerBg);
      Column.border({ width: { bottom: 1 }, color: this.pal().divider });
    }, Column);

    this.observeComponentCreation2(() => {
      Row.create({ space: 6 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2(() => {
      Text.create("UniSU Manager");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(18);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.renderPillButton(
      () => (this.__darkMode.get() ? "Dark" : "Light"),
      () => this.pal().surfaceBg,
      () => this.pal().textPrimary,
      () => { setDarkMode(!Boolean(this.__darkMode.get())); },
      false,
      54,
      8
    );

    this.renderPillButton(
      () => "Refresh",
      () => this.pal().accentSoft,
      () => this.pal().accent,
      () => { this.refreshStatus(); },
      false,
      64,
      8
    );

    Row.pop();

    this.observeComponentCreation2(() => {
      Text.create(this.__statusText.get());
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.2);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const qErr = String(this.__queryErrorText.get());
      Text.create(qErr);
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(String(this.__statusState.get()) === "stale" ? this.pal().warn : this.pal().danger);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.2);
      Text.visibility(qErr.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    Column.pop();

    /* 2. Scrollable 4-Tab Content Workspace (Clipped Under Header) */
    this.observeComponentCreation2(() => {
      Scroll.create();
      Scroll.layoutWeight(1);
      Scroll.width("100%");
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Off);
      Scroll.edgeEffect(EdgeEffect.Spring);
    }, Scroll);

    this.observeComponentCreation2(() => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.padding({
        top: 12,
        bottom: 16,
        left: 14 + this.__safeLeftVp.get(),
        right: 14 + this.__safeRightVp.get()
      });
    }, Column);

    this.renderOverviewTab();
    this.renderProfilesTab();
    this.renderModulesTab();
    this.renderArkPosedTab();

    Column.pop();
    Scroll.pop();

    /* 3. Bottom 4-Tab Native Navigation Bar (Respects Gesture Indicator) */
    this.observeComponentCreation2(() => {
      Row.create({ space: 4 });
      Row.width("100%");
      Row.flexShrink(0);
      Row.padding({
        top: 6,
        bottom: Math.max(8, Number(this.__safeBottomVp.get())),
        left: 8 + this.__safeLeftVp.get(),
        right: 8 + this.__safeRightVp.get()
      });
      Row.backgroundColor(this.pal().tabBarBg);
      Row.border({ width: { top: 1 }, color: this.pal().divider });
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    for (let t = 0; t < TAB_SPECS.length; ++t) {
      const ts = TAB_SPECS[t];
      this.renderNavTab(ts.idx, ts.tag, ts.title);
    }

    Row.pop();
    Column.pop();
  }
}

registerNamedRoute(() => new Index(undefined, {}), "", {
  bundleName: "com.uniohos.unisu",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
