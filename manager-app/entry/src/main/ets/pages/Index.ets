// SPDX-License-Identifier: Apache-2.0
/*
 * Index.ets - Four-Tab HarmonyOS NEXT Stage UI (ArkUI ViewPU) for OmniSU,
 * Spawnisk & ArkPosed:
 *   Tab 0: 总览与 4 档 HDC 直通 Root 控制（ATL3 生物识别保护）
 *   Tab 1: 应用权限配置（SU / 隔离 / Caps）
 *   Tab 2: 无痕模块管理
 *   Tab 3: ArkPosed 应用作用域隔离（API 101）
 *
 * Pure es2abc-compilable ArkUI ViewPU using real If/ForEach incremental updates,
 * zero hardcoded mock lists, OLED dark immersion, and ellipsis-safe layout.
 */
import mgrNapi from "@app:org.omnisu.manager/entry/omnisu_mgr_napi";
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
declare const If: any;
declare const ForEach: any;
declare const SafeAreaType: any;
declare const SafeAreaEdge: any;
declare const HorizontalAlign: any;
declare const VerticalAlign: any;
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
  profiles?: AppProfileItem[];
  modules?: ModuleItem[];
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

const OMNISU_KMOD_PATH: string = "/vendor_dlkm/lib/modules/omnisu.ko";
const ARKPOSED_SCOPE_MODULE_ID: string = "arkposed_core";
const ARKPOSED_SCOPE_CONF_PATH: string = "/data/omnisu/modules/arkposed_core/spawnisk/scope.conf";

const HARD_EXCLUDED_SERVICES: string[] = [
  "init",
  "samgr",
  "accesstoken_service",
  "storage_daemon"
];

const HDC_MODE_ITEMS: Array<{ mode: number; ttlSec: number; label: string; shortLabel: string }> = [
  { mode: 0, ttlSec: 0, label: "关闭", shortLabel: "关闭" },
  { mode: 1, ttlSec: 900, label: "限时 900 秒", shortLabel: "限时15分" },
  { mode: 2, ttlSec: 0, label: "本次启动", shortLabel: "本次" },
  { mode: 3, ttlSec: 0, label: "永久", shortLabel: "永久" }
];

const TAB_SPECS: Array<{ idx: number; tag: string; title: string }> = [
  { idx: 0, tag: "01", title: "总览" },
  { idx: 1, tag: "02", title: "授权" },
  { idx: 2, tag: "03", title: "模块" },
  { idx: 3, tag: "04", title: "ArkPosed" }
];

function defaultSnapshot(): StatusSnapshot {
  return {
    abi_version: 0,
    kmod_flags: 0,
    active_profiles: 0,
    active_mounts: 0,
    hdc_mode: "off",
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 0
  };
}

function hdcModeLabel(mode: string): string {
  if (mode === "off") return "关闭";
  if (mode === "ttl") return "限时";
  if (mode === "boot") return "本次启动";
  if (mode === "permanent") return "永久";
  return "未知";
}

function errorStageLabel(stage: string): string {
  if (stage === "open_ctl") return "打开控制节点失败（open_ctl）";
  if (stage === "get_info") return "读取状态失败（get_info）";
  if (stage === "get_mount_at") return "读取挂载失败（get_mount_at）";
  if (stage === "bridge_unavailable") return "控制桥不可用（bridge_unavailable）";
  if (stage === "empty_response") return "响应为空（empty_response）";
  if (stage === "incomplete_snapshot") return "快照不完整（incomplete_snapshot）";
  if (stage === "parse_error") return "响应解析失败（parse_error）";
  if (stage === "load_scope") return "读取作用域文件失败（load_scope）";
  if (stage === "not_loaded") return "尚未加载（not_loaded）";
  if (stage === "query_failed") return "状态查询失败（query_failed）";
  return stage.length > 0 ? stage : "未知阶段";
}

function profileStableKey(item: AppProfileItem): string {
  return item.bundleName + ":" + String(item.uid);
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

function parseProfilesPayload(rawList: any): AppProfileItem[] | null {
  if (!Array.isArray(rawList)) return null;
  const out: AppProfileItem[] = [];
  for (let i = 0; i < rawList.length; ++i) {
    const item = rawList[i];
    if (!item || typeof item !== "object") continue;
    const uidVal = Number(item.uid);
    const bn = typeof item.bundleName === "string" ? item.bundleName.trim() : "";
    if (!Number.isFinite(uidVal) || uidVal < 0 || bn.length === 0) continue;
    const caps = (typeof item.capsHex === "string" && item.capsHex.trim().length > 0)
      ? item.capsHex.trim()
      : "0x0";
    out.push({
      uid: Math.floor(uidVal),
      bundleName: bn,
      allowSu: Boolean(item.allowSu),
      unmountModules: Boolean(item.unmountModules),
      capsHex: caps
    });
  }
  return out;
}

function parseModulesPayload(rawList: any): ModuleItem[] | null {
  if (!Array.isArray(rawList)) return null;
  const out: ModuleItem[] = [];
  for (let i = 0; i < rawList.length; ++i) {
    const item = rawList[i];
    if (!item || typeof item !== "object") continue;
    const id = typeof item.id === "string" ? item.id.trim() : "";
    if (id.length === 0) continue;
    const kind = (typeof item.kind === "string" && item.kind.trim().length > 0)
      ? item.kind.trim()
      : "无痕模块";
    out.push({
      id: id,
      kind: kind,
      enabled: Boolean(item.enabled)
    });
  }
  return out;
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

  /* Immutable observable arrays for safe ViewPU ForEach incremental updates (no stale index obs[]). */
  private profilesData: AppProfileItem[];
  private __profilesList: any;

  private modulesData: ModuleItem[];
  private __modulesList: any;

  private scopeData: ScopeEntry[];
  private __scopeList: any;
  private __extraScopeCount: any;
  private __scopeLoadState: any;
  private __scopeLoadErrorCode: any;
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
    this.__statusText = this.mkObs("就绪", "statusText");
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

    /* Zero hardcoded mock entries: lists remain empty until real backend data arrives. */
    this.profilesData = [];
    this.__profilesList = this.mkObs([], "profilesList");

    this.modulesData = [];
    this.__modulesList = this.mkObs([], "modulesList");

    this.scopeData = [];
    this.__scopeList = this.mkObs([], "scopeList");
    this.__extraScopeCount = this.mkObs(0, "extraScopeCount");
    this.__scopeLoadState = this.mkObs("load_failed", "scopeLoadState");
    this.__scopeLoadErrorCode = this.mkObs(0, "scopeLoadErrorCode");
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

  private replaceProfiles(items: AppProfileItem[]): void {
    const next: AppProfileItem[] = [];
    for (let i = 0; i < items.length; ++i) {
      next.push({
        uid: items[i].uid,
        bundleName: items[i].bundleName,
        allowSu: Boolean(items[i].allowSu),
        unmountModules: Boolean(items[i].unmountModules),
        capsHex: items[i].capsHex
      });
    }
    this.profilesData = next;
    this.__profilesList.set(next);
  }

  private replaceModules(items: ModuleItem[]): void {
    const next: ModuleItem[] = [];
    for (let j = 0; j < items.length; ++j) {
      next.push({
        id: items[j].id,
        kind: items[j].kind,
        enabled: Boolean(items[j].enabled)
      });
    }
    this.modulesData = next;
    this.__modulesList.set(next);
  }

  private replaceScope(items: ScopeEntry[]): void {
    const next: ScopeEntry[] = [];
    for (let k = 0; k < items.length; ++k) {
      next.push({
        bundleName: items[k].bundleName,
        enabled: Boolean(items[k].enabled)
      });
    }
    this.scopeData = next;
    this.__scopeList.set(next);
  }

  private findProfileByKey(key: string): AppProfileItem | null {
    const list = this.__profilesList.get() as AppProfileItem[];
    for (let i = 0; i < list.length; ++i) {
      if (profileStableKey(list[i]) === key) {
        return list[i];
      }
    }
    return null;
  }

  private findModuleById(id: string): ModuleItem | null {
    const list = this.__modulesList.get() as ModuleItem[];
    for (let i = 0; i < list.length; ++i) {
      if (list[i].id === id) {
        return list[i];
      }
    }
    return null;
  }

  private findScopeByBundle(bundleName: string): ScopeEntry | null {
    const list = this.__scopeList.get() as ScopeEntry[];
    for (let i = 0; i < list.length; ++i) {
      if (list[i].bundleName === bundleName) {
        return list[i];
      }
    }
    return null;
  }

  private bridgeDisplayText(): string {
    const bVerStr = String(this.__bridgeVer.get());
    return bVerStr === "unavailable" ? "离线" : ("v" + bVerStr);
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
        "ArkPosed 作用域加载失败（错误 " + String(this.scopeLoadErrorCode) + "），请先重新加载"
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
    if (nextState === "error") {
      this.replaceProfiles([]);
      this.replaceModules([]);
    }
    this.__statusState.set(nextState);
    this.__statusErrorCode.set(errCode);
    this.__statusErrorDetail.set(errDetail);
    if (msg && msg.length > 0) {
      this.__queryErrorText.set(msg);
    } else if (nextState === "stale") {
      this.__queryErrorText.set(
        "状态查询失败（" + errorStageLabel(errDetail) + "，错误 " + String(errCode) + "），当前显示缓存快照"
      );
    } else {
      this.__queryErrorText.set("内核策略节点离线或未授权");
    }
  }

  public refreshAll(): void {
    this.refreshStatus();
    this.loadArkPosedScope();
  }

  public refreshStatus(_preserveStatusOnError: boolean = false): void {
    if (this.pageDeleted) return;
    try {
      if (!mgrNapi || typeof mgrNapi.getStatusJson !== "function") {
        this.__bridgeVer.set("unavailable");
        this.markStatusQueryFailed(
          -38,
          "bridge_unavailable",
          this.hasValidSnapshot ? "原生控制桥不可用（当前显示缓存快照）" : "原生控制桥不可用"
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
            const nextProfs = parsed.profiles !== undefined ? parseProfilesPayload(parsed.profiles) : null;
            this.replaceProfiles(nextProfs !== null ? nextProfs : []);
            const nextMods = parsed.modules !== undefined ? parseModulesPayload(parsed.modules) : null;
            this.replaceModules(nextMods !== null ? nextMods : []);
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
          "确认开启 HDC 直通 Root（" + label + "）",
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
          authStatus === "timeout" ? "生物识别 ATL3 验证超时" : "生物识别 ATL3 验证已取消"
        );
        return;
      }
    }
    if (!this.pageAlive || this.pageDeleted) return;
    try {
      const rc = mgrNapi.setHdcMode(mode, ttlSec, 0);
      this.__statusText.set(
        rc === 0 ? ("HDC 模式已更新: " + label) : ("HDC 模式切换失败: " + String(rc))
      );
    } catch (_eSet) {
      this.__statusText.set("HDC 模式 IPC 调用失败");
    }
    this.refreshStatus(true);
  }

  public toggleProfileSuByKey(key: string): void {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    const next: AppProfileItem[] = [];
    let changed = false;
    for (let i = 0; i < this.profilesData.length; ++i) {
      const src = this.profilesData[i];
      if (profileStableKey(src) === key) {
        changed = true;
        next.push({
          uid: src.uid,
          bundleName: src.bundleName,
          allowSu: !Boolean(src.allowSu),
          unmountModules: src.unmountModules,
          capsHex: src.capsHex
        });
      } else {
        next.push(src);
      }
    }
    if (changed) {
      this.profilesData = next;
      this.__profilesList.set(next);
    }
  }

  public toggleProfileUmountByKey(key: string): void {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    const next: AppProfileItem[] = [];
    let changed = false;
    for (let i = 0; i < this.profilesData.length; ++i) {
      const src = this.profilesData[i];
      if (profileStableKey(src) === key) {
        changed = true;
        next.push({
          uid: src.uid,
          bundleName: src.bundleName,
          allowSu: src.allowSu,
          unmountModules: !Boolean(src.unmountModules),
          capsHex: src.capsHex
        });
      } else {
        next.push(src);
      }
    }
    if (changed) {
      this.profilesData = next;
      this.__profilesList.set(next);
    }
  }

  public async applyProfileByKey(key: string): Promise<void> {
    if (!this.pageAlive || this.pageDeleted) return;
    if (this.__authBusy.get() || this.activeAuthToken !== undefined) return;
    let item: AppProfileItem | null = null;
    for (let i = 0; i < this.profilesData.length; ++i) {
      if (profileStableKey(this.profilesData[i]) === key) {
        item = this.profilesData[i];
        break;
      }
    }
    if (!item) return;
    const allowSu = Boolean(item.allowSu);
    const unmountModules = Boolean(item.unmountModules);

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
          "确认授权 SU：" + item.bundleName,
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
          authStatus === "timeout" ? "生物识别 ATL3 验证超时" : "生物识别 ATL3 验证已取消"
        );
        return;
      }
    }
    if (!this.pageAlive || this.pageDeleted) return;
    try {
      const rc = mgrNapi.upsertProfile(item.uid, item.bundleName, allowSu, unmountModules, item.capsHex);
      this.__statusText.set(
        rc === 0 ? ("配置已更新: " + item.bundleName) : ("配置更新失败: " + String(rc))
      );
    } catch (_eProf) {
      this.__statusText.set("配置 IPC 调用失败");
    }
    this.refreshStatus(true);
  }

  public toggleProfileSu(idx: number): void {
    if (idx < 0 || idx >= this.profilesData.length) return;
    this.toggleProfileSuByKey(profileStableKey(this.profilesData[idx]));
  }

  public toggleProfileUmount(idx: number): void {
    if (idx < 0 || idx >= this.profilesData.length) return;
    this.toggleProfileUmountByKey(profileStableKey(this.profilesData[idx]));
  }

  public async applyProfile(idx: number): Promise<void> {
    if (idx < 0 || idx >= this.profilesData.length) return;
    await this.applyProfileByKey(profileStableKey(this.profilesData[idx]));
  }

  public toggleModuleById(moduleId: string, nextState: boolean): void {
    if (this.pageDeleted) return;
    let found = false;
    for (let i = 0; i < this.modulesData.length; ++i) {
      if (this.modulesData[i].id === moduleId) {
        found = true;
        break;
      }
    }
    if (!found) return;
    try {
      const rc = mgrNapi.setModuleEnabled(moduleId, nextState);
      if (rc === 0) {
        const next: ModuleItem[] = [];
        for (let i = 0; i < this.modulesData.length; ++i) {
          const src = this.modulesData[i];
          next.push(src.id === moduleId ? { id: src.id, kind: src.kind, enabled: nextState } : src);
        }
        this.modulesData = next;
        this.__modulesList.set(next);
        this.__statusText.set(
          "模块 " + moduleId + ": " + (nextState ? "已启用" : "已禁用（重启后生效）")
        );
      } else {
        this.__statusText.set("模块切换失败: " + String(rc));
      }
    } catch (_eMod) {
      this.__statusText.set("模块切换 IPC 调用失败");
    }
  }

  public toggleModule(idx: number, nextState: boolean): void {
    if (idx < 0 || idx >= this.modulesData.length) return;
    this.toggleModuleById(this.modulesData[idx].id, nextState);
  }

  private readPersistedScopeFromBridge(): PersistedScopeReadResult {
    try {
      if (!mgrNapi || typeof mgrNapi.getModuleScope !== "function") {
        /* Fail-closed: never overwrite persisted scope without loading real existing rules first */
        return { available: false, ok: false, exists: false, lines: [], errorCode: -38 };
      }
      const raw = String(mgrNapi.getModuleScope(ARKPOSED_SCOPE_MODULE_ID) || "");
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
      this.__scopeLoadErrorCode.set(disk.errorCode);
      this.__scopeLoadErrorText.set(
        "ArkPosed 作用域加载失败（错误 " + String(disk.errorCode) + "），请先重新加载"
      );
      this.replaceScope([]);
      this.__extraScopeCount.set(0);
      return false;
    }
    this.scopeLoadErrorCode = 0;
    this.__scopeLoadErrorCode.set(0);
    this.__scopeLoadErrorText.set("");
    this.persistedScopeLines = disk.lines.slice();

    const enabledOnDisk: Record<string, boolean> = {};
    const orderedBundles: string[] = [];
    const seenBundles: Record<string, boolean> = {};

    if (disk.exists) {
      for (let i = 0; i < disk.lines.length; ++i) {
        const bn = parseScopeRuleBundle(disk.lines[i]);
        if (bn !== null && !isHardExcludedTarget(bn)) {
          enabledOnDisk[bn] = true;
          if (!seenBundles[bn]) {
            orderedBundles.push(bn);
            seenBundles[bn] = true;
          }
        }
      }
    }

    const editedKeys = Object.keys(this.userEditedScopeEntries);
    for (let e = 0; e < editedKeys.length; ++e) {
      const ebn = editedKeys[e];
      if (!isHardExcludedTarget(ebn) && !seenBundles[ebn]) {
        orderedBundles.push(ebn);
        seenBundles[ebn] = true;
      }
    }

    const nextScope: ScopeEntry[] = [];
    for (let j = 0; j < orderedBundles.length; ++j) {
      const bn = orderedBundles[j];
      const hasEdit = Object.prototype.hasOwnProperty.call(this.userEditedScopeEntries, bn);
      const eff = hasEdit
        ? (this.userEditedScopeEntries[bn] === "enable")
        : Boolean(enabledOnDisk[bn]);
      nextScope.push({ bundleName: bn, enabled: eff });
    }
    this.replaceScope(nextScope);
    this.__extraScopeCount.set(disk.exists ? this.countExtraPersistedRules(disk.lines) : 0);

    if (!disk.exists) {
      this.scopeLoadState = "absent";
      this.__scopeLoadState.set("absent");
      return true;
    }
    this.scopeLoadState = "loaded";
    this.__scopeLoadState.set("loaded");
    return true;
  }

  public toggleScopeEntryByBundle(bundleName: string): void {
    if (this.pageDeleted) return;
    if (isHardExcludedTarget(bundleName)) return;
    const next: ScopeEntry[] = [];
    let nextEnabled = false;
    let found = false;
    for (let i = 0; i < this.scopeData.length; ++i) {
      const src = this.scopeData[i];
      if (src.bundleName === bundleName) {
        found = true;
        nextEnabled = !Boolean(src.enabled);
        next.push({ bundleName: src.bundleName, enabled: nextEnabled });
      } else {
        next.push(src);
      }
    }
    if (!found) return;
    this.scopeData = next;
    this.__scopeList.set(next);
    this.userEditedScopeEntries[bundleName] = nextEnabled ? "enable" : "disable";
  }

  public toggleScopeEntry(idx: number): void {
    if (idx < 0 || idx >= this.scopeData.length) return;
    this.toggleScopeEntryByBundle(this.scopeData[idx].bundleName);
  }

  public setScopeEntryIntent(bundleName: string, enabled: boolean): boolean {
    if (this.pageDeleted) return false;
    const clean = bundleName.trim();
    if (clean.length === 0 || isHardExcludedTarget(clean)) {
      return false;
    }
    this.userEditedScopeEntries[clean] = enabled ? "enable" : "disable";
    const next: ScopeEntry[] = [];
    let updated = false;
    for (let i = 0; i < this.scopeData.length; ++i) {
      const src = this.scopeData[i];
      if (src.bundleName === clean) {
        next.push({ bundleName: clean, enabled: enabled });
        updated = true;
      } else {
        next.push(src);
      }
    }
    if (!updated) {
      next.push({ bundleName: clean, enabled: enabled });
    }
    this.scopeData = next;
    this.__scopeList.set(next);
    return true;
  }

  public syncArkPosedScope(): void {
    if (this.pageDeleted) return;
    if (!mgrNapi || typeof mgrNapi.mergeModuleScope !== "function") {
      this.__statusText.set("ArkPosed 作用域控制桥不可用");
      return;
    }

    if (this.scopeLoadState === "load_failed") {
      const errMsg = "ArkPosed 作用域加载失败（错误 " + String(this.scopeLoadErrorCode) + "），请先重新加载";
      this.__scopeLoadErrorText.set(errMsg);
      this.__statusText.set(errMsg);
      return;
    }

    const enableList: string[] = [];
    const disableList: string[] = [];
    const seenEnable: Record<string, boolean> = {};
    const seenDisable: Record<string, boolean> = {};

    /*
     * Submit strictly user-edited intent deltas in both 'loaded' and 'absent' states.
     * No built-in sample bundles exist, so concurrent scope.conf changes are never clobbered.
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
        this.__statusText.set("作用域至少需保留 1 个非系统应用（或在模块页禁用）");
        return;
      }
    } else if (enableList.length === 0 && disableList.length === 0) {
      this.__statusText.set("ArkPosed 作用域已是最新");
      return;
    }

    const enablePayload = enableList.length > 0 ? (enableList.join("\n") + "\n") : "";
    const disablePayload = disableList.length > 0 ? (disableList.join("\n") + "\n") : "";
    try {
      /*
       * Delegate read + differential merge + atomic commit into a single
       * flock-serialized native N-API transaction (spawnisk/scope.conf).
       */
      const rc = mgrNapi.mergeModuleScope(ARKPOSED_SCOPE_MODULE_ID, enablePayload, disablePayload);
      if (rc === 0) {
        this.userEditedScopeEntries = {};
        const reloaded = this.loadArkPosedScope();
        if (!reloaded) {
          this.__statusText.set(
            "ArkPosed 作用域已保存，但重新加载失败（错误 " + String(this.scopeLoadErrorCode) + "）"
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
        this.__statusText.set("ArkPosed 作用域已同步（" + String(syncedPos) + " 项）");
      } else {
        this.__statusText.set("ArkPosed 作用域保存失败: " + String(rc));
      }
    } catch (_eScope) {
      this.__statusText.set("ArkPosed 作用域 IPC 调用失败");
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
    padH: number = 6,
    fullWidth: boolean = false
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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

  private renderDiagnosticCard(
    titleFn: () => string,
    reasonFn: () => string,
    pathFn: () => string,
    detailFn: () => string,
    retryLabelFn: () => string,
    onRetry: () => void
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(16);
      Column.border({ width: 1, color: this.pal().danger });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(titleFn());
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().danger);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(reasonFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(pathFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(detailFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.renderPillButton(
      retryLabelFn,
      () => this.pal().accentSoft,
      () => this.pal().accent,
      () => { onRetry(); },
      false,
      88,
      12,
      true
    );

    Column.pop();
  }

  private renderEmptyStateCard(
    titleFn: () => string,
    descFn: () => string,
    showRetry: boolean
  ): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(16);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(titleFn());
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(descFn());
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    if (showRetry) {
      this.renderPillButton(
        () => "刷新状态",
        () => this.pal().surfaceBg,
        () => this.pal().textPrimary,
        () => { this.refreshAll(); },
        false,
        88,
        12,
        true
      );
    }

    Column.pop();
  }

  private renderNavTab(idx: number, tag: string, title: string): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 2 });
      Column.width("100%");
      Column.alignItems(HorizontalAlign.Center);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(tag);
      Text.fontSize(10.5);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.__currentTab.get() === idx ? this.pal().accent : this.pal().textMuted);
      Text.maxLines(1);
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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

  private renderKernelDiagnosticBranch(): void {
    this.renderDiagnosticCard(
      () => "内核模块未加载或控制通道不可达",
      () => "当前无法连接 OmniSU 内核策略节点，已隐藏所有演示占位数据。请确认内核模块已加载后重试。",
      () => ("模块路径: " + OMNISU_KMOD_PATH),
      () => (
        "桥接状态: " + this.bridgeDisplayText() +
        "（错误 " + String(this.__statusErrorCode.get()) +
        "，" + errorStageLabel(String(this.__statusErrorDetail.get())) + "）"
      ),
      () => "重新检测",
      () => { this.refreshAll(); }
    );
  }

  private renderOverviewTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 12 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 0 ? Visibility.Visible : Visibility.None);
    }, Column);

    /* Kernel Governance Telemetry Card */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(18);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("OmniSU 原生内核治理");
      Text.fontSize(17);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxFontScale(1.25);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const errCode = Number(this.__statusErrorCode.get());
      const errDetail = errorStageLabel(String(this.__statusErrorDetail.get()));
      const stateLabel = st === "ok"
        ? "状态: 已连接"
        : (st === "stale"
          ? ("状态: 缓存数据（错误 " + String(errCode) + "，" + errDetail + "）")
          : ("状态: 不可用（错误 " + String(errCode) + "，" + errDetail + "）"));
      Text.create(stateLabel);
      Text.fontSize(12);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(
        st === "ok" ? this.pal().success : (st === "stale" ? this.pal().warn : this.pal().danger)
      );
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const bDisp = this.bridgeDisplayText();
      const line = st === "error"
        ? ("ABI: 不可用 | 标志: 不可用 | 桥接: " + bDisp + " [不可用]")
        : ("ABI v" + String(this.__abiVersion.get()) +
           " | 标志: 0x" + Number(this.__kmodFlags.get()).toString(16) +
           " | 桥接: " + bDisp + (st === "stale" ? " [缓存]" : ""));
      Text.create(line);
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const mAvail = Boolean(this.__mountsAvailable.get());
      const metricsLine = st === "error"
        ? "配置: 不可用 | 挂载: 不可用 | 安全模式: 不可用 | 审计: 不可用"
        : ("配置: " + String(this.__activeProfiles.get()) +
           " | 挂载: " + (mAvail ? String(this.__activeMounts.get()) : "不可用") +
           " | 安全模式: " + String(this.__safeMode.get()) +
           " | 审计: " + String(this.__auditCount.get()) +
           (st === "stale" ? " [缓存]" : ""));
      Text.create(metricsLine);
      Text.fontSize(13);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const st = String(this.__statusState.get());
      const remSec = Math.floor(Number(this.__hdcRemainingMs.get()) / 1000);
      const hdcLine = st === "error"
        ? "HDC 直通 Root: 不可用"
        : ("HDC 直通 Root: " + hdcModeLabel(String(this.__hdcMode.get())) +
           (remSec > 0 ? ("（剩余 " + String(remSec) + " 秒）") : "") +
           (st === "stale" ? " [缓存]" : ""));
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

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderKernelDiagnosticBranch();
        });
      } else {
        this.ifElseBranchUpdateFunction(1, () => {});
      }
    }, If);
    If.pop();

    /* 4-Mode HDC Direct Root Control Card (ATL3 Protected) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(18);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("HDC 直通 Root 开关（ATL3 生物识别保护）");
      Text.fontSize(14);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("开启非关闭档位需通过硬件指纹或锁屏密码 ATL3 鉴权。");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 1 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("应用权限配置");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderDiagnosticCard(
            () => "无法读取应用权限配置",
            () => "OmniSU 内核模块未加载或控制节点不可达，不会显示任何占位应用列表。",
            () => ("模块路径: " + OMNISU_KMOD_PATH),
            () => (
              "桥接状态: " + this.bridgeDisplayText() +
              "（错误 " + String(this.__statusErrorCode.get()) +
              "，" + errorStageLabel(String(this.__statusErrorDetail.get())) + "）"
            ),
            () => "重新检测",
            () => { this.refreshAll(); }
          );
        });
      } else if ((this.__profilesList.get() as AppProfileItem[]).length === 0) {
        this.ifElseBranchUpdateFunction(1, () => {
          this.renderEmptyStateCard(
            () => "暂无可显示的应用配置",
            () => {
              const cnt = Number(this.__activeProfiles.get());
              return cnt > 0
                ? ("内核报告存在 " + String(cnt) + " 条已授权配置，当前控制桥未返回明细列表，可通过命令行 omnisu profile get --uid <UID> 查询指定应用。")
                : "当前内核中尚未配置任何应用授权条目。";
            },
            true
          );
        });
      } else {
        this.ifElseBranchUpdateFunction(2, () => {
          this.observeComponentCreation2((feElmtId: number, _feInit: boolean) => {
            ForEach.create();
            const forEachItemGenFunction = (item: AppProfileItem) => {
              const pKey = profileStableKey(item);
              this.observeComponentCreation2((_cId: number, _cInit: boolean) => {
                Column.create({ space: 8 });
                Column.width("100%");
                Column.padding(14);
                Column.backgroundColor(this.pal().cardBg);
                Column.borderRadius(16);
                Column.border({ width: 1, color: this.pal().cardBorder });
                Column.alignItems(HorizontalAlign.Start);
              }, Column);

              this.observeComponentCreation2((_tId: number, _tInit: boolean) => {
                const cur = this.findProfileByKey(pKey);
                Text.create(cur ? cur.bundleName : "");
                Text.width("100%");
                Text.fontSize(14);
                Text.fontWeight(FontWeight.Medium);
                Text.fontColor(this.pal().textPrimary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
                Text.wordBreak(WordBreak.NORMAL);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_mId: number, _mInit: boolean) => {
                const cur = this.findProfileByKey(pKey);
                const meta = cur
                  ? ("UID " + String(cur.uid) +
                     " | SU: " + (cur.allowSu ? "开" : "关") +
                     " | 卸载模块: " + (cur.unmountModules ? "开" : "关") +
                     " | 能力: " + cur.capsHex)
                  : "";
                Text.create(meta);
                Text.fontSize(12);
                Text.fontColor(this.pal().textSecondary);
                Text.wordBreak(WordBreak.BREAK_WORD);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_rId: number, _rInit: boolean) => {
                Row.create({ space: 5 });
                Row.width("100%");
              }, Row);

              this.renderPillButton(
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.allowSu) ? "SU: 开" : "SU: 关";
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.allowSu) ? this.pal().dangerSoft : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.allowSu) ? this.pal().danger : this.pal().textSecondary;
                },
                () => { this.toggleProfileSuByKey(pKey); },
                true,
                0,
                4
              );

              this.renderPillButton(
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.unmountModules) ? "隔离: 开" : "隔离: 关";
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.unmountModules) ? this.pal().accentSoft : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findProfileByKey(pKey);
                  return (cur && cur.unmountModules) ? this.pal().accent : this.pal().textSecondary;
                },
                () => { this.toggleProfileUmountByKey(pKey); },
                true,
                0,
                4
              );

              this.renderPillButton(
                () => "应用",
                () => this.pal().accent,
                () => "#FFFFFF",
                () => { this.applyProfileByKey(pKey); },
                false,
                56,
                8
              );

              Row.pop();
              Column.pop();
            };
            this.forEachUpdateFunction(
              feElmtId,
              this.__profilesList.get(),
              forEachItemGenFunction,
              (item: AppProfileItem) => profileStableKey(item),
              false,
              false
            );
          }, ForEach);
          ForEach.pop();
        });
      }
    }, If);
    If.pop();

    Column.pop();
  }

  private renderModulesTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 2 ? Visibility.Visible : Visibility.None);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("无痕模块管理");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderDiagnosticCard(
            () => "无法读取无痕模块列表",
            () => "OmniSU 内核模块未加载或控制节点不可达，不会显示任何占位模块条目。",
            () => ("模块路径: " + OMNISU_KMOD_PATH),
            () => (
              "桥接状态: " + this.bridgeDisplayText() +
              "（错误 " + String(this.__statusErrorCode.get()) +
              "，" + errorStageLabel(String(this.__statusErrorDetail.get())) + "）"
            ),
            () => "重新检测",
            () => { this.refreshAll(); }
          );
        });
      } else if ((this.__modulesList.get() as ModuleItem[]).length === 0) {
        this.ifElseBranchUpdateFunction(1, () => {
          this.renderEmptyStateCard(
            () => "暂无可显示的模块",
            () => {
              const mCnt = Boolean(this.__mountsAvailable.get()) ? Number(this.__activeMounts.get()) : 0;
              return mCnt > 0
                ? ("内核报告存在 " + String(mCnt) + " 处活跃挂载，当前控制桥未返回模块明细列表。")
                : "当前未检测到已安装的无痕模块。";
            },
            true
          );
        });
      } else {
        this.ifElseBranchUpdateFunction(2, () => {
          this.observeComponentCreation2((feElmtId: number, _feInit: boolean) => {
            ForEach.create();
            const forEachItemGenFunction = (mod: ModuleItem) => {
              const modId = mod.id;
              this.observeComponentCreation2((_rId: number, _rInit: boolean) => {
                Row.create({ space: 10 });
                Row.width("100%");
                Row.padding(14);
                Row.backgroundColor(this.pal().cardBg);
                Row.borderRadius(16);
                Row.border({ width: 1, color: this.pal().cardBorder });
                Row.alignItems(VerticalAlign.Center);
              }, Row);

              this.observeComponentCreation2((_cId: number, _cInit: boolean) => {
                Column.create({ space: 4 });
                Column.layoutWeight(1);
                Column.flexShrink(1);
                Column.constraintSize({ minWidth: 0 });
                Column.alignItems(HorizontalAlign.Start);
              }, Column);

              this.observeComponentCreation2((_tId: number, _tInit: boolean) => {
                const cur = this.findModuleById(modId);
                Text.create(cur ? cur.id : "");
                Text.width("100%");
                Text.fontSize(14);
                Text.fontWeight(FontWeight.Medium);
                Text.fontColor(this.pal().textPrimary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
                Text.wordBreak(WordBreak.NORMAL);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_kId: number, _kInit: boolean) => {
                const cur = this.findModuleById(modId);
                Text.create(cur ? cur.kind : "");
                Text.fontSize(12);
                Text.fontColor(this.pal().textSecondary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
              }, Text);
              Text.pop();

              Column.pop();

              this.renderPillButton(
                () => {
                  const cur = this.findModuleById(modId);
                  return (cur && cur.enabled) ? "已启用" : "已禁用";
                },
                () => {
                  const cur = this.findModuleById(modId);
                  return (cur && cur.enabled) ? this.pal().success : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findModuleById(modId);
                  return (cur && cur.enabled) ? "#FFFFFF" : this.pal().textSecondary;
                },
                () => {
                  const cur = this.findModuleById(modId);
                  if (cur) {
                    this.toggleModuleById(modId, !Boolean(cur.enabled));
                  }
                },
                false,
                72
              );

              Row.pop();
            };
            this.forEachUpdateFunction(
              feElmtId,
              this.__modulesList.get(),
              forEachItemGenFunction,
              (mod: ModuleItem) => mod.id,
              false,
              false
            );
          }, ForEach);
          ForEach.pop();
        });
      }
    }, If);
    If.pop();

    Column.pop();
  }

  private renderArkPosedTab(): void {
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 10 });
      Column.width("100%");
      Column.visibility(this.__currentTab.get() === 3 ? Visibility.Visible : Visibility.None);
    }, Column);

    /* Always show kernel offline diagnostic & retry card when kmod is offline, even if scope.conf is ENOENT. */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__statusState.get()) === "error") {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderKernelDiagnosticBranch();
        });
      } else {
        this.ifElseBranchUpdateFunction(1, () => {});
      }
    }, If);
    If.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create({ space: 8 });
      Column.width("100%");
      Column.padding(14);
      Column.backgroundColor(this.pal().cardBg);
      Column.borderRadius(18);
      Column.border({ width: 1, color: this.pal().cardBorder });
      Column.alignItems(HorizontalAlign.Start);
    }, Column);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("ArkPosed 应用作用域隔离（API 101）");
      Text.fontSize(16);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("核心系统服务（init、samgr、accesstoken_service、storage_daemon）已硬性排除。");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const extraCnt = Number(this.__extraScopeCount.get());
      Text.create(
        extraCnt > 0
          ? ("已保留外部持久化规则: " + String(extraCnt) + " 条（差量合并生效中）")
          : "差量合并会自动保留当前列表之外的已有规则。"
      );
      Text.fontSize(12);
      Text.fontColor(this.pal().textMuted);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      const sErr = String(this.__scopeLoadErrorText.get());
      Text.create(sErr);
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(this.pal().danger);
      Text.wordBreak(WordBreak.BREAK_WORD);
      Text.visibility(sErr.length > 0 ? Visibility.Visible : Visibility.None);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      If.create();
      if (String(this.__scopeLoadState.get()) === "load_failed" &&
          (this.__scopeList.get() as ScopeEntry[]).length === 0) {
        this.ifElseBranchUpdateFunction(0, () => {
          this.renderDiagnosticCard(
            () => "未能读取 ArkPosed 作用域配置",
            () => "无法访问作用域规则文件，不会显示任何占位应用。",
            () => ("规则文件: " + ARKPOSED_SCOPE_CONF_PATH),
            () => (
              "桥接状态: " + this.bridgeDisplayText() +
              "（错误 " + String(this.__scopeLoadErrorCode.get()) +
              "，" + errorStageLabel("load_scope") + "）"
            ),
            () => "重新加载",
            () => { this.refreshAll(); }
          );
        });
      } else if ((this.__scopeList.get() as ScopeEntry[]).length === 0) {
        this.ifElseBranchUpdateFunction(1, () => {
          this.renderEmptyStateCard(
            () => "暂无作用域应用",
            () => ("当前尚未配置 ArkPosed 应用包名规则（规则文件: " + ARKPOSED_SCOPE_CONF_PATH + "）。"),
            true
          );
        });
      } else {
        this.ifElseBranchUpdateFunction(2, () => {
          this.observeComponentCreation2((feElmtId: number, _feInit: boolean) => {
            ForEach.create();
            const forEachItemGenFunction = (entry: ScopeEntry) => {
              const bn = entry.bundleName;
              this.observeComponentCreation2((_rId: number, _rInit: boolean) => {
                Row.create({ space: 8 });
                Row.width("100%");
                Row.padding({ top: 8, bottom: 8 });
                Row.border({ width: { top: 1 }, color: this.pal().divider });
                Row.alignItems(VerticalAlign.Center);
              }, Row);

              this.observeComponentCreation2((_cId: number, _cInit: boolean) => {
                Column.create({ space: 2 });
                Column.layoutWeight(1);
                Column.flexShrink(1);
                Column.constraintSize({ minWidth: 0 });
                Column.alignItems(HorizontalAlign.Start);
              }, Column);

              this.observeComponentCreation2((_lId: number, _lInit: boolean) => {
                Text.create("作用域应用");
                Text.fontSize(11);
                Text.fontColor(this.pal().textMuted);
                Text.maxLines(1);
              }, Text);
              Text.pop();

              this.observeComponentCreation2((_bId: number, _bInit: boolean) => {
                const cur = this.findScopeByBundle(bn);
                Text.create(cur ? cur.bundleName : "");
                Text.width("100%");
                Text.fontSize(13);
                Text.fontColor(this.pal().textPrimary);
                Text.maxLines(1);
                Text.textOverflow({ overflow: TextOverflow.Ellipsis });
                Text.wordBreak(WordBreak.NORMAL);
              }, Text);
              Text.pop();

              Column.pop();

              this.renderPillButton(
                () => {
                  const cur = this.findScopeByBundle(bn);
                  return (cur && cur.enabled) ? "已纳入" : "已排除";
                },
                () => {
                  const cur = this.findScopeByBundle(bn);
                  return (cur && cur.enabled) ? this.pal().accentSoft : this.pal().pillInactiveBg;
                },
                () => {
                  const cur = this.findScopeByBundle(bn);
                  return (cur && cur.enabled) ? this.pal().accent : this.pal().textMuted;
                },
                () => { this.toggleScopeEntryByBundle(bn); },
                false,
                72
              );

              Row.pop();
            };
            this.forEachUpdateFunction(
              feElmtId,
              this.__scopeList.get(),
              forEachItemGenFunction,
              (entry: ScopeEntry) => entry.bundleName,
              false,
              false
            );
          }, ForEach);
          ForEach.pop();
        });
      }
    }, If);
    If.pop();

    this.renderPillButton(
      () => "同步作用域至 Spawnisk",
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
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Column.create();
      Column.width("100%");
      Column.height("100%");
      Column.backgroundColor(this.pal().pageBg);
      Column.expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM]);
    }, Column);

    /* 1. Fixed Safe-Area Header Bar (Respects Cutout + Status Bar) */
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Row.create({ space: 6 });
      Row.width("100%");
      Row.alignItems(VerticalAlign.Center);
    }, Row);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create("OmniSU 管理器");
      Text.layoutWeight(1);
      Text.flexShrink(1);
      Text.fontSize(17);
      Text.fontWeight(FontWeight.Bold);
      Text.fontColor(this.pal().textPrimary);
      Text.maxLines(1);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.15);
    }, Text);
    Text.pop();

    this.renderPillButton(
      () => (this.__darkMode.get() ? "深色" : "浅色"),
      () => this.pal().surfaceBg,
      () => this.pal().textPrimary,
      () => { setDarkMode(!Boolean(this.__darkMode.get()), true); },
      false,
      52,
      8
    );

    this.renderPillButton(
      () => "刷新",
      () => this.pal().accentSoft,
      () => this.pal().accent,
      () => { this.refreshAll(); },
      false,
      56,
      8
    );

    Row.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Text.create(this.__statusText.get());
      Text.width("100%");
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.maxLines(2);
      Text.textOverflow({ overflow: TextOverflow.Ellipsis });
      Text.maxFontScale(1.2);
    }, Text);
    Text.pop();

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
      Scroll.create();
      Scroll.layoutWeight(1);
      Scroll.width("100%");
      Scroll.align(Alignment.TopStart);
      Scroll.clip(true);
      Scroll.scrollBar(BarState.Off);
      Scroll.edgeEffect(EdgeEffect.Spring);
    }, Scroll);

    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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
    this.observeComponentCreation2((_elmtId: number, _isInitialRender: boolean) => {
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
  bundleName: "org.omnisu.manager",
  moduleName: "entry",
  pagePath: "pages/Index",
  pageFullPath: "entry/src/main/ets/pages/Index",
  integratedHsp: "false",
  moduleType: "followWithHap"
});
