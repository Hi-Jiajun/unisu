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
import { BiometricGate } from "../security/BiometricGate";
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

export interface StatusSnapshot {
  abi_version: number;
  kmod_flags: number;
  active_profiles: number;
  active_mounts: number;
  hdc_mode: string;
  hdc_remaining_ms: number;
  safe_mode: number;
  audit_count: number;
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

export class Index extends ViewPU {
  private obsList: any[];
  private safeAreaCb: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined = undefined;
  private darkModeCb: ((dark: boolean) => void) | undefined = undefined;

  private __safeTopVp: any;
  private __safeBottomVp: any;
  private __safeLeftVp: any;
  private __safeRightVp: any;
  private __darkMode: any;

  private __currentTab: any;
  private __statusText: any;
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

    this.safeAreaCb = (topVp: number, botVp: number, leftVp: number, rightVp: number) => {
      this.__safeTopVp.set(topVp);
      this.__safeBottomVp.set(botVp);
      this.__safeLeftVp.set(leftVp);
      this.__safeRightVp.set(rightVp);
    };
    addSafeAreaListener(this.safeAreaCb);

    this.darkModeCb = (dark: boolean) => {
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

  aboutToAppear(): void {
    if (this.safeAreaCb) {
      addSafeAreaListener(this.safeAreaCb);
    }
    if (this.darkModeCb) {
      addDarkModeListener(this.darkModeCb);
    }
    this.refreshStatus();
  }

  aboutToDisappear(): void {
    removeSafeAreaListener(this.safeAreaCb);
    removeDarkModeListener(this.darkModeCb);
  }

  aboutToBeDeleted(): void {
    removeSafeAreaListener(this.safeAreaCb);
    removeDarkModeListener(this.darkModeCb);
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

  public refreshStatus(preserveStatusOnError: boolean = false): void {
    try {
      if (!mgrNapi || typeof mgrNapi.getStatusJson !== "function") {
        this.__bridgeVer.set("unavailable");
        if (!preserveStatusOnError) {
          this.__statusText.set("Native bridge unavailable");
        }
        return;
      }
      const raw = String(mgrNapi.getStatusJson() || "");
      if (raw.length > 2) {
        const parsed = JSON.parse(raw) as Partial<StatusSnapshot>;
        if (parsed && typeof parsed === "object") {
          if (typeof parsed.abi_version === "number") this.__abiVersion.set(parsed.abi_version);
          if (typeof parsed.kmod_flags === "number") this.__kmodFlags.set(parsed.kmod_flags);
          if (typeof parsed.active_profiles === "number") this.__activeProfiles.set(parsed.active_profiles);
          if (typeof parsed.active_mounts === "number") this.__activeMounts.set(parsed.active_mounts);
          if (typeof parsed.hdc_mode === "string") this.__hdcMode.set(parsed.hdc_mode);
          if (typeof parsed.hdc_remaining_ms === "number") this.__hdcRemainingMs.set(parsed.hdc_remaining_ms);
          if (typeof parsed.safe_mode === "number") this.__safeMode.set(parsed.safe_mode);
          if (typeof parsed.audit_count === "number") this.__auditCount.set(parsed.audit_count);
          return;
        }
      }
      if (!preserveStatusOnError) {
        this.__statusText.set("Kernel policy node offline or unauthorized");
      }
    } catch (_e) {
      if (!preserveStatusOnError) {
        this.__statusText.set("Kernel policy node offline or unauthorized");
      }
    }
  }

  public async switchHdcMode(mode: number, ttlSec: number, label: string): Promise<void> {
    if (this.__authBusy.get()) return;
    if (mode !== 0) {
      this.__authBusy.set(true);
      let passed = false;
      try {
        passed = await BiometricGate.authenticateForPrivilegedAction("Confirm HDC Direct Root (" + label + ")");
      } catch (_eAuth) {
        passed = false;
      }
      this.__authBusy.set(false);
      if (!passed) {
        this.__statusText.set("Biometric ATL3 check canceled");
        return;
      }
    }
    try {
      const rc = mgrNapi.setHdcMode(mode, ttlSec, 0);
      this.__statusText.set(rc === 0 ? ("HDC mode updated: " + label) : ("HDC mode failed: " + String(rc)));
    } catch (_eSet) {
      this.__statusText.set("HDC mode IPC failed");
    }
    this.refreshStatus(true);
  }

  public toggleProfileSu(idx: number): void {
    if (this.__authBusy.get()) return;
    if (idx < 0 || idx >= this.profilesData.length) return;
    const next = !Boolean(this.__profileSuObs[idx].get());
    this.profilesData[idx].allowSu = next;
    this.__profileSuObs[idx].set(next);
  }

  public toggleProfileUmount(idx: number): void {
    if (this.__authBusy.get()) return;
    if (idx < 0 || idx >= this.profilesData.length) return;
    const next = !Boolean(this.__profileUmountObs[idx].get());
    this.profilesData[idx].unmountModules = next;
    this.__profileUmountObs[idx].set(next);
  }

  public async applyProfile(idx: number): Promise<void> {
    if (idx < 0 || idx >= this.profilesData.length) return;
    if (this.__authBusy.get()) return;
    const item = this.profilesData[idx];
    const allowSu = Boolean(this.__profileSuObs[idx].get());
    const unmountModules = Boolean(this.__profileUmountObs[idx].get());
    item.allowSu = allowSu;
    item.unmountModules = unmountModules;

    if (allowSu) {
      this.__authBusy.set(true);
      let passed = false;
      try {
        passed = await BiometricGate.authenticateForPrivilegedAction("Authorize SU for " + item.bundleName);
      } catch (_eAuth) {
        passed = false;
      }
      this.__authBusy.set(false);
      if (!passed) {
        this.__statusText.set("Biometric ATL3 check canceled");
        return;
      }
    }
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

  public toggleScopeEntry(idx: number): void {
    if (idx < 0 || idx >= this.scopeData.length) return;
    const next = !Boolean(this.__scopeEnabledObs[idx].get());
    this.scopeData[idx].enabled = next;
    this.__scopeEnabledObs[idx].set(next);
  }

  public syncArkPosedScope(): void {
    const active: string[] = [];
    for (let i = 0; i < this.scopeData.length; ++i) {
      const enabled = Boolean(this.__scopeEnabledObs[i].get());
      const bn = this.scopeData[i].bundleName;
      if (enabled && !isHardExcludedTarget(bn)) {
        active.push(bn);
      }
    }
    /* spawnisk_scope_text_valid() requires >=1 positive rule; fail-closed instead of writing "\n" (-EINVAL). */
    if (active.length === 0) {
      this.__statusText.set("Scope requires >=1 non-system bundle (or disable arkposed_core in Modules)");
      return;
    }
    const payload = active.join("\n") + "\n";
    try {
      const rc = mgrNapi.setModuleScope("arkposed_core", payload);
      this.__statusText.set(
        rc === 0
          ? ("ArkPosed scope synced (" + String(active.length) + " apps)")
          : ("ArkPosed scope error: " + String(rc))
      );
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
      const bVerStr = String(this.__bridgeVer.get());
      Text.create(
        "ABI v" + String(this.__abiVersion.get()) +
        " | Flags: 0x" + Number(this.__kmodFlags.get()).toString(16) +
        " | Bridge: " + (bVerStr === "unavailable" ? "offline" : ("v" + bVerStr))
      );
      Text.fontSize(12);
      Text.fontColor(this.pal().textSecondary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      Text.create(
        "Profiles: " + String(this.__activeProfiles.get()) +
        " | Mounts: " + String(this.__activeMounts.get()) +
        " | SafeMode: " + String(this.__safeMode.get()) +
        " | Audits: " + String(this.__auditCount.get())
      );
      Text.fontSize(13);
      Text.fontColor(this.pal().textPrimary);
      Text.wordBreak(WordBreak.BREAK_WORD);
    }, Text);
    Text.pop();

    this.observeComponentCreation2(() => {
      const remSec = Math.floor(Number(this.__hdcRemainingMs.get()) / 1000);
      Text.create(
        "HDC Direct Root: " + String(this.__hdcMode.get()).toUpperCase() +
        (remSec > 0 ? (" (" + String(remSec) + "s left)") : "")
      );
      Text.fontSize(13);
      Text.fontWeight(FontWeight.Medium);
      Text.fontColor(
        String(this.__hdcMode.get()) === "off" ? this.pal().success : this.pal().warn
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
          const isCur = String(this.__hdcMode.get()) === matchName;
          if (!isCur) return this.pal().pillInactiveBg;
          return spec.mode === 3 ? this.pal().danger : (spec.mode === 0 ? this.pal().success : this.pal().accent);
        },
        () => (String(this.__hdcMode.get()) === matchName ? "#FFFFFF" : this.pal().textPrimary),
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
