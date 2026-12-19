// SPDX-License-Identifier: Apache-2.0
/*
 * SafeAreaBus.ets - Four-Edge Cutout/Safe-Area & OLED Dark Theme Bus
 * (zero functions stored in AppStorage; strict es2abc TypeScript module).
 */
declare const px2vp: any;

let currentTopVp: number = 48;
let currentBottomVp: number = 16;
let currentLeftVp: number = 0;
let currentRightVp: number = 0;
let currentDarkMode: boolean = true;
let userThemeOverride: boolean = false;
let lastSystemColorMode: number | undefined = undefined;

const safeListeners: Array<(topVp: number, botVp: number, leftVp: number, rightVp: number) => void> = [];
const darkListeners: Array<(dark: boolean) => void> = [];

export interface ThemePalette {
  pageBg: string;
  headerBg: string;
  cardBg: string;
  surfaceBg: string;
  tabBarBg: string;
  pillInactiveBg: string;
  cardBorder: string;
  divider: string;
  textPrimary: string;
  textSecondary: string;
  textMuted: string;
  accent: string;
  accentSoft: string;
  success: string;
  successSoft: string;
  warn: string;
  warnSoft: string;
  danger: string;
  dangerSoft: string;
  sysBarContent: string;
}

export interface AvoidAreaMetrics {
  topVp: number;
  botVp: number;
  leftVp: number;
  rightVp: number;
  hasAvoidApi: boolean;
}

export interface AvoidAreaOptions {
  fullScreenActive: boolean;
  fallbackTopVp: number;
  fallbackBotVp: number;
}

const OLED_DARK_THEME: ThemePalette = {
  pageBg: "#000000",
  headerBg: "#0A0C10",
  cardBg: "151C",
  surfaceBg: "#1B212C",
  tabBarBg: "#0A0C10",
  pillInactiveBg: "#1F2633",
  cardBorder: "#242C3B",
  divider: "#1E2532",
  textPrimary: "#F2F5FA",
  textSecondary: "#A3B0C4",
  textMuted: "#748299",
  accent: "#F38FA3",
  accentSoft: "#152645",
  success: "981",
  successSoft: "#0E2E24",
  warn: "#F59E0B",
  warnSoft: "#33240C",
  danger: "#EF4444",
  dangerSoft: "#361418",
  sysBarContent: "#F2F5FA"
};

const LIGHT_THEME: ThemePalette = {
  pageBg: "#F1F3F5",
  headerBg: "#FFFFFF",
  cardBg: "#FFFFFF",
  surfaceBg: "#F4F6FA",
  tabBarBg: "#FFFFFF",
  pillInactiveBg: "#E9EEF5",
  cardBorder: "#DCE2EC",
  divider: "#E5E9F0",
  textPrimary: "#182431",
  textSecondary: "#526072",
  textMuted: "#717E90",
  accent: "#D62846",
  accentSoft: "#E6F0FF",
  success: "#00A870",
  successSoft: "#E5F7F0",
  warn: "#D96B16",
  warnSoft: "#FFF3E8",
  danger: "#D93025",
  dangerSoft: "#FDECEA",
  sysBarContent: "#182431"
};

export function getThemePalette(dark: boolean): ThemePalette {
  return dark ? OLED_DARK_THEME : LIGHT_THEME;
}

export function getDarkMode(): boolean {
  return currentDarkMode;
}

export function hasUserThemeOverride(): boolean {
  return userThemeOverride;
}

export function resetThemeStateForSystem(): void {
  userThemeOverride = false;
  lastSystemColorMode = undefined;
}

export function setDarkMode(dark: boolean, fromUser: boolean = false): void {
  const next = Boolean(dark);
  if (fromUser) {
    userThemeOverride = true;
  }
  currentDarkMode = next;
  for (let i = 0; i < darkListeners.length; ++i) {
    try {
      darkListeners[i](next);
    } catch (_e) {
    }
  }
}

export function addDarkModeListener(fn: (dark: boolean) => void): void {
  if (typeof fn !== "function") return;
  if (darkListeners.indexOf(fn) < 0) {
    darkListeners.push(fn);
  }
}

export function removeDarkModeListener(fn: ((dark: boolean) => void) | undefined): void {
  if (typeof fn !== "function") return;
  const idx = darkListeners.indexOf(fn);
  if (idx >= 0) {
    darkListeners.splice(idx, 1);
  }
}

export function syncColorModeFromConfig(cfg: any, forceIfUnchanged: boolean = true): boolean {
  try {
    if (cfg && typeof cfg.colorMode === "number") {
      /* HarmonyOS ConfigurationConstant.ColorMode: DARK=0, LIGHT=1, NOT_SET=-1 */
      if (cfg.colorMode === 0 || cfg.colorMode === 1) {
        const changed = lastSystemColorMode !== cfg.colorMode;
        lastSystemColorMode = cfg.colorMode;
        if (forceIfUnchanged || !userThemeOverride || changed) {
          userThemeOverride = false;
          const nextDark = cfg.colorMode === 0;
          setDarkMode(nextDark, false);
          return nextDark;
        }
      }
    }
  } catch (_e) {
  }
  return currentDarkMode;
}

export function pxToVpCeil(pxVal: number): number {
  if (!pxVal || !Number.isFinite(pxVal) || pxVal <= 0) return 0;
  let vp = 0;
  try {
    vp = (typeof px2vp === "function") ? Number(px2vp(pxVal)) : (pxVal / 4.0);
  } catch (_e) {
    vp = pxVal / 4.0;
  }
  if (!Number.isFinite(vp) || vp <= 0) {
    vp = pxVal / 4.0;
  }
  return Math.ceil(vp);
}

export function computeSafeVp(pxVal: number, minVp: number, extraVp: number): number {
  if (!pxVal || !Number.isFinite(pxVal) || pxVal <= 0) return minVp;
  const res = pxToVpCeil(pxVal) + extraVp;
  return res > minVp ? res : minVp;
}

function clampVp(v: number, lo: number, hi: number): number {
  if (!Number.isFinite(v) || v < lo) return lo;
  return v > hi ? hi : v;
}

export function readAvoidAreaMetrics(mainWin: any, opts: AvoidAreaOptions): AvoidAreaMetrics {
  let topPx = 0;
  let botPx = 0;
  let leftPx = 0;
  let rightPx = 0;
  let hasAvoidApi = false;

  if (mainWin && typeof mainWin.getWindowAvoidArea === "function") {
    try {
      const sysArea = mainWin.getWindowAvoidArea(0);
      hasAvoidApi = true;
      if (sysArea && sysArea.visible !== false) {
        if (sysArea.topRect) {
          const t = Number(sysArea.topRect.height || 0);
          if (Number.isFinite(t) && t > topPx) topPx = t;
        }
        if (sysArea.bottomRect) {
          const b = Number(sysArea.bottomRect.height || 0);
          if (Number.isFinite(b) && b > botPx) botPx = b;
        }
        if (sysArea.leftRect) {
          const l = Number(sysArea.leftRect.width || 0);
          if (Number.isFinite(l) && l > leftPx) leftPx = l;
        }
        if (sysArea.rightRect) {
          const r = Number(sysArea.rightRect.width || 0);
          if (Number.isFinite(r) && r > rightPx) rightPx = r;
        }
      }
    } catch (_e0) {
    }
    try {
      const cutArea = mainWin.getWindowAvoidArea(1);
      hasAvoidApi = true;
      if (cutArea && cutArea.visible !== false) {
        if (cutArea.topRect) {
          const cutH = Number(cutArea.topRect.height || 0);
          const cutTop = Number(cutArea.topRect.top || 0);
          if (Number.isFinite(cutH) && cutH > 0) {
            const cutEnd = (Number.isFinite(cutTop) && cutTop > 0 ? cutTop : 0) + cutH;
            if (cutEnd > topPx) topPx = cutEnd;
          }
        }
        if (cutArea.bottomRect) {
          const cb = Number(cutArea.bottomRect.height || 0);
          if (Number.isFinite(cb) && cb > botPx) botPx = cb;
        }
        if (cutArea.leftRect) {
          const clW = Number(cutArea.leftRect.width || 0);
          const clL = Number(cutArea.leftRect.left || 0);
          if (Number.isFinite(clW) && clW > 0) {
            const clEnd = (Number.isFinite(clL) && clL > 0 ? clL : 0) + clW;
            if (clEnd > leftPx) leftPx = clEnd;
          }
        }
        if (cutArea.rightRect) {
          const crW = Number(cutArea.rightRect.width || 0);
          if (Number.isFinite(crW) && crW > rightPx) rightPx = crW;
        }
      }
    } catch (_e1) {
    }
    try {
      const navArea = mainWin.getWindowAvoidArea(4);
      hasAvoidApi = true;
      if (navArea && navArea.visible !== false && navArea.bottomRect) {
        const nb = Number(navArea.bottomRect.height || 0);
        if (Number.isFinite(nb) && nb > botPx) botPx = nb;
      }
    } catch (_e4) {
    }
  }

  let topVp: number;
  let botVp: number;
  if (!opts.fullScreenActive && hasAvoidApi && topPx <= 0) {
    topVp = 8;
    botVp = botPx > 0 ? Math.max(pxToVpCeil(botPx) + 4, 12) : 12;
  } else {
    topVp = computeSafeVp(topPx, opts.fallbackTopVp, 8);
    botVp = computeSafeVp(botPx, opts.fallbackBotVp, 4);
  }

  const leftVp = leftPx > 0 ? (pxToVpCeil(leftPx) + 4) : 0;
  const rightVp = rightPx > 0 ? (pxToVpCeil(rightPx) + 4) : 0;

  return {
    topVp: clampVp(topVp, 0, 120),
    botVp: clampVp(botVp, 0, 80),
    leftVp: clampVp(leftVp, 0, 80),
    rightVp: clampVp(rightVp, 0, 80),
    hasAvoidApi: hasAvoidApi
  };
}

export function applyWindowThemeColors(mainWin: any, dark: boolean): void {
  if (!mainWin) return;
  const th = getThemePalette(dark);
  try {
    if (typeof mainWin.setWindowBackgroundColor === "function") {
      mainWin.setWindowBackgroundColor(th.pageBg);
    }
  } catch (_eBg) {
  }
  try {
    if (typeof mainWin.setWindowSystemBarProperties === "function") {
      const p = mainWin.setWindowSystemBarProperties({
        statusBarColor: th.headerBg,
        navigationBarColor: th.tabBarBg,
        statusBarContentColor: th.sysBarContent,
        navigationBarContentColor: th.sysBarContent
      });
      if (p && typeof p.catch === "function") {
        p.catch(() => {});
      }
    }
  } catch (_eBar) {
  }
}

export function configureStandaloneWindow(
  mainWin: any,
  onFullScreenResult?: (active: boolean) => void
): void {
  if (!mainWin) return;
  applyWindowThemeColors(mainWin, currentDarkMode);
  try {
    if (typeof mainWin.setWindowLayoutFullScreen === "function") {
      const res = mainWin.setWindowLayoutFullScreen(true);
      if (res && typeof res.then === "function") {
        res.then(() => {
          applyWindowThemeColors(mainWin, currentDarkMode);
          if (typeof onFullScreenResult === "function") onFullScreenResult(true);
        }).catch(() => {
          applyWindowThemeColors(mainWin, currentDarkMode);
          if (typeof onFullScreenResult === "function") onFullScreenResult(false);
        });
      } else {
        applyWindowThemeColors(mainWin, currentDarkMode);
        if (typeof onFullScreenResult === "function") onFullScreenResult(true);
      }
    }
  } catch (_eFs) {
    if (typeof onFullScreenResult === "function") onFullScreenResult(false);
  }
}

export function getSafeTopVp(): number {
  return currentTopVp;
}

export function getSafeBottomVp(): number {
  return currentBottomVp;
}

export function getSafeLeftVp(): number {
  return currentLeftVp;
}

export function getSafeRightVp(): number {
  return currentRightVp;
}

export function updateSafeArea(topVp: number, botVp: number, leftVp: number = 0, rightVp: number = 0): void {
  currentTopVp = topVp;
  currentBottomVp = botVp;
  currentLeftVp = leftVp;
  currentRightVp = rightVp;
  for (let i = 0; i < safeListeners.length; ++i) {
    try {
      safeListeners[i](topVp, botVp, leftVp, rightVp);
    } catch (_e) {
    }
  }
}

export function addSafeAreaListener(
  fn: (topVp: number, botVp: number, leftVp: number, rightVp: number) => void
): void {
  if (typeof fn !== "function") return;
  if (safeListeners.indexOf(fn) < 0) {
    safeListeners.push(fn);
  }
}

export function removeSafeAreaListener(
  fn: ((topVp: number, botVp: number, leftVp: number, rightVp: number) => void) | undefined
): void {
  if (typeof fn !== "function") return;
  const idx = safeListeners.indexOf(fn);
  if (idx >= 0) {
    safeListeners.splice(idx, 1);
  }
}
