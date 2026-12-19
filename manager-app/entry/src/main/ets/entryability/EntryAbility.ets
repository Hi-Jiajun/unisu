// SPDX-License-Identifier: Apache-2.0
/*
 * EntryAbility.ets - HarmonyOS NEXT Stage EntryAbility for OmniSU Manager
 * with immersive OLED dark window setup and four-edge cutout safe-area tracking.
 */
import UIAbility from "@ohos:app.ability.UIAbility";
import hilog from "@ohos:hilog";
import {
  updateSafeArea,
  readAvoidAreaMetrics,
  configureStandaloneWindow,
  applyWindowThemeColors,
  syncColorModeFromConfig,
  resetThemeStateForSystem,
  getDarkMode,
  setDarkMode,
  addDarkModeListener,
  removeDarkModeListener
} from "../model/SafeAreaBus";

declare const AppStorage: any;

const LOG_DOMAIN: number = 0x4F4D;
const LOG_TAG: string = "OmniSUManager";

export default class EntryAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private avoidChangeCb: (() => void) | undefined = undefined;
  private darkModeCb: ((dark: boolean) => void) | undefined = undefined;
  private fullScreenActive: boolean = true;
  private windowReady: boolean = false;
  private contentLoaded: boolean = false;

  private updateAvoidArea(mainWin: any): void {
    try {
      const m = readAvoidAreaMetrics(mainWin, {
        fullScreenActive: this.fullScreenActive,
        fallbackTopVp: 48,
        fallbackBotVp: 16
      });
      if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
        AppStorage.setOrCreate("safeTopVp", m.topVp);
        AppStorage.setOrCreate("safeBottomVp", m.botVp);
      }
      updateSafeArea(m.topVp, m.botVp, m.leftVp, m.rightVp);
    } catch (_e) {
    }
  }

  private detachAvoidListener(): void {
    try {
      if (this.mainWinRef && typeof this.mainWinRef.off === "function") {
        if (this.avoidChangeCb) {
          this.mainWinRef.off("avoidAreaChange", this.avoidChangeCb);
        } else {
          this.mainWinRef.off("avoidAreaChange");
        }
      }
    } catch (_e) {
    }
    this.avoidChangeCb = undefined;
    this.mainWinRef = undefined;
  }

  onCreate(_want: any, _launchParam: any): void {
    /* Follow explicit system colorMode (0=DARK, 1=LIGHT); default to OLED dark when unset. */
    resetThemeStateForSystem();
    const ctxCfg = (this as any).context ? (this as any).context.config : undefined;
    if (ctxCfg && typeof ctxCfg.colorMode === "number" &&
        (ctxCfg.colorMode === 0 || ctxCfg.colorMode === 1)) {
      syncColorModeFromConfig(ctxCfg, true);
    } else {
      setDarkMode(true, false);
    }
    if (!this.darkModeCb) {
      this.darkModeCb = (dark: boolean) => {
        if (this.mainWinRef) {
          applyWindowThemeColors(this.mainWinRef, dark);
        }
      };
    }
    addDarkModeListener(this.darkModeCb);
    if (typeof AppStorage !== "undefined" && typeof AppStorage.setOrCreate === "function") {
      AppStorage.setOrCreate("safeTopVp", 48);
      AppStorage.setOrCreate("safeBottomVp", 16);
    }
    updateSafeArea(48, 16, 0, 0);
    hilog.info(LOG_DOMAIN, LOG_TAG, "OmniSU Stage Manager EntryAbility onCreate (API 26)");
  }

  onForeground(): void {
    const ctxCfg = (this as any).context ? (this as any).context.config : undefined;
    /* Preserve manual in-app theme toggle across background/biometric dialogs unless OS colorMode changed. */
    const dark = (ctxCfg && typeof ctxCfg.colorMode === "number" &&
                  (ctxCfg.colorMode === 0 || ctxCfg.colorMode === 1))
      ? syncColorModeFromConfig(ctxCfg, false)
      : getDarkMode();
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig, true);
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onWindowStageCreate(windowStage: any): void {
    hilog.info(LOG_DOMAIN, LOG_TAG, "Loading OmniSU Stage Manager UI (API 26)");
    this.windowReady = false;
    this.contentLoaded = false;
    if (!this.darkModeCb) {
      this.darkModeCb = (dark: boolean) => {
        if (this.mainWinRef) {
          applyWindowThemeColors(this.mainWinRef, dark);
        }
      };
    }
    addDarkModeListener(this.darkModeCb);
    const applyIfBothReady = (): void => {
      if (this.mainWinRef && this.windowReady && this.contentLoaded) {
        applyWindowThemeColors(this.mainWinRef, getDarkMode());
      }
    };
    try {
      if (windowStage && typeof windowStage.getMainWindow === "function") {
        windowStage.getMainWindow((wErr: any, mainWin: any) => {
          if (!wErr && mainWin) {
            this.detachAvoidListener();
            this.mainWinRef = mainWin;
            this.fullScreenActive = true;
            configureStandaloneWindow(mainWin, (active: boolean) => {
              if (this.mainWinRef !== mainWin) return;
              this.fullScreenActive = active;
              this.updateAvoidArea(mainWin);
              applyWindowThemeColors(mainWin, getDarkMode());
            });
            this.updateAvoidArea(mainWin);
            try {
              if (typeof mainWin.on === "function") {
                this.avoidChangeCb = () => { this.updateAvoidArea(mainWin); };
                mainWin.on("avoidAreaChange", this.avoidChangeCb);
              }
            } catch (_e2) {
            }
            this.windowReady = true;
            applyIfBothReady();
          }
        });
      }
    } catch (_e1) {
    }

    windowStage.loadContent("pages/Index", (err: any) => {
      if (err && err.code) {
        hilog.error(LOG_DOMAIN, LOG_TAG, "Failed to load Index page: %{public}d", Number(err.code));
      } else {
        this.contentLoaded = true;
        applyIfBothReady();
      }
    });
  }

  onWindowStageDestroy(): void {
    this.windowReady = false;
    this.contentLoaded = false;
    this.detachAvoidListener();
  }

  onDestroy(): void {
    this.windowReady = false;
    this.contentLoaded = false;
    removeDarkModeListener(this.darkModeCb);
    this.darkModeCb = undefined;
    this.detachAvoidListener();
  }
}
