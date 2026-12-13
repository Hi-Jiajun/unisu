// SPDX-License-Identifier: Apache-2.0
/*
 * EntryAbility.ets - HarmonyOS NEXT Stage EntryAbility for UniSU Manager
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
  setDarkMode,
  addDarkModeListener,
  removeDarkModeListener
} from "../model/SafeAreaBus";

declare const AppStorage: any;

const LOG_DOMAIN: number = 0x554E;
const LOG_TAG: string = "UniSUManager";

export default class EntryAbility extends UIAbility {
  private mainWinRef: any = undefined;
  private avoidChangeCb: (() => void) | undefined = undefined;
  private darkModeCb: ((dark: boolean) => void) | undefined = undefined;
  private fullScreenActive: boolean = true;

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
    /* Default to OLED dark theme, still honoring explicit system colorMode updates. */
    setDarkMode(true);
    const ctxCfg = (this as any).context ? (this as any).context.config : undefined;
    if (ctxCfg && typeof ctxCfg.colorMode === "number" && ctxCfg.colorMode === 0) {
      syncColorModeFromConfig(ctxCfg);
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
    hilog.info(LOG_DOMAIN, LOG_TAG, "UniSU Stage Manager EntryAbility onCreate (API 26)");
  }

  onConfigurationUpdate(newConfig: any): void {
    const dark = syncColorModeFromConfig(newConfig);
    if (this.mainWinRef) {
      applyWindowThemeColors(this.mainWinRef, dark);
    }
  }

  onWindowStageCreate(windowStage: any): void {
    hilog.info(LOG_DOMAIN, LOG_TAG, "Loading UniSU Stage Manager UI (API 26)");
    if (!this.darkModeCb) {
      this.darkModeCb = (dark: boolean) => {
        if (this.mainWinRef) {
          applyWindowThemeColors(this.mainWinRef, dark);
        }
      };
    }
    addDarkModeListener(this.darkModeCb);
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
            });
            this.updateAvoidArea(mainWin);
            try {
              if (typeof mainWin.on === "function") {
                this.avoidChangeCb = () => { this.updateAvoidArea(mainWin); };
                mainWin.on("avoidAreaChange", this.avoidChangeCb);
              }
            } catch (_e2) {
            }
          }
        });
      }
    } catch (_e1) {
    }

    windowStage.loadContent("pages/Index", (err: any) => {
      if (err && err.code) {
        hilog.error(LOG_DOMAIN, LOG_TAG, "Failed to load Index page: %{public}d", Number(err.code));
      }
    });
  }

  onDestroy(): void {
    removeDarkModeListener(this.darkModeCb);
    this.darkModeCb = undefined;
    this.detachAvoidListener();
  }
}
