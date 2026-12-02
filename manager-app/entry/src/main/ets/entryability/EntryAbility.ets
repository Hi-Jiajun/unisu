// SPDX-License-Identifier: Apache-2.0
import UIAbility from '@ohos.app.ability.UIAbility';
import window from '@ohos.window';
import hilog from '@ohos.hilog';

const LOG_DOMAIN: number = 0x554E;
const LOG_TAG: string = 'UniSUManager';

export default class EntryAbility extends UIAbility {
  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(LOG_DOMAIN, LOG_TAG, 'Loading UniSU Stage Manager UI (API 26)');
    windowStage.loadContent('pages/Index', (err) => {
      if (err && err.code) {
        hilog.error(LOG_DOMAIN, LOG_TAG, 'Failed to load Index page: %{public}d', err.code);
      }
    });
  }
}
