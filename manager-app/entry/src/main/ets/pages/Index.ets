// SPDX-License-Identifier: Apache-2.0
/*
 * Index.ets - Four-Tab HarmonyOS NEXT Stage UI for UniSU, Spawnisk & ArkPosed
 * (Overview & 4-Mode HDC Gate / 4D App Profiles / Systemless Modules / ArkPosed Scope).
 */
import mgrNapi from 'libunisu_mgr_napi.so';
import { BiometricGate } from '../security/BiometricGate';

interface StatusSnapshot {
  abi_version: number;
  kmod_flags: number;
  active_profiles: number;
  active_mounts: number;
  hdc_mode: string;
  hdc_remaining_ms: number;
  safe_mode: number;
  audit_count: number;
}

interface AppProfileItem {
  uid: number;
  bundleName: string;
  allowSu: boolean;
  unmountModules: boolean;
  capsHex: string;
}

interface ModuleItem {
  id: string;
  kind: string;
  enabled: boolean;
}

@Entry
@Component
struct Index {
  @State currentTab: number = 0;
  @State statusText: string = 'Ready';
  @State snapshot: StatusSnapshot = {
    abi_version: 2,
    kmod_flags: 15,
    active_profiles: 0,
    active_mounts: 0,
    hdc_mode: 'off',
    hdc_remaining_ms: 0,
    safe_mode: 0,
    audit_count: 0
  };
  @State profiles: Array<AppProfileItem> = [
    { uid: 2000, bundleName: 'com.ohos.shell', allowSu: true, unmountModules: false, capsHex: '0x1ffffffffff' },
    { uid: 20020100, bundleName: 'com.example.cleanapp', allowSu: false, unmountModules: true, capsHex: '0x0' }
  ];
  @State modules: Array<ModuleItem> = [
    { id: 'unisu_font_pack', kind: 'Systemless Leaf', enabled: true },
    { id: 'arkposed_core', kind: 'Spawnisk + ArkPosed', enabled: true }
  ];
  @State arkScopes: Array<string> = [
    'com.uniohos.demo.target'
  ];

  aboutToAppear(): void {
    this.refreshStatus();
  }

  private refreshStatus(): void {
    try {
      const raw: string = mgrNapi.getStatusJson();
      if (raw && raw.length > 2) {
        this.snapshot = JSON.parse(raw) as StatusSnapshot;
      }
    } catch (_e) {
      this.statusText = 'Kernel policy node offline or unauthorized';
    }
  }

  private async switchHdcMode(mode: number, ttlSec: number, label: string): Promise<void> {
    if (mode !== 0) {
      const passed = await BiometricGate.authenticateForPrivilegedAction(`Confirm HDC Direct Root (${label})`);
      if (!passed) {
        this.statusText = 'Biometric ATL3 check canceled';
        return;
      }
    }
    const rc = mgrNapi.setHdcMode(mode, ttlSec, 0);
    this.statusText = rc === 0 ? `HDC mode updated: ${label}` : `HDC mode failed: ${rc}`;
    this.refreshStatus();
  }

  private async applyProfile(item: AppProfileItem): Promise<void> {
    if (item.allowSu) {
      const passed = await BiometricGate.authenticateForPrivilegedAction(`Authorize SU for ${item.bundleName}`);
      if (!passed) {
        this.statusText = 'Biometric ATL3 check canceled';
        return;
      }
    }
    const rc = mgrNapi.upsertProfile(item.uid, item.bundleName, item.allowSu, item.unmountModules, item.capsHex);
    this.statusText = rc === 0 ? `Updated profile: ${item.bundleName}` : `Profile update error: ${rc}`;
    this.refreshStatus();
  }

  private toggleModule(idx: number, nextState: boolean): void {
    const item = this.modules[idx];
    const rc = mgrNapi.setModuleEnabled(item.id, nextState);
    if (rc === 0) {
      this.modules[idx] = { id: item.id, kind: item.kind, enabled: nextState };
      this.statusText = `Module ${item.id}: ${nextState ? 'enabled' : 'disabled (reboot to apply)'}`;
    } else {
      this.statusText = `Module toggle failed: ${rc}`;
    }
  }

  build() {
    Tabs({ barPosition: BarPosition.End, index: this.currentTab }) {
      TabContent() {
        Column({ space: 12 }) {
          Text('UniSU Native Kernel Governance')
            .fontSize(20)
            .fontWeight(FontWeight.Bold)
          Text(`ABI v${this.snapshot.abi_version} | Profiles: ${this.snapshot.active_profiles} | Mounts: ${this.snapshot.active_mounts}`)
            .fontSize(14)
          Text(`HDC Direct Root: ${this.snapshot.hdc_mode} | SafeMode: ${this.snapshot.safe_mode} | Audits: ${this.snapshot.audit_count}`)
            .fontSize(14)
          Row({ space: 8 }) {
            Button('OFF').onClick(() => { this.switchHdcMode(0, 0, 'OFF'); })
            Button('TTL 15m').onClick(() => { this.switchHdcMode(1, 900, 'TTL 900s'); })
            Button('BOOT').onClick(() => { this.switchHdcMode(2, 0, 'BOOT'); })
            Button('PERMANENT').onClick(() => { this.switchHdcMode(3, 0, 'PERMANENT'); })
          }
          Text(this.statusText).fontSize(12)
        }.padding(16).width('100%')
      }.tabBar('Overview')

      TabContent() {
        List({ space: 10 }) {
          ForEach(this.profiles, (item: AppProfileItem) => {
            ListItem() {
              Row() {
                Column() {
                  Text(item.bundleName).fontSize(16).fontWeight(FontWeight.Medium)
                  Text(`UID ${item.uid} | SU=${item.allowSu} | Umount=${item.unmountModules}`).fontSize(12)
                }.layoutWeight(1)
                Button('Apply').onClick(() => { this.applyProfile(item); })
              }.width('100%').padding(12)
            }
          }, (item: AppProfileItem) => item.bundleName)
        }.padding(16)
      }.tabBar('App Profiles')

      TabContent() {
        List({ space: 10 }) {
          ForEach(this.modules, (m: ModuleItem, idx: number) => {
            ListItem() {
              Row() {
                Column() {
                  Text(m.id).fontSize(16).fontWeight(FontWeight.Medium)
                  Text(m.kind).fontSize(12)
                }.layoutWeight(1)
                Toggle({ type: ToggleType.Switch, isOn: m.enabled })
                  .onChange((isOn: boolean) => { this.toggleModule(idx, isOn); })
              }.width('100%').padding(12)
            }
          }, (m: ModuleItem) => m.id)
        }.padding(16)
      }.tabBar('Modules')

      TabContent() {
        Column({ space: 10 }) {
          Text('ArkPosed Per-App Scope Isolation (API 101)')
            .fontSize(18)
            .fontWeight(FontWeight.Bold)
          Text('Core system services (init, samgr, accesstoken_service, storage_daemon) are hard-excluded.')
            .fontSize(12)
          ForEach(this.arkScopes, (bundle: string) => {
            Text(`Scoped Bundle: ${bundle}`).fontSize(14)
          }, (bundle: string) => bundle)
        }.padding(16).width('100%')
      }.tabBar('ArkPosed')
    }
    .onChange((idx: number) => {
      this.currentTab = idx;
    })
  }
}
