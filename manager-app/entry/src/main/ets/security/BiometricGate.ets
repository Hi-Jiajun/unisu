// SPDX-License-Identifier: Apache-2.0
/*
 * BiometricGate.ets - Ultrasonic Fingerprint / PIN Secondary Verification Gate
 * (@ohos:userIAM.userAuth, AuthTrustLevel.ATL3) for high-sensitivity mutations
 * such as enabling Non-OFF HDC Direct Root or granting App Profile SU access.
 */
import userAuth from "@ohos:userIAM.userAuth";
import cryptoFramework from "@ohos:security.cryptoFramework";

const FALLBACK_USER_AUTH_PIN: number = 1;
const FALLBACK_USER_AUTH_FINGERPRINT: number = 4;
const FALLBACK_AUTH_TRUST_LEVEL_ATL3: number = 30000;
const FALLBACK_RESULT_SUCCESS: number = 12500000;

export class BiometricGate {
  private static generateChallenge(): Uint8Array {
    try {
      if (cryptoFramework && typeof cryptoFramework.createRandom === "function") {
        const rand = cryptoFramework.createRandom();
        if (rand && typeof rand.generateRandomSync === "function") {
          const blob = rand.generateRandomSync(16);
          if (blob && blob.data && blob.data.length >= 8 && blob.data.length <= 32) {
            return blob.data;
          }
        }
      }
    } catch (_err) {
    }
    const fallback = new Uint8Array(16);
    const now = Date.now();
    for (let i = 0; i < 16; i++) {
      fallback[i] = ((now >> ((i % 4) * 8)) ^ ((i * 37) + 0x5A)) & 0xff;
    }
    return fallback;
  }

  static authenticateForPrivilegedAction(title: string): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      let settled = false;
      let instance: any = undefined;
      let listenerAttached = false;
      const detachListener = (): void => {
        if (!listenerAttached) return;
        listenerAttached = false;
        try {
          if (instance && typeof instance.off === "function") {
            instance.off("result");
          }
        } catch (_eOff) {
        }
      };
      const finish = (ok: boolean): void => {
        if (!settled) {
          settled = true;
          detachListener();
          resolve(ok);
        }
      };

      try {
        if (!userAuth || typeof userAuth.getUserAuthInstance !== "function") {
          finish(false);
          return;
        }
        const fpType = (userAuth.UserAuthType && typeof userAuth.UserAuthType.FINGERPRINT === "number")
          ? userAuth.UserAuthType.FINGERPRINT
          : FALLBACK_USER_AUTH_FINGERPRINT;
        const pinType = (userAuth.UserAuthType && typeof userAuth.UserAuthType.PIN === "number")
          ? userAuth.UserAuthType.PIN
          : FALLBACK_USER_AUTH_PIN;
        const atl3 = (userAuth.AuthTrustLevel && typeof userAuth.AuthTrustLevel.ATL3 === "number")
          ? userAuth.AuthTrustLevel.ATL3
          : FALLBACK_AUTH_TRUST_LEVEL_ATL3;
        const okCode = (userAuth.UserAuthResultCode && typeof userAuth.UserAuthResultCode.SUCCESS === "number")
          ? userAuth.UserAuthResultCode.SUCCESS
          : FALLBACK_RESULT_SUCCESS;

        const safeTitle = (title && title.trim().length > 0) ? title.trim() : "Confirm UniSU Privileged Action";
        const authParam = {
          challenge: BiometricGate.generateChallenge(),
          authType: [fpType, pinType],
          authTrustLevel: atl3
        };
        const widgetParam = {
          title: safeTitle
        };
        instance = userAuth.getUserAuthInstance(authParam, widgetParam);
        if (!instance || typeof instance.on !== "function" || typeof instance.start !== "function") {
          finish(false);
          return;
        }
        instance.on("result", {
          onResult(result: any): void {
            const passed = Boolean(result && result.result === okCode);
            finish(passed);
          }
        });
        listenerAttached = true;
        instance.start();
      } catch (_err) {
        finish(false);
      }
    });
  }
}
