// SPDX-License-Identifier: Apache-2.0
/*
 * BiometricGate.ets - Ultrasonic Fingerprint / PIN Secondary Verification Gate
 * (@ohos.userIAM.userAuth, AuthTrustLevel.ATL3) for high-sensitivity mutations
 * such as enabling Permanent HDC Root or granting system_core App Profiles.
 */
import userAuth from '@ohos.userIAM.userAuth';
import cryptoFramework from '@ohos.security.cryptoFramework';

export class BiometricGate {
  private static generateChallenge(): Uint8Array {
    try {
      const rand = cryptoFramework.createRandom();
      const blob = rand.generateRandomSync(16);
      return blob.data;
    } catch (_err) {
      const fallback = new Uint8Array(16);
      const now = Date.now();
      for (let i = 0; i < 16; i++) {
        fallback[i] = (now >> ((i % 4) * 8)) & 0xff;
      }
      return fallback;
    }
  }

  static authenticateForPrivilegedAction(title: string): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      try {
        const authParam: userAuth.AuthParam = {
          challenge: BiometricGate.generateChallenge(),
          authType: [userAuth.UserAuthType.FINGERPRINT, userAuth.UserAuthType.PIN],
          authTrustLevel: userAuth.AuthTrustLevel.ATL3
        };
        const widgetParam: userAuth.WidgetParam = {
          title: title
        };
        const instance = userAuth.getUserAuthInstance(authParam, widgetParam);
        instance.on('result', {
          onResult(result: userAuth.UserAuthResult): void {
            resolve(result.result === userAuth.UserAuthResultCode.SUCCESS);
          }
        });
        instance.start();
      } catch (_err) {
        resolve(false);
      }
    });
  }
}
