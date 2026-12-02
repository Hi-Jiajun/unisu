// SPDX-License-Identifier: Apache-2.0
export const bridgeVersion: string;
export function getStatusJson(): string;
export function setHdcMode(mode: number, ttlSeconds: number, maxSessions: number): number;
export function upsertProfile(appUid: number, bundleName: string, allowSu: boolean, unmountModules: boolean, capsHex: string): number;
export function setModuleEnabled(moduleId: string, enabled: boolean): number;
