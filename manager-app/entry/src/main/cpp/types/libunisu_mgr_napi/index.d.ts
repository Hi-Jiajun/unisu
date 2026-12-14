// SPDX-License-Identifier: Apache-2.0
export const bridgeVersion: string;
export function getStatusJson(): string;
export function setHdcMode(mode: number, ttlSeconds: number, maxSessions: number): number;
export function upsertProfile(appUid: number, bundleName: string, allowSu: boolean, unmountModules: boolean, capsHex: string): number;
export function upsertProfileCert(appUid: number, bundleName: string, allowSu: boolean, unmountModules: boolean, capsHex: string, certSha256Hex: string): number;
export function setModuleEnabled(moduleId: string, enabled: boolean): number;
export function getModuleScope(moduleId: string): string;
export function mergeModuleScope(moduleId: string, enableBundles: string, disableBundles: string): number;
export function setModuleScope(moduleId: string, scopeText: string): number;
export function verifyHap(hapPath: string, rootCaPath?: string, requireRootCa?: boolean, nowEpoch?: number): string;
