// SPDX-License-Identifier: Apache-2.0
/*
 * ArkPosedApi.ets - Pure HarmonyOS NEXT ArkTS Strict-Mode Interceptor Chain SDK
 * (API v101, modeled on modern libxposed 101/102 & Vector).
 */

export interface MethodDescriptor {
  readonly abcModule: string;
  readonly recordName: string;
  readonly methodName: string;
  readonly bundleName?: string;
  readonly className?: string;
  readonly signature?: string;
}

export interface HookOptions {
  readonly priority?: number;
}

export interface Chain {
  readonly target: MethodDescriptor;
  readonly thisObject: Object | null;
  readonly argCount: number;
  getArg<T>(index: number): T;
  setArg<T>(index: number, value: T): void;
  proceed(overrideArgs?: Array<Object | null>): Object | null;
}

export interface HookHandle {
  readonly handleId: number;
  readonly target: MethodDescriptor;
  unhook(): boolean;
}

export type InterceptorFn = (chain: Chain) => Object | null;

export interface HookBuilder {
  intercept(fn: InterceptorFn): HookHandle;
}

export interface PackageReadyParam {
  readonly bundleName: string;
  readonly processName: string;
  readonly uid: number;
  readonly apl: string;
  readonly isFirstPackage: boolean;
  resolveMethod(descriptor: MethodDescriptor): MethodDescriptor;
  hook(target: MethodDescriptor, options?: HookOptions): HookBuilder;
}

export interface ArkPosedInterface {
  onPackageLoaded(param: PackageReadyParam): void;
}
