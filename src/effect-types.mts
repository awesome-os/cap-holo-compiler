/**
 * @file src/effect-types.mts
 * @description Standalone minimal type definitions for StealifyLang's 7-tuple
 * `ExecutionContext` and `ToolchainKind`, extracted so `effect-system.mts`
 * has zero external package dependencies.
 *
 * Strictly `erasableSyntaxOnly: true`.
 */

export type ToolchainKind = 'cxx' | 'rust' | 'zig' | 'wasi';

export type ExecutionBoundary =
  | 'bare-metal'
  | 'host-win32'
  | 'host-posix'
  | 'in-process'
  | 'microvm'
  | 'wasi';

export type DisplayContext = 'headless' | 'background-job' | 'interactive-fg';

export type LifetimePolicy = 'oneshot' | 'window-bound' | 'singleton-service';

export type IpcTransport = 'arena-sab' | 'os-pipe' | 'cdp-pipe' | 'external-http';

export type LocalityZone = 'local-arena' | 'lan-peer' | 'sovereign-edge' | 'cloud-region';

export type PersonaPlane = 'consumer' | 'creator' | 'devops' | 'kernel-audit';

export interface CapabilityContext {
  readonly tenantId: string;
  readonly scopes: readonly string[];
  readonly epoch: number;
  readonly privateData?: boolean;
}

export interface ExecutionContext {
  readonly boundary: ExecutionBoundary;
  readonly display: DisplayContext;
  readonly lifetime: LifetimePolicy;
  readonly transport: IpcTransport;
  readonly capability: CapabilityContext;
  readonly locality: LocalityZone;
  readonly persona?: PersonaPlane;
}

export const HOLO_COMPILER_CONTEXT: ExecutionContext = Object.freeze({
  boundary: 'in-process',
  display: 'headless',
  lifetime: 'oneshot',
  transport: 'arena-sab',
  capability: Object.freeze({
    tenantId: 'local-user',
    scopes: Object.freeze(['holo.compile', 'devops.observe']),
    epoch: 1,
    privateData: false,
  }),
  locality: 'local-arena',
  persona: 'creator',
});
