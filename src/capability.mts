/**
 * @file src/capability.mts
 * @description Native Capability entrypoint (`io.github.awesome-os.cap-holo-compiler`).
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CasV11Store,
  checkModuleEffects,
  compileStealifyToCasV11,
  compileToExecutable,
  computeSplicePlan,
  executionContextToAllowedEffects,
  generateHoloLockfile,
  hydrateFromLockfile,
  spliceModule,
  startHoloDaemon,
  SubTuCasIndex,
  verifyHoloLockfile,
} from "./index.mts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

export const capabilityManifest = JSON.parse(
  readFileSync(join(root, "manifest.json"), "utf8"),
) as Record<string, unknown>;

export function createHoloCompilerCapability() {
  return {
    "holo.openCasStore": (storeRoot?: string) => new CasV11Store(storeRoot),
    "holo.generateLockfile": generateHoloLockfile,
    "holo.verifyLockfile": verifyHoloLockfile,
    "holo.hydrateFromLockfile": hydrateFromLockfile,
    "holo.compileToExecutable": compileToExecutable,
    "holo.startDaemon": startHoloDaemon,
    "holo.executionContextToAllowedEffects": executionContextToAllowedEffects,
    "holo.checkModuleEffects": checkModuleEffects,
    "holo.createSubTuCasIndex": (options?: ConstructorParameters<typeof SubTuCasIndex>[0]) =>
      new SubTuCasIndex(options),
    "holo.computeSplicePlan": computeSplicePlan,
    "holo.spliceModule": spliceModule,
    "holo.compileStealifyToCasV11": compileStealifyToCasV11,
  };
}
