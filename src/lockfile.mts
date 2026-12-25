/**
 * @file intersections/holo-compiler/lockfile.mts
 * @description Universal `holo-compiler-lockfile.json` generator, bottom-up topological walker,
 * `CasV11Store` verifier, and hardlink hydrator with clean nested `dependencies[]` arrays.
 *
 * Strictly `erasableSyntaxOnly: true`, zero external dependencies, Node 22+ built-ins only.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  CAS_V11_VERSION,
  CasV11Store,
  type CasV11BlobKind,
} from './cas-v11-store.mts';
import { B8G_ABI_MAGIC_V3_HEX } from './compile-exe.mts';

export const HOLO_LOCKFILE_SCHEMA = 'holo-compiler-lockfile-v1' as const;
export const HOLO_LOCKFILE_VERSION = 3 as const;
export const HOLO_LOCKFILE_FILENAME = 'holo-compiler-lockfile.json' as const;

export const ORG_LOCKFILE_FILENAMES = Object.freeze([
  'UPSTREAM-LOCK.json',
  'max-toolchain-lock.json',
  'max-version-lock.json',
  'holo-compiler-lockfile.json',
  'chromium-baseline-lock.json',
  'v11-tarball-replacement-manifest.json',
] as const);

export type HoloLockfileNodeKind =
  | CasV11BlobKind
  | 'bin'
  | 'lib'
  | 'ghost-launcher'
  | 'vsix'
  | 'wasm';

export interface HoloLockfileNodeInput {
  readonly id: string;
  readonly kind: HoloLockfileNodeKind;
  readonly version: string;
  readonly target?: string;
  readonly sha512: string;
  readonly size: number;
  readonly executable?: boolean;
  readonly url?: string;
  readonly upstreamCommit?: string;
  readonly upstreamTree?: string;
  readonly dependencies?: readonly HoloLockfileNodeInput[];
}

export interface HoloLockfileNode {
  readonly id: string;
  readonly kind: HoloLockfileNodeKind;
  readonly version: string;
  readonly target: string;
  readonly sha512: string;
  readonly size: number;
  readonly executable: boolean;
  readonly blob: string;
  readonly url?: string;
  readonly upstreamCommit?: string;
  readonly upstreamTree?: string;
  readonly dependencies: readonly HoloLockfileNode[];
}

export interface HoloCompilerLockfile {
  readonly schema: typeof HOLO_LOCKFILE_SCHEMA;
  readonly lockfileVersion: number;
  readonly abiMagic: typeof B8G_ABI_MAGIC_V3_HEX;
  readonly casLayout: typeof CAS_V11_VERSION;
  readonly repo: string;
  readonly targets: readonly string[];
  readonly generatedAt: string;
  readonly dependencies: readonly HoloLockfileNode[];
}

export interface GenerateHoloLockfileOptions {
  readonly repo: string;
  readonly targets?: readonly string[];
  readonly dependencies: readonly HoloLockfileNodeInput[];
  readonly generatedAt?: string;
}

export interface LockfileVerificationIssue {
  readonly nodeId: string;
  readonly sha512: string;
  readonly reason: 'invalid-sha512' | 'missing-blob' | 'cycle-detected';
  readonly message: string;
}

export interface LockfileVerificationResult {
  readonly ok: boolean;
  readonly totalNodes: number;
  readonly uniqueNodes: number;
  readonly presentInCas: number;
  readonly missingInCas: number;
  readonly issues: readonly LockfileVerificationIssue[];
}

export interface HydratedLockfileEntry {
  readonly id: string;
  readonly version: string;
  readonly sha512: string;
  readonly destPath: string;
  readonly method: 'hardlink' | 'copy';
  readonly size: number;
}

export interface LockfileHydrationResult {
  readonly ok: boolean;
  readonly hydrated: readonly HydratedLockfileEntry[];
  readonly missing: readonly HoloLockfileNode[];
  readonly totalBytes: number;
}

const SHA512_RE = /^[0-9a-f]{128}$/;

export function formatV11RelativeBlobPath(sha512: string, executable = false): string {
  const norm = sha512.trim().toLowerCase();
  if (!SHA512_RE.test(norm)) {
    throw new Error(`Invalid SHA-512 hex digest for lockfile node: "${sha512}"`);
  }
  const shard = norm.slice(0, 2);
  return `${CAS_V11_VERSION}/files/${shard}/${norm}${executable ? '-exec' : ''}`;
}

function normalizeNode(
  input: HoloLockfileNodeInput,
  ancestors: ReadonlySet<string>,
): HoloLockfileNode {
  const nodeKey = `${input.id}@${input.version}:${input.target ?? 'any'}`;
  if (ancestors.has(nodeKey)) {
    throw new Error(`Dependency cycle detected in holo-compiler-lockfile: ${nodeKey}`);
  }
  const nextAncestors = new Set(ancestors);
  nextAncestors.add(nodeKey);

  const sha512 = input.sha512.trim().toLowerCase();
  const executable = Boolean(input.executable);
  const blob = formatV11RelativeBlobPath(sha512, executable);
  const childDeps = (input.dependencies ?? [])
    .map((child) => normalizeNode(child, nextAncestors))
    .sort((a, b) => a.id.localeCompare(b.id) || a.version.localeCompare(b.version));

  const upstreamCommit = typeof input.upstreamCommit === 'string' ? input.upstreamCommit.trim() : '';
  const upstreamTree = typeof input.upstreamTree === 'string' ? input.upstreamTree.trim() : '';

  const node: HoloLockfileNode = {
    id: input.id,
    kind: input.kind,
    version: input.version,
    target: input.target ?? 'any',
    sha512,
    size: input.size,
    executable,
    blob,
    ...(input.url ? { url: input.url } : {}),
    ...(upstreamCommit ? { upstreamCommit } : {}),
    ...(upstreamTree ? { upstreamTree } : {}),
    dependencies: Object.freeze(childDeps),
  };
  return Object.freeze(node);
}

/**
 * Generates a deterministic `holo-compiler-lockfile.json` object with sorted nested
 * `dependencies[]` arrays and canonical `v11/files/<XX>/<sha512>[-exec]` blob paths.
 */
export function generateHoloLockfile(opts: GenerateHoloLockfileOptions): HoloCompilerLockfile {
  const targets = opts.targets ?? [
    'win64',
    'linux-x64',
    'linux-arm64',
    'macos-arm64',
    'wasm32-wasi',
  ];
  const deps = opts.dependencies
    .map((dep) => normalizeNode(dep, new Set()))
    .sort((a, b) => a.id.localeCompare(b.id) || a.version.localeCompare(b.version));

  return Object.freeze({
    schema: HOLO_LOCKFILE_SCHEMA,
    lockfileVersion: HOLO_LOCKFILE_VERSION,
    abiMagic: B8G_ABI_MAGIC_V3_HEX,
    casLayout: CAS_V11_VERSION,
    repo: opts.repo,
    targets: Object.freeze([...targets]),
    generatedAt: opts.generatedAt ?? new Date().toISOString(),
    dependencies: Object.freeze(deps),
  });
}

/**
 * Walks nested `dependencies[]` in deterministic bottom-up topological order
 * (leaves first, parents after), deduplicating shared nodes by `(sha512, executable)`.
 */
export function walkLockfileBottomUp(
  lockfile: HoloCompilerLockfile,
): readonly HoloLockfileNode[] {
  const ordered: HoloLockfileNode[] = [];
  const visited = new Set<string>();
  const visiting = new Set<string>();

  const visit = (node: HoloLockfileNode): void => {
    const key = `${node.sha512}:${node.executable ? '1' : '0'}`;
    if (visited.has(key)) return;
    if (visiting.has(key)) {
      throw new Error(`Cycle detected while walking lockfile at ${node.id}@${node.version}`);
    }
    visiting.add(key);
    for (const child of node.dependencies) {
      visit(child);
    }
    visiting.delete(key);
    visited.add(key);
    ordered.push(node);
  };

  for (const dep of lockfile.dependencies) {
    visit(dep);
  }
  return Object.freeze(ordered);
}

/**
 * Verifies every node in `holo-compiler-lockfile.json` against a `CasV11Store`.
 */
export function verifyHoloLockfile(
  lockfile: HoloCompilerLockfile,
  store: CasV11Store,
): LockfileVerificationResult {
  const issues: LockfileVerificationIssue[] = [];
  let totalNodes = 0;
  const seenUnique = new Set<string>();
  let presentInCas = 0;
  let missingInCas = 0;

  const inspect = (node: HoloLockfileNode, stack: Set<string>): void => {
    totalNodes += 1;
    const nodeKey = `${node.id}@${node.version}:${node.target}`;
    if (stack.has(nodeKey)) {
      issues.push({
        nodeId: node.id,
        sha512: node.sha512,
        reason: 'cycle-detected',
        message: `Cycle detected at ${nodeKey}`,
      });
      return;
    }
    const nextStack = new Set(stack);
    nextStack.add(nodeKey);

    for (const child of node.dependencies) {
      inspect(child, nextStack);
    }

    const dedupKey = `${node.sha512}:${node.executable ? '1' : '0'}`;
    if (seenUnique.has(dedupKey)) return;
    seenUnique.add(dedupKey);

    if (!SHA512_RE.test(node.sha512)) {
      issues.push({
        nodeId: node.id,
        sha512: node.sha512,
        reason: 'invalid-sha512',
        message: `Node ${node.id} has invalid SHA-512 digest`,
      });
      missingInCas += 1;
      return;
    }

    if (store.hasBlob(node.sha512, node.executable)) {
      presentInCas += 1;
    } else {
      missingInCas += 1;
      issues.push({
        nodeId: node.id,
        sha512: node.sha512,
        reason: 'missing-blob',
        message: `Missing v11 CAS blob ${node.blob} for ${node.id}@${node.version}`,
      });
    }
  };

  for (const dep of lockfile.dependencies) {
    inspect(dep, new Set());
  }

  return Object.freeze({
    ok: issues.length === 0,
    totalNodes,
    uniqueNodes: seenUnique.size,
    presentInCas,
    missingInCas,
    issues: Object.freeze(issues),
  });
}

function sanitizeFilename(id: string): string {
  return id.replace(/[^a-zA-Z0-9._-]+/g, '_');
}

/**
 * Hydrates a repo's `holo-compiler-lockfile.json` bottom-up via O(1) `CasV11Store` hardlinks.
 */
export function hydrateFromLockfile(
  lockfile: HoloCompilerLockfile,
  store: CasV11Store,
  destDir: string,
): LockfileHydrationResult {
  const ordered = walkLockfileBottomUp(lockfile);
  const hydrated: HydratedLockfileEntry[] = [];
  const missing: HoloLockfileNode[] = [];
  let totalBytes = 0;

  fs.mkdirSync(destDir, { recursive: true });

  for (const node of ordered) {
    if (!store.hasBlob(node.sha512, node.executable)) {
      missing.push(node);
      continue;
    }
    const ext = node.executable && process.platform === 'win32' ? '.exe' : '';
    const fileName = `${sanitizeFilename(node.id)}-${node.version}${ext}`;
    const destPath = path.join(destDir, fileName);
    const linkRes = store.linkBlobTo(node.sha512, destPath, node.executable);
    hydrated.push({
      id: node.id,
      version: node.version,
      sha512: node.sha512,
      destPath: linkRes.dest,
      method: linkRes.method,
      size: node.size,
    });
    totalBytes += node.size;
  }

  return Object.freeze({
    ok: missing.length === 0,
    hydrated: Object.freeze(hydrated),
    missing: Object.freeze(missing),
    totalBytes,
  });
}

export function writeHoloLockfile(
  filePath: string,
  lockfile: HoloCompilerLockfile,
): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');
}

export function readHoloLockfile(filePath: string): HoloCompilerLockfile {
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as HoloCompilerLockfile;
  if (parsed.schema !== HOLO_LOCKFILE_SCHEMA) {
    throw new Error(`Unsupported holo-compiler lockfile schema: "${String(parsed.schema)}"`);
  }
  return parsed;
}

/**
 * Reads `lockfileVersion` from a lockfile path or parsed object.
 * Returns `0` when the file is missing, unreadable, or lacks a valid non-negative integer version.
 */
export function readLockfileVersion(
  input: string | Record<string, unknown> | null | undefined,
): number {
  if (input === null || input === undefined) return 0;

  let record: Record<string, unknown> | null = null;
  if (typeof input === 'string') {
    if (!fs.existsSync(input)) return 0;
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(input, 'utf8'));
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        record = parsed as Record<string, unknown>;
      }
    } catch {
      return 0;
    }
  } else if (typeof input === 'object' && !Array.isArray(input)) {
    record = input;
  }

  if (!record) return 0;
  const ver = record.lockfileVersion;
  return typeof ver === 'number' && Number.isInteger(ver) && ver >= 0 ? ver : 0;
}

export interface WriteOrUpgradeLockfileResult {
  readonly action: 'created' | 'upgraded' | 'replaced' | 'kept';
  readonly previousVersion: number;
  readonly nextVersion: number;
  readonly lockPath: string;
}

/**
 * Writes `nextDoc` to `lockPath`, auto-upgrading missing/older lockfile versions
 * while refusing silent downgrades when an existing file has a higher `lockfileVersion`
 * unless `opts.force` is true.
 */
export function writeOrUpgradeLockfile(
  lockPath: string,
  nextDoc: HoloCompilerLockfile,
  opts?: { readonly force?: boolean },
): WriteOrUpgradeLockfileResult {
  const nextVersion = nextDoc.lockfileVersion;
  if (!fs.existsSync(lockPath)) {
    writeHoloLockfile(lockPath, nextDoc);
    return {
      action: 'created',
      previousVersion: 0,
      nextVersion,
      lockPath,
    };
  }

  const previousVersion = readLockfileVersion(lockPath);
  if (previousVersion < nextVersion) {
    writeHoloLockfile(lockPath, nextDoc);
    return {
      action: 'upgraded',
      previousVersion,
      nextVersion,
      lockPath,
    };
  }

  if (previousVersion > nextVersion && !opts?.force) {
    return {
      action: 'kept',
      previousVersion,
      nextVersion,
      lockPath,
    };
  }

  writeHoloLockfile(lockPath, nextDoc);
  return {
    action: 'replaced',
    previousVersion,
    nextVersion,
    lockPath,
  };
}

// ============================================================================
// Sequential MySQL-Style Lockfile Migration Engine (v0 -> v1 -> v2 -> v3)
// ============================================================================

const LOCKFILE_COLLECTION_KEYS = [
  'dependencies',
  'upstreams',
  'toolchains',
  'libraries',
  'entries',
  'packages',
  'replacements',
  'artifacts',
  'nodes',
] as const;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function inferLockfileSchema(doc: Record<string, unknown>): string {
  if (typeof doc.schema === 'string' && doc.schema.trim().length > 0) {
    return doc.schema.trim();
  }
  if ('upstreams' in doc) return 'sectium-upstream-lock-v1';
  if ('toolchains' in doc) return 'awesome-os.max-toolchain-lock.v1';
  if ('libraries' in doc) return 'awesome-os.chromium-baseline-lock.v1';
  if ('replacements' in doc) return 'awesome-os.v11-tarball-replacement-manifest.v1';
  return HOLO_LOCKFILE_SCHEMA;
}

function normalizeEntryProvenance(value: unknown): unknown {
  if (!isPlainRecord(value)) return value;
  const next: Record<string, unknown> = { ...value };

  if ('upstreamCommit' in next) {
    if (typeof next.upstreamCommit === 'string') {
      const trimmed = next.upstreamCommit.trim();
      if (trimmed.length > 0) next.upstreamCommit = trimmed;
      else delete next.upstreamCommit;
    } else if (next.upstreamCommit === null || next.upstreamCommit === undefined) {
      delete next.upstreamCommit;
    }
  }

  if ('upstreamTree' in next) {
    if (typeof next.upstreamTree === 'string') {
      const trimmed = next.upstreamTree.trim();
      if (trimmed.length > 0) next.upstreamTree = trimmed;
      else delete next.upstreamTree;
    } else if (next.upstreamTree === null || next.upstreamTree === undefined) {
      delete next.upstreamTree;
    }
  }

  for (const key of LOCKFILE_COLLECTION_KEYS) {
    if (key in next && next[key] !== null && typeof next[key] === 'object') {
      next[key] = normalizeCollectionProvenance(next[key]);
    }
  }
  return next;
}

function normalizeCollectionProvenance(collection: unknown): unknown {
  if (Array.isArray(collection)) {
    return collection.map((item) => normalizeEntryProvenance(item));
  }
  if (isPlainRecord(collection)) {
    const next: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(collection)) {
      next[key] = normalizeEntryProvenance(val);
    }
    return next;
  }
  return collection;
}

/**
 * Step v0 -> v1: ensure `schema`, `abiMagic: '0x33564742'`, `casLayout: 'v11'`, and `lockfileVersion: 1`.
 */
function migrateV0ToV1(doc: Record<string, unknown>): Record<string, unknown> {
  const next: Record<string, unknown> = { ...doc };
  next.schema = inferLockfileSchema(next);
  next.abiMagic =
    typeof next.abiMagic === 'string' && next.abiMagic.trim().length > 0
      ? next.abiMagic.trim()
      : B8G_ABI_MAGIC_V3_HEX;
  next.casLayout =
    typeof next.casLayout === 'string' && next.casLayout.trim().length > 0
      ? next.casLayout.trim()
      : CAS_V11_VERSION;
  next.lockfileVersion = 1;
  return next;
}

/**
 * Step v1 -> v2: ensure `lockfileVersion: 2` and normalize `upstreamCommit` / `upstreamTree` on nodes/entries.
 */
function migrateV1ToV2(doc: Record<string, unknown>): Record<string, unknown> {
  const next = normalizeEntryProvenance(doc) as Record<string, unknown>;
  next.lockfileVersion = 2;
  return next;
}

/**
 * Step v2 -> v3: ensure `lockfileVersion: 3`, `migrationsApplied` (preserving prior migrations),
 * and canonical `provenanceChain` metadata (`commitAndTreeBound`).
 */
function migrateV2ToV3(
  doc: Record<string, unknown>,
  appliedSteps: readonly string[],
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...doc };
  next.lockfileVersion = 3;

  const priorMigrations = Array.isArray(doc.migrationsApplied)
    ? doc.migrationsApplied.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    : [];
  const mergedMigrations = [...priorMigrations];
  for (const step of appliedSteps) {
    if (!mergedMigrations.includes(step)) {
      mergedMigrations.push(step);
    }
  }
  if (!mergedMigrations.includes('v2->v3')) {
    mergedMigrations.push('v2->v3');
  }
  next.migrationsApplied = mergedMigrations;

  const existingChain = isPlainRecord(doc.provenanceChain) ? doc.provenanceChain : {};
  next.provenanceChain = {
    ...existingChain,
    commitAndTreeBound: true,
  };
  return next;
}

/**
 * Runs sequential idempotent migrations (`0 -> 1 -> 2 -> 3`) on any supported lockfile JSON
 * (`holo-compiler-lockfile-v1`, `sectium-upstream-lock-v1`, `awesome-os.max-toolchain-lock.v1`,
 * `awesome-os.max-version-lock.v1`, `awesome-os.chromium-baseline-lock.v1`,
 * `awesome-os.v11-tarball-replacement-manifest.v1`, or any lock JSON with `schema`/`upstreams`/`toolchains`/`libraries`).
 *
 * Preserves all domain fields and refuses downgrades when `existingVersion > targetVersion`.
 */
export function migrateLockfileDocument(
  rawDoc: Record<string, unknown>,
  targetVersion: number = HOLO_LOCKFILE_VERSION,
): Record<string, unknown> {
  if (!Number.isInteger(targetVersion) || targetVersion < 0 || targetVersion > HOLO_LOCKFILE_VERSION) {
    throw new Error(`Unsupported target lockfileVersion: ${String(targetVersion)}`);
  }

  const existingVersion = readLockfileVersion(rawDoc);
  if (existingVersion > targetVersion) {
    throw new Error(
      `Refusing lockfile downgrade from v${existingVersion} to v${targetVersion}`,
    );
  }

  let current = existingVersion;
  let doc = structuredClone(rawDoc);
  const appliedSteps: string[] = [];

  while (current < targetVersion) {
    if (current === 0) {
      doc = migrateV0ToV1(doc);
      appliedSteps.push('v0->v1');
      current = 1;
    } else if (current === 1) {
      doc = migrateV1ToV2(doc);
      appliedSteps.push('v1->v2');
      current = 2;
    } else if (current === 2) {
      appliedSteps.push('v2->v3');
      doc = migrateV2ToV3(doc, appliedSteps);
      current = 3;
    } else {
      throw new Error(`No migration path from lockfileVersion v${current} to v${targetVersion}`);
    }
  }

  return doc;
}

export interface DirectoryLockfileMigrationEntry {
  readonly path: string;
  readonly action: 'upgraded' | 'kept';
  readonly previousVersion: number;
  readonly nextVersion: number;
  readonly schema: string;
  readonly dryRun: boolean;
}

export interface DirectoryLockfileMigrationResult {
  readonly scanned: number;
  readonly upgraded: number;
  readonly kept: number;
  readonly files: readonly DirectoryLockfileMigrationEntry[];
}

const ORG_LOCKFILE_FILENAME_SET = new Set<string>(ORG_LOCKFILE_FILENAMES);

function collectLockfilePaths(rootDir: string): string[] {
  if (!fs.existsSync(rootDir)) return [];
  const results: string[] = [];
  const walk = (dir: string): void => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile() && ORG_LOCKFILE_FILENAME_SET.has(entry.name)) {
        results.push(fullPath);
      }
    }
  };
  walk(rootDir);
  results.sort((a, b) => a.localeCompare(b));
  return results;
}

/**
 * Recursively walks `rootDir` for canonical Holo/Org lockfiles, skips `node_modules` and `.git`,
 * upgrades any lockfile with `existingVersion < targetVersion`, refuses downgrades
 * (`existingVersion > targetVersion`), and returns `{ scanned, upgraded, kept, files }`.
 */
export function migrateLockfilesInDirectory(
  rootDir: string,
  opts?: { readonly dryRun?: boolean; readonly targetVersion?: number },
): DirectoryLockfileMigrationResult {
  const targetVersion = opts?.targetVersion ?? HOLO_LOCKFILE_VERSION;
  const dryRun = Boolean(opts?.dryRun);
  const paths = collectLockfilePaths(rootDir);

  let scanned = 0;
  let upgraded = 0;
  let kept = 0;
  const files: DirectoryLockfileMigrationEntry[] = [];

  for (const filePath of paths) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
      continue;
    }
    if (!isPlainRecord(parsed)) continue;

    scanned += 1;
    const previousVersion = readLockfileVersion(parsed);

    if (previousVersion >= targetVersion) {
      kept += 1;
      files.push({
        path: filePath,
        action: 'kept',
        previousVersion,
        nextVersion: previousVersion,
        schema: typeof parsed.schema === 'string' ? parsed.schema : '',
        dryRun,
      });
      continue;
    }

    const migrated = migrateLockfileDocument(parsed, targetVersion);
    if (!dryRun) {
      fs.writeFileSync(filePath, `${JSON.stringify(migrated, null, 2)}\n`, 'utf8');
    }
    upgraded += 1;
    files.push({
      path: filePath,
      action: 'upgraded',
      previousVersion,
      nextVersion: targetVersion,
      schema: typeof migrated.schema === 'string' ? migrated.schema : '',
      dryRun,
    });
  }

  return Object.freeze({
    scanned,
    upgraded,
    kept,
    files: Object.freeze(files),
  });
}

export interface DirectoryLockfileVerifyEntry {
  readonly path: string;
  readonly version: number;
  readonly status: 'current' | 'outdated' | 'ahead';
  readonly schema: string;
}

export interface DirectoryLockfileVerifyResult {
  readonly ok: boolean;
  readonly targetVersion: number;
  readonly scanned: number;
  readonly current: number;
  readonly outdated: number;
  readonly ahead: number;
  readonly files: readonly DirectoryLockfileVerifyEntry[];
}

export function verifyLockfilesInDirectory(
  rootDir: string,
  targetVersion: number = HOLO_LOCKFILE_VERSION,
): DirectoryLockfileVerifyResult {
  const paths = collectLockfilePaths(rootDir);
  let scanned = 0;
  let current = 0;
  let outdated = 0;
  let ahead = 0;
  const files: DirectoryLockfileVerifyEntry[] = [];

  for (const filePath of paths) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
      continue;
    }
    if (!isPlainRecord(parsed)) continue;

    scanned += 1;
    const version = readLockfileVersion(parsed);
    const schema = typeof parsed.schema === 'string' ? parsed.schema : '';
    if (version < targetVersion) {
      outdated += 1;
      files.push({ path: filePath, version, status: 'outdated', schema });
    } else if (version > targetVersion) {
      ahead += 1;
      files.push({ path: filePath, version, status: 'ahead', schema });
    } else {
      current += 1;
      files.push({ path: filePath, version, status: 'current', schema });
    }
  }

  return Object.freeze({
    ok: outdated === 0,
    targetVersion,
    scanned,
    current,
    outdated,
    ahead,
    files: Object.freeze(files),
  });
}
