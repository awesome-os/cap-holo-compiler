import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { CasV11Store } from '../src/cas-v11-store.mts';
import {
  HOLO_LOCKFILE_FILENAME,
  HOLO_LOCKFILE_SCHEMA,
  HOLO_LOCKFILE_VERSION,
  generateHoloLockfile,
  hydrateFromLockfile,
  migrateLockfileDocument,
  migrateLockfilesInDirectory,
  readHoloLockfile,
  readLockfileVersion,
  verifyHoloLockfile,
  verifyLockfilesInDirectory,
  walkLockfileBottomUp,
  writeHoloLockfile,
  writeOrUpgradeLockfile,
} from '../src/lockfile.mts';

describe('holo-compiler-lockfile.json (nested v11 CAS dependency graph)', () => {
  it('generates nested dependencies[], walks bottom-up, verifies against CasV11Store, and hardlink-hydrates', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'holo-lockfile-test-'));
    try {
      const store = new CasV11Store(path.join(tmp, 'v11'));

      const libuvBlob = store.putBlob(new TextEncoder().encode('LIBUV_SHARD_V0_1_0'), {
        kind: 'b8p',
      });
      const v8Blob = store.putBlob(new TextEncoder().encode('LIBV8_MONOLITH_V0_2_0'), {
        kind: 'b8p',
      });
      const nodeBlob = store.putBlob(new TextEncoder().encode('NODE_LAUNCHER_V0_3_0'), {
        kind: 'ghost',
        executable: true,
      });

      const lockfile = generateHoloLockfile({
        repo: 'awesome-os/sectium-desktop',
        generatedAt: '2026-11-24T22:42:00.000Z',
        dependencies: [
          {
            id: 'awesome-os/node',
            kind: 'bin',
            version: '0.3.0',
            target: 'win64',
            sha512: nodeBlob.sha512,
            size: nodeBlob.size,
            executable: true,
            dependencies: [
              {
                id: 'awesome-os/libv8_monolith',
                kind: 'lib',
                version: '0.2.0',
                target: 'win64',
                sha512: v8Blob.sha512,
                size: v8Blob.size,
              },
              {
                id: 'awesome-os/libuv',
                kind: 'lib',
                version: '0.1.0',
                target: 'win64',
                sha512: libuvBlob.sha512,
                size: libuvBlob.size,
              },
            ],
          },
        ],
      });

      assert.equal(lockfile.schema, HOLO_LOCKFILE_SCHEMA);
      assert.equal(lockfile.lockfileVersion, HOLO_LOCKFILE_VERSION);
      assert.equal(HOLO_LOCKFILE_VERSION, 3);
      assert.equal(lockfile.abiMagic, '0x33564742');
      assert.equal(lockfile.casLayout, 'v11');
      assert.equal(lockfile.dependencies.length, 1);
      assert.equal(lockfile.dependencies[0]!.dependencies.length, 2);

      // Round-trip write/read
      const lockPath = path.join(tmp, HOLO_LOCKFILE_FILENAME);
      writeHoloLockfile(lockPath, lockfile);
      const reloaded = readHoloLockfile(lockPath);
      assert.deepEqual(reloaded, lockfile);

      // Bottom-up topological order: leaves (libuv, libv8_monolith) BEFORE parent (node)
      const order = walkLockfileBottomUp(reloaded).map((n) => n.id);
      assert.equal(order.length, 3);
      assert.equal(order[2], 'awesome-os/node');
      assert.ok(order.indexOf('awesome-os/libuv') < order.indexOf('awesome-os/node'));
      assert.ok(order.indexOf('awesome-os/libv8_monolith') < order.indexOf('awesome-os/node'));

      // Verify all 3 blobs exist in CasV11Store
      const verification = verifyHoloLockfile(reloaded, store);
      assert.equal(verification.ok, true);
      assert.equal(verification.presentInCas, 3);
      assert.equal(verification.missingInCas, 0);

      // Hydrate via hardlinks
      const outDir = path.join(tmp, 'hydrated');
      const hydrated = hydrateFromLockfile(reloaded, store, outDir);
      assert.equal(hydrated.ok, true);
      assert.equal(hydrated.hydrated.length, 3);
      assert.equal(hydrated.missing.length, 0);
      for (const entry of hydrated.hydrated) {
        assert.equal(fs.existsSync(entry.destPath), true);
        assert.equal(entry.method, 'hardlink');
      }

      store.close();
    } finally {
      try {
        fs.rmSync(tmp, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup on Windows WAL file lock
      }
    }
  });

  it('detects missing v11 blobs and rejects dependency cycles', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'holo-lockfile-err-'));
    try {
      const store = new CasV11Store(path.join(tmp, 'v11'));
      const missingSha = 'a'.repeat(128);

      const lockfile = generateHoloLockfile({
        repo: 'awesome-os/missing-test',
        dependencies: [
          {
            id: 'awesome-os/ghost-missing',
            kind: 'wasm',
            version: '0.1.0',
            sha512: missingSha,
            size: 1024,
          },
        ],
      });

      const ver = verifyHoloLockfile(lockfile, store);
      assert.equal(ver.ok, false);
      assert.equal(ver.missingInCas, 1);
      assert.equal(ver.issues[0]!.reason, 'missing-blob');

      assert.throws(
        () =>
          generateHoloLockfile({
            repo: 'awesome-os/cycle-test',
            dependencies: [
              {
                id: 'pkg-a',
                kind: 'lib',
                version: '1.0.0',
                sha512: missingSha,
                size: 10,
                dependencies: [
                  {
                    id: 'pkg-a',
                    kind: 'lib',
                    version: '1.0.0',
                    sha512: missingSha,
                    size: 10,
                  },
                ],
              },
            ],
          }),
        /Dependency cycle detected/,
      );

      store.close();
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('preserves normalized upstreamCommit and upstreamTree on lockfile nodes', () => {
    const sha = 'b'.repeat(128);
    const lockfile = generateHoloLockfile({
      repo: 'awesome-os/upstream-provenance-test',
      generatedAt: '2026-11-27T15:00:00.000Z',
      dependencies: [
        {
          id: 'awesome-os/v8',
          kind: 'lib',
          version: '13.1.0',
          sha512: sha,
          size: 4096,
          upstreamCommit: '  deadbeef1234567890abcdef1234567890abcdef  ',
          upstreamTree: ' cafebabe1234567890abcdef1234567890abcdef ',
          dependencies: [
            {
              id: 'awesome-os/zlib',
              kind: 'lib',
              version: '1.3.1',
              sha512: 'c'.repeat(128),
              size: 512,
              upstreamCommit: '1111222233334444555566667777888899990000',
              upstreamTree: '   ',
            },
          ],
        },
      ],
    });

    const rootNode = lockfile.dependencies[0]!;
    assert.equal(rootNode.upstreamCommit, 'deadbeef1234567890abcdef1234567890abcdef');
    assert.equal(rootNode.upstreamTree, 'cafebabe1234567890abcdef1234567890abcdef');
    const childNode = rootNode.dependencies[0]!;
    assert.equal(childNode.upstreamCommit, '1111222233334444555566667777888899990000');
    assert.equal('upstreamTree' in childNode, false);
  });

  it('readLockfileVersion & writeOrUpgradeLockfile handle missing, legacy v0/v1, and newer v99 lockfiles', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'holo-lockfile-ver-'));
    try {
      const lockPath = path.join(tmp, HOLO_LOCKFILE_FILENAME);
      const nextDoc = generateHoloLockfile({
        repo: 'awesome-os/versioning-test',
        generatedAt: '2026-11-27T15:00:00.000Z',
        dependencies: [],
      });

      // Missing file -> readLockfileVersion returns 0, writeOrUpgradeLockfile creates with v2
      assert.equal(readLockfileVersion(lockPath), 0);
      assert.equal(readLockfileVersion(null), 0);
      assert.equal(readLockfileVersion(undefined), 0);
      assert.equal(readLockfileVersion({ lockfileVersion: -1 }), 0);
      assert.equal(readLockfileVersion({ lockfileVersion: 1.5 }), 0);

      const created = writeOrUpgradeLockfile(lockPath, nextDoc);
      assert.deepEqual(created, {
        action: 'created',
        previousVersion: 0,
        nextVersion: 3,
        lockPath,
      });
      assert.equal(readLockfileVersion(lockPath), 3);

      // Legacy file without lockfileVersion (v0) -> auto-upgraded to v3
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ schema: HOLO_LOCKFILE_SCHEMA, dependencies: [] }, null, 2),
        'utf8',
      );
      assert.equal(readLockfileVersion(lockPath), 0);
      const upgradedFrom0 = writeOrUpgradeLockfile(lockPath, nextDoc);
      assert.deepEqual(upgradedFrom0, {
        action: 'upgraded',
        previousVersion: 0,
        nextVersion: 3,
        lockPath,
      });
      assert.equal(readLockfileVersion(lockPath), 3);

      // Legacy v1 -> auto-upgraded to v3
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ schema: HOLO_LOCKFILE_SCHEMA, lockfileVersion: 1, dependencies: [] }, null, 2),
        'utf8',
      );
      assert.equal(readLockfileVersion(lockPath), 1);
      const upgradedFrom1 = writeOrUpgradeLockfile(lockPath, nextDoc);
      assert.deepEqual(upgradedFrom1, {
        action: 'upgraded',
        previousVersion: 1,
        nextVersion: 3,
        lockPath,
      });
      assert.equal(readLockfileVersion(lockPath), 3);

      // Newer v99 -> kept (no silent downgrade)
      const v99Content = JSON.stringify(
        { schema: HOLO_LOCKFILE_SCHEMA, lockfileVersion: 99, repo: 'future', dependencies: [] },
        null,
        2,
      );
      fs.writeFileSync(lockPath, v99Content, 'utf8');
      assert.equal(readLockfileVersion(lockPath), 99);
      const kept = writeOrUpgradeLockfile(lockPath, nextDoc);
      assert.deepEqual(kept, {
        action: 'kept',
        previousVersion: 99,
        nextVersion: 3,
        lockPath,
      });
      assert.equal(readLockfileVersion(lockPath), 99);

      // Newer v99 with force: true -> replaced
      const forced = writeOrUpgradeLockfile(lockPath, nextDoc, { force: true });
      assert.deepEqual(forced, {
        action: 'replaced',
        previousVersion: 99,
        nextVersion: 3,
        lockPath,
      });
      assert.equal(readLockfileVersion(lockPath), 3);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('migrates lockfiles sequentially 0 -> 1 -> 2 -> 3 with idempotency and downgrade guard', () => {
    const rawV0: Record<string, unknown> = {
      repo: 'awesome-os/sequential-test',
      customDomainField: 'preserve-me',
      dependencies: [
        {
          id: 'awesome-os/v8',
          kind: 'lib',
          version: '13.1.0',
          sha512: 'a'.repeat(128),
          size: 100,
          upstreamCommit: '  deadbeef1234  ',
          upstreamTree: '   ',
          dependencies: [
            {
              id: 'awesome-os/zlib',
              kind: 'lib',
              version: '1.3.1',
              sha512: 'b'.repeat(128),
              size: 50,
              upstreamTree: ' cafebabe5678 ',
            },
          ],
        },
      ],
    };

    // Step 0 -> 1
    const v1 = migrateLockfileDocument(rawV0, 1);
    assert.equal(v1.lockfileVersion, 1);
    assert.equal(v1.schema, HOLO_LOCKFILE_SCHEMA);
    assert.equal(v1.abiMagic, '0x33564742');
    assert.equal(v1.casLayout, 'v11');
    assert.equal(v1.customDomainField, 'preserve-me');

    // Step 1 -> 2
    const v2 = migrateLockfileDocument(v1, 2);
    assert.equal(v2.lockfileVersion, 2);
    const deps2 = v2.dependencies as Array<Record<string, unknown>>;
    assert.equal(deps2[0]!.upstreamCommit, 'deadbeef1234');
    assert.equal('upstreamTree' in deps2[0]!, false);
    const childDeps2 = deps2[0]!.dependencies as Array<Record<string, unknown>>;
    assert.equal(childDeps2[0]!.upstreamTree, 'cafebabe5678');

    // Step 2 -> 3 (with prior migration preserved)
    const v2WithPrior = { ...v2, migrationsApplied: ['v0->v1', 'v1->v2'] };
    const v3 = migrateLockfileDocument(v2WithPrior, 3);
    assert.equal(v3.lockfileVersion, 3);
    assert.deepEqual(v3.migrationsApplied, ['v0->v1', 'v1->v2', 'v2->v3']);
    assert.deepEqual(v3.provenanceChain, { commitAndTreeBound: true });

    // Direct 0 -> 3 produces identical migrationsApplied & provenanceChain
    const directV3 = migrateLockfileDocument(rawV0, 3);
    assert.equal(directV3.lockfileVersion, 3);
    assert.deepEqual(directV3.migrationsApplied, ['v0->v1', 'v1->v2', 'v2->v3']);
    assert.deepEqual(directV3.provenanceChain, { commitAndTreeBound: true });
    assert.equal(directV3.customDomainField, 'preserve-me');

    // Idempotency: re-running migrateLockfileDocument on v3 is a no-op
    const idempotent = migrateLockfileDocument(directV3);
    assert.deepEqual(idempotent, directV3);

    // Downgrade guard
    assert.throws(
      () => migrateLockfileDocument({ schema: HOLO_LOCKFILE_SCHEMA, lockfileVersion: 99 }, 3),
      /Refusing lockfile downgrade from v99 to v3/,
    );
  });

  it('migrates org lockfile schemas (UPSTREAM-LOCK.json, max-toolchain-lock.json, etc.) preserving all domain fields', () => {
    const upstreamLock = {
      schema: 'sectium-upstream-lock-v1',
      upstreams: [
        {
          name: 'node',
          upstreamCommit: '  abc123  ',
          upstreamTree: '  def456  ',
          tag: 'v26.13.1',
        },
      ],
    };
    const migratedUpstream = migrateLockfileDocument(upstreamLock);
    assert.equal(migratedUpstream.schema, 'sectium-upstream-lock-v1');
    assert.equal(migratedUpstream.lockfileVersion, 3);
    assert.equal(migratedUpstream.abiMagic, '0x33564742');
    assert.equal(migratedUpstream.casLayout, 'v11');
    assert.deepEqual(migratedUpstream.migrationsApplied, ['v0->v1', 'v1->v2', 'v2->v3']);
    assert.deepEqual(migratedUpstream.provenanceChain, { commitAndTreeBound: true });
    const upstreams = migratedUpstream.upstreams as Array<Record<string, unknown>>;
    assert.equal(upstreams[0]!.upstreamCommit, 'abc123');
    assert.equal(upstreams[0]!.upstreamTree, 'def456');
    assert.equal(upstreams[0]!.tag, 'v26.13.1');

    const toolchainLock = {
      schema: 'awesome-os.max-toolchain-lock.v1',
      toolchains: {
        zig: { version: '0.14.0', upstreamCommit: ' 999aaa ', channel: 'stable' },
      },
    };
    const migratedToolchain = migrateLockfileDocument(toolchainLock);
    assert.equal(migratedToolchain.schema, 'awesome-os.max-toolchain-lock.v1');
    assert.equal(migratedToolchain.lockfileVersion, 3);
    const toolchains = migratedToolchain.toolchains as Record<string, Record<string, unknown>>;
    assert.equal(toolchains.zig!.version, '0.14.0');
    assert.equal(toolchains.zig!.channel, 'stable');
    assert.equal(toolchains.zig!.upstreamCommit, '999aaa');
  });

  it('migrateLockfilesInDirectory upgrades v0-v2 files, skips node_modules/.git, keeps v99, and supports dryRun', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'holo-lockfile-dir-'));
    try {
      const upstreamPath = path.join(tmp, 'UPSTREAM-LOCK.json');
      const toolchainPath = path.join(tmp, 'sub', 'max-toolchain-lock.json');
      const futurePath = path.join(tmp, 'sub', 'max-version-lock.json');
      const ignoredNodeModules = path.join(tmp, 'node_modules', 'holo-compiler-lockfile.json');
      const ignoredGit = path.join(tmp, '.git', 'UPSTREAM-LOCK.json');

      fs.mkdirSync(path.dirname(toolchainPath), { recursive: true });
      fs.mkdirSync(path.dirname(ignoredNodeModules), { recursive: true });
      fs.mkdirSync(path.dirname(ignoredGit), { recursive: true });

      fs.writeFileSync(
        upstreamPath,
        JSON.stringify({ schema: 'sectium-upstream-lock-v1', upstreams: [] }, null, 2),
        'utf8',
      );
      fs.writeFileSync(
        toolchainPath,
        JSON.stringify({ schema: 'awesome-os.max-toolchain-lock.v1', lockfileVersion: 1, toolchains: {} }, null, 2),
        'utf8',
      );
      fs.writeFileSync(
        futurePath,
        JSON.stringify({ schema: 'awesome-os.max-version-lock.v1', lockfileVersion: 99, versions: {} }, null, 2),
        'utf8',
      );
      fs.writeFileSync(ignoredNodeModules, JSON.stringify({ dependencies: [] }), 'utf8');
      fs.writeFileSync(ignoredGit, JSON.stringify({ upstreams: [] }), 'utf8');

      // Dry-run does not modify disk
      const dry = migrateLockfilesInDirectory(tmp, { dryRun: true });
      assert.equal(dry.scanned, 3);
      assert.equal(dry.upgraded, 2);
      assert.equal(dry.kept, 1);
      assert.equal(readLockfileVersion(upstreamPath), 0);
      assert.equal(readLockfileVersion(toolchainPath), 1);

      const verifyBefore = verifyLockfilesInDirectory(tmp);
      assert.equal(verifyBefore.ok, false);
      assert.equal(verifyBefore.outdated, 2);
      assert.equal(verifyBefore.ahead, 1);

      // Real migration
      const real = migrateLockfilesInDirectory(tmp);
      assert.equal(real.scanned, 3);
      assert.equal(real.upgraded, 2);
      assert.equal(real.kept, 1);
      assert.equal(readLockfileVersion(upstreamPath), 3);
      assert.equal(readLockfileVersion(toolchainPath), 3);
      assert.equal(readLockfileVersion(futurePath), 99);
      assert.equal(readLockfileVersion(ignoredNodeModules), 0);
      assert.equal(readLockfileVersion(ignoredGit), 0);

      const verifyAfter = verifyLockfilesInDirectory(tmp);
      assert.equal(verifyAfter.ok, true);
      assert.equal(verifyAfter.current, 2);
      assert.equal(verifyAfter.outdated, 0);
      assert.equal(verifyAfter.ahead, 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
