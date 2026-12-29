// Build pipeline for AirPulse Windows x64 standalone (no-Node) Bridge executable.
// Usage: node scripts/build-bridge-exe.mjs
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { build as esbuild } from 'esbuild';

const ROOT_DIR = process.cwd();
const BRIDGE_ENTRY = path.join(ROOT_DIR, 'wifi-bridge.mjs');
const OUT_DIR = path.join(ROOT_DIR, 'dist', 'bridge');

const SEA_SENTINEL_FUSE = 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2';

function readBridgeVersion() {
  const source = readFileSync(BRIDGE_ENTRY, 'utf8');
  const match = source.match(/export\s+const\s+BRIDGE_VERSION\s*=\s*['"]([^'"]+)['"]/);
  return match ? match[1] : '2.3.0';
}

function supportsNativeBuildSea() {
  try {
    const help = execFileSync(process.execPath, ['--help'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return help.includes('--build-sea');
  } catch {
    return false;
  }
}

function computeSha256(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex').toUpperCase();
}

async function main() {
  if (process.platform !== 'win32' || process.arch !== 'x64') throw new Error('Build with Windows x64 Node.js');
  const version = readBridgeVersion();
  const exeName = `AirPulse-Bridge-v${version}-win-x64.exe`;
  const cjsOutPath = path.join(OUT_DIR, 'wifi-bridge.sea.cjs');
  const seaConfigPath = path.join(OUT_DIR, 'sea-config.json');
  const seaBlobPath = path.join(OUT_DIR, 'sea-prep.blob');
  const exeOutPath = path.join(OUT_DIR, exeName);
  const shaOutPath = path.join(OUT_DIR, `${exeName}.sha256`);

  mkdirSync(OUT_DIR, { recursive: true });

  console.log(`[build:exe] Node ${process.version} | target ${exeName}`);
  console.log('[build:exe] Step A: Bundling wifi-bridge.mjs -> single-file CJS...');
  await esbuild({
    entryPoints: [BRIDGE_ENTRY],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    target: 'node20',
    outfile: cjsOutPath,
    logLevel: 'info',
  });

  if (existsSync(exeOutPath)) {
    rmSync(exeOutPath, { force: true });
  }

  let buildMethod = 'native-build-sea';
  try {
    if (supportsNativeBuildSea()) {
      console.log('[build:exe] Step B: Compiling Windows x64 SEA via native --build-sea...');
      writeFileSync(
        seaConfigPath,
        JSON.stringify(
          {
            main: cjsOutPath,
            output: exeOutPath,
            disableExperimentalSEAWarning: true,
            useCodeCache: false,
          },
          null,
          2,
        ),
        'utf8',
      );
      execFileSync(process.execPath, ['--build-sea', seaConfigPath], {
        stdio: 'inherit',
      });
    } else {
      buildMethod = 'experimental-sea-config+postject';
      console.log(
        '[build:exe] Step B: Generating SEA blob via --experimental-sea-config + postject...',
      );
      writeFileSync(
        seaConfigPath,
        JSON.stringify(
          {
            main: cjsOutPath,
            output: seaBlobPath,
            disableExperimentalSEAWarning: true,
            useCodeCache: false,
          },
          null,
          2,
        ),
        'utf8',
      );
      execFileSync(process.execPath, ['--experimental-sea-config', seaConfigPath], {
        stdio: 'inherit',
      });
      copyFileSync(process.execPath, exeOutPath);
      const postjectCli = path.join(ROOT_DIR, 'node_modules', 'postject', 'dist', 'cli.js');
      execFileSync(
        process.execPath,
        [
          postjectCli,
          exeOutPath,
          'NODE_SEA_BLOB',
          seaBlobPath,
          '--sentinel-fuse',
          SEA_SENTINEL_FUSE,
        ],
        { stdio: 'inherit' },
      );
    }
  } finally {
    for (const tempFile of [seaConfigPath, seaBlobPath, cjsOutPath]) {
      if (existsSync(tempFile)) {
        rmSync(tempFile, { force: true });
      }
    }
  }

  if (!existsSync(exeOutPath)) {
    throw new Error(`Expected EXE artifact not found: ${exeOutPath}`);
  }

  const sizeBytes = statSync(exeOutPath).size;
  const sha256 = computeSha256(exeOutPath);
  writeFileSync(shaOutPath, `${sha256}  ${exeName}\n`, 'utf8');

  console.log('==================================================================');
  console.log('[build:exe] BUILD SUCCEEDED');
  console.log(`  Node       : ${process.version}`);
  console.log(`  Method     : ${buildMethod}`);
  console.log(`  Artifact   : ${exeOutPath}`);
  console.log(`  SHA-256    : ${sha256}`);
  console.log(`  Checksum   : ${shaOutPath}`);
  console.log(`  SizeBytes  : ${sizeBytes}`);
  console.log('==================================================================');
}

main().catch((err) => {
  console.error('[build:exe] FAILED:', err);
  process.exit(1);
});
