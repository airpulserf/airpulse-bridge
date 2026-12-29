import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const {version} = JSON.parse(readFileSync('package.json', 'utf8'));
const exe = path.resolve('dist/bridge', 'AirPulse-Bridge-v' + version + '-win-x64.exe');
const metadata = JSON.parse(execFileSync(exe, ['--version'], {timeout: 10000, windowsHide: true}));
assert.equal(metadata.bridgeVersion, version);
assert.equal(metadata.runtimeMode, 'exe');

const child = spawn(exe, ['--mock', '--port', '19283', '--udp-port', '0'], {
  stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true
});
const closed = once(child, 'close');
let banner = '';
child.stdout.on('data', chunk => { banner += chunk.toString(); });
try {
  const deadline = Date.now() + 15000;
  let healthy = false;
  while (Date.now() < deadline) {
    assert.equal(child.exitCode, null, 'Mock bridge exited before the health check');
    const instance = /INSTANCE ID\s*:\s*([0-9a-f]+)/i.exec(banner);
    if (instance) {
      const response = await fetch('http://127.0.0.1:19283/health', {signal: AbortSignal.timeout(3000)});
      assert.equal(response.status, 200);
      const health = await response.json();
      assert.equal(health.instanceId, instance[1]);
      assert.equal(health.bridgeVersion, version);
      assert.equal(health.runtimeMode, 'exe');
      healthy = true;
      break;
    }
    await delay(100);
  }
  assert.ok(healthy, 'Mock bridge timed out');
} finally {
  if (child.exitCode === null) child.kill();
  await closed;
}
console.log('Verified executable version, mock health HTTP 200, instance identity and process exit.');
