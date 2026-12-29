import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import path from 'node:path';
import { SourceTextModule } from 'node:vm';

const entry = 'wifi-bridge.mjs';
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
assert.deepEqual(pkg.dependencies, {});
const source = readFileSync(entry, 'utf8');
const module = new SourceTextModule(source);
for (const specifier of module.dependencySpecifiers) {
  assert.ok(isBuiltin(specifier), 'External import: ' + specifier);
}
assert.doesNotMatch(source, /\bimport\s*\(/, 'Review dynamic imports before release');
for (const call of source.matchAll(/\b(?:require|getBuiltinModule)\s*\(([^)]*)\)/g)) {
  const literal = /^\s*(['"])([^'"]+)\1\s*$/.exec(call[1]);
  assert.ok(literal && isBuiltin(literal[2]), 'Only literal built-in module loads are permitted');
}

execFileSync(process.execPath, ['--check', entry]);
const metadata = JSON.parse(execFileSync(process.execPath, [entry, '--version'], {timeout: 10000}));
assert.equal(metadata.bridgeVersion, pkg.version);
assert.equal(metadata.runtimeMode, 'node');

function checkBatchFiles(dir) {
  for (const item of readdirSync(dir, {withFileTypes: true})) {
    const file = path.join(dir, item.name);
    if (item.isDirectory() && !['.git', 'node_modules', 'dist'].includes(item.name)) {
      checkBatchFiles(file);
    } else if (item.isFile() && /\.bat$/i.test(item.name)) {
      const batch = readFileSync(file, 'utf8');
      assert.doesNotMatch(batch, /(?<!\r)\n|\r(?!\n)/, file + ' requires CRLF');
      assert.doesNotMatch(batch, /^(?!\s*(?:echo\b|rem\b|::))[^\r\n]*\(\s*$|^\s*\)/im, file + ' contains a multiline command group');
    }
  }
}
checkBatchFiles('.');
console.log('Verified built-in imports, source version ' + pkg.version + ', and batch files.');
