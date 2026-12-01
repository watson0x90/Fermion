// Checks the .NET helper build wiring (scripts/build-dotnet.js). It does not
// run `dotnet build` -- that needs the SDK and runs in `npm run build:dotnet`
// and in CI. It confirms the project source is present and the build script
// points at the right places, so the paths can't drift unnoticed.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const b = require('../scripts/build-dotnet.js');

test('the build script exposes a build() and consistent paths', () => {
  assert.equal(typeof b.build, 'function');
  assert.ok(b.CSPROJ.endsWith(path.join('dotnet', 'helper', 'FermionDotNetHelper.csproj')));
  assert.ok(b.OUT_DLL.endsWith(path.join('resources', 'dotnet', 'FermionDotNetHelper.dll')));
  // The DLL is copied out of the project's own build output.
  assert.ok(b.BUILT_DLL.endsWith(path.join('bin', 'Release', 'FermionDotNetHelper.dll')));
});

test('the helper project and source exist', () => {
  assert.ok(fs.existsSync(b.CSPROJ), 'csproj missing');
  const dir = path.dirname(b.CSPROJ);
  assert.ok(fs.existsSync(path.join(dir, 'Helper.cs')), 'Helper.cs missing');
  const csproj = fs.readFileSync(b.CSPROJ, 'utf8');
  // netstandard2.0 is what lets one DLL load into both runtimes.
  assert.match(csproj, /<TargetFramework>netstandard2\.0<\/TargetFramework>/);
  assert.match(csproj, /<AssemblyName>FermionDotNetHelper<\/AssemblyName>/);
});

test('the helper publishes a slot with Query and Free and answers ping', () => {
  const src = fs.readFileSync(path.join(path.dirname(b.CSPROJ), 'Helper.cs'), 'utf8');
  // Both runtime entry points are present.
  assert.match(src, /public static int Start\(string/);
  assert.match(src, /public static int StartCore\(IntPtr/);
  // Two function pointers go into the slot: Query at 0, Free at IntPtr.Size.
  assert.match(src, /Marshal\.WriteIntPtr\(slot, 0,/);
  assert.match(src, /Marshal\.WriteIntPtr\(slot, IntPtr\.Size,/);
  assert.match(src, /case "ping":/);
});

test('package.json wires npm run build:dotnet', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['build:dotnet'], 'node scripts/build-dotnet.js');
});
