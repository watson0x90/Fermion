// Unit tests for the .NET agent (src/tools/dotnet-agent.js), loaded into a
// `vm` context with small fakes of the Frida APIs it uses. The agent only
// observes the target here; nothing is loaded into it in these tests.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, 'tools', 'dotnet-agent.js'), 'utf8');

class Ptr {
  constructor(v) { this.v = BigInt(v instanceof Ptr ? v.v : v); }
  toString(radix) { return (radix === 16 ? '' : '0x') + this.v.toString(16); }
  toJSON() { return this.toString(); }
  add(o) { return new Ptr(this.v + new Ptr(o).v); }
  isNull() { return this.v === 0n; }
}
const j = (v) => JSON.parse(JSON.stringify(v));

// `modules` is the list Process.enumerateModules returns for the fake target.
function load(modules) {
  const sent = [];
  const ctx = vm.createContext({
    rpc: {}, ptr: (v) => new Ptr(v), JSON, Number, String, Math, Array, Object,
    send: (m) => sent.push(j(m)),
    Process: {
      enumerateModules: () => modules,
      findModuleByName: (n) => modules.find((m) => m.name.toLowerCase() === String(n).toLowerCase()) || null,
      pointerSize: 8,
    },
  });
  vm.runInContext(SOURCE, ctx);
  return { api: ctx.rpc.exports, sent };
}

const mod = (name, dir) => ({ name, path: (dir || 'C:\\x') + '\\' + name, base: new Ptr(0x7ff00000), size: 0x200000 });

test('runtime reports modern .NET when coreclr is loaded', () => {
  const { api } = load([mod('kernel32.dll'), mod('coreclr.dll'), mod('hostfxr.dll')]);
  const r = api.runtime();
  assert.equal(r.runtime, 'core');
  assert.equal(r.module, 'coreclr.dll');
});

test('runtime reports .NET Framework when clr.dll is loaded, with the version from its path', () => {
  const { api } = load([
    mod('clr.dll', 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319'),
    mod('mscoree.dll'),
  ]);
  const r = api.runtime();
  assert.equal(r.runtime, 'framework');
  assert.equal(r.module, 'clr.dll');
  assert.equal(r.version, 'v4.0.30319');
});

test('runtime reports the legacy Framework CLR (mscorwks) as framework', () => {
  const { api } = load([mod('mscorwks.dll', 'C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727')]);
  assert.equal(api.runtime().runtime, 'framework');
});

test('runtime reports none for a native target', () => {
  const { api } = load([mod('kernel32.dll'), mod('target.exe')]);
  const r = api.runtime();
  assert.equal(r.runtime, 'none');
  assert.equal(r.module, null);
});

test('runtime prefers coreclr over a stray clr-like name', () => {
  // A process can host both; modern .NET is the one we can actually drive.
  const { api } = load([mod('clr.dll'), mod('coreclr.dll')]);
  assert.equal(api.runtime().runtime, 'core');
});
