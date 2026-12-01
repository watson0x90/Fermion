// Unit tests for the .NET agent (src/tools/dotnet-agent.js), loaded into a
// `vm` context with small fakes of the Frida APIs it uses. The native CLR
// hosting calls can't run without a real .NET target (they're covered out of
// band); here the modern-.NET load path is driven through a fake hostfxr, and
// the reply parsers are covered directly through the agent's test seam.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, 'tools', 'dotnet-agent.js'), 'utf8');
const j = (v) => JSON.parse(JSON.stringify(v));
const mod = (name, dir) => ({ name, path: (dir || 'C:\\x') + '\\' + name, base: '0x7ff00000', size: 0x200000 });

// ---- runtime() detection: only needs module enumeration -------------------

function loadDetect(modules) {
  const ctx = vm.createContext({
    rpc: {}, JSON, Number, String, Math, Array, Object,
    Process: { enumerateModules: () => modules, pointerSize: 8 },
  });
  vm.runInContext(SOURCE, ctx);
  return ctx.rpc.exports;
}

test('runtime reports modern .NET when coreclr is loaded', () => {
  assert.equal(loadDetect([mod('kernel32.dll'), mod('coreclr.dll'), mod('hostfxr.dll')]).runtime().runtime, 'core');
});
test('runtime reports .NET Framework with the version from clr.dll\'s path', () => {
  const r = loadDetect([mod('clr.dll', 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319'), mod('mscoree.dll')]).runtime();
  assert.equal(r.runtime, 'framework');
  assert.equal(r.version, 'v4.0.30319');
});
test('runtime reports the legacy Framework CLR (mscorwks) as framework', () => {
  assert.equal(loadDetect([mod('mscorwks.dll', 'C:\\x\\v2.0.50727')]).runtime().runtime, 'framework');
});
test('runtime reports none for a native target', () => {
  assert.equal(loadDetect([mod('kernel32.dll'), mod('target.exe')]).runtime().runtime, 'none');
});
test('runtime prefers coreclr over a stray clr-like name', () => {
  assert.equal(loadDetect([mod('clr.dll'), mod('coreclr.dll')]).runtime().runtime, 'core');
});

// ---- a fake 64-bit memory + hostfxr, enough to drive load(core) -----------

// A pointer into a shared Map-backed "memory". add() shares the Map at an
// offset; writePointer/readPointer and writeIntPtr operate at that offset.
class FP {
  constructor(buf = new Map(), off = 0, tag = null, str = null) { this.buf = buf; this.off = off; this.tag = tag; this.str = str; }
  add(n) { return new FP(this.buf, this.off + Number(n), null, null); }
  writePointer(v) { this.buf.set(this.off, v); return this; }
  readPointer() { return this.buf.get(this.off) || NULL; }
  writeIntPtr(off, v) { this.buf.set(this.off + Number(off), v); return this; }
  isNull() { return this === NULL; }
  readUtf16String() { return this.str; }
  toString() { return '0x1000'; }
  // guid builders (framework only; unused on the core path)
  writeU32() { return this; } writeU16() { return this; } writeU8() { return this; }
}
const NULL = new FP(null, 0, 'NULL');

function loadCoreCtx(responses, over = {}) {
  const tagged = (t) => new FP(new Map(), 0, t);
  const QUERYFN = tagged('query'), FREEFN = tagged('free');
  const HOST = tagged('host'), LOADFN = tagged('loadfn'), STARTFN = tagged('startfn');
  const freed = [];
  const attached = []; // { target, callbacks, detached }
  const hostfxr = {
    getExportByName: (n) => tagged(n), // 'hostfxr_initialize_for_runtime_config' etc.
  };
  const now = { t: 1000 };
  const ctx = vm.createContext({
    rpc: {}, JSON, Number, String, Math, Array, Object, NULL,
    __DOTNET_TEST__: {},
    Date: { now: () => now.t },
    ptr: (v) => new FP(new Map(), 0, 'addr:' + v),
    Interceptor: {
      attach: (target, callbacks) => { const l = { target: String(target && target.tag), callbacks, detached: false, detach() { l.detached = true; } }; attached.push(l); return l; },
    },
    Process: {
      enumerateModules: () => [mod('coreclr.dll'), mod('hostfxr.dll')],
      findModuleByName: (n) => (String(n).toLowerCase() === 'hostfxr.dll' ? hostfxr : null),
      pointerSize: 8,
    },
    Memory: {
      alloc: () => new FP(),
      allocUtf16String: (s) => new FP(new Map(), 0, 'str', s),
    },
    NativeFunction: function (ptr) {
      const tag = ptr && ptr.tag;
      if (tag === 'hostfxr_initialize_for_runtime_config') return (rc, _n, pp) => { pp.writePointer(HOST); return over.initrc !== undefined ? over.initrc : 1; };
      if (tag === 'hostfxr_get_runtime_delegate') return (_h, _k, pp) => { pp.writePointer(LOADFN); return 0; };
      if (tag === 'hostfxr_close') return () => 0;
      if (tag === 'loadfn') return (_d, _t, _m, _a, _b, pp) => { pp.writePointer(STARTFN); return over.loadrc !== undefined ? over.loadrc : 0; };
      if (tag === 'startfn') return (slot) => { if (over.nostart) return 0; slot.writePointer(QUERYFN); slot.add(8).writePointer(FREEFN); return 1; };
      if (tag === 'query') return (reqPtr) => { const resp = responses[reqPtr.str]; return new FP(new Map(), 0, 'str', resp === undefined ? 'error|unknown request: ' + reqPtr.str : resp); };
      if (tag === 'free') return (p) => { freed.push(p); };
      throw new Error('unexpected NativeFunction tag: ' + tag);
    },
  });
  vm.runInContext(SOURCE, ctx);
  return { api: ctx.rpc.exports, test: ctx.__DOTNET_TEST__, freed, attached, now };
}

// Fake argument/return slots. A value slot holds an int; a string slot answers
// the .NET string layout (length at +8, chars at +0xC).
function valPtr(n) {
  return { _n: n, isNull: () => n === 0, toInt32: () => n | 0, toString: () => '0x' + (n >>> 0).toString(16), add() { return valPtr(0); } };
}
function strPtr(s) {
  return {
    isNull: () => false, toString: () => '0xS',
    add: (o) => ({ readS32: () => (o === 8 ? s.length : 0), readUtf16String: (n) => s.slice(0, n) }),
  };
}

const PING = 'ok|9.0.1|C:\\Program Files\\dotnet\\shared\\Microsoft.NETCore.App\\9.0.1\\System.Private.CoreLib.dll';
const ASMS = [
  'TargetCore|TargetCore, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null|C:\\app\\TargetCore.dll',
  'System.Private.CoreLib|System.Private.CoreLib, Version=9.0.0.0|C:\\dotnet\\System.Private.CoreLib.dll',
].join('\n') + '\n';

test('load(core) drives hostfxr, publishes the slot and reads the ping', () => {
  const { api } = loadCoreCtx({ ping: PING });
  const r = j(api.load('C:\\app\\resources\\dotnet\\FermionDotNetHelper.dll', 'C:\\app\\resources\\dotnet\\FermionDotNetHelper.runtimeconfig.json'));
  assert.equal(r.runtime, 'core');
  assert.equal(r.info.version, '9.0.1');
  assert.match(r.info.corlib, /System\.Private\.CoreLib\.dll$/);
});

test('load is idempotent: a second call does not reload', () => {
  const { api } = loadCoreCtx({ ping: PING });
  api.load('d.dll', 'r.json');
  const again = api.load('d.dll', 'r.json');
  assert.equal(again.runtime, 'core');
});

test('assemblies() after load parses the helper reply and frees it', () => {
  const { api, freed } = loadCoreCtx({ ping: PING, assemblies: ASMS });
  api.load('d.dll', 'r.json');
  const r = j(api.assemblies());
  assert.equal(r.total, 2);
  assert.equal(r.items[0].name, 'TargetCore');
  assert.equal(r.items[0].location, 'C:\\app\\TargetCore.dll');
  assert.ok(freed.length >= 2, 'each reply (ping, assemblies) is freed');
});

test('assemblies() before load throws', () => {
  const { api } = loadCoreCtx({ ping: PING });
  assert.throws(() => api.assemblies(), /not loaded/i);
});

test('types() and methods() build the request and parse the reply', () => {
  const responses = {
    ping: PING,
    'types|TargetCore': 'App.Greeter|3\nApp.Program|2\n',
    'methods|TargetCore|App.Greeter': 'Hello|I|System.String Hello(System.String)|100663297\nCtor|I|Void .ctor()|100663298\n',
  };
  const { api } = loadCoreCtx(responses);
  api.load('d.dll', 'r.json');
  const t = j(api.types('TargetCore'));
  assert.equal(t.total, 2);
  assert.deepEqual(t.items[0], { fullName: 'App.Greeter', methods: 3 });
  const m = j(api.methods('TargetCore', 'App.Greeter'));
  assert.equal(m.total, 2);
  assert.deepEqual(m.items[0], { name: 'Hello', isStatic: false, signature: 'System.String Hello(System.String)', token: 100663297, flags: '', hookable: true });
});

test('parseMethods reads modifier flags and hookability, staying back-compatible', () => {
  const { test: t } = loadCoreCtx({ ping: PING });
  assert.deepEqual(t.parseMethods('Hello|I|System.String Hello(System.String)|100663297|hv\n'), [
    { name: 'Hello', isStatic: false, signature: 'System.String Hello(System.String)', token: 100663297, flags: 'hv', hookable: true },
  ]);
  assert.equal(t.parseMethods('Open|I|T Open[T]()|7|g\n')[0].hookable, false);   // open generic: not hookable
  assert.equal(t.parseMethods('Make|I|Void Make()|8|a\n')[0].hookable, false);   // abstract: not hookable
  // An old-format (4-field) line defaults to hookable with no flags.
  assert.deepEqual(t.parseMethods('Add|S|Int32 Add(Int32, Int32)|42\n'), [
    { name: 'Add', isStatic: true, signature: 'Int32 Add(Int32, Int32)', token: 42, flags: '', hookable: true },
  ]);
});

test('statics() parses fields and properties, keeping a value that contains a bar', () => {
  const { api } = loadCoreCtx({
    ping: PING,
    'statics|App|App.Config': 'Max|field|System.Int32|100\nName|property|System.String|a|b\nBuf|field|System.Byte[]|{System.Byte[]}\n',
  });
  api.load('d.dll', 'r.json');
  const r = j(api.statics('App', 'App.Config'));
  assert.equal(r.total, 3);
  assert.deepEqual(r.items[0], { name: 'Max', kind: 'field', typeName: 'System.Int32', value: '100' });
  assert.deepEqual(r.items[1], { name: 'Name', kind: 'property', typeName: 'System.String', value: 'a|b' });
  assert.equal(r.items[2].value, '{System.Byte[]}');
});

test('fields() expands a static member object one level', () => {
  const { api } = loadCoreCtx({
    ping: PING,
    'fields|App|App.Config|Current': 'Host|System.String|localhost\nPort|System.Int32|8080\nInner|App.Sub|{App.Sub}\n',
  });
  api.load('d.dll', 'r.json');
  const r = j(api.fields('App', 'App.Config', 'Current'));
  assert.equal(r.total, 3);
  assert.deepEqual(r.items[0], { name: 'Host', typeName: 'System.String', value: 'localhost' });
  assert.equal(r.items[2].value, '{App.Sub}');
});

test('fields() surfaces a null-member error', () => {
  const { api } = loadCoreCtx({ ping: PING, 'fields|App|T|M': 'error|the member is null' });
  api.load('d.dll', 'r.json');
  assert.throws(() => api.fields('App', 'T', 'M'), /null/);
});

test('a helper error reply from types() throws', () => {
  const { api } = loadCoreCtx({ ping: PING, 'types|Nope': 'error|assembly not found: Nope' });
  api.load('d.dll', 'r.json');
  assert.throws(() => api.types('Nope'), /assembly not found/);
});

test('load throws on a non-.NET target', () => {
  const ctx = vm.createContext({
    rpc: {}, JSON, Number, String, Math, Array, Object, NULL,
    Process: { enumerateModules: () => [mod('kernel32.dll')], findModuleByName: () => null, pointerSize: 8 },
    Memory: { alloc: () => new FP(), allocUtf16String: () => new FP() },
    NativeFunction: function () { return () => 0; },
  });
  vm.runInContext(SOURCE, ctx);
  assert.throws(() => ctx.rpc.exports.load('d.dll', 'r.json'), /not running \.NET/i);
});

test('load surfaces a hostfxr failure as a clear error', () => {
  const { api } = loadCoreCtx({ ping: PING }, { loadrc: -2147450735 });
  assert.throws(() => api.load('d.dll', 'r.json'), /Could not load the \.NET helper/i);
});

test('a helper error reply becomes a thrown error', () => {
  const { api } = loadCoreCtx({ ping: PING, assemblies: 'error|boom' });
  api.load('d.dll', 'r.json');
  assert.throws(() => api.assemblies(), /boom/);
});

// ---- hooking --------------------------------------------------------------

test('hook() resolves, attaches, and records a call with decoded args and return', () => {
  const responses = {
    ping: PING,
    // Greeter.Hello(string) : string, instance
    'resolve|App|App.Greeter|100663297': 'ok|0x7ff0001000|I|System.String|System.String',
  };
  const { api, attached } = loadCoreCtx(responses);
  api.load('d.dll', 'r.json');
  const h = j(api.hook('App', 'App.Greeter', 100663297));
  assert.equal(h.isStatic, false);
  assert.equal(h.returnType, 'System.String');
  assert.equal(attached.length, 1);

  // Simulate the target calling Hello("frida"): args[0]=this, args[1]=the string.
  const l = attached[0];
  const inv = {};
  l.callbacks.onEnter.call(inv, [valPtr(0x1234), strPtr('frida')]);
  l.callbacks.onLeave.call(inv, strPtr('hi frida'));

  const r = j(api.hits());
  assert.equal(r.active, 1);
  assert.equal(r.counts[h.id], 1);
  assert.equal(r.items.length, 1);
  assert.deepEqual(r.items[0].args, ['frida']);
  assert.equal(r.items[0].ret, 'hi frida');
  assert.equal(r.items[0].thisArg, '0x1234');
});

test('hook() on a static bool method decodes the first arg at offset 0', () => {
  const { api, attached } = loadCoreCtx({ ping: PING, 'resolve|App|App.Greeter|9': 'ok|0x2000|S|System.Boolean|System.String' });
  api.load('d.dll', 'r.json');
  api.hook('App', 'App.Greeter', 9);
  const inv = {};
  attached[0].callbacks.onEnter.call(inv, [strPtr('abcd')]);
  attached[0].callbacks.onLeave.call(inv, valPtr(1));
  const r = j(api.hits());
  assert.deepEqual(r.items[0].args, ['abcd']);
  assert.equal(r.items[0].ret, true);
  assert.equal(r.items[0].thisArg, null);
});

test('unhook() detaches and drops the hook', () => {
  const { api, attached } = loadCoreCtx({ ping: PING, 'resolve|App|T|5': 'ok|0x30|S|System.Void' });
  api.load('d.dll', 'r.json');
  const h = j(api.hook('App', 'T', 5));
  assert.equal(j(api.unhook(h.id)).removed, true);
  assert.equal(attached[0].detached, true);
  assert.equal(j(api.hits()).active, 0);
  assert.equal(j(api.unhook(h.id)).removed, false);
});

test('hook() surfaces a resolve error', () => {
  const { api } = loadCoreCtx({ ping: PING, 'resolve|App|T|1': 'error|method is abstract (no code)' });
  api.load('d.dll', 'r.json');
  assert.throws(() => api.hook('App', 'T', 1), /abstract/);
});

test('decodeValue: types through the test seam', () => {
  const { test: t } = loadCoreCtx({ ping: PING });
  assert.equal(t.decodeValue('System.String', strPtr('hi')), 'hi');
  assert.equal(t.decodeValue('System.Boolean', valPtr(1)), true);
  assert.equal(t.decodeValue('System.Boolean', valPtr(0)), false);
  assert.equal(t.decodeValue('System.Int32', valPtr(42)), 42);
  assert.equal(t.decodeValue('System.Char', valPtr(65)), 'A');
  assert.equal(t.decodeValue('System.Double', valPtr(0)), '(floating-point, not shown)');
  assert.equal(t.decodeValue('System.Void', valPtr(0)), null);
  assert.equal(t.decodeValue('App.Foo', valPtr(0x50)), 'App.Foo@0x50');
  assert.equal(t.decodeValue('App.Foo', valPtr(0)), null);
});

// ---- parsers through the test seam ----------------------------------------

test('parsers: ping and assemblies handle fields and blank lines', () => {
  const { test: t } = loadCoreCtx({ ping: PING });
  assert.deepEqual(t.parsePing('ok|1.2.3|C:\\x'), { version: '1.2.3', corlib: 'C:\\x' });
  assert.deepEqual(t.lines('a\n\nb\n'), ['a', 'b']);
  const got = t.parseAssemblies('A|A, v1|C:\\a.dll\n\nB|B, v2|\n');
  assert.deepEqual(got, [
    { name: 'A', fullName: 'A, v1', location: 'C:\\a.dll' },
    { name: 'B', fullName: 'B, v2', location: '' },
  ]);
  assert.deepEqual(t.parseTypes('App.Greeter|3\nApp.Program|0\n'), [
    { fullName: 'App.Greeter', methods: 3 },
    { fullName: 'App.Program', methods: 0 },
  ]);
  assert.deepEqual(t.parseMethods('Add|S|Int32 Add(Int32, Int32)|42\n'), [
    { name: 'Add', isStatic: true, signature: 'Int32 Add(Int32, Int32)', token: 42, flags: '', hookable: true },
  ]);
});

// ---- search ---------------------------------------------------------------

test('parseSearch turns rows into items (type/method/field) with numeric tokens', () => {
  const { test: t } = loadCoreCtx({ ping: PING });
  const got = t.parseSearch('App|App.Greeter||type|2\nApp|App.Greeter|Hello|method|100663297\nApp|App.Greeter|_name|field|67\n');
  assert.deepEqual(got, {
    items: [
      { assembly: 'App', type: 'App.Greeter', member: '', kind: 'type', token: 2 },
      { assembly: 'App', type: 'App.Greeter', member: 'Hello', kind: 'method', token: 100663297 },
      { assembly: 'App', type: 'App.Greeter', member: '_name', kind: 'field', token: 67 },
    ],
    total: 3,
    truncated: false,
  });
});

test('parseSearch flags a truncated result set and drops the marker line', () => {
  const { test: t } = loadCoreCtx({ ping: PING });
  const got = t.parseSearch('App|T|M|method|5\n|||truncated|0\n');
  assert.equal(got.total, 1);
  assert.equal(got.truncated, true);
  assert.equal(got.items[0].member, 'M');
});

test('search() builds the request with query and depth and parses the reply', () => {
  const { api } = loadCoreCtx({ ping: PING, 'search|Hello|tm': 'App|App.Greeter|Hello|method|100663297\n' });
  api.load('d.dll', 'r.json');
  const r = j(api.search('Hello', 'tm'));
  assert.equal(r.total, 1);
  assert.equal(r.items[0].kind, 'method');
  assert.equal(r.truncated, false);
});

// ---- typeinfo -------------------------------------------------------------

test('parseTypeInfo splits kind/base/interfaces/attributes', () => {
  const { test: t } = loadCoreCtx({ ping: PING });
  assert.deepEqual(t.parseTypeInfo('sealed class|System.Object|IDisposable,IFoo|SerializableAttribute'), {
    kind: 'sealed class', base: 'System.Object', interfaces: ['IDisposable', 'IFoo'], attributes: ['SerializableAttribute'],
  });
  assert.deepEqual(t.parseTypeInfo('interface|||'), { kind: 'interface', base: '', interfaces: [], attributes: [] });
});

test('typeInfo() builds the request and parses the reply', () => {
  const { api } = loadCoreCtx({ ping: PING, 'typeinfo|App|App.Greeter': 'class|System.Object|IGreet|' });
  api.load('d.dll', 'r.json');
  const r = j(api.typeInfo('App', 'App.Greeter'));
  assert.equal(r.kind, 'class');
  assert.equal(r.base, 'System.Object');
  assert.deepEqual(r.interfaces, ['IGreet']);
});
