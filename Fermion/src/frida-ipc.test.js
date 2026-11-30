// Unit tests for the main-process IPC glue (allow-listed method dispatch).
const { test } = require('node:test');
const assert = require('node:assert');
const { createDispatch, wireServiceEvents } = require('./frida-ipc.js');

test('dispatch forwards allow-listed methods to the service', async () => {
  const calls = [];
  const fake = { attach: async (p) => { calls.push(['attach', p]); return 'ok'; } };
  const dispatch = createDispatch(fake);
  const r = await dispatch('attach', 4821);
  assert.deepEqual(calls, [['attach', 4821]]);
  assert.equal(r, 'ok');
});

test('dispatch rejects unknown / non-allow-listed methods', async () => {
  const dispatch = createDispatch({ evil: async () => 'nope', constructor: async () => 'x' });
  await assert.rejects(() => dispatch('evil'), /unknown method/);
  await assert.rejects(() => dispatch('constructor'), /unknown method/);
});

test('wireServiceEvents forwards message/log/detached with their payloads', () => {
  const sent = [];
  const handlers = {};
  const fakeService = { on: (ev, cb) => { handlers[ev] = cb; } };
  wireServiceEvents(fakeService, (...a) => sent.push(a));
  handlers.message({ type: 'send', payload: 1 });
  handlers.log('info', 'hello');
  handlers.detached('process-terminated');
  assert.deepEqual(sent, [
    ['message', { type: 'send', payload: 1 }],
    ['log', 'info', 'hello'],
    ['detached', 'process-terminated'],
  ]);
});

test('evaluate (REPL) is allow-listed and forwards its code argument', async () => {
  const calls = [];
  const dispatch = createDispatch({ evaluate: async (code) => { calls.push(code); return { ok: true }; } });
  assert.deepEqual(await dispatch('evaluate', 'Process.id'), { ok: true });
  assert.deepEqual(calls, ['Process.id']);
});

test('the Inspector operations are allow-listed, and only inspectWrite writes bytes', async () => {
  const names = ['inspectModules', 'inspectExports', 'inspectImports', 'inspectThreads', 'inspectBacktrace', 'inspectRanges', 'inspectRead', 'inspectScan', 'inspectFollow', 'inspectUnfollow', 'inspectDisassemble', 'inspectStrings', 'inspectRefs'];
  const svc = {};
  for (const n of names) svc[n] = async (...a) => [n, ...a];
  const dispatch = createDispatch(svc);
  for (const n of names) assert.deepEqual(await dispatch(n, 'x'), [n, 'x']);
  // Exactly one inspect* operation writes to the target: inspectWrite
  // (approved with memory editing). The coverage three record which code
  // runs and save that to a file main chooses with the operator. Anything
  // The watch three trap a page of data to see who touches it (approved with
  // the memory watch). The heap four hook the allocator's functions to
  // record blocks and answer for an address (approved with heap tracking).
  // Anything else under that name reads.
  const { INVOKE_METHODS } = require('./frida-ipc.js');
  assert.deepEqual([...INVOKE_METHODS].filter((m) => m.startsWith('inspect')).sort(), [...names, 'inspectWrite', 'inspectCoverStart', 'inspectCoverStop', 'inspectCoverSave', 'inspectWatchStart', 'inspectWatchHits', 'inspectWatchStop', 'inspectHeapStart', 'inspectHeapStatus', 'inspectHeapFind', 'inspectHeapStop'].sort());
});

test('cancelEvaluate is allow-listed', async () => {
  const dispatch = createDispatch({ cancelEvaluate: async () => true });
  assert.equal(await dispatch('cancelEvaluate'), true);
});

test('the Hooks tab operations are allow-listed and forward their arguments', async () => {
  const names = ['hookSearch', 'hookAdd', 'hookUpdate', 'hookRemove', 'hookEnable', 'hookSymbolicate'];
  const { INVOKE_METHODS, createDispatch } = require('./frida-ipc.js');
  assert.deepEqual([...INVOKE_METHODS].filter((m) => m.startsWith('hook')).sort(), names.slice().sort());
  const seen = [];
  const service = Object.fromEntries(names.map((n) => [n, async (...a) => { seen.push([n, ...a]); return n; }]));
  const dispatch = createDispatch(service);
  assert.equal(await dispatch('hookSearch', 'exports', 'open'), 'hookSearch');
  assert.equal(await dispatch('hookEnable', 'hk-1', false), 'hookEnable');
  assert.deepEqual(seen, [['hookSearch', 'exports', 'open'], ['hookEnable', 'hk-1', false]]);
});

test('the .NET operations are allow-listed and forward to the service', async () => {
  const { INVOKE_METHODS, createDispatch } = require('./frida-ipc.js');
  const names = ['dotnetRuntime', 'dotnetLoad', 'dotnetAssemblies', 'dotnetTypes', 'dotnetMethods', 'dotnetStatics', 'dotnetFields', 'dotnetHook', 'dotnetUnhook', 'dotnetHits', 'dotnetSearch', 'dotnetTypeInfo', 'dotnetExport'];
  for (const m of names) assert.ok(INVOKE_METHODS.has(m), m);
  const seen = [];
  const service = Object.fromEntries(names.map((n) => [n, async (...a) => { seen.push([n, ...a]); return n; }]));
  const dispatch = createDispatch(service);
  assert.equal(await dispatch('dotnetTypes', 'TargetCore'), 'dotnetTypes');
  assert.equal(await dispatch('dotnetHook', 'TargetCore', 'App.Greeter', 100663297), 'dotnetHook');
  assert.equal(await dispatch('dotnetUnhook', 'dn-1'), 'dotnetUnhook');
  assert.equal(await dispatch('dotnetHits'), 'dotnetHits');
  assert.equal(await dispatch('dotnetSearch', 'Decrypt', 'tm'), 'dotnetSearch');
  assert.equal(await dispatch('dotnetTypeInfo', 'TargetCore', 'App.Greeter'), 'dotnetTypeInfo');
  assert.equal(await dispatch('dotnetExport', { a: 1 }), 'dotnetExport');
  assert.deepEqual(seen, [['dotnetTypes', 'TargetCore'], ['dotnetHook', 'TargetCore', 'App.Greeter', 100663297], ['dotnetUnhook', 'dn-1'], ['dotnetHits'], ['dotnetSearch', 'Decrypt', 'tm'], ['dotnetTypeInfo', 'TargetCore', 'App.Greeter'], ['dotnetExport', { a: 1 }]]);
});

test('child catching: the two operations are allow-listed and the child event is forwarded', async () => {
  const { INVOKE_METHODS, wireServiceEvents } = require('./frida-ipc.js');
  assert.ok(INVOKE_METHODS.has('setChildGating'));
  assert.ok(INVOKE_METHODS.has('resolveChild'));
  const { EventEmitter } = require('node:events');
  const service = new EventEmitter();
  const sent = [];
  wireServiceEvents(service, (...a) => sent.push(a));
  service.emit('child', { pid: 200 });
  assert.deepEqual(sent, [['child', { pid: 200 }]]);
});
