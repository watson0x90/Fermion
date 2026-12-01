import { render, screen, waitFor, act, fireEvent } from '@testing-library/react';
import { Provider } from 'react-redux';
import { configureStore } from '@reduxjs/toolkit';
import { vi } from 'vitest';
import session, { sessionActions } from '../../store/sessionSlice';
import ui, { uiActions } from '../../store/uiSlice';
import { DotNetPanel } from './DotNetPanel';

/* eslint-disable @typescript-eslint/no-explicit-any */
let dotnet: any;
const ASMS = { items: [
  { name: 'TargetCore', fullName: 'TargetCore, Version=1.0.0.0', location: 'C:\\app\\TargetCore.dll' },
  { name: 'System.Private.CoreLib', fullName: 'System.Private.CoreLib, Version=9.0.0.0', location: 'C:\\dotnet\\System.Private.CoreLib.dll' },
], total: 2 };
const TYPES = { items: [{ fullName: 'App.Greeter', methods: 3 }, { fullName: 'App.Program', methods: 2 }], total: 2 };
const METHODS = { items: [
  { name: 'Hello', isStatic: false, signature: 'System.String Hello(System.String)', token: 100663297, flags: 'hv', hookable: true },
  { name: 'Add', isStatic: true, signature: 'Int32 Add(Int32, Int32)', token: 100663298, flags: 'h', hookable: true },
  { name: 'Open', isStatic: false, signature: 'T Open[T]()', token: 100663299, flags: 'g', hookable: false },
], total: 3 };
function setup({ attached = true, active = true, runtime = { runtime: 'core', module: 'coreclr.dll', path: null, version: null }, load, assemblies = ASMS } = {} as any) {
  dotnet = {
    runtime: vi.fn(async () => runtime),
    load: vi.fn(load || (async () => ({ runtime: runtime.runtime, info: { version: '9.0.1', corlib: 'C:\\x' } }))),
    assemblies: vi.fn(async () => assemblies),
    types: vi.fn(async () => TYPES),
    methods: vi.fn(async () => METHODS),
    statics: vi.fn(async () => ({ items: [
      { name: 'Count', kind: 'field', typeName: 'System.Int32', value: '7' },
      { name: 'Name', kind: 'property', typeName: 'System.String', value: 'fermion' },
      { name: 'Current', kind: 'property', typeName: 'App.Config', value: '{App.Config}' },
    ], total: 3 })),
    fields: vi.fn(async () => ({ items: [
      { name: 'Host', typeName: 'System.String', value: 'localhost' },
      { name: 'Port', typeName: 'System.Int32', value: '8080' },
    ], total: 2 })),
    hook: vi.fn(async (_a: string, _t: string, token: number) => ({ id: 'dn-' + token, address: '0x1000', isStatic: token === 100663298, returnType: 'System.String', params: ['System.String'] })),
    unhook: vi.fn(async () => ({ removed: true })),
    hits: vi.fn(async () => ({ items: [], counts: {}, active: 0 })),
    typeInfo: vi.fn(async () => ({ kind: 'sealed class', base: 'System.Object', interfaces: ['IDisposable', 'IGreet'], attributes: ['SerializableAttribute'] })),
    export: vi.fn(async () => ({ saved: true, path: 'C:\\out\\findings.json' })),
    search: vi.fn(async () => ({ items: [
      { assembly: 'TargetCore', type: 'App.Greeter', member: 'Hello', kind: 'method', token: 100663297 },
      { assembly: 'TargetCore', type: 'App.Config', member: '', kind: 'type', token: 2 },
    ], total: 2, truncated: false })),
  };
  (window as any).fermion = { dotnet };
  const store = configureStore({ reducer: { session, ui } });
  if (attached) store.dispatch(sessionActions.syncState({ isAttached: true, currentPid: '4821' }));
  store.dispatch(uiActions.setActiveTab(active ? 'dotnet' : 'editor'));
  render(<Provider store={store}><DotNetPanel /></Provider>);
  return store;
}

test('not attached: explains a process is needed and queries nothing', async () => {
  setup({ attached: false });
  expect(screen.getByTestId('dotnet-panel')).toHaveTextContent(/Attach to a process/i);
  await new Promise((r) => setTimeout(r, 20));
  expect(dotnet.runtime).not.toHaveBeenCalled();
});

test('nothing is queried while the .NET tab is hidden', async () => {
  const store = setup({ active: false });
  await new Promise((r) => setTimeout(r, 20));
  expect(dotnet.runtime).not.toHaveBeenCalled();
  act(() => { store.dispatch(uiActions.setActiveTab('dotnet')); });
  await waitFor(() => expect(dotnet.runtime).toHaveBeenCalled());
});

test('modern .NET target: reports it', async () => {
  setup({ runtime: { runtime: 'core', module: 'coreclr.dll', path: null, version: null } });
  await waitFor(() => expect(screen.getByTestId('dotnet-panel')).toHaveTextContent(/modern \.NET/i));
});

test('.NET Framework target: reports it with the version', async () => {
  setup({ runtime: { runtime: 'framework', module: 'clr.dll', path: 'C:\\x\\v4.0.30319\\clr.dll', version: 'v4.0.30319' } });
  await waitFor(() => {
    const panel = screen.getByTestId('dotnet-panel');
    expect(panel).toHaveTextContent(/\.NET Framework/i);
    expect(panel).toHaveTextContent(/v4\.0\.30319/);
  });
});

test('native target: says it is not a .NET process, with no Load button and no limits note', async () => {
  setup({ runtime: { runtime: 'none', module: null, path: null, version: null } });
  await waitFor(() => expect(screen.getByTestId('dotnet-panel')).toHaveTextContent(/not running \.NET/i));
  expect(screen.queryByTestId('dotnet-load')).not.toBeInTheDocument();
  expect(screen.queryByTestId('dotnet-note')).not.toBeInTheDocument();
});

test('a .NET target shows the scope/limits note', async () => {
  setup();
  await waitFor(() => expect(screen.getByTestId('dotnet-note')).toHaveTextContent(/64-bit/i));
});

test('.NET target offers a Load button; loading lists the assemblies', async () => {
  setup();
  await waitFor(() => expect(screen.getByTestId('dotnet-load')).toBeInTheDocument());
  expect(dotnet.load).not.toHaveBeenCalled(); // nothing loaded into the target yet
  fireEvent.click(screen.getByTestId('dotnet-load'));
  await waitFor(() => expect(dotnet.load).toHaveBeenCalled());
  await waitFor(() => {
    const list = screen.getByTestId('dotnet-list');
    expect(list).toHaveTextContent('TargetCore');
    expect(list).toHaveTextContent('System.Private.CoreLib');
  });
  expect(screen.getByTestId('dotnet-status')).toHaveTextContent(/Helper loaded/i);
});

test('drilling assembly -> type -> method, then back', async () => {
  setup();
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  // assemblies -> click one -> types
  fireEvent.click(await screen.findByText('TargetCore'));
  await waitFor(() => expect(dotnet.types).toHaveBeenCalledWith('TargetCore'));
  await screen.findByText('App.Greeter');
  expect(screen.getByTestId('dotnet-crumb')).toHaveTextContent(/TargetCore — types/);
  // types -> click one -> methods
  fireEvent.click(screen.getByText('App.Greeter'));
  await waitFor(() => expect(dotnet.methods).toHaveBeenCalledWith('TargetCore', 'App.Greeter'));
  await screen.findByText('Hello');
  const list = screen.getByTestId('dotnet-list');
  expect(list).toHaveTextContent('System.String Hello(System.String)');
  expect(list).toHaveTextContent('static');
  // back to types
  fireEvent.click(screen.getByTestId('dotnet-back'));
  await screen.findByText('App.Greeter');
  expect(screen.getByTestId('dotnet-crumb')).toHaveTextContent(/types/);
});

test('expanding a type shows its kind, base and interfaces', async () => {
  setup();
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  fireEvent.click(await screen.findByText('TargetCore'));
  await screen.findByText('App.Greeter');
  expect(screen.queryByTestId('dotnet-typeinfo-App.Greeter')).not.toBeInTheDocument();
  fireEvent.click(screen.getByTestId('dotnet-typeinfo-toggle-App.Greeter'));
  await waitFor(() => expect(dotnet.typeInfo).toHaveBeenCalledWith('TargetCore', 'App.Greeter'));
  const ti = await screen.findByTestId('dotnet-typeinfo-App.Greeter');
  expect(ti).toHaveTextContent('System.Object');
  expect(ti).toHaveTextContent('IDisposable');
});

test('the filter narrows the current level', async () => {
  setup();
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  await screen.findByText('TargetCore');
  fireEvent.change(screen.getByTestId('dotnet-filter'), { target: { value: 'corelib' } });
  await waitFor(() => {
    const list = screen.getByTestId('dotnet-list');
    expect(list).toHaveTextContent('System.Private.CoreLib');
    expect(list).not.toHaveTextContent('TargetCore,');
  });
});

async function drillToMethods() {
  setup();
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  fireEvent.click(await screen.findByText('TargetCore'));
  fireEvent.click(await screen.findByText('App.Greeter'));
  await screen.findByText('Hello');
}

test('hooking a method lists it under Hooked and streams decoded calls', async () => {
  await drillToMethods();
  // Hello has token 100663297 in METHODS.
  dotnet.hits.mockResolvedValue({
    items: [{ id: 'dn-100663297', t: 1, thisArg: '0x1', args: ['frida'], ret: 'hi frida', hasRet: true }],
    counts: { 'dn-100663297': 3 }, active: 1,
  });
  fireEvent.click(screen.getByTestId('dotnet-hook-100663297'));
  await waitFor(() => expect(dotnet.hook).toHaveBeenCalledWith('TargetCore', 'App.Greeter', 100663297));
  const hooks = await screen.findByTestId('dotnet-hooks');
  await waitFor(() => expect(hooks).toHaveTextContent('App.Greeter.Hello'));
  await waitFor(() => expect(hooks).toHaveTextContent('3 calls'));
  await waitFor(() => expect(screen.getByTestId('dotnet-calls')).toHaveTextContent('(frida) → hi frida'));
});

test('a non-hookable method cannot be hooked and shows a modifier badge', async () => {
  await drillToMethods();
  expect(screen.getByTestId('dotnet-hook-100663299')).toBeDisabled();
  expect(screen.getByTestId('dotnet-hook-100663297')).not.toBeDisabled();
  expect(screen.getByTestId('dotnet-list')).toHaveTextContent(/generic/i);
});

test('the Statics toggle reads and shows static field/property values', async () => {
  await drillToMethods();
  expect(dotnet.statics).not.toHaveBeenCalled();
  fireEvent.click(screen.getByTestId('dotnet-view-statics'));
  await waitFor(() => expect(dotnet.statics).toHaveBeenCalledWith('TargetCore', 'App.Greeter'));
  const list = await screen.findByTestId('dotnet-list');
  await waitFor(() => {
    expect(list).toHaveTextContent('Count');
    expect(list).toHaveTextContent('7');
    expect(list).toHaveTextContent('fermion');
  });
  // back to methods
  fireEvent.click(screen.getByTestId('dotnet-view-methods'));
  await waitFor(() => expect(screen.getByTestId('dotnet-list')).toHaveTextContent('Hello'));
});

test('a complex static value expands to its instance fields', async () => {
  await drillToMethods();
  fireEvent.click(screen.getByTestId('dotnet-view-statics'));
  const row = await screen.findByTestId('dotnet-static-Current');
  expect(screen.queryByTestId('dotnet-fields-Current')).not.toBeInTheDocument();
  fireEvent.click(row);
  await waitFor(() => expect(dotnet.fields).toHaveBeenCalledWith('TargetCore', 'App.Greeter', 'Current'));
  const fields = await screen.findByTestId('dotnet-fields-Current');
  expect(fields).toHaveTextContent('Host');
  expect(fields).toHaveTextContent('localhost');
  expect(fields).toHaveTextContent('8080');
  // collapse (re-query: the row is re-parented when expanded)
  fireEvent.click(screen.getByTestId('dotnet-static-Current'));
  await waitFor(() => expect(screen.queryByTestId('dotnet-fields-Current')).not.toBeInTheDocument());
});

test('unhooking removes it from the Hooked list', async () => {
  await drillToMethods();
  fireEvent.click(screen.getByTestId('dotnet-hook-100663297'));
  await screen.findByTestId('dotnet-hooks');
  fireEvent.click(screen.getByTestId('dotnet-unhook-dn-100663297'));
  await waitFor(() => expect(dotnet.unhook).toHaveBeenCalledWith('dn-100663297'));
  await waitFor(() => expect(screen.queryByTestId('dotnet-hooks')).not.toBeInTheDocument());
});

async function loadThenType(term: string) {
  setup();
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  await screen.findByText('TargetCore');
  fireEvent.change(screen.getByTestId('dotnet-search'), { target: { value: term } });
}

test('searching across assemblies shows a results list', async () => {
  await loadThenType('Hello');
  fireEvent.click(screen.getByTestId('dotnet-search-go'));
  await waitFor(() => expect(dotnet.search).toHaveBeenCalled());
  const results = await screen.findByTestId('dotnet-results');
  expect(results).toHaveTextContent('App.Greeter');
  expect(results).toHaveTextContent('Hello');
});

test('clicking a result opens that type\'s methods and leaves search', async () => {
  await loadThenType('Hello');
  fireEvent.click(screen.getByTestId('dotnet-search-go'));
  const row = await screen.findByTestId('dotnet-result-0');
  fireEvent.click(row);
  await waitFor(() => expect(dotnet.methods).toHaveBeenCalledWith('TargetCore', 'App.Greeter'));
  await waitFor(() => expect(screen.queryByTestId('dotnet-results')).not.toBeInTheDocument());
});

test('un-checking a depth toggle changes which categories are searched', async () => {
  await loadThenType('x');
  fireEvent.click(screen.getByTestId('dotnet-depth-f')); // drop fields
  fireEvent.click(screen.getByTestId('dotnet-search-go'));
  await waitFor(() => expect(dotnet.search).toHaveBeenCalledWith('x', 'tmp'));
});

test('a truncated result set shows a note', async () => {
  await loadThenType('z');
  dotnet.search.mockResolvedValue({ items: [{ assembly: 'A', type: 'T', member: 'M', kind: 'method', token: 1 }], total: 1, truncated: true });
  fireEvent.click(screen.getByTestId('dotnet-search-go'));
  await waitFor(() => expect(screen.getByTestId('dotnet-results')).toHaveTextContent(/truncated/i));
});

test('exporting sends a snapshot of the current view and call log and shows the path', async () => {
  await drillToMethods();
  fireEvent.click(screen.getByTestId('dotnet-export'));
  await waitFor(() => expect(dotnet.export).toHaveBeenCalled());
  const snap = dotnet.export.mock.calls[0][0];
  expect(snap.view.type).toBe('App.Greeter');
  expect(Array.isArray(snap.view.items)).toBe(true);
  expect(Array.isArray(snap.calls)).toBe(true);
  await waitFor(() => expect(screen.getByTestId('dotnet-status')).toHaveTextContent(/findings\.json/i));
});

test('the export message clears on the next action instead of lingering', async () => {
  await drillToMethods();
  fireEvent.click(screen.getByTestId('dotnet-export'));
  await waitFor(() => expect(screen.getByTestId('dotnet-status')).toHaveTextContent(/findings\.json/i));
  // Any subsequent action dismisses the one-shot export notice.
  fireEvent.change(screen.getByTestId('dotnet-search'), { target: { value: 'Hello' } });
  fireEvent.click(screen.getByTestId('dotnet-search-go'));
  await waitFor(() => expect(screen.getByTestId('dotnet-status')).not.toHaveTextContent(/findings\.json/i));
});

test('a load failure is shown and no list appears', async () => {
  setup({ load: async () => { throw new Error('Could not load the .NET helper: hostfxr 0x80008083'); } });
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  await waitFor(() => expect(screen.getByTestId('dotnet-status')).toHaveTextContent(/Could not load/i));
  expect(screen.queryByTestId('dotnet-list')).not.toBeInTheDocument();
});
