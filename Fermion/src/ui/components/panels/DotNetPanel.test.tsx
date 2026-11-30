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
function setup({ attached = true, active = true, runtime = { runtime: 'core', module: 'coreclr.dll', path: null, version: null }, load, assemblies = ASMS } = {} as any) {
  dotnet = {
    runtime: vi.fn(async () => runtime),
    load: vi.fn(load || (async () => ({ runtime: runtime.runtime, info: { version: '9.0.1', corlib: 'C:\\x' } }))),
    assemblies: vi.fn(async () => assemblies),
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

test('native target: says it is not a .NET process and offers no Load button', async () => {
  setup({ runtime: { runtime: 'none', module: null, path: null, version: null } });
  await waitFor(() => expect(screen.getByTestId('dotnet-panel')).toHaveTextContent(/not running \.NET/i));
  expect(screen.queryByTestId('dotnet-load')).not.toBeInTheDocument();
});

test('.NET target offers a Load button; loading lists the assemblies', async () => {
  setup();
  await waitFor(() => expect(screen.getByTestId('dotnet-load')).toBeInTheDocument());
  expect(dotnet.load).not.toHaveBeenCalled(); // nothing loaded into the target yet
  fireEvent.click(screen.getByTestId('dotnet-load'));
  await waitFor(() => expect(dotnet.load).toHaveBeenCalled());
  await waitFor(() => {
    const list = screen.getByTestId('dotnet-assemblies');
    expect(list).toHaveTextContent('TargetCore');
    expect(list).toHaveTextContent('System.Private.CoreLib');
  });
  expect(screen.getByTestId('dotnet-status')).toHaveTextContent(/Helper loaded/i);
});

test('the assembly filter narrows the list', async () => {
  setup();
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  await screen.findByText('TargetCore');
  fireEvent.change(screen.getByTestId('dotnet-filter'), { target: { value: 'corelib' } });
  await waitFor(() => {
    const list = screen.getByTestId('dotnet-assemblies');
    expect(list).toHaveTextContent('System.Private.CoreLib');
    expect(list).not.toHaveTextContent('TargetCore,');
  });
});

test('a load failure is shown and no list appears', async () => {
  setup({ load: async () => { throw new Error('Could not load the .NET helper: hostfxr 0x80008083'); } });
  fireEvent.click(await screen.findByTestId('dotnet-load'));
  await waitFor(() => expect(screen.getByTestId('dotnet-status')).toHaveTextContent(/Could not load/i));
  expect(screen.queryByTestId('dotnet-assemblies')).not.toBeInTheDocument();
});
