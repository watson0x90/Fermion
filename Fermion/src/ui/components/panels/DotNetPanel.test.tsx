import { render, screen, waitFor, act } from '@testing-library/react';
import { Provider } from 'react-redux';
import { configureStore } from '@reduxjs/toolkit';
import { vi } from 'vitest';
import session, { sessionActions } from '../../store/sessionSlice';
import ui, { uiActions } from '../../store/uiSlice';
import { DotNetPanel } from './DotNetPanel';

/* eslint-disable @typescript-eslint/no-explicit-any */
let dotnet: any;
function setup({ attached = true, active = true, runtime = { runtime: 'core', module: 'coreclr.dll', path: null, version: null } } = {}) {
  dotnet = { runtime: vi.fn(async () => runtime) };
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

test('native target: says it is not a .NET process', async () => {
  setup({ runtime: { runtime: 'none', module: null, path: null, version: null } });
  await waitFor(() => expect(screen.getByTestId('dotnet-panel')).toHaveTextContent(/not running \.NET/i));
});
