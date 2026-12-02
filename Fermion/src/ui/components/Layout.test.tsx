import { render, screen, fireEvent, act } from '@testing-library/react';
import { Provider } from 'react-redux';
import { configureStore } from '@reduxjs/toolkit';
import { vi } from 'vitest';
import session from '../store/sessionSlice';
import output from '../store/outputSlice';
import ui, { uiActions } from '../store/uiSlice';
import hooks from '../store/hooksSlice';

// xterm can't mount in jsdom; the Output pane's controller is faked here.
vi.mock('../../terminal.js', () => ({
  createTerminal: () => ({
    write: vi.fn(), setFilter: vi.fn(), setFollow: vi.fn(), fit: vi.fn(),
    clear: vi.fn(), getText: () => '', searchNext: vi.fn(),
    copySelectionOrAll: () => '', dispose: vi.fn(),
  }),
}));

import { Layout } from './Layout';

function makeStore() {
  return configureStore({ reducer: { session, output, ui, hooks } });
}

test('Layout renders the 7 toolbox tabs, Output, and status bar; clicking a tab switches activeTab', async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (window as any).fermion = { enumerateProcesses: async () => [], enumerateDevices: async () => [] };
  const store = makeStore();
  render(
    <Provider store={store}>
      <Layout />
    </Provider>,
  );
  for (const label of ['Editor', 'REPL', 'Hooks', 'Graph', 'Session', 'Inspector', '.NET']) {
    expect(screen.getByRole('tab', { name: label })).toBeInTheDocument();
  }
  expect(screen.getByTestId('output-pane')).toBeInTheDocument();
  expect(screen.getByTestId('status-bar')).toBeInTheDocument();

  fireEvent.click(screen.getByRole('tab', { name: 'Graph' }));
  expect(store.getState().ui.activeTab).toBe('graph');
  await act(async () => {});
});

test('detached Output: the frame drops the Output column and the status bar offers to dock it back', async () => {
  const dock = vi.fn(async () => true);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (window as any).fermion = { enumerateProcesses: async () => [], enumerateDevices: async () => [], output: { dock, detach: vi.fn(), send: vi.fn() } };
  const store = makeStore();
  render(
    <Provider store={store}>
      <Layout />
    </Provider>,
  );
  expect(screen.getByTestId('app-root')).not.toHaveClass('output-detached');
  expect(screen.queryByTestId('status-dock-output')).toBeNull();

  act(() => { store.dispatch(uiActions.setOutputDetached(true)); });
  expect(screen.getByTestId('app-root')).toHaveClass('output-detached');
  fireEvent.click(screen.getByTestId('status-dock-output'));
  expect(dock).toHaveBeenCalled();
  await act(async () => {});
});
