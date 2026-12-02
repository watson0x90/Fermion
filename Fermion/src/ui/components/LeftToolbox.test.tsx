import { render, screen, fireEvent, act } from '@testing-library/react';
import { Provider } from 'react-redux';
import { configureStore } from '@reduxjs/toolkit';
import session from '../store/sessionSlice';
import output from '../store/outputSlice';
import ui from '../store/uiSlice';
import hooks from '../store/hooksSlice';
import { LeftToolbox } from './LeftToolbox';

beforeEach(() => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (window as any).fermion = { enumerateProcesses: async () => [], enumerateDevices: async () => [] };
});

function renderToolbox() {
  const store = configureStore({ reducer: { session, output, ui, hooks } });
  render(
    <Provider store={store}>
      <LeftToolbox />
    </Provider>,
  );
  return store;
}

// Regression (review #1/#2/#4): the toolbox must NOT unmount the Editor (or the
// Graph panel) when another tab is active, or window.MonacoCodeEditor dangles to
// a disposed editor and the user's script is lost. All panels stay mounted; only
// the active one is visible.
test('all toolbox panels stay mounted regardless of the active tab', async () => {
  renderToolbox();
  // Default active tab is Session, yet every panel slot is present in the DOM.
  for (const id of ['editor', 'repl', 'hooks', 'graph', 'session', 'inspector', 'dotnet']) {
    expect(screen.getByTestId(`panel-${id}`)).toBeInTheDocument();
  }
  await act(async () => {});
});

test('switching tabs toggles visibility but keeps every panel mounted', async () => {
  const store = renderToolbox();
  const editorSlot = screen.getByTestId('panel-editor');
  fireEvent.click(screen.getByRole('tab', { name: 'Graph' }));
  expect(store.getState().ui.activeTab).toBe('graph');
  // The editor slot is still the same mounted node (not re-created).
  expect(screen.getByTestId('panel-editor')).toBe(editorSlot);
  // Inactive panels are hidden; the active one is visible.
  expect(screen.getByTestId('panel-editor')).not.toBeVisible();
  expect(screen.getByTestId('panel-graph')).toBeVisible();
  await act(async () => {});
});
