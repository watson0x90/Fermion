import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { Provider } from 'react-redux';
import { configureStore } from '@reduxjs/toolkit';
import session, { sessionActions } from '../store/sessionSlice';
import output from '../store/outputSlice';
import ui from '../store/uiSlice';
import { setTerminalSink } from '../bridge';
import { StatusBar } from './StatusBar';

function makeStore() {
  return configureStore({ reducer: { session, output, ui } });
}

/* eslint-disable @typescript-eslint/no-explicit-any */
let calls: any[];
beforeEach(() => {
  calls = [];
  setTerminalSink({ write: () => {} });
  (window as any).MonacoCodeEditor = { getValue: () => 'SCRIPT' };
  (window as any).fermion = {
    // reloadFromEditor goes through reloadScript, not loadScript
    reloadScript: async (s: string) => { calls.push(['reloadScript', s]); },
    detach: async () => { calls.push(['detach']); },
  };
});

afterEach(() => setTerminalSink(null));

function renderBar() {
  const store = makeStore();
  render(<Provider store={store}><StatusBar /></Provider>);
  return store;
}

test('Reload is disabled with no script and enabled once a script is loaded, and reloads from the editor', async () => {
  const store = renderBar();
  expect((screen.getByTestId('status-reload') as HTMLButtonElement).disabled).toBe(true);
  act(() => {
    store.dispatch(sessionActions.attached('4821'));
    store.dispatch(sessionActions.scriptLoaded());
  });
  const btn = screen.getByTestId('status-reload') as HTMLButtonElement;
  expect(btn.disabled).toBe(false);
  fireEvent.click(btn);
  await waitFor(() => expect(calls).toContainEqual(['reloadScript', 'SCRIPT']));
});

test('Detach is disabled when not attached and detaches when attached', async () => {
  const store = renderBar();
  expect((screen.getByTestId('status-detach') as HTMLButtonElement).disabled).toBe(true);
  act(() => { store.dispatch(sessionActions.attached('4821')); });
  const btn = screen.getByTestId('status-detach') as HTMLButtonElement;
  expect(btn.disabled).toBe(false);
  fireEvent.click(btn);
  await waitFor(() => expect(store.getState().session.isAttached).toBe(false));
  expect(calls).toContainEqual(['detach']);
});
