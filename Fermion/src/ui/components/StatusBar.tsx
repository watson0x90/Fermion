import { useAppDispatch, useAppSelector } from '../store';
import { sessionActions } from '../store/sessionSlice';
import { uiActions } from '../store/uiSlice';
import { reloadFromEditor } from '../sessionOps';
import { Icon } from './Icon';

export function StatusBar() {
  const dispatch = useAppDispatch();
  const s = useAppSelector((st) => st.session);
  const count = useAppSelector((st) => st.output.count);
  const outputDetached = useAppSelector((st) => st.ui.outputDetached);
  // Cross-tab cue for the session states that need the operator. Priority:
  // a caught child blocks a frozen process, so it must never be hidden.
  // Conditions match the cards in SessionPanel.
  const cue =
    s.isAttached && s.children.length > 0 ? 'child waiting'
    : s.isAttached && s.suspendedPid !== null ? 'suspended'
    : !s.isAttached && s.ended && s.target ? 'session ended'
    : null;
  return (
    <div className="statusbar" data-testid="status-bar">
      <span className="s"><span className="dot" /> {s.deviceId}</span>
      <span className={'s' + (s.isAttached ? ' on' : '')}>{s.isAttached && s.currentPid ? `attached · pid ${s.currentPid}` : 'not attached'}</span>
      <span className="s">{s.hasScript ? 'script loaded' : 'no script'}</span>
      <span className={'s' + (s.traceMode ? ' on' : '')}>trace: {s.traceMode ? 'on' : 'off'}</span>
      <span className="grow" />
      {outputDetached && (
        // The way back from the main window when the Output window is buried
        // behind others or parked on another screen.
        <button
          className="s link"
          data-testid="status-dock-output"
          title="Dock Output back into this window"
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          onClick={() => (window as any).fermion?.output?.dock?.()}
        >
          Output detached · dock
        </button>
      )}
      {cue && (
        <button
          className="s link"
          data-testid="status-session-cue"
          title="Open the Session tab"
          style={{ color: 'var(--warn)', fontWeight: 600 }}
          onClick={() => dispatch(uiActions.setActiveTab('session'))}
        >
          {cue}
        </button>
      )}
      <button
        className="s link"
        data-testid="status-reload"
        title="Reload the script from the editor"
        disabled={!s.hasScript}
        onClick={() => reloadFromEditor(dispatch)}
      >
        <Icon name="reload" size={13} />
      </button>
      <button
        className="s link"
        data-testid="status-detach"
        title="Detach from the process"
        disabled={!s.isAttached}
        onClick={async () => {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          await (window as any).fermion?.detach?.();
          dispatch(sessionActions.detached('user'));
        }}
      >
        <Icon name="stop" size={13} />
      </button>
      <span className="s">{count} msgs</span>
    </div>
  );
}
