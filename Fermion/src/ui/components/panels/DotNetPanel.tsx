import { useEffect, useState, useCallback } from 'react';
import { useAppSelector } from '../../store';
import { cleanIpcError } from '../../inspector/format';
import { Icon } from '../Icon';

/* eslint-disable @typescript-eslint/no-explicit-any */
const api = () => (window as any).fermion?.dotnet;

type Runtime = 'framework' | 'core' | 'none';
interface RuntimeInfo { runtime: Runtime; module: string | null; path: string | null; version: string | null; }

// How each detected runtime reads in the header. 'core' is modern .NET
// (.NET Core / 5+); 'framework' is the classic Windows-only CLR.
function describe(info: RuntimeInfo): string {
  if (info.runtime === 'core') return 'Running modern .NET (.NET Core / 5+)';
  if (info.runtime === 'framework') {
    return 'Running .NET Framework' + (info.version ? ` (${info.version})` : '');
  }
  return 'This process is not running .NET.';
}

// .NET tab (Windows, 64-bit targets). This first slice only observes the
// target: it reports which .NET runtime, if any, the attached process is
// running. Browsing types and methods, hooking and reading values come later,
// and only then does Fermion load its helper into the target.
export function DotNetPanel() {
  const isAttached = useAppSelector((s) => s.session.isAttached);
  const isActive = useAppSelector((s) => s.ui.activeTab === 'dotnet');
  const [info, setInfo] = useState<RuntimeInfo | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const detect = useCallback(async () => {
    const dotnet = api();
    if (!dotnet) return;
    setBusy(true);
    setError('');
    try {
      setInfo(await dotnet.runtime());
    } catch (e) {
      setInfo(null);
      setError(cleanIpcError(e));
    } finally {
      setBusy(false);
    }
  }, []);

  // Detect on attach and when the tab becomes visible; clear when the session
  // ends. Nothing is queried while detached or while the tab is hidden.
  useEffect(() => {
    if (!isAttached) { setInfo(null); setError(''); return; }
    if (!isActive) return;
    void detect();
  }, [isAttached, isActive, detect]);

  return (
    <div className="dotnet-tab" data-testid="dotnet-panel">
      <div className="dotnet-head ptool">
        <button className="btn" onClick={() => void detect()} disabled={!isAttached || busy} title="Detect the .NET runtime again">
          <Icon name="refresh" size={13} />Refresh
        </button>
        <span className="dotnet-status" data-testid="dotnet-status">
          {!isAttached
            ? 'Attach to a process to inspect its .NET runtime.'
            : error
              ? error
              : info
                ? describe(info)
                : busy
                  ? 'Detecting the .NET runtime…'
                  : ''}
        </span>
      </div>
    </div>
  );
}
