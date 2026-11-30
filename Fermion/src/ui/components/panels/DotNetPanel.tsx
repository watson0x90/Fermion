import { useEffect, useState, useCallback, useMemo } from 'react';
import { useAppSelector } from '../../store';
import { cleanIpcError } from '../../inspector/format';
import { Icon } from '../Icon';

/* eslint-disable @typescript-eslint/no-explicit-any */
const api = () => (window as any).fermion?.dotnet;

type Runtime = 'framework' | 'core' | 'none';
interface RuntimeInfo { runtime: Runtime; module: string | null; path: string | null; version: string | null; }
interface Assembly { name: string; fullName: string; location: string; }

function describe(info: RuntimeInfo): string {
  if (info.runtime === 'core') return 'Running modern .NET (.NET Core / 5+)';
  if (info.runtime === 'framework') return 'Running .NET Framework' + (info.version ? ` (${info.version})` : '');
  return 'This process is not running .NET.';
}

// .NET tab (Windows, 64-bit targets). Detects the runtime (observes only),
// then -- on an explicit click -- loads Fermion's managed helper into the
// target and lists its assemblies. Loading is the one action here that changes
// the target, so it is deliberate, never automatic.
export function DotNetPanel() {
  const isAttached = useAppSelector((s) => s.session.isAttached);
  const isActive = useAppSelector((s) => s.ui.activeTab === 'dotnet');
  const [info, setInfo] = useState<RuntimeInfo | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [version, setVersion] = useState('');
  const [assemblies, setAssemblies] = useState<Assembly[]>([]);
  const [filter, setFilter] = useState('');

  const reset = useCallback(() => {
    setInfo(null); setError(''); setLoaded(false); setVersion(''); setAssemblies([]); setFilter('');
  }, []);

  const detect = useCallback(async () => {
    const dotnet = api();
    if (!dotnet) return;
    setBusy(true); setError('');
    try {
      setInfo(await dotnet.runtime());
    } catch (e) {
      setInfo(null); setError(cleanIpcError(e));
    } finally {
      setBusy(false);
    }
  }, []);

  // Load the helper, then list the assemblies. Both the load (which changes the
  // target) and the first listing happen on the user's click.
  const loadHelper = useCallback(async () => {
    const dotnet = api();
    if (!dotnet) return;
    setBusy(true); setError('');
    try {
      const r = await dotnet.load();
      setVersion(r?.info?.version || '');
      setLoaded(true);
      const a = await dotnet.assemblies();
      setAssemblies(a?.items || []);
    } catch (e) {
      setError(cleanIpcError(e));
    } finally {
      setBusy(false);
    }
  }, []);

  // Detect on attach and when the tab becomes visible; clear when detached.
  // Nothing is queried while detached or hidden, and nothing is loaded into the
  // target until the user clicks Load.
  useEffect(() => {
    if (!isAttached) { reset(); return; }
    if (!isActive) return;
    if (info === null) void detect();
  }, [isAttached, isActive, info, detect, reset]);

  const shown = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return assemblies;
    return assemblies.filter((a) => a.name.toLowerCase().includes(q) || a.location.toLowerCase().includes(q));
  }, [assemblies, filter]);

  const isDotnet = !!info && info.runtime !== 'none';

  return (
    <div className="dotnet-tab" data-testid="dotnet-panel">
      <div className="dotnet-head ptool">
        <button className="btn" onClick={() => void detect()} disabled={!isAttached || busy} title="Detect the .NET runtime again">
          <Icon name="refresh" size={13} />Refresh
        </button>
        {isDotnet && !loaded && (
          <button className="btn" data-testid="dotnet-load" onClick={() => void loadHelper()} disabled={busy}
            title="Load Fermion's helper into the target to browse its .NET assemblies. This loads a DLL into the process.">
            <Icon name="dotnet" size={13} />Load .NET helper
          </button>
        )}
        <span className="dotnet-status" data-testid="dotnet-status">
          {!isAttached
            ? 'Attach to a process to inspect its .NET runtime.'
            : error
              ? error
              : loaded
                ? `Helper loaded${version ? ` · .NET ${version}` : ''} · ${assemblies.length.toLocaleString()} assemblies`
                : info
                  ? describe(info)
                  : busy ? 'Detecting the .NET runtime…' : ''}
        </span>
      </div>

      {loaded && (
        <div className="dotnet-asms ptool">
          <input
            className="mini"
            data-testid="dotnet-filter"
            placeholder="Filter assemblies…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <span className="grow" />
        </div>
      )}

      {loaded && (
        <div className="dotnet-list" data-testid="dotnet-assemblies">
          {shown.length === 0
            ? <div className="dotnet-empty">{assemblies.length === 0 ? 'No assemblies were reported.' : 'No assemblies match the filter.'}</div>
            : shown.map((a) => (
              <div className="dotnet-asm" key={a.fullName || a.name} title={a.fullName}>
                <span className="dotnet-asm-name">{a.name}</span>
                <span className="dotnet-asm-loc">{a.location || '(no file on disk)'}</span>
              </div>
            ))}
        </div>
      )}
    </div>
  );
}
