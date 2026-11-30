import { useEffect, useState, useCallback, useMemo } from 'react';
import { useAppSelector } from '../../store';
import { cleanIpcError } from '../../inspector/format';
import { Icon } from '../Icon';

/* eslint-disable @typescript-eslint/no-explicit-any */
const api = () => (window as any).fermion?.dotnet;

type Runtime = 'framework' | 'core' | 'none';
interface RuntimeInfo { runtime: Runtime; module: string | null; path: string | null; version: string | null; }
interface Assembly { name: string; fullName: string; location: string; }
interface TypeRow { fullName: string; methods: number }
interface MethodRow { name: string; isStatic: boolean; signature: string; token: number }
type Level = 'assemblies' | 'types' | 'methods';

function describe(info: RuntimeInfo): string {
  if (info.runtime === 'core') return 'Running modern .NET (.NET Core / 5+)';
  if (info.runtime === 'framework') return 'Running .NET Framework' + (info.version ? ` (${info.version})` : '');
  return 'This process is not running .NET.';
}

// .NET tab (Windows, 64-bit targets). Detects the runtime (observes only),
// then -- on an explicit click -- loads Fermion's managed helper into the
// target and lets you drill assemblies -> types -> methods. Loading is the one
// action here that changes the target, so it is deliberate, never automatic.
// Hooking methods and reading values come in later slices.
export function DotNetPanel() {
  const isAttached = useAppSelector((s) => s.session.isAttached);
  const isActive = useAppSelector((s) => s.ui.activeTab === 'dotnet');
  const [info, setInfo] = useState<RuntimeInfo | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [version, setVersion] = useState('');

  const [assemblies, setAssemblies] = useState<Assembly[]>([]);
  const [types, setTypes] = useState<TypeRow[]>([]);
  const [methods, setMethods] = useState<MethodRow[]>([]);
  const [level, setLevel] = useState<Level>('assemblies');
  const [selAsm, setSelAsm] = useState('');
  const [selType, setSelType] = useState('');
  const [filter, setFilter] = useState('');

  const reset = useCallback(() => {
    setInfo(null); setError(''); setLoaded(false); setVersion('');
    setAssemblies([]); setTypes([]); setMethods([]);
    setLevel('assemblies'); setSelAsm(''); setSelType(''); setFilter('');
  }, []);

  const run = useCallback(async (fn: () => Promise<void>) => {
    setBusy(true); setError('');
    try { await fn(); } catch (e) { setError(cleanIpcError(e)); } finally { setBusy(false); }
  }, []);

  const detect = useCallback(() => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    setInfo(await dotnet.runtime());
  }), [run]);

  // Load the helper (changes the target) and list the assemblies.
  const loadHelper = useCallback(() => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    const r = await dotnet.load();
    setVersion(r?.info?.version || '');
    setLoaded(true);
    setAssemblies((await dotnet.assemblies())?.items || []);
    setLevel('assemblies'); setSelAsm(''); setSelType(''); setFilter('');
  }), [run]);

  const openAssembly = useCallback((name: string) => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    setTypes((await dotnet.types(name))?.items || []);
    setSelAsm(name); setLevel('types'); setFilter('');
  }), [run]);

  const openType = useCallback((fullName: string) => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    setMethods((await dotnet.methods(selAsm, fullName))?.items || []);
    setSelType(fullName); setLevel('methods'); setFilter('');
  }), [run, selAsm]);

  const back = useCallback(() => {
    setFilter('');
    if (level === 'methods') { setLevel('types'); setSelType(''); }
    else if (level === 'types') { setLevel('assemblies'); setSelAsm(''); }
  }, [level]);

  useEffect(() => {
    if (!isAttached) { reset(); return; }
    if (!isActive) return;
    if (info === null) void detect();
  }, [isAttached, isActive, info, detect, reset]);

  const q = filter.trim().toLowerCase();
  const shownAsm = useMemo(() => !q ? assemblies : assemblies.filter((a) => a.name.toLowerCase().includes(q) || a.location.toLowerCase().includes(q)), [assemblies, q]);
  const shownTypes = useMemo(() => !q ? types : types.filter((t) => t.fullName.toLowerCase().includes(q)), [types, q]);
  const shownMethods = useMemo(() => !q ? methods : methods.filter((m) => m.name.toLowerCase().includes(q) || m.signature.toLowerCase().includes(q)), [methods, q]);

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
                ? `Helper loaded${version ? ` · .NET ${version}` : ''}`
                : info ? describe(info) : busy ? 'Detecting the .NET runtime…' : ''}
        </span>
      </div>

      {loaded && (
        <div className="dotnet-nav ptool">
          {level !== 'assemblies' && (
            <button className="btn" data-testid="dotnet-back" onClick={back} title="Back">
              <Icon name="chevron" size={13} className="flip" />Back
            </button>
          )}
          <span className="dotnet-crumb" data-testid="dotnet-crumb">
            {level === 'assemblies' && `Assemblies (${assemblies.length.toLocaleString()})`}
            {level === 'types' && `${selAsm} — types (${types.length.toLocaleString()})`}
            {level === 'methods' && `${selType} — methods (${methods.length.toLocaleString()})`}
          </span>
          <span className="grow" />
          <input className="mini" data-testid="dotnet-filter" placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </div>
      )}

      {loaded && (
        <div className="dotnet-list" data-testid="dotnet-list">
          {level === 'assemblies' && (shownAsm.length === 0
            ? <div className="dotnet-empty">{assemblies.length === 0 ? 'No assemblies were reported.' : 'No assemblies match the filter.'}</div>
            : shownAsm.map((a) => (
              <button className="dotnet-row dotnet-asm" key={a.fullName || a.name} title={a.fullName} onClick={() => void openAssembly(a.name)}>
                <span className="dotnet-asm-name">{a.name}</span>
                <span className="dotnet-asm-loc">{a.location || '(no file on disk)'}</span>
              </button>
            )))}

          {level === 'types' && (shownTypes.length === 0
            ? <div className="dotnet-empty">{types.length === 0 ? 'This assembly has no listable types.' : 'No types match the filter.'}</div>
            : shownTypes.map((t) => (
              <button className="dotnet-row dotnet-type" key={t.fullName} title={t.fullName} onClick={() => void openType(t.fullName)}>
                <span className="dotnet-type-name">{t.fullName}</span>
                <span className="dotnet-count">{t.methods.toLocaleString()}</span>
              </button>
            )))}

          {level === 'methods' && (shownMethods.length === 0
            ? <div className="dotnet-empty">{methods.length === 0 ? 'This type has no listable methods.' : 'No methods match the filter.'}</div>
            : shownMethods.map((m) => (
              <div className="dotnet-row dotnet-method" key={m.token} title={m.signature}>
                <span className={'dotnet-badge' + (m.isStatic ? ' s' : ' i')}>{m.isStatic ? 'static' : 'instance'}</span>
                <span className="dotnet-method-name">{m.name}</span>
                <span className="dotnet-method-sig">{m.signature}</span>
              </div>
            )))}
        </div>
      )}
    </div>
  );
}
