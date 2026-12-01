import { useEffect, useState, useCallback, useMemo, useRef } from 'react';
import { useAppSelector } from '../../store';
import { cleanIpcError } from '../../inspector/format';
import { Icon } from '../Icon';

/* eslint-disable @typescript-eslint/no-explicit-any */
const api = () => (window as any).fermion?.dotnet;

type Runtime = 'framework' | 'core' | 'none';
interface RuntimeInfo { runtime: Runtime; module: string | null; path: string | null; version: string | null; }
interface Assembly { name: string; fullName: string; location: string; }
interface TypeRow { fullName: string; methods: number }
interface MethodRow { name: string; isStatic: boolean; signature: string; token: number; flags?: string; hookable?: boolean }
interface StaticRow { name: string; kind: string; typeName: string; value: string }
interface FieldRow { name: string; typeName: string; value: string }
interface SearchHit { assembly: string; type: string; member: string; kind: string; token: number }
interface TypeDetail { kind: string; base: string; interfaces: string[]; attributes: string[] }
type Level = 'assemblies' | 'types' | 'methods';
type MView = 'methods' | 'statics';

type Val = string | number | boolean | null;
interface Hooked { id: string; label: string; isStatic: boolean; count: number }
interface Hit { id: string; t: number; thisArg: string | null; args: Val[]; ret: Val; hasRet: boolean }

const HITS_SHOWN = 200;
const POLL_MS = 700;

// How a decoded argument/return value reads in the call log.
function showVal(v: Val): string {
  if (v === null) return 'null';
  if (typeof v === 'string') return v;
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  return String(v);
}

// A method's compact flag string ("hvagy") to readable modifier labels.
const FLAG_LABELS: Record<string, string> = { v: 'virtual', a: 'abstract', g: 'generic', y: 'async' };
function modifierBadges(flags?: string): string[] {
  if (!flags) return [];
  return ['v', 'a', 'g', 'y'].filter((c) => flags.indexOf(c) !== -1).map((c) => FLAG_LABELS[c]);
}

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
  const [mview, setMview] = useState<MView>('methods');
  const [statics, setStatics] = useState<StaticRow[]>([]);
  const [expandMember, setExpandMember] = useState('');
  const [expandItems, setExpandItems] = useState<FieldRow[]>([]);
  const [selAsm, setSelAsm] = useState('');
  const [selType, setSelType] = useState('');
  const [filter, setFilter] = useState('');

  // Which type in the list has its detail expanded, and the detail itself.
  const [tiOpen, setTiOpen] = useState('');
  const [tiData, setTiData] = useState<TypeDetail | null>(null);

  // Cross-assembly name search. results === null means "not searching" (the
  // normal browse view shows); an array (possibly empty) means show results.
  const [searchQuery, setSearchQuery] = useState('');
  const [depth, setDepth] = useState({ t: true, m: true, f: true, p: true });
  const [results, setResults] = useState<SearchHit[] | null>(null);
  const [truncated, setTruncated] = useState(false);

  const [exportMsg, setExportMsg] = useState('');

  const [hooked, setHooked] = useState<Hooked[]>([]);
  const [calls, setCalls] = useState<Hit[]>([]);
  // id -> display label, so polled call records can be shown by method name.
  const labels = useRef<Record<string, string>>({});

  const reset = useCallback(() => {
    setInfo(null); setError(''); setLoaded(false); setVersion('');
    setAssemblies([]); setTypes([]); setMethods([]);
    setLevel('assemblies'); setSelAsm(''); setSelType(''); setFilter('');
    setSearchQuery(''); setResults(null); setTruncated(false); setExportMsg('');
    setHooked([]); setCalls([]); labels.current = {};
  }, []);

  const run = useCallback(async (fn: () => Promise<void>) => {
    // Any user action dismisses the one-shot export notice so it doesn't linger
    // in the status line while browsing. (The background poll doesn't go through
    // run, so it won't wipe a freshly-shown message.)
    setBusy(true); setError(''); setExportMsg('');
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
    setSelAsm(name); setLevel('types'); setFilter(''); setTiOpen(''); setTiData(null);
  }), [run]);

  // Expand one type's detail (kind/base/interfaces/attributes) in the list.
  const toggleTypeInfo = useCallback((fullName: string) => {
    if (tiOpen === fullName) { setTiOpen(''); setTiData(null); return; }
    void run(async () => {
      const dotnet = api(); if (!dotnet) return;
      const r = await dotnet.typeInfo(selAsm, fullName);
      setTiData(r || null); setTiOpen(fullName);
    });
  }, [run, selAsm, tiOpen]);

  const openType = useCallback((fullName: string) => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    setMethods((await dotnet.methods(selAsm, fullName))?.items || []);
    setStatics([]); setMview('methods');
    setSelType(fullName); setLevel('methods'); setFilter('');
  }), [run, selAsm]);

  // Search type/method/field/property names across every loaded assembly.
  // depth picks which categories; with none selected there is nothing to find.
  const runSearch = useCallback(() => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    const query = searchQuery.trim();
    if (!query) { setResults(null); setTruncated(false); return; }
    const depthStr = (depth.t ? 't' : '') + (depth.m ? 'm' : '') + (depth.f ? 'f' : '') + (depth.p ? 'p' : '');
    if (!depthStr) { setResults([]); setTruncated(false); return; }
    const r = await dotnet.search(query, depthStr);
    setResults(r?.items || []);
    setTruncated(!!r?.truncated);
  }), [run, searchQuery, depth]);

  const clearSearch = useCallback(() => { setResults(null); setTruncated(false); setSearchQuery(''); setExportMsg(''); }, []);

  // Jump from a result to that type's methods in the browse view.
  const openResult = useCallback((hit: SearchHit) => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    setTypes((await dotnet.types(hit.assembly))?.items || []);
    setMethods((await dotnet.methods(hit.assembly, hit.type))?.items || []);
    setStatics([]); setMview('methods');
    setSelAsm(hit.assembly); setSelType(hit.type); setLevel('methods'); setFilter('');
    setResults(null); setTruncated(false); setSearchQuery('');
  }), [run]);

  const showStatics = useCallback(() => run(async () => {
    setMview('statics'); setFilter(''); setExpandMember(''); setExpandItems([]);
    const dotnet = api(); if (!dotnet) return;
    setStatics((await dotnet.statics(selAsm, selType))?.items || []);
  }), [run, selAsm, selType]);

  // Expand one static member's object into its instance fields (one level).
  const toggleExpand = useCallback((member: string) => {
    if (expandMember === member) { setExpandMember(''); setExpandItems([]); return; }
    void run(async () => {
      const dotnet = api(); if (!dotnet) return;
      const r = await dotnet.fields(selAsm, selType, member);
      setExpandItems(r?.items || []); setExpandMember(member);
    });
  }, [run, selAsm, selType, expandMember]);

  const back = useCallback(() => {
    setFilter(''); setTiOpen(''); setTiData(null); setExportMsg('');
    if (level === 'methods') { setLevel('types'); setSelType(''); }
    else if (level === 'types') { setLevel('assemblies'); setSelAsm(''); }
  }, [level]);

  const hookMethod = useCallback((m: MethodRow) => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    const h = await dotnet.hook(selAsm, selType, m.token);
    const label = `${selType}.${m.name}`;
    labels.current[h.id] = label;
    setHooked((prev) => prev.some((x) => x.id === h.id) ? prev : [...prev, { id: h.id, label, isStatic: !!h.isStatic, count: 0 }]);
  }), [run, selAsm, selType]);

  // Export a snapshot of what's on screen (the current list and the call log)
  // to a JSON file the operator picks. Writes to their disk, not the target.
  const exportFindings = useCallback(() => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    const items = level === 'assemblies' ? assemblies
      : level === 'types' ? types
        : mview === 'statics' ? statics : methods;
    const snapshot = {
      runtime: info ? info.runtime : null,
      version: version || null,
      view: { level, mview, assembly: selAsm, type: selType, items },
      hooks: hooked.map((h) => ({ label: h.label, isStatic: h.isStatic, count: h.count })),
      calls: calls.map((c) => ({ id: c.id, label: labels.current[c.id] || c.id, thisArg: c.thisArg, args: c.args, ret: c.ret, hasRet: c.hasRet })),
    };
    const r = await dotnet.export(snapshot);
    setExportMsg(r?.saved ? `Exported to ${r.path}` : 'Export canceled.');
  }), [run, level, mview, assemblies, types, methods, statics, info, version, selAsm, selType, hooked, calls]);

  const unhookId = useCallback((id: string) => run(async () => {
    const dotnet = api(); if (!dotnet) return;
    await dotnet.unhook(id);
    setHooked((prev) => prev.filter((x) => x.id !== id));
    delete labels.current[id];
  }), [run]);

  // Poll the recorded calls while there are hooks and the tab is visible.
  useEffect(() => {
    if (!isActive || hooked.length === 0) return;
    let live = true;
    const tick = async () => {
      const dotnet = api(); if (!dotnet) return;
      try {
        const r = await dotnet.hits();
        if (!live) return;
        setCalls((r?.items || []).slice(0, HITS_SHOWN));
        const counts = r?.counts || {};
        setHooked((prev) => prev.map((h) => counts[h.id] !== undefined ? { ...h, count: counts[h.id] } : h));
      } catch { /* detached between ticks */ }
    };
    const timer = setInterval(tick, POLL_MS);
    void tick();
    return () => { live = false; clearInterval(timer); };
  }, [isActive, hooked.length]);

  useEffect(() => {
    if (!isAttached) { reset(); return; }
    if (!isActive) return;
    if (info === null) void detect();
  }, [isAttached, isActive, info, detect, reset]);

  const q = filter.trim().toLowerCase();
  const shownAsm = useMemo(() => !q ? assemblies : assemblies.filter((a) => a.name.toLowerCase().includes(q) || a.location.toLowerCase().includes(q)), [assemblies, q]);
  const shownTypes = useMemo(() => !q ? types : types.filter((t) => t.fullName.toLowerCase().includes(q)), [types, q]);
  const shownMethods = useMemo(() => !q ? methods : methods.filter((m) => m.name.toLowerCase().includes(q) || m.signature.toLowerCase().includes(q)), [methods, q]);
  const shownStatics = useMemo(() => !q ? statics : statics.filter((s) => s.name.toLowerCase().includes(q) || s.value.toLowerCase().includes(q)), [statics, q]);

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
        {loaded && (
          <button className="btn" data-testid="dotnet-export" onClick={() => void exportFindings()} disabled={busy}
            title="Export the current view and call log to a JSON file.">
            <Icon name="save" size={13} />Export
          </button>
        )}
        <span className="dotnet-status" data-testid="dotnet-status">
          {!isAttached
            ? 'Attach to a process to inspect its .NET runtime.'
            : error
              ? error
              : exportMsg
                ? exportMsg
                : loaded
                  ? `Helper loaded${version ? ` · .NET ${version}` : ''}`
                  : info ? describe(info) : busy ? 'Detecting the .NET runtime…' : ''}
        </span>
      </div>

      {isDotnet && (
        <div className="dotnet-note" data-testid="dotnet-note">
          Windows, 64-bit targets. Inlined or very small methods can&rsquo;t be hooked; floating-point values aren&rsquo;t shown; single-file and native-AOT programs aren&rsquo;t supported.
        </div>
      )}

      {loaded && (
        <div className="dotnet-search ptool">
          <input className="mini grow" data-testid="dotnet-search" placeholder="Search names across all assemblies…"
            value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') void runSearch(); }} />
          <label className="dotnet-depth"><input type="checkbox" data-testid="dotnet-depth-t" checked={depth.t} onChange={() => setDepth((d) => ({ ...d, t: !d.t }))} />Types</label>
          <label className="dotnet-depth"><input type="checkbox" data-testid="dotnet-depth-m" checked={depth.m} onChange={() => setDepth((d) => ({ ...d, m: !d.m }))} />Methods</label>
          <label className="dotnet-depth"><input type="checkbox" data-testid="dotnet-depth-f" checked={depth.f} onChange={() => setDepth((d) => ({ ...d, f: !d.f }))} />Fields</label>
          <label className="dotnet-depth"><input type="checkbox" data-testid="dotnet-depth-p" checked={depth.p} onChange={() => setDepth((d) => ({ ...d, p: !d.p }))} />Props</label>
          <button className="btn" data-testid="dotnet-search-go" onClick={() => void runSearch()} disabled={busy} title="Search">
            <Icon name="search" size={13} />Search
          </button>
          {results !== null && (
            <button className="btn" data-testid="dotnet-search-clear" onClick={clearSearch} title="Clear the search and return to browsing">Clear</button>
          )}
        </div>
      )}

      {loaded && results !== null && (
        <div className="dotnet-list" data-testid="dotnet-results">
          {truncated && (
            <div className="dotnet-trunc" data-testid="dotnet-truncated">Showing the first results — the list was truncated. Narrow the search.</div>
          )}
          {results.length === 0
            ? <div className="dotnet-empty">No matches.</div>
            : results.map((h, i) => (
              <button className="dotnet-row dotnet-result" key={h.kind + ':' + h.assembly + ':' + h.type + ':' + h.member + ':' + i} data-testid={`dotnet-result-${i}`}
                title={`${h.assembly} · ${h.type}${h.member ? '.' + h.member : ''}`} onClick={() => void openResult(h)}>
                <span className={'dotnet-badge k-' + h.kind}>{h.kind}</span>
                <span className="dotnet-result-name">{h.member ? `${h.type}.${h.member}` : h.type}</span>
                <span className="dotnet-result-asm">{h.assembly}</span>
              </button>
            ))}
        </div>
      )}

      {loaded && results === null && (
        <div className="dotnet-nav ptool">
          {level !== 'assemblies' && (
            <button className="btn" data-testid="dotnet-back" onClick={back} title="Back">
              <Icon name="chevron" size={13} className="flip" />Back
            </button>
          )}
          <span className="dotnet-crumb" data-testid="dotnet-crumb">
            {level === 'assemblies' && `Assemblies (${assemblies.length.toLocaleString()})`}
            {level === 'types' && `${selAsm} — types (${types.length.toLocaleString()})`}
            {level === 'methods' && selType}
          </span>
          {level === 'methods' && (
            <span className="dotnet-seg" role="tablist">
              <button role="tab" aria-selected={mview === 'methods'} className={'dotnet-segbtn' + (mview === 'methods' ? ' on' : '')} data-testid="dotnet-view-methods" onClick={() => setMview('methods')}>Methods</button>
              <button role="tab" aria-selected={mview === 'statics'} className={'dotnet-segbtn' + (mview === 'statics' ? ' on' : '')} data-testid="dotnet-view-statics" onClick={() => void showStatics()}>Statics</button>
            </span>
          )}
          <span className="grow" />
          <input className="mini" data-testid="dotnet-filter" placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </div>
      )}

      {loaded && results === null && (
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
            : shownTypes.map((t) => {
              const tiShown = tiOpen === t.fullName;
              return (
                <div key={t.fullName}>
                  <div className="dotnet-row dotnet-type">
                    <button className="dotnet-type-open" title={t.fullName} onClick={() => void openType(t.fullName)}>
                      <span className="dotnet-type-name">{t.fullName}</span>
                    </button>
                    <span className="dotnet-count">{t.methods.toLocaleString()}</span>
                    <button className="dotnet-info-toggle" data-testid={`dotnet-typeinfo-toggle-${t.fullName}`}
                      title="Show this type's base class and interfaces" onClick={() => toggleTypeInfo(t.fullName)}>
                      <Icon name="chevron" size={11} className={tiShown ? 'open' : ''} />
                    </button>
                  </div>
                  {tiShown && tiData && (
                    <div className="dotnet-typeinfo" data-testid={`dotnet-typeinfo-${t.fullName}`}>
                      <div className="dotnet-ti-kind">{tiData.kind}{tiData.base ? ` : ${tiData.base}` : ''}</div>
                      {tiData.interfaces.length > 0 && <div className="dotnet-ti-line">implements {tiData.interfaces.join(', ')}</div>}
                      {tiData.attributes.length > 0 && <div className="dotnet-ti-line">[{tiData.attributes.join(', ')}]</div>}
                    </div>
                  )}
                </div>
              );
            }))}

          {level === 'methods' && mview === 'methods' && (shownMethods.length === 0
            ? <div className="dotnet-empty">{methods.length === 0 ? 'This type has no listable methods.' : 'No methods match the filter.'}</div>
            : shownMethods.map((m) => (
              <div className="dotnet-row dotnet-method" key={m.token} title={m.signature}>
                <span className={'dotnet-badge' + (m.isStatic ? ' s' : ' i')}>{m.isStatic ? 'static' : 'instance'}</span>
                <span className="dotnet-method-name">
                  {m.name}
                  {modifierBadges(m.flags).map((label) => (
                    <span className="dotnet-mod" key={label}>{label}</span>
                  ))}
                </span>
                <button className="dotnet-hookbtn" data-testid={`dotnet-hook-${m.token}`}
                  disabled={m.hookable === false}
                  title={m.hookable === false ? 'This method can’t be hooked (abstract or open generic).' : 'Hook this method'}
                  onClick={() => void hookMethod(m)}>
                  <Icon name="hook" size={12} />Hook
                </button>
                <span className="dotnet-method-sig">{m.signature}</span>
              </div>
            )))}

          {level === 'methods' && mview === 'statics' && (shownStatics.length === 0
            ? <div className="dotnet-empty">{statics.length === 0 ? 'This type has no readable static fields or properties.' : 'No static members match the filter.'}</div>
            : shownStatics.map((s) => {
              const complex = /^\{.*\}$/.test(s.value);
              const open = expandMember === s.name;
              const row = complex
                ? (
                  <button className="dotnet-row dotnet-static expandable" key={s.kind + ':' + s.name} title={`${s.typeName} ${s.name}`} onClick={() => toggleExpand(s.name)} data-testid={`dotnet-static-${s.name}`}>
                    <span className="dotnet-static-name"><Icon name="chevron" size={11} className={open ? 'open' : ''} />{s.name}</span>
                    <span className="dotnet-static-value">{s.value}</span>
                    <span className="dotnet-static-type">{s.kind === 'property' ? 'prop' : 'field'} · {s.typeName}</span>
                  </button>
                )
                : (
                  <div className="dotnet-row dotnet-static" key={s.kind + ':' + s.name} title={`${s.typeName} ${s.name}`}>
                    <span className="dotnet-static-name">{s.name}</span>
                    <span className="dotnet-static-value">{s.value}</span>
                    <span className="dotnet-static-type">{s.kind === 'property' ? 'prop' : 'field'} · {s.typeName}</span>
                  </div>
                );
              if (!open) return row;
              return (
                <div key={s.kind + ':' + s.name + ':wrap'}>
                  {row}
                  <div className="dotnet-fields" data-testid={`dotnet-fields-${s.name}`}>
                    {expandItems.length === 0
                      ? <div className="dotnet-empty">No instance fields.</div>
                      : expandItems.map((fld) => (
                        <div className="dotnet-row dotnet-field" key={fld.name} title={`${fld.typeName} ${fld.name}`}>
                          <span className="dotnet-field-name">{fld.name}</span>
                          <span className="dotnet-field-value">{fld.value}</span>
                        </div>
                      ))}
                  </div>
                </div>
              );
            }))}
        </div>
      )}

      {loaded && hooked.length > 0 && (
        <div className="dotnet-hooks" data-testid="dotnet-hooks">
          <div className="dotnet-hooks-head">Hooked</div>
          {hooked.map((h) => (
            <div className="dotnet-hooked-row" key={h.id}>
              <span className="dotnet-hooked-name" title={h.label}>{h.label}</span>
              <span className="dotnet-hooked-count">{h.count.toLocaleString()} {h.count === 1 ? 'call' : 'calls'}</span>
              <button className="dotnet-unhook" data-testid={`dotnet-unhook-${h.id}`} title="Remove this hook" onClick={() => void unhookId(h.id)}>
                <Icon name="close" size={12} />
              </button>
            </div>
          ))}
          <div className="dotnet-calls" data-testid="dotnet-calls">
            {calls.length === 0
              ? <div className="dotnet-empty">No calls recorded yet.</div>
              : calls.map((c, i) => (
                <div className="dotnet-call" key={i} title={labels.current[c.id] || c.id}>
                  <span className="dotnet-call-name">{labels.current[c.id] || c.id}</span>
                  <span className="dotnet-call-args">({c.args.map(showVal).join(', ')}){c.hasRet ? ` → ${showVal(c.ret)}` : ''}</span>
                </div>
              ))}
          </div>
        </div>
      )}
    </div>
  );
}
