import { useAppDispatch, useAppSelector } from '../store';
import { uiActions, ToolboxTab } from '../store/uiSlice';
import { EditorPane } from './EditorPane';
import { GraphPanel } from './GraphPanel';
import { ReplPanel } from './panels/ReplPanel';
import { HooksPanel } from './panels/HooksPanel';
import { InspectorPanel } from './panels/InspectorPanel';
import { DotNetPanel } from './panels/DotNetPanel';
import { ProcessTreePanel } from './panels/ProcessTreePanel';
import { Icon, IconName } from './Icon';

const TABS: { id: ToolboxTab; label: string; icon: IconName }[] = [
  { id: 'editor', label: 'Editor', icon: 'session' },
  { id: 'repl', label: 'REPL', icon: 'play' },
  { id: 'hooks', label: 'Hooks', icon: 'hook' },
  { id: 'graph', label: 'Graph', icon: 'graph' },
  { id: 'session', label: 'Session', icon: 'tree' },
  { id: 'inspector', label: 'Inspector', icon: 'inspect' },
  { id: 'dotnet', label: '.NET', icon: 'dotnet' },
];

// Every panel stays MOUNTED; only the active one is visible (inactive ones are
// `hidden`). The Editor's Monaco instance is referenced globally via
// window.MonacoCodeEditor by the always-visible Session sidebar + Graph panel,
// and unmounting it on a tab switch would dangle that handle to a disposed
// editor (and lose the user's script) — so panels are hidden, never unmounted.
const PANELS: { id: ToolboxTab; el: JSX.Element }[] = [
  { id: 'editor', el: <EditorPane /> },
  { id: 'repl', el: <ReplPanel /> },
  { id: 'hooks', el: <HooksPanel /> },
  { id: 'graph', el: <GraphPanel /> },
  { id: 'session', el: <ProcessTreePanel /> },
  { id: 'inspector', el: <InspectorPanel /> },
  { id: 'dotnet', el: <DotNetPanel /> },
];

function PanelBody({ active }: { active: ToolboxTab }) {
  return (
    <div className="panel-body">
      {PANELS.map((p) => (
        <div
          key={p.id}
          className="panel-slot"
          data-testid={`panel-${p.id}`}
          hidden={active !== p.id}
        >
          {p.el}
        </div>
      ))}
    </div>
  );
}

export function LeftToolbox() {
  const active = useAppSelector((s) => s.ui.activeTab);
  const dispatch = useAppDispatch();
  return (
    <div className="toolbox">
      <div className="tabrow" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={active === t.id}
            className={'tab' + (active === t.id ? ' on' : '')}
            onClick={() => dispatch(uiActions.setActiveTab(t.id))}
          >
            <Icon name={t.icon} size={14} />{t.label}
          </button>
        ))}
      </div>
      <PanelBody active={active} />
    </div>
  );
}
