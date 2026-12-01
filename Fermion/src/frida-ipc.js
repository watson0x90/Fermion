// @ts-check
// Main-process IPC glue for the Frida service: a guarded method dispatch (so the
// renderer can only invoke an explicit allow-list, never arbitrary properties)
// and event forwarding to a renderer window.

// Methods the renderer may invoke over 'fermion:invoke'. getState() is a plain
// snapshot of the service getters.
const INVOKE_METHODS = new Set([
	'setDevice',
	'enumerateDevices',
	'enumerateProcesses',
	'getDeviceInfo',
	'attach',
	'spawn',
	'resume',
	'loadScript',
	'reloadScript',
	'detach',
	'unload',
	'getState',
	// Phase 3 — REPL: run one entry in the attached process (same capability
	// as loadScript, which already runs arbitrary script there).
	'evaluate',
	// Roadmap — stop waiting for a running REPL entry (restarts the REPL agent).
	'cancelEvaluate',
	'setLimits',
	// Phase 3 — Inspector: read-only views of the attached process. Arguments
	// are validated in the service before they reach the target.
	'inspectModules',
	'inspectExports',
	'inspectImports',
	'inspectThreads',
	'inspectBacktrace',
	'inspectRanges',
	'inspectRead',
	'inspectScan',
	'inspectWrite',
	'inspectCoverStart',
	'inspectCoverStop',
	'inspectCoverSave',
	// Memory watch: who reads or writes some bytes of data (address and size
	// validated in the service; bounded in the agent).
	'inspectWatchStart',
	'inspectWatchHits',
	'inspectWatchStop',
	// Heap tracking: record allocations and frees with call stacks, and find
	// the block an address is or was in (sizes and address validated in the
	// service; bounded in the agent).
	'inspectHeapStart',
	'inspectHeapStatus',
	'inspectHeapFind',
	'inspectHeapStop',
	// Read-only: disassemble instructions at an address (validated, capped).
	'inspectDisassemble',
	// Read-only: a module's strings, and what in a module refers to an
	// address (validated in the service; bounded in the agent).
	'inspectStrings',
	'inspectRefs',
	// Roadmap — follow one thread with Stalker and count its calls.
	'inspectFollow',
	'inspectUnfollow',
	// Hooks tab — find functions and hook them from the UI. A hook's handler
	// is operator-written JavaScript run in the target (as with evaluate);
	// ids, kinds, sizes and addresses are validated in the service.
	'hookSearch',
	'hookAdd',
	'hookUpdate',
	'hookRemove',
	'hookEnable',
	'hookSymbolicate',
	// Catch child processes of the attached process, and decide what happens
	// to one: only pids main itself announced are accepted.
	'setChildGating',
	'resolveChild',
	// .NET tab (Windows, 64-bit targets). dotnetRuntime only observes the
	// target: it reports which .NET runtime, if any, the process is running.
	'dotnetRuntime',
	// dotnetLoad loads Fermion's managed helper into the target (the one .NET
	// call that changes it); dotnetAssemblies asks the loaded helper for the
	// target's assemblies.
	'dotnetLoad',
	'dotnetAssemblies',
	// dotnetTypes lists an assembly's types; dotnetMethods lists a type's
	// methods with their metadata token and signature (names validated in the
	// service). Both only ask the loaded helper; neither changes the target.
	'dotnetTypes',
	'dotnetMethods',
	// dotnetStatics reads a type's static fields and properties on demand;
	// dotnetFields expands one static member's object into its instance fields.
	// Both read in managed code; the target's behaviour is unchanged.
	'dotnetStatics',
	'dotnetFields',
	// dotnetHook places an interceptor on a method's native entry (this changes
	// the target); dotnetUnhook removes it; dotnetHits polls the recorded calls
	// with their decoded arguments and return value (token/id validated in main).
	'dotnetHook',
	'dotnetUnhook',
	'dotnetHits',
	// dotnetSearch finds types/methods/fields/properties by name across every
	// loaded assembly (read-only; the query and depth are validated in main).
	'dotnetSearch',
	// dotnetTypeInfo reads a type's kind, base class, interfaces and attributes
	// (read-only; the names are validated in main).
	'dotnetTypeInfo',
	// dotnetExport writes a snapshot (the current view and call log) to a JSON
	// file the operator chooses. It touches the operator's disk, not the target.
	'dotnetExport',
]);

function createDispatch(service) {
	return async function dispatch(method, ...args) {
		if (typeof method !== 'string' || !INVOKE_METHODS.has(method)) {
			throw new Error('unknown method: ' + method);
		}
		return service[method](...args);
	};
}

// Forward the service's events to a renderer via `send(kind, ...payload)`.
function wireServiceEvents(service, send) {
	service.on('message', (m) => send('message', m));
	service.on('log', (level, text) => send('log', level, text));
	service.on('detached', (reason) => send('detached', reason));
	service.on('child', (info) => send('child', info));
}

module.exports = { createDispatch, wireServiceEvents, INVOKE_METHODS };
