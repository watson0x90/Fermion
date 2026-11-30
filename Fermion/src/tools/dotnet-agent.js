// Fermion's .NET agent. It runs inside the target (like the inspector and
// hooks agents) and is called over rpc by the .NET panel.
//
// Scope for now: Windows, 64-bit targets. This first slice only *observes* the
// target -- it reports which .NET runtime, if any, the process is running. It
// loads nothing into the target. Loading Fermion's managed helper, listing
// types and methods, hooking and reading values come in later slices, each
// behind its own rpc export and its own allow-list entry.
//
// Runtime detection is by module name:
//   coreclr.dll            -> modern .NET (.NET Core / 5+)   ('core')
//   clr.dll / mscorwks.dll -> .NET Framework                ('framework')
// A process can in principle host both; modern .NET is the one Fermion can
// drive through hostfxr, so coreclr wins when both are present.
(function () {
	'use strict';

	// Lower-cased module name -> runtime kind. coreclr is checked first.
	var CORE_MODULES = ['coreclr.dll'];
	var FRAMEWORK_MODULES = ['clr.dll', 'mscorwks.dll'];

	function moduleList() {
		try { return Process.enumerateModules() || []; } catch (e) { return []; }
	}

	function findModule(list, wanted) {
		for (var i = 0; i < list.length; i++) {
			var name = String(list[i].name || '').toLowerCase();
			if (wanted.indexOf(name) !== -1) return list[i];
		}
		return null;
	}

	// .NET Framework's clr lives under ...\Framework64\v4.0.30319\clr.dll, so the
	// version is the directory it sits in. Modern .NET's coreclr has no such
	// marker in its path; its version is read later from the runtime itself.
	function versionFromPath(path) {
		if (!path) return null;
		var m = String(path).match(/[\\/](v\d+\.\d+\.\d+)[\\/]/i);
		return m ? m[1] : null;
	}

	function detect() {
		var list = moduleList();
		var core = findModule(list, CORE_MODULES);
		if (core) {
			return { runtime: 'core', module: core.name, path: core.path || null, version: null };
		}
		var fw = findModule(list, FRAMEWORK_MODULES);
		if (fw) {
			return { runtime: 'framework', module: fw.name, path: fw.path || null, version: versionFromPath(fw.path) };
		}
		return { runtime: 'none', module: null, path: null, version: null };
	}

	rpc.exports = {
		// Which .NET runtime the target is running, or 'none'. Observes only.
		runtime: function () { return detect(); },
	};
})();
