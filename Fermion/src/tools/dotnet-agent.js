// Fermion's .NET agent. It runs inside the target (like the inspector and
// hooks agents) and is called over rpc by the .NET panel.
//
// Scope: Windows, 64-bit targets.
//
//   runtime()                      observe only: which .NET runtime is loaded
//   load(dllPath, runtimeConfig)   load Fermion's managed helper into the target
//   assemblies()                   ask the loaded helper for the target's assemblies
//
// `runtime` loads nothing. `load` asks the runtime already running in the target
// to load Fermion's helper assembly -- mscoree's hosting interfaces on .NET
// Framework, hostfxr on modern .NET -- and has it publish two native function
// pointers into a small buffer the agent allocated (the "slot"):
//   slot[0] -> Query(utf16Request) : utf16Response      slot[1] -> Free(response)
// Everything after that is driven by sending the helper a request string and
// freeing each reply, so the agent never calls back into managed code to free.
//
// The native loading calls (CLRCreateInstance/vtable walks, hostfxr_*) cannot
// run on a CI runner with no .NET target, so they are isolated here and covered
// out of band; the request/response parsing is covered by unit tests through a
// test seam (see the bottom of the file).
(function () {
	'use strict';

	var CORE_MODULES = ['coreclr.dll'];
	var FRAMEWORK_MODULES = ['clr.dll', 'mscorwks.dll'];

	// query/free are NativeFunctions once the helper is loaded; info is the
	// helper's ping reply (runtime version and corlib).
	var state = { loaded: false, query: null, free: null, slot: null, runtime: 'none', info: null };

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

	function versionFromPath(path) {
		if (!path) return null;
		var m = String(path).match(/[\\/](v\d+\.\d+\.\d+)[\\/]/i);
		return m ? m[1] : null;
	}

	function detect() {
		var list = moduleList();
		var core = findModule(list, CORE_MODULES);
		if (core) return { runtime: 'core', module: core.name, path: core.path || null, version: null };
		var fw = findModule(list, FRAMEWORK_MODULES);
		if (fw) return { runtime: 'framework', module: fw.name, path: fw.path || null, version: versionFromPath(fw.path) };
		return { runtime: 'none', module: null, path: null, version: null };
	}

	// ---- native loading ----------------------------------------------------

	var w = function (s) { return Memory.allocUtf16String(s); };

	// Build a GUID buffer (Data1 LE u32, Data2/Data3 LE u16, Data4 bytes) from
	// the canonical "xxxxxxxx-xxxx-..." text. Used for the Framework COM calls.
	function guid(s) {
		var b = Memory.alloc(16);
		var h = s.replace(/[{}-]/g, '');
		b.writeU32(parseInt(h.slice(0, 8), 16));
		b.add(4).writeU16(parseInt(h.slice(8, 12), 16));
		b.add(6).writeU16(parseInt(h.slice(12, 16), 16));
		for (var i = 0; i < 8; i++) b.add(8 + i).writeU8(parseInt(h.slice(16 + i * 2, 18 + i * 2), 16));
		return b;
	}

	// Call the COM vtable method at `index` on `obj`, first arg is `obj` itself.
	function vcall(obj, index, argTypes, args) {
		var fn = new NativeFunction(obj.readPointer().add(index * Process.pointerSize).readPointer(), 'int', ['pointer'].concat(argTypes));
		return fn.apply(null, [obj].concat(args));
	}

	var hx = function (n) { return '0x' + (n >>> 0).toString(16); };

	// .NET Framework: CLRCreateInstance -> ICLRMetaHost::GetRuntime ->
	// ICLRRuntimeInfo::GetInterface (ICLRRuntimeHost) ->
	// ICLRRuntimeHost::ExecuteInDefaultAppDomain(dll, type, "Start", hexSlot).
	// The target method must be `static int M(string)`.
	function loadFramework(slot, dllPath) {
		var mscoree = Process.findModuleByName('mscoree.dll');
		if (!mscoree) return 'mscoree.dll not found';
		var create = new NativeFunction(mscoree.getExportByName('CLRCreateInstance'), 'int', ['pointer', 'pointer', 'pointer']);
		var pp = Memory.alloc(Process.pointerSize);
		var hr = create(guid('9280188d-0e8e-4867-b30c-7fa83884e8de'), guid('D332DB9E-B9B3-4125-8207-A14884F53216'), pp);
		if (hr) return 'CLRCreateInstance ' + hx(hr);
		var meta = pp.readPointer();
		hr = vcall(meta, 3, ['pointer', 'pointer', 'pointer'], [w('v4.0.30319'), guid('BD39D1D2-BA2F-486a-89B0-B4B0CB466891'), pp]);
		if (hr) return 'GetRuntime ' + hx(hr);
		var info = pp.readPointer();
		hr = vcall(info, 9, ['pointer', 'pointer', 'pointer'], [guid('90F1A06E-7712-4762-86B5-7A5EBA6BDB02'), guid('90F1A06C-7712-4762-86B5-7A5EBA6BDB02'), pp]);
		if (hr) return 'GetInterface ' + hx(hr);
		var host = pp.readPointer();
		var ret = Memory.alloc(4);
		hr = vcall(host, 11, ['pointer', 'pointer', 'pointer', 'pointer', 'pointer'], [w(dllPath), w('FermionDotNet.Helper'), w('Start'), w(slot.toString().slice(2)), ret]);
		if (hr) return 'ExecuteInDefaultAppDomain ' + hx(hr);
		return '';
	}

	// Modern .NET: hostfxr_initialize_for_runtime_config(runtimeconfig) ->
	// hostfxr_get_runtime_delegate(load_assembly_and_get_function_pointer=5) ->
	// load(dll, "Type, Asm", "StartCore") -> StartCore(slot, size). A runtime is
	// already loaded, so initialize returns Success_HostAlreadyInitialized (0x1)
	// and the running runtime is reused.
	function loadCore(slot, dllPath, runtimeConfig) {
		var fxr = Process.findModuleByName('hostfxr.dll');
		if (!fxr) return 'hostfxr.dll not found';
		if (!runtimeConfig) return 'no runtimeconfig path for modern .NET';
		var init = new NativeFunction(fxr.getExportByName('hostfxr_initialize_for_runtime_config'), 'int', ['pointer', 'pointer', 'pointer']);
		var getDelegate = new NativeFunction(fxr.getExportByName('hostfxr_get_runtime_delegate'), 'int', ['pointer', 'int', 'pointer']);
		var close = new NativeFunction(fxr.getExportByName('hostfxr_close'), 'int', ['pointer']);
		var pp = Memory.alloc(Process.pointerSize);
		var rc = init(w(runtimeConfig), NULL, pp);
		if (rc < 0) return 'hostfxr_initialize_for_runtime_config ' + hx(rc);
		var h = pp.readPointer();
		if (h.isNull()) return 'no host context';
		rc = getDelegate(h, 5, pp);
		if (rc) { close(h); return 'hostfxr_get_runtime_delegate ' + hx(rc); }
		var load = new NativeFunction(pp.readPointer(), 'int', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']);
		rc = load(w(dllPath), w('FermionDotNet.Helper, FermionDotNetHelper'), w('StartCore'), NULL, NULL, pp);
		close(h);
		if (rc) return 'load_assembly_and_get_function_pointer ' + hx(rc);
		var start = new NativeFunction(pp.readPointer(), 'int', ['pointer', 'int']);
		var ok = start(slot, 2 * Process.pointerSize);
		if (ok !== 1) return 'StartCore returned ' + ok;
		return '';
	}

	function load(dllPath, runtimeConfig) {
		if (state.loaded) return { runtime: state.runtime, info: state.info };
		if (!dllPath) throw new Error('no helper path');
		var d = detect();
		if (d.runtime === 'none') throw new Error('This process is not running .NET.');
		var slot = Memory.alloc(2 * Process.pointerSize);
		var err = d.runtime === 'core' ? loadCore(slot, dllPath, runtimeConfig) : loadFramework(slot, dllPath);
		if (err) throw new Error('Could not load the .NET helper: ' + err);
		var queryPtr = slot.readPointer();
		var freePtr = slot.add(Process.pointerSize).readPointer();
		if (queryPtr.isNull() || freePtr.isNull()) throw new Error('The .NET helper did not start.');
		state.slot = slot;
		state.query = new NativeFunction(queryPtr, 'pointer', ['pointer']);
		state.free = new NativeFunction(freePtr, 'void', ['pointer']);
		state.runtime = d.runtime;
		state.loaded = true;
		state.info = parsePing(request('ping'));
		return { runtime: state.runtime, info: state.info };
	}

	// Send one request to the helper and return its reply text, freeing the
	// reply. An `error|...` reply is turned into a thrown Error.
	function request(req) {
		if (!state.loaded) throw new Error('The .NET helper is not loaded.');
		var reqPtr = Memory.allocUtf16String(String(req));
		var respPtr = state.query(reqPtr);
		if (respPtr.isNull()) throw new Error('The .NET helper returned nothing.');
		var text;
		try { text = respPtr.readUtf16String(); } finally { state.free(respPtr); }
		if (text === null || text === undefined) text = '';
		if (text.indexOf('error|') === 0) throw new Error(text.slice('error|'.length));
		return text;
	}

	// ---- reply parsing (unit-tested) --------------------------------------

	function lines(text) {
		var out = [];
		var raw = String(text).split('\n');
		for (var i = 0; i < raw.length; i++) { if (raw[i].length) out.push(raw[i]); }
		return out;
	}

	// ping -> "ok|<version>|<corlib path>"
	function parsePing(text) {
		var f = String(text).split('|');
		return { version: f[1] || '', corlib: f[2] || '' };
	}

	// assemblies -> one "name|fullName|location" per line.
	function parseAssemblies(text) {
		return lines(text).map(function (line) {
			var f = line.split('|');
			return { name: f[0] || '', fullName: f[1] || '', location: f[2] || '' };
		});
	}

	function assemblies() {
		var items = parseAssemblies(request('assemblies'));
		return { items: items, total: items.length };
	}

	// types -> one "typeFullName|methodCount" per line.
	function parseTypes(text) {
		return lines(text).map(function (line) {
			var f = line.split('|');
			return { fullName: f[0] || '', methods: parseInt(f[1], 10) || 0 };
		});
	}

	// methods -> one "name|S or I|signature|token|flags" per line. flags is a
	// subset of h(ookable) v(irtual) a(bstract) g(eneric) y(async); an older
	// 4-field line (no flags) is treated as hookable with no modifiers.
	function parseMethods(text) {
		return lines(text).map(function (line) {
			var f = line.split('|');
			var flags = f[4] || '';
			return {
				name: f[0] || '', isStatic: f[1] === 'S', signature: f[2] || '', token: parseInt(f[3], 10) || 0,
				flags: flags, hookable: f.length < 5 ? true : flags.indexOf('h') >= 0,
			};
		});
	}

	function types(assembly) {
		var items = parseTypes(request('types|' + assembly));
		return { items: items, total: items.length };
	}

	function methods(assembly, type) {
		var items = parseMethods(request('methods|' + assembly + '|' + type));
		return { items: items, total: items.length };
	}

	// statics -> one "name|kind|typeName|value" per line (value may contain '|').
	function parseStatics(text) {
		return lines(text).map(function (line) {
			var f = line.split('|');
			return { name: f[0] || '', kind: f[1] || '', typeName: f[2] || '', value: f.slice(3).join('|') };
		});
	}

	function statics(assembly, type) {
		var items = parseStatics(request('statics|' + assembly + '|' + type));
		return { items: items, total: items.length };
	}

	// fields -> one "name|typeName|value" per line (one level of an object's
	// instance fields; value may contain '|').
	function parseFields(text) {
		return lines(text).map(function (line) {
			var f = line.split('|');
			return { name: f[0] || '', typeName: f[1] || '', value: f.slice(2).join('|') };
		});
	}

	function fields(assembly, type, member) {
		var items = parseFields(request('fields|' + assembly + '|' + type + '|' + member));
		return { items: items, total: items.length };
	}

	// search -> one "assembly|type|member|kind|token" per line; a final
	// "|||truncated|0" marker means the helper hit its result cap.
	function parseSearch(text) {
		var items = [];
		var truncated = false;
		lines(text).forEach(function (line) {
			var f = line.split('|');
			if (f[3] === 'truncated') { truncated = true; return; }
			items.push({ assembly: f[0] || '', type: f[1] || '', member: f[2] || '', kind: f[3] || '', token: parseInt(f[4], 10) || 0 });
		});
		return { items: items, total: items.length, truncated: truncated };
	}

	function search(query, depth) {
		return parseSearch(request('search|' + query + '|' + (depth || '')));
	}

	// typeinfo -> one "kind|base|interfaces|attributes" line (the last two are
	// comma-joined simple names, possibly empty).
	function parseTypeInfo(text) {
		var f = String(text).split('\n')[0].split('|');
		return {
			kind: f[0] || '', base: f[1] || '',
			interfaces: f[2] ? f[2].split(',') : [],
			attributes: f[3] ? f[3].split(',') : [],
		};
	}

	function typeInfo(assembly, type) {
		return parseTypeInfo(request('typeinfo|' + assembly + '|' + type));
	}

	// ---- hooking a method -------------------------------------------------

	var MAX_HITS = 1000;        // newest calls kept for the UI to poll
	var hooks = {};             // id -> { listener, count }
	var hookSeq = 0;
	var hitLog = [];            // newest last

	// Read a .NET string object: length at +8 (int32), UTF-16 chars at +0xC.
	// Same layout on .NET Framework and modern .NET, x64.
	function netString(p) {
		try {
			if (!p || p.isNull()) return null;
			var n = p.add(8).readS32();
			if (n < 0 || n > 1000000) return '(not a string)';
			return p.add(12).readUtf16String(n);
		} catch (e) { return '(unreadable)'; }
	}

	// Decode one argument or return value held in register/stack slot `p`
	// (a NativePointer) given its declared type. Value types hold the value in
	// the slot; strings and objects hold a pointer to the object. Floating-point
	// values travel in separate registers and can't be read from here.
	function decodeValue(typeName, p) {
		if (typeName === 'System.Void') return null;
		if (!p) return null;
		switch (typeName) {
			case 'System.String': return netString(p);
			case 'System.Boolean': return (p.toInt32() & 1) === 1;
			case 'System.Char': return String.fromCharCode(p.toInt32() & 0xffff);
			case 'System.Byte': case 'System.SByte':
			case 'System.Int16': case 'System.UInt16':
			case 'System.Int32': case 'System.UInt32':
				return p.toInt32();
			case 'System.Int64': case 'System.UInt64':
			case 'System.IntPtr': case 'System.UIntPtr':
				return p.toString();
			case 'System.Single': case 'System.Double':
				return '(floating-point, not shown)';
			default:
				// An object reference: show its declared type and address.
				return p.isNull() ? null : typeName + '@' + p.toString();
		}
	}

	function pushHit(hit) {
		hitLog.push(hit);
		if (hitLog.length > MAX_HITS) hitLog.shift();
	}

	// resolve -> "ok|0xADDR|S/I|returnType|paramType..."
	function parseResolve(text) {
		var f = String(text).split('|');
		if (f[0] !== 'ok') throw new Error(text.indexOf('error|') === 0 ? text.slice(6) : 'could not resolve the method');
		return { address: f[1], isStatic: f[2] === 'S', returnType: f[3] || 'System.Void', params: f.slice(4) };
	}

	function hook(assembly, type, token) {
		var r = parseResolve(request('resolve|' + assembly + '|' + type + '|' + token));
		var id = 'dn-' + (++hookSeq);
		var isStatic = r.isStatic;
		var params = r.params;
		var returnType = r.returnType;
		var entry = { count: 0, listener: null };
		var listener = Interceptor.attach(ptr(r.address), {
			onEnter: function (args) {
				entry.count++;
				var off = isStatic ? 0 : 1;
				var vals = [];
				for (var i = 0; i < params.length; i++) vals.push(decodeValue(params[i], args[off + i]));
				this.hit = {
					id: id, t: Date.now(),
					thisArg: isStatic ? null : (args[0].isNull() ? null : args[0].toString()),
					args: vals, ret: null, hasRet: returnType !== 'System.Void',
				};
			},
			onLeave: function (rv) {
				if (!this.hit) return;
				if (this.hit.hasRet) this.hit.ret = decodeValue(returnType, rv);
				pushHit(this.hit);
			},
		});
		entry.listener = listener;
		hooks[id] = entry;
		return { id: id, address: r.address, isStatic: isStatic, returnType: returnType, params: params };
	}

	function unhook(id) {
		var entry = hooks[id];
		if (!entry) return { removed: false };
		try { entry.listener.detach(); } catch (e) { /* already gone */ }
		delete hooks[id];
		return { removed: true };
	}

	// Recent calls (newest first) plus the running per-hook totals. The UI polls
	// this; the buffer is bounded, so old calls fall off.
	function hits() {
		var counts = {};
		for (var id in hooks) counts[id] = hooks[id].count;
		return { items: hitLog.slice().reverse(), counts: counts, active: Object.keys(hooks).length };
	}

	rpc.exports = {
		runtime: function () { return detect(); },
		load: function (dllPath, runtimeConfig) { return load(dllPath, runtimeConfig); },
		assemblies: function () { return assemblies(); },
		types: function (assembly) { return types(assembly); },
		methods: function (assembly, type) { return methods(assembly, type); },
		statics: function (assembly, type) { return statics(assembly, type); },
		fields: function (assembly, type, member) { return fields(assembly, type, member); },
		hook: function (assembly, type, token) { return hook(assembly, type, token); },
		unhook: function (id) { return unhook(id); },
		hits: function () { return hits(); },
		search: function (query, depth) { return search(query, depth); },
		typeInfo: function (assembly, type) { return typeInfo(assembly, type); },
	};

	// Test seam: when a sentinel global is present (set by the unit test before
	// the agent is evaluated), expose the pure parsers. It is undefined in a real
	// Frida target, so this is a no-op there.
	if (typeof __DOTNET_TEST__ !== 'undefined') { // eslint-disable-line no-undef
		__DOTNET_TEST__.parsePing = parsePing;         // eslint-disable-line no-undef
		__DOTNET_TEST__.parseAssemblies = parseAssemblies; // eslint-disable-line no-undef
		__DOTNET_TEST__.parseTypes = parseTypes;       // eslint-disable-line no-undef
		__DOTNET_TEST__.parseMethods = parseMethods;   // eslint-disable-line no-undef
		__DOTNET_TEST__.parseStatics = parseStatics;   // eslint-disable-line no-undef
		__DOTNET_TEST__.parseFields = parseFields;     // eslint-disable-line no-undef
		__DOTNET_TEST__.parseSearch = parseSearch;     // eslint-disable-line no-undef
		__DOTNET_TEST__.parseTypeInfo = parseTypeInfo; // eslint-disable-line no-undef
		__DOTNET_TEST__.parseResolve = parseResolve;   // eslint-disable-line no-undef
		__DOTNET_TEST__.decodeValue = decodeValue;     // eslint-disable-line no-undef
		__DOTNET_TEST__.netString = netString;         // eslint-disable-line no-undef
		__DOTNET_TEST__.lines = lines;                 // eslint-disable-line no-undef
	}
})();
