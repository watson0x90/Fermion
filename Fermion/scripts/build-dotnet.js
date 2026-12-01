// Builds Fermion's managed .NET helper and copies the DLL to where the app
// loads it from at run time (resources/dotnet/). The helper is a portable
// netstandard2.0 library, so one build serves both .NET Framework and modern
// .NET targets and any host platform with the .NET SDK can produce it.
//
// Used by `npm run build:dotnet` locally and by CI before packaging. The built
// DLL is a build artifact and is not committed (see .gitignore).
//
// Requires the .NET SDK on PATH (`dotnet`). Install it with actions/setup-dotnet
// in CI, or from https://dotnet.microsoft.com/download locally.
'use strict';
const path = require('path');
const fs = require('fs');
const { spawnSync } = require('child_process');

const APP_DIR = path.join(__dirname, '..');
const HELPER_DIR = path.join(APP_DIR, 'dotnet', 'helper');
const CSPROJ = path.join(HELPER_DIR, 'FermionDotNetHelper.csproj');
const BUILT_DLL = path.join(HELPER_DIR, 'bin', 'Release', 'FermionDotNetHelper.dll');
const OUT_DIR = path.join(APP_DIR, 'resources', 'dotnet');
const OUT_DLL = path.join(OUT_DIR, 'FermionDotNetHelper.dll');
// Loading into modern .NET goes through hostfxr, which needs a runtimeconfig.
// A netstandard2.0 library produces none, so this hand-written one ships beside
// the DLL (rollForward LatestMajor lets it bind to whatever runtime the target
// is already running). .NET Framework ignores it.
const RUNTIMECONFIG_SRC = path.join(HELPER_DIR, 'FermionDotNetHelper.runtimeconfig.json');
const OUT_RUNTIMECONFIG = path.join(OUT_DIR, 'FermionDotNetHelper.runtimeconfig.json');

// Build with `dotnet`, then copy the DLL into resources/dotnet/. Returns the
// output DLL path. Throws on any failure so callers (and CI) fail loudly.
function build({ log = console.log } = {}) {
	if (!fs.existsSync(CSPROJ)) throw new Error('helper project not found: ' + CSPROJ);
	log('Building the .NET helper (' + CSPROJ + ')…');
	// `dotnet` is a native executable (not a .cmd shim) on every platform, so no
	// shell is needed; libuv resolves the .exe on PATH on Windows.
	const r = spawnSync('dotnet', ['build', CSPROJ, '-c', 'Release', '--nologo', '-v', 'quiet'], {
		stdio: 'inherit',
	});
	if (r.error) throw new Error('could not run dotnet (is the .NET SDK installed?): ' + r.error.message);
	if (r.status !== 0) throw new Error('dotnet build failed (exit ' + r.status + ')');
	if (!fs.existsSync(BUILT_DLL)) throw new Error('build produced no DLL at ' + BUILT_DLL);
	if (!fs.existsSync(RUNTIMECONFIG_SRC)) throw new Error('helper runtimeconfig not found: ' + RUNTIMECONFIG_SRC);
	fs.mkdirSync(OUT_DIR, { recursive: true });
	fs.copyFileSync(BUILT_DLL, OUT_DLL);
	fs.copyFileSync(RUNTIMECONFIG_SRC, OUT_RUNTIMECONFIG);
	log('Helper ready: ' + OUT_DLL);
	return OUT_DLL;
}

module.exports = { build, CSPROJ, BUILT_DLL, OUT_DIR, OUT_DLL, OUT_RUNTIMECONFIG, RUNTIMECONFIG_SRC, HELPER_DIR, APP_DIR };

if (require.main === module) {
	try {
		build();
	} catch (e) {
		console.error('build:dotnet failed: ' + e.message);
		process.exit(1);
	}
}
