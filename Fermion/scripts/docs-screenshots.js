// Regenerates the README screenshots (../Images/fermion-*.png) by driving the
// real app against throwaway target processes.
//   node Fermion/scripts/docs-screenshots.js          # every shot
//   node Fermion/scripts/docs-screenshots.js native    # only the non-.NET shots
//   node Fermion/scripts/docs-screenshots.js dotnet     # only the .NET shot
// Needs a machine where Frida can attach (not the Linux CI runner). The targets
// are child processes we start ourselves, so nothing about the machine's other
// processes ends up in the pictures.
//
// The .NET shot spawns a managed target. By default that is powershell.exe, a
// .NET Framework process present on every Windows box, so the script is
// reproducible from a clean checkout. To shoot against another managed program,
// override the target and the name the tab searches for:
//   FERMION_DOTNET_TARGET="C:/path/to/App.exe" FERMION_DOTNET_SEED="Database" \
//     node Fermion/scripts/docs-screenshots.js dotnet
const { _electron: electron } = require('playwright-core');
const electronPath = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const os = require('os');
const fs = require('fs');

const APP_DIR = path.join(__dirname, '..');
const OUT = path.join(APP_DIR, '..', 'Images');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const mkUserDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'fermion-shots-'));

// The .NET target and the name its tab searches for. Defaults are chosen so a
// clean checkout can regenerate the shot; override via the environment.
const DOTNET_TARGET = process.env.FERMION_DOTNET_TARGET || 'powershell.exe';
const DOTNET_SEED = process.env.FERMION_DOTNET_SEED || 'ToString';

const SCRIPT = [
  '// Log every file the process opens.',
  "const CreateFileW = Process.getModuleByName('kernel32.dll').getExportByName('CreateFileW');",
  '',
  'Interceptor.attach(CreateFileW, {',
  '  onEnter(args) {',
  "    console.log('CreateFileW  ' + args[0].readUtf16String());",
  '  },',
  '  onLeave(retval) {',
  "    if (retval.toInt32() === -1) console.warn('  -> failed');",
  '  },',
  '});',
  '',
  "send({ event: 'hooked', target: 'kernel32!CreateFileW', pid: Process.id });",
  '',
].join('\n');

// The original seven shots: Editor/Output, REPL, Inspector, Memory, Graph, the
// detached Output window, and a theme. Driven against a throwaway `node` target.
async function captureNative() {
  const userDataDir = mkUserDir();
  const target = spawn(process.execPath, ['-e',
    'const fs = require("fs"); let n = 0; setInterval(() => { try { fs.closeSync(fs.openSync(n++ % 3 ? process.execPath : "C:/Windows/no-such-file.ini", "r")); } catch (e) {} }, 700)'], { stdio: 'ignore' });
  let app;
  try {
    app = await electron.launch({ executablePath: electronPath, args: ['.', '--no-sandbox', '--user-data-dir=' + userDataDir], cwd: APP_DIR });
    const win = await app.firstWindow();
    await win.waitForSelector('.xterm', { timeout: 60000 });
    await win.waitForFunction(() => !!window.MonacoCodeEditor, undefined, { timeout: 60000 });
    const shot = async (name, page = win) => { await wait(500); await page.screenshot({ path: path.join(OUT, name) }); console.log('wrote Images/' + name); };
    const repl = async (code) => {
      const n = await win.evaluate(() => document.querySelectorAll('[data-testid="repl-entry"]').length);
      await win.click('[data-testid="repl-input"]');
      await win.keyboard.type(code);
      await win.keyboard.press('Enter');
      await win.waitForFunction((k) => { const r = document.querySelectorAll('[data-testid="repl-result"]'); return r.length === k + 1 && !r[k].classList.contains('run'); }, n, { timeout: 30000 });
    };

    // 1. Editor + Output, attached, with hook output streaming. The default tab
    // is now Session, so switch to the Editor for the hero shot.
    await win.evaluate((s) => window.MonacoCodeEditor.setValue(s), SCRIPT);
    await win.evaluate((p) => window.__fermion.triggerAttach(p), target.pid);
    await win.waitForFunction(() => (window.__fermion.terminal.getText().match(/CreateFileW/g) || []).length >= 6, undefined, { timeout: 30000 });
    await win.click('role=tab[name="Editor"]');
    await shot('fermion-overview.png');

    // 1b. The Session tab: the device bar, Spawn new, and the process tree as
    // the target picker — the controls that used to live in the left sidebar.
    await win.click('role=tab[name="Session"]');
    await win.waitForSelector('[data-testid="tree-panel"]', { timeout: 20000 });
    await shot('fermion-session.png');

    // 2. REPL: an expression, help, and Tab completion on offer.
    await win.click('role=tab[name="REPL"]');
    await repl('Process.enumerateModules().length');
    await repl('help Process.enumerateModules');
    await win.click('[data-testid="repl-input"]');
    await win.keyboard.type('Process.enum');
    await win.keyboard.press('Tab');
    await win.waitForSelector('[data-testid="repl-choice"]', { timeout: 15000 });
    await shot('fermion-repl.png');
    await win.fill('[data-testid="repl-input"]', '');

    // 3. Inspector: a thread's registers and backtrace.
    await win.click('role=tab[name="Inspector"]');
    await win.click('[data-testid="insp-threads"]');
    await win.waitForSelector('[data-testid^="thr-row-"]', { timeout: 20000 });
    await win.click('[data-testid^="thr-row-"]');
    await win.waitForSelector('[data-testid="bt-row"]', { timeout: 90000 }).catch(async (e) => {
      console.log('DEBUG thr-detail: ' + await win.evaluate(() => (document.querySelector('[data-testid="thr-detail"]') || {}).textContent));
      throw e;
    });
    await shot('fermion-inspector.png');

    // 4. Inspector: memory, a text scan and its hit in the hex view.
    await win.click('[data-testid="insp-memory"]');
    await win.click('[data-testid="mem-mode-scan"]');
    await win.selectOption('[data-testid="scan-as"]', 'text');
    await win.fill('[data-testid="scan-pattern"]', 'This program cannot be run in DOS mode');
    await win.click('[data-testid="scan-run"]');
    await win.waitForSelector('[data-testid="scan-row"]', { timeout: 30000 });
    await win.click('[data-testid="scan-row"]');
    await win.waitForSelector('[data-testid="hex-row"] .hl', { timeout: 20000 });
    await shot('fermion-memory.png');

    // 5. Graph, with Output detached so the graph has the room.
    await win.click('role=tab[name="Graph"]');
    const [out] = await Promise.all([app.waitForEvent('window', { timeout: 30000 }), win.click('[data-testid="detach-output"]')]);
    await out.waitForSelector('[data-testid="output-window"] .xterm', { timeout: 30000 });
    await win.fill('[data-testid="graph-module"]', 'kernel32.dll');
    await win.fill('[data-testid="graph-symbol"]', 'CreateFileW');
    await win.click('[data-testid="graph-trace"]');
    await win.waitForSelector('[data-testid="graph-img"]', { timeout: 40000 });
    await wait(1500);
    await shot('fermion-graph.png');
    await win.click('[data-testid="graph-stop"]');
    await win.waitForFunction(() => /trace: off/.test(document.querySelector('[data-testid="status-bar"]').textContent), undefined, { timeout: 20000 });

    // 6. The detached Output window on its own.
    await out.waitForFunction(() => (window.__fermion.terminal.getText().match(/CreateFileW/g) || []).length >= 6, undefined, { timeout: 30000 });
    await shot('fermion-output-window.png', out);
    await Promise.all([out.waitForEvent('close', { timeout: 15000 }), out.click('[data-testid="dock-output"]')]);

    // 7. A dark theme, whole app.
    await win.click('role=tab[name="Editor"]');
    await win.click('[data-testid="open-settings"]');
    await win.click('[data-testid="theme-Monokai"]');
    await wait(600);
    await shot('fermion-themes.png');
  } finally {
    try { if (app) await app.close(); } catch (_) { /* closing */ }
    target.kill();
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch (_) { /* temp dir */ }
  }
}

// The .NET tab: attach to a managed target, load the helper, search across its
// assemblies, click through to a type's methods (modifier badges and all) and
// hook one. Spawns DOTNET_TARGET, which must be a 64-bit managed Windows process.
async function captureDotnet() {
  const userDataDir = mkUserDir();
  const isPwsh = /powershell(\.exe)?$/i.test(DOTNET_TARGET);
  // powershell needs to be told to stay alive; a GUI app stays up on its own.
  const args = isPwsh ? ['-NoProfile', '-NoExit', '-Command', 'while ($true) { Start-Sleep -Seconds 1 }'] : [];
  const target = spawn(DOTNET_TARGET, args, { stdio: 'ignore' });
  let app;
  try {
    app = await electron.launch({ executablePath: electronPath, args: ['.', '--no-sandbox', '--user-data-dir=' + userDataDir], cwd: APP_DIR });
    const win = await app.firstWindow();
    await win.waitForSelector('.xterm', { timeout: 60000 });
    await win.waitForFunction(() => !!window.MonacoCodeEditor, undefined, { timeout: 60000 });
    const shot = async (name) => { await wait(600); await win.screenshot({ path: path.join(OUT, name) }); console.log('wrote Images/' + name); };

    // Give the managed target a moment to finish starting its runtime, then
    // attach and open the .NET tab.
    await wait(4000);
    await win.evaluate((p) => window.__fermion.triggerAttach(p), target.pid);
    await win.click('role=tab[name=".NET"]');

    // The tab detects a .NET runtime (the note only renders for a .NET target),
    // then we load the helper and wait for it to report in.
    await win.waitForSelector('[data-testid="dotnet-note"]', { timeout: 30000 });
    await win.waitForSelector('[data-testid="dotnet-load"]:not([disabled])', { timeout: 30000 });
    await win.click('[data-testid="dotnet-load"]');
    await win.waitForFunction(() => /Helper loaded/.test((document.querySelector('[data-testid="dotnet-status"]') || {}).textContent || ''), undefined, { timeout: 90000 });

    // Search across every loaded assembly, then click a result into the browser.
    await win.fill('[data-testid="dotnet-search"]', DOTNET_SEED);
    await win.click('[data-testid="dotnet-search-go"]');
    await win.waitForSelector('[data-testid="dotnet-result-0"]', { timeout: 30000 });
    await win.click('[data-testid="dotnet-result-0"]');
    await win.waitForSelector('[data-testid="dotnet-list"] .dotnet-method', { timeout: 30000 });

    // Hook one method so the Hooked panel isn't empty (best-effort).
    try {
      await win.click('[data-testid^="dotnet-hook-"]:not([disabled])', { timeout: 8000 });
      await wait(1000);
    } catch (e) { console.log('dotnet: no hookable method to demo (' + (e && e.message ? e.message : e) + ')'); }

    await shot('fermion-dotnet.png');
  } finally {
    try { if (app) await app.close(); } catch (_) { /* closing */ }
    target.kill();
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch (_) { /* temp dir */ }
  }
}

async function main() {
  if (process.platform !== 'win32') { console.log('docs-screenshots: the targets are Windows processes; run on Windows.'); process.exit(1); }
  const only = new Set(process.argv.slice(2));
  const runNative = only.size === 0 || only.has('native');
  const runDotnet = only.size === 0 || only.has('dotnet');
  try {
    if (runNative) await captureNative();
    if (runDotnet) await captureDotnet();
    process.exit(0);
  } catch (e) {
    console.log('docs-screenshots failed: ' + (e && e.message ? e.message : e));
    process.exit(1);
  }
}

main();
