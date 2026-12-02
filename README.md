![Release (Windows · Linux)](https://github.com/watson0x90/Fermion/actions/workflows/release.yml/badge.svg) ![macOS build (best-effort)](https://github.com/watson0x90/Fermion/actions/workflows/release-macos.yml/badge.svg) ![stars](https://badgen.net/github/stars/watson0x90/Fermion?color=orange&label=Stars) ![forks](https://badgen.net/github/forks/watson0x90/Fermion?color=orange&label=Forks) ![release](https://badgen.net/badge/Fermion/v2.1.7/grey?icon=atom) ![frida-node](https://badgen.net/badge/Frida-Node/v17.26.2/grey?icon=npm) ![frida-gum](https://badgen.net/badge/Frida-Gum/v19.13.0/grey?icon=npm)

# Fermion

Fermion is a desktop IDE for [Frida](https://frida.re). It wraps [frida-node](https://github.com/frida/frida-node) and the [Monaco editor](https://microsoft.github.io/monaco-editor/) in an Electron app, so you can write a Frida script, inject it into a process, and watch its output in one window. Around the editor it adds a live REPL, a process tree, an inspector for the target's modules, memory and threads, and a call-graph tracer.

![Fermion: a script hooking CreateFileW, with its output on the right](Images/fermion-overview.png)

> 📖 **Full documentation is in the [Fermion wiki](https://github.com/watson0x90/Fermion/wiki)** — installation, a first session, and a page for each tool.

> **Maintained fork.** This is [@watson0x90](https://github.com/watson0x90)'s maintained continuation of the original [FuzzySecurity/Fermion](https://github.com/FuzzySecurity/Fermion) by [Ruben Boonen (@FuzzySec)](https://twitter.com/FuzzySec), with full credit to the original author. Version 2 rebuilds the app on a secured main/renderer split with a React interface (Electron 45, Frida 17, Monaco 0.57).

`What's in a name`: A fermion can be an elementary particle, such as the electron, or it can be a composite particle, such as the proton. Fermions include all quarks and leptons, as well as all composite particles made of an odd number of these, such as all baryons and many atoms and nuclei.

## Contents

- [Get Fermion](#get-fermion)
- [A first session](#a-first-session)
- [The window](#the-window)
- [Editor](#editor)
- [Output](#output)
- [REPL](#repl)
- [Hooks](#hooks)
- [Session](#session)
- [Inspector](#inspector)
- [.NET](#net)
- [Graph](#graph)
- [Remote and USB devices](#remote-and-usb-devices)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Settings](#settings)
- [Themes](#themes)
- [Writing scripts for Frida 17](#writing-scripts-for-frida-17)
- [FAQ](#faq)
- [Development](#development)
- [Notes](#notes)

## Get Fermion

### Releases

Pre-built packages for x64 Windows, x64 Linux and arm64 macOS are on the [releases](https://github.com/watson0x90/Fermion/releases) page.

### Run from source

Clone the repository, then from the `Fermion` folder:

```
npm install
npm start
```

`npm start` builds the interface first (`npm run build`) and then launches the app.

> Frida 17's Node bindings ship **N-API prebuilds**, so a plain `npm install` fetches a binding that works inside Electron. The old `npm_config_runtime=electron` / `npm_config_target=...` environment variables are no longer needed. A recent Node.js is recommended; it is only used to drive `npm` and the build.

### Build a package

After the steps above, build a standalone package with [`@electron/packager`](https://github.com/electron/packager):

```
# Windows
npx @electron/packager . --icon ./src/images/fermion-ico.ico

# Linux
npx @electron/packager . --icon ./src/images/fermion-ico.png

# macOS (arm64)
npx @electron/packager . --platform=darwin --arch=arm64 --icon ./src/images/fermion-ico.icns
```

On Apple Silicon an unsigned app is blocked from launching, so ad-hoc sign the bundle before running it: `codesign --force --deep --sign - Fermion-darwin-arm64/Fermion.app`.

## A first session

1. Open the **Session** tab and leave **Device** on `local`. Your target is in the process tree there — **Filter** narrows it by name or PID.
2. Write a script in the **Editor**, for example:

   ```js
   // Log every file the process opens.
   const CreateFileW = Process.getModuleByName('kernel32.dll').getExportByName('CreateFileW');

   Interceptor.attach(CreateFileW, {
     onEnter(args) {
       console.log('CreateFileW  ' + args[0].readUtf16String());
     },
   });
   ```

3. Attach from the tree: hover your target's row and press **Attach**, or double-click it. Fermion attaches to the process and loads the editor's script; what it prints appears in **Output**.
4. Edit the script and press **Reload** (in the Editor toolbar, in the status bar, or `Ctrl-T`) to load the new version without detaching.
5. Press **Detach** in the status bar when you are done.

To start a program under Frida instead of attaching to a running one, fill in **Spawn new** in the Session tab (executable path and optional arguments). The process is started suspended, the script is loaded and your [hooks](#hooks) are placed, and then it is resumed, so everything is in place before its first instruction runs.

Arguments are separated by spaces; put quotes around one that contains spaces (`--file "C:\My Files\a.txt"`). **Options** adds:

| Option | Does |
| --- | --- |
| **Environment** | Variables for the program, one `NAME=value` per line, added to the environment it would get anyway. Lines starting with `#` are ignored. |
| **Working directory** | The directory the program starts in. |
| **Start suspended** | Leaves the program suspended after the script and hooks are in place. Add hooks, look around in the Inspector, then press **Resume** in the Session tab to let it run. |

**Catch child processes** (the toggle in the Session tab) holds any process the attached process starts, before it runs a single instruction. This is how you get into a helper, a sandboxed worker or an installer step that a program launches for you. Each caught child is shown in the Session tab with its command line, and waits for your choice:

- **Switch to it** moves the session to the child. The Editor's script is loaded and your hooks are placed while it is still suspended, and then it runs. Tick **Keep it suspended** to hold it until you press **Resume**, so you can add hooks or look around first. The process you were attached to carries on without Fermion.
- **Let it run** releases it untouched; the session stays where it is.

On Linux and macOS a program starts another in two steps: it first makes a copy of itself (fork), and the copy then replaces itself with the new program (exec). Fermion shows the first step as *copy of this process (fork)*, because at that point there is no command line yet. Switch to it and, when it starts the new program, the session follows it by itself: the new program is held at its first instruction, the script is loaded and the hooks are placed, and then it runs. Output names the program. The same happens when the process you are attached to replaces itself, as a wrapper script does. This needs catching to be on; with it off, the session ends there. It has been checked on Linux and not on macOS.

A caught child is never left frozen: switching the box off, detaching, or the session ending lets every one of them run. The setting is remembered, so the next session catches children too, and after a switch the child's own children are caught as well. Fermion has one session, so two processes cannot be instrumented at once.

When a session ends, the Session tab says why (the process exited, you detached, the connection was lost) and offers to start it again; the status bar also lights a **session ended** cue you can click to jump there. **Spawn again** starts the same program with the same arguments and options. **Attach again** attaches to the same process if it is still there, or to the only process with the same name if the program was restarted; if several processes share the name it asks you to pick one.

## The window

| Area | What it is for |
|---|---|
| **Title bar** | Drag to move the window; minimize, maximize and close on the right. |
| **Rail** (far left) | Switches the toolbox tab, and opens the Frida API reference, About and Settings. The top button expands it to show labels. |
| **Toolbox** (centre) | Tabs: **Editor**, **REPL**, **Hooks**, **Graph**, **Session**, **Inspector**. The **Session** tab holds the device and target pickers, Spawn new, and the live-session controls (see [Session](#session)). |
| **Output** (right) | Everything the script prints, with filters and search. Can be detached into its own window. |
| **Status bar** | Device, attached PID, whether a script is loaded, trace on/off, message count, and the **Reload** and **Detach** buttons. A cue lights here when a caught child, a suspended process or an ended session needs you; click it to open the Session tab. |

## Editor

The Monaco editor with Frida's type definitions loaded, so you get completion, signatures and inline documentation for the Frida API as you type.

The toolbar shows the script's file name (hover for the full path), with a dot beside it while there are unsaved changes. A script that has never been saved is `untitled.js`.

- **Open** (`Ctrl-O`) and **Save** (`Ctrl-S`). The first save asks where; after that, Save writes back to the same file. **Save as** always asks.
- **Recent** (the clock) lists the last ten scripts you opened or saved. A file that has since been deleted is reported and dropped from the list.
- Opening a file while there are unsaved changes asks before discarding them.
- **Reload** loads the editor's current text into the attached process. A script that fails to load (a syntax error, say) is reported in Output.
- **Wrap** toggles line wrapping.

Saving the Output log or a graph does not change which file the script is saved to.

### TypeScript

A script saved with the extension `.ts` is TypeScript. The Editor toolbar then shows **TypeScript** beside the file name.

```ts
interface Found { name: string; base: NativePointer }

const first: Found = Process.enumerateModules().map((m): Found => ({ name: m.name, base: m.base }))[0];
console.log(first.name + ' is loaded at ' + first.base);
```

Each time the script is loaded (attach, spawn, Reload) Fermion compiles it to JavaScript with Frida's built-in compiler and checks its types against Frida's own definitions. Output says `TypeScript compiled, types checked`. A script with a type error or a syntax error is not loaded: Output gives the line and the message, and on Reload the script that was running stays in place. Imports of [packages](#packages) work the same as in JavaScript.

Things to know:

- The language goes by the file name. A script that has not been saved, or is saved as `.js`, is loaded as JavaScript exactly as written, so save it as `.ts` first (**Save As**).
- The REPL and hook handlers are JavaScript.

### Packages

A script can import npm packages:

```js
import fs from 'frida-fs';

console.log(fs.readdirSync(Process.getTmpDir()).length + ' files in the temp directory');
```

**Packages** in the Editor toolbar manages them:

- The list at the top shows what is installed. **Import** adds the import line to the top of your script; the bin removes a package.
- **Search** lists packages published for Frida (the Java, ObjC and Swift bridges among them). Any other npm package can be installed by typing its exact name, optionally with a version (`is-number@7.0.0`); it is then offered as the first result.
- **Install** asks you to confirm, because a package's code runs inside the processes you instrument. Only install packages you trust.

When a script contains an `import` (or `export`), Fermion compiles it together with its packages into one bundle before loading it, and says so in Output. A script that does not compile is not loaded: the message gives the line and, for a missing package, its name, and on Reload the script that was running stays in place. Errors thrown later, while the script runs, still point at the lines of your own script. A script with no imports is loaded exactly as written, as before.

Things to know:

- Packages are kept in Fermion's data folder (`packages` beside `workspace.json`), not next to your script, and are shared by every script.
- Installing uses Frida's own package installer and, where that fails, the `npm` on your machine. On Windows Frida's installer currently fails, so Node.js with npm needs to be installed there. Install scripts that a package declares are never run.
- Compiling uses Frida's built-in compiler. Types are not checked.
- The REPL and hook handlers do not see packages; they are for the script in the Editor.

## Output

Output shows what your script produces, coloured by kind:

| Chip | Comes from |
|---|---|
| **LOG** | `console.log` / `console.info` / `console.debug` |
| **WARN** | `console.warn` |
| **ERR** | `console.error`, and errors thrown by the script |
| **MSG** | `send(...)` payloads (objects are pretty-printed) |
| **STATUS** | Fermion's own lines: attach, reload, detach reason |

- Click a chip to hide or show that kind. Hidden lines are kept and come back when you turn the chip on again.
- **Search** starts as you type and highlights the first match. `Enter` goes to the next match and `Shift+Enter` to the previous one; `Esc` or the × clears it. The `.*` button switches between regex and plain-text search. `↑` / `↓` in the search box recall earlier searches, which are remembered between sessions.
- The four buttons at the top right are **detach**, **follow tail** (keep the newest line in view), **clear** (`Alt-C`) and **save** (write the output to a text file).
- The last 5,000 lines are kept.

### Detaching Output

The detach button moves Output into its own window, which is useful on a second monitor; the toolbox then takes the full width of the main window. Dock it again with the dock button in that window, by closing that window, or with the "Output detached · dock" link in the main window's status bar. History, filters, the follow setting and the colour theme carry over both ways.

![The Output pane detached into its own window](Images/fermion-output-window.png)

## REPL

A `frida>` prompt that evaluates JavaScript in the attached process.

![The REPL: a result, help for a function, and Tab completion](Images/fermion-repl.png)

- `Enter` runs the entry; `Shift+Enter` adds a line. `↑` / `↓` recall earlier entries.
- A result that is an object or an array is shown as a tree. The top level is open; each object or array inside it is one line (`Object {name: "ntdll.dll", base: 0x7ff…, …}`) that opens when clicked. A container lists its first 100 entries and says how many more there are. Output still gets the whole result as printed text.
- A pointer in a result is an address: click it (or right-click) for the [address menu](#inspector), to open it in Memory or Disassembly or to hook it.
- `Tab` completes the name at the cursor: a global (`Proc` → `Process`) or a member (`Process.enumerateMod` → `Process.enumerateModules`). When several names fit, the part they share is filled in and the choices are listed: keep typing, click one, or move through them with `↑` / `↓` and accept with `Enter` or `Tab`.
- `help` explains the prompt and lists the Frida APIs available in the target. `help Process` shows Frida's documentation for it and the members that exist in this process; `help Process.enumerateModules` shows the full signature and description. `?Process` works too. The text is Frida's own, taken from its type definitions at build time.
- Results are printed as JSON where that makes sense, and Frida values such as `NativePointer` print as themselves. Entries and results are also copied to Output; help text is not.

Things to know:

- The REPL runs in **its own scope**, separate from the script in the Editor. It cannot see that script's variables, and it keeps its own across script reloads.
- Only `var` declarations (and assignments to undeclared names) persist between entries. `let` and `const` do not.
- A running entry can be stopped with **Cancel** (or `Esc`), and one that has not finished after **20 seconds** (adjustable in [Settings](#settings)) is abandoned automatically. Either way the REPL is restarted, which clears its variables. A busy loop may keep running in the target until you detach.
- Completion only follows plain dotted names. It will not complete after a call or an index (`foo().ba`, `arr[0].x`), because that would mean running your code just to make suggestions.

## Hooks

Hook functions in the attached process without writing a script.

1. Type part of a function name and press **Find**. `module!function` narrows it to one module, and `*` matches anything (`kernel32!CreateFile*`). An address (`0x7ff…`) or `module!0x1a2b` names one exact place.
2. Choose where to look:

   | Search in | Finds |
   | --- | --- |
   | **Exports** | Functions that modules export. |
   | **Imports** | Functions a module imports. Here the module in `module!function` is the one doing the importing, so `app.exe!*` lists everything `app.exe` calls in other modules. |
   | **Debug symbols** | Functions named in debug symbols, exported or not. |

3. Press **Hook** on a result, or **Add all** for every result listed (50 at a time).

Each hook is a row with a switch, its state, and how many times the function has been called. Select a hook to see two views:

- **Calls** lists what the hook logged: the time, the thread, `→` on entry and `←` on return, indented by call depth. Click a line to see where the call came from. Callers inside a module are named; addresses that belong to no module (JIT code, or values the unwinder mistook for return addresses) are counted on one line. **All hooks** shows every hook's lines together, and **Output** chooses whether the lines are also printed in the Output pane as `[hook] name -> …`.
- **Handler** is the JavaScript that runs for that hook. Change it and press **Apply** (`Ctrl-Enter`); the new handler is used from the next call, and one that does not compile is rejected while the hook carries on with the old one. The handler is edited in the same editor as scripts: syntax errors are underlined as you type, and Frida's API (`Process.`, `Memory.`, `ptr(...)` and the rest) is completed. `args` and `retval` are not typed, so their methods are not offered.

A new hook starts with a handler that prints the first four arguments and the return value:

```js
({
  onEnter(log, args) {
    log('(' + args[0] + ', ' + args[1] + ', ' + args[2] + ', ' + args[3] + ')');
  },
  onLeave(log, retval) {
    log('=> ' + retval);
  }
})
```

`log(…)` adds a line to Calls. `args[n]` and `retval` are pointers, so read what they point at (`args[0].readUtf16String()`, `retval.toInt32()`), and `retval.replace(x)` changes what the function returns. `this` is shared between `onEnter` and `onLeave`, so a value saved on entry is there on return. Everything in the [Frida API](https://frida.re/docs/javascript-api/) is available.

### Presets for Windows programs

**Add a preset…**, beside the search box, places a ready-made set of hooks in the attached process. Each hook comes with a handler that already decodes the arguments, so you get a readable log without writing anything:

| Preset | What it shows |
| --- | --- |
| **Files** | Files and directories opened, created, deleted and renamed: `CreateFileW("C:\Users\me\a.txt", GENERIC_READ, OPEN_EXISTING) = handle 0x1a4` |
| **Registry** | Keys opened and created, values read, written and deleted, with the root named (`HKLM`, `HKCU`) and string and number values shown. |
| **Processes and injection** | Programs started (with the command line), processes opened (with the access asked for), memory allocated and written in another process, remote threads, libraries loaded. |
| **Network** | Name lookups, connections with address and port, and HTTP requests made through WinHTTP and WinINet. |
| **Driver requests (IOCTLs)** | Every control request sent to a driver or file system, with the control code taken apart (device, function, method, access) and the start of the input buffer. |
| **Named pipes** | Pipes the program creates as a server (name, direction, instance limit, whether it set security) and waits on as a client. |
| **RPC** | Remote procedure calls made and served, with the interface id and procedure number. Search for the interface id to find which service it is. |

Things to know:

- The hooks go on the functions most code ends up in (`kernelbase.dll` where Windows forwards there, `ntdll.dll` for driver requests, `rpcrt4.dll` for RPC), so calls made through `kernel32.dll` or `advapi32.dll` are seen too.
- A function whose module is not loaded yet is skipped, and the line under the search box says which. A program that has not used the network yet may not have `winhttp.dll` loaded: add the preset again later. Adding a preset twice never adds a hook twice.
- A preset hook is an ordinary hook. Open its **Handler** to see how the arguments are read, and change it: log more, filter by path, or replace a return value.
- Programs that call the kernel directly, without going through these functions, are not seen by them.
- The presets are for Windows targets. On another system none of the functions exist and nothing is added.
- They work in 64-bit and 32-bit programs. A 32-bit program has fewer RPC entry points, so the RPC preset places 2 hooks there, not 5.

### How hooks behave

- Hooks live in their own helper script, so reloading or changing the script in the Editor does not remove them.
- Hooks are remembered by module and offset. After a detach they wait, and are placed again when you attach, including to a new run of the program where the module sits at a different address.
- Hooks are saved automatically, with their handlers and switches, and are there when Fermion is opened again. A hook whose module is not loaded in the process you attach to is shown as *not placed*.
- Hooks and bookmarks are kept as one set per program, named after it (`notepad.exe`). Attaching to or spawning a program brings its set in and puts the one that was showing away; Output says which set is in use. **Set**, at the top of the Hooks tab and of Inspector → Bookmarks, shows the set and lets you pick another, for example to use the hooks you made for one program on another. Picking a set during a session takes the old set's hooks out of the process and places the new one's. **General** is the set used before any program has been attached to; hooks and bookmarks saved by Fermion 2.1 and earlier are there. Moving the session to a child process keeps the set you are on.
- A hook on a very busy function cannot flood Fermion: lines are delivered in batches of at most 200 every 100 ms, and the rest are counted as *dropped*. The call count stays exact. Switching **Callers** off in the Handler view makes a busy hook much cheaper.
- A handler that throws is reported as a red line, and the target carries on.
- There can be up to 200 hooks.

## Session

The **Session** tab is where you choose what to instrument and manage the live session. From top to bottom it has the **Device** picker (`local`, or a USB device or remote `frida-server`; see [Remote and USB devices](#remote-and-usb-devices)), **Spawn new** for starting a program under Frida, the live-session controls (caught children, a suspended process's **Resume**, and, when a session ends, why and how to start it again), and the process tree that is the primary way to pick a target.

![The Session tab: the device bar, Spawn new, and the process tree](Images/fermion-session.png)

Reload and Detach, and a cue for any session state that needs you, live in the [status bar](#the-window) rather than here, so they are reachable from every tab.

### The process tree

The processes on the selected device as a parent → child tree, so you can tell which `chrome.exe` is which.

- **Filter** by name or PID. Parents of a match stay visible for context.
- Click the arrow on a row to collapse or expand its children.
- **Attach** from a row with its button (shown on hover) or by double-clicking it.
- The attached process is highlighted. **Only ancestry** narrows the tree to that process, its parents and its children.
- **Refresh** re-reads the list. A device that does not report parent PIDs gets a flat list and a note saying so.

## Inspector

Views of the attached process. They only observe it, with one exception you have to switch on: **Edit** in the Memory view, which writes bytes (see below). With Edit off, nothing in the Inspector writes to the target's memory. (A **Watch** sets hardware watchpoints or changes the protection of a page while it runs, and **Heap** hooks the allocator while it tracks; both put things back.) Each view loads when you open it and again when you press **Refresh** or come back to it. **Auto**, on the Threads list and the Memory hex view, re-reads every 2 seconds while the view is open, which is handy for watching a buffer change.

![Inspector: a thread's registers and backtrace](Images/fermion-inspector.png)

**Modules** lists every loaded module with its base address and size. Select one to list its **exports** or **imports**, with a filter. Click any address to open it in Memory.

**Memory** has these parts:

- A **hex view** of 256 bytes. Type an address and press Go, or page with ◀ ▶.
- **Ranges**: the mapped memory ranges with at least the chosen protection (`r--`, `rw-`, `r-x`, `rwx`). Click one to view it.
- **Scan**: search those ranges for hex bytes (`4d 5a ?? 00`, where `??` matches any byte) or for text. Click a result to see it in the hex view with the match marked. A pattern needs at least two concrete bytes. A scan stops after 500 matches or 8 seconds and says so.
- **Edit** (off by default) lets you write bytes. Switch it on, click the byte where the write starts, and type the new bytes as hex (`90 90`, `0xc3`) or as text. The bytes that would be replaced are outlined in the view and shown beside the new ones; nothing is written until you press **Write**. Up to 4096 bytes go in one write, which must fit inside one mapped range.
- **Writes** lists what you wrote in this process, with the bytes each write replaced. **Revert** puts them back. When two writes cover the same bytes, revert the later one first; Fermion says so if you try the other order. Output records every write and revert with both sets of bytes.

Writing works on data and on code. Code is patched the way Frida patches it, so it works on pages that are not writable, and read-only data is made writable only for the moment of the write. Things to know:

- A write takes effect at once in a running process. Overwriting code a thread is executing, or a pointer something is about to follow, can crash the target.
- The list of writes is kept while Fermion is open and belongs to the process: it is not shown for another process and is not saved. The written bytes stay in the process after you detach.
- Memory that Frida itself allocated (with `Memory.alloc` in a script, for example) is hidden from the Inspector by Frida and can be neither read nor written here.

![Inspector: a text scan and its match in the hex view](Images/fermion-memory.png)

**Disassembly** shows the instructions at an address. Type an address and press Go, or send one here from the address menu (below). Calls are blue, jumps amber and returns red. A call or jump to a fixed address shows where it goes: click that to follow it, and **◀** to come back. **More** continues the listing; it ends at the end of the memory range, or where the bytes stop being instructions. The header names the function and the memory's protection, and memory that is not executable is flagged, since its bytes may not be code.

**Coverage** records which code runs while you use the program. Choose the threads (all of them, including threads that start while recording, or one) and what to record (everything except system libraries, one module, or everything), press **Record**, do the thing you are interested in in the target, and press **Stop**. The view then lists the modules that ran with how many basic blocks and how much code. A recording can be saved in two forms:

- **Save drcov…** writes the standard drcov file. Load it into Lighthouse (IDA Pro, Binary Ninja) or Dragondance (Ghidra) to see the code that ran painted onto the disassembly, or to compare two runs.
- **Save text report…** writes plain text made to be read by a person or handed to a language model: a header saying what was recorded and how to read it, a table of modules, and, for each module, the functions that ran with their offset, block count and bytes. Offsets are relative to the module base, so they can be looked up in any disassembler.

Things to know:

- The program runs slower while recording. Leaving system libraries out (the default) keeps it usable and the result readable. A recording stops by itself after 10 minutes or 2,000,000 blocks (these are the defaults; see [Limits](#settings) in Settings).
- A block is recorded once, the first time it runs. How often it ran is not recorded; use **Follow** on the Threads view for call counts.
- Function names in the text report come from the symbols Frida can find. In a module without debug symbols a block is named after the nearest exported symbol before it, so trust the offsets over the names there. The report says this too.
- Code that is not in any module (code generated at run time by a JIT, for example) is counted but cannot be put in a drcov file, which describes code by module and offset.
- The saved file is written by Fermion's main process to the place you pick; the recording stays available to save until you record again, even after the session ends.

**Watch** shows which code reads or writes some bytes of data. Enter an address and how many bytes (1 to 4,096), or right-click an address anywhere and choose **Watch reads and writes**; press **Watch**, use the program, and press **Stop**. Each place that touched the bytes is listed: whether it read or wrote, the function it is in, how many times it was seen, the last byte it touched and the threads it ran on. Select a place for the call stack of its first access. The list fills in while the watch runs.

A watch is kept in one of two ways, and the line under the toolbar says which:

- **Exact** (Windows, 64-bit and 32-bit programs): the processor's own hardware watchpoints. Every access is counted, nothing about the memory changes, and system calls on it work as usual. It covers a few bytes: two aligned pieces of 1, 2, 4 or 8 bytes (so 8 bytes at an address that is a multiple of 8, or 16 at one that is, but not 8 bytes at an odd address).
- **Sampled** (everything else, up to 4,096 bytes): the page the bytes are on is trapped, and the trap is used up by the first access to the page. Fermion puts it back a few milliseconds later, over and over, so the counts are a lower bound and something that touches the bytes once, right after another access, can be missed.

**Exact when possible** (the default) uses the first where it can and says why when it cannot. **Sampled (page trap)** asks for the second.

Things to know about an exact watch:

- Every thread is given the watchpoints, and a thread that starts later gets them as it starts. Starting a thread takes a little longer meanwhile.
- The address shown for a place is the instruction after the one that touched the bytes; the function name is right either way.
- A read or write made by the kernel on the program's behalf (a `ReadFile` into the bytes, say) is not seen: watchpoints fire for the program's own instructions.
- It uses the processor's four watchpoint slots. A debugger, or a script of yours, that sets hardware breakpoints on the same program will collide with it.
- It stops by itself after 10 minutes or 200,000 accesses (these are the defaults; see [Limits](#settings) in Settings). Each access costs a trap, so bytes touched in a tight loop slow that loop down a lot.
- Handling a trap must not itself touch the watched bytes, or it traps again without end and the program dies. That is why stacks are refused; ordinary heap and global data are fine.

Things to know about a sampled watch:

- Accesses to other bytes on the same page are counted apart and hidden until you press **Show them**. A busy neighbour on the page takes samples away from the bytes you are watching.
- A system call that is handed the watched memory fails while the watch is on (the kernel will not go through the trap). Watch a buffer the program fills itself, not one it passes to `ReadFile` or `read`.
- While the watch runs the Memory view will not read or write that page.
- A Frida script of yours that reads the watched bytes (a hook handler, say) is not listed, and may get an access error instead of the bytes.
- It stops by itself after 10 minutes, and when the memory is freed.

Either way only data can be watched: code is refused (hook it instead), and so is a thread's stack, which the handling of a trap itself uses. There is one watch at a time, and it ends with the session, leaving the program as it was.

**Heap** records the blocks the program allocates and frees, each with the call stack that did it, and tells you which block an address is in or was in. Press **Track**, use the program, then type an address and press **Find block** (or right-click an address anywhere and choose **Find heap block**). The answer is one of:

- **Inside a live block**: its size and start, where in it the address is, and the call stack that allocated it.
- **Inside a block that has been freed**: the same, plus the call stack that freed it. Using that address now is a use after free.
- **Inside a live block whose memory belonged to blocks freed earlier**: the allocator has handed the memory out again, so a pointer kept from before now reaches the new block. Both the new block and the freed ones are shown.
- **Not inside any recorded block**: it was allocated before tracking began, is outside the size range, or is not heap memory.

On Windows, an address nothing was recorded about is also put to Windows itself, which lists the blocks of its heaps. That works with no tracking at all, so **Find block** can be used straight after attaching:

- **Inside a live block that was not recorded**: its size and start, but no call stack, since nobody was watching when it was allocated.
- **In heap memory that is free right now**: a pointer to it is stale. If the block was freed while tracking ran, who freed it is shown as above.
- **Not inside any block in use**: not heap memory, or a small block that was freed (Windows does not always list those as free space).

While tracking runs the view also lists the places that hold the most live memory, each named by its nearest callers outside the allocator, which is a quick way to see what is growing.

Things to know:

- Who allocated and who freed a block is known only for blocks allocated while tracking runs. Start tracking before the step you are interested in.
- Asking Windows takes a few hundredths of a second and holds each heap's lock while it is read, so the program's own allocations wait that long. Elsewhere than Windows there is no such list, and only recorded blocks are known.
- Taking a full call stack for every block slows a program that allocates a lot (node ran three to five times slower here). There are two ways to keep it fast:
  - Give a size range (**Blocks from … to … bytes**; both the same for one exact size) and the other sizes cost almost nothing.
  - Change **Call stacks** from **Full** to **Fast**, which cost nothing that could be measured here. A fast stack is right about the first few frames (who called the allocator) and can have wrong frames mixed in further up, so a block found that way says so. This was measured on Windows only.

  **None** takes no call stacks at all: an address is still matched to its block, with its size and whether it was freed, but not who allocated or freed it. The choice is remembered.
- On Windows the hooks are on `RtlAllocateHeap`, `RtlReAllocateHeap` and `RtlFreeHeap` in `ntdll.dll`, which `HeapAlloc`, `malloc` and `operator new` all end up in. Elsewhere they are on `malloc`, `calloc`, `realloc` and `free`, and on `aligned_alloc`, `memalign` and `posix_memalign` where the C library has them. Memory from `VirtualAlloc` or `mmap` is not seen.
- **Own allocators.** A program that hands out memory from a pool or an arena of its own does not ask the system for each block, so those blocks are not seen unless you name its functions. Open **Own allocators**, add one, and give:
  - the function that allocates, as `module!function`, or `module+0xoffset` for one without a name, and which of its arguments is the size. Its result is taken as the block;
  - optionally the function that frees, and which of its arguments is the block. Without it, blocks are recorded but never seen freed.

  Up to 8 can be named, and they are remembered. What such an allocator takes from the system inside its own call is not counted a second time. A function that takes no size (a pool of equal objects) cannot be described yet.
- Tracking stops by itself after 10 minutes. Up to 200,000 live blocks are recorded and the newest 20,000 freed ones are kept (these are the defaults; see [Limits](#settings) in Settings); the view says when a limit was reached. What was recorded can be looked up until tracking is started again or the session ends.
- A program built without frame pointers or unwind information gives short or wrong call stacks. Trust the first frames more than the last.

**Strings.** Select a module in the Modules view and choose **Strings** (beside Exports and Imports) to list the text in it: ASCII strings and UTF-16 ones, each with its address. Type in the search box to keep the strings that contain what you typed; the search runs in the target once you pause typing. The list shows the first 2,000 and says how many there are in all, so search to narrow it. Code is not searched (its bytes spell things by accident), and a very large module is given 8 seconds: the view says when that cut the search short.

**References** answers "what uses this?". Right-click an address anywhere (a string, a function, a global) and choose **Find references**, or enter one in the References view. It lists:

- the **instructions** that refer to it: calls and jumps to it, and code that takes its address, each shown as disassembled and opening in Disassembly;
- the **pointers** to it: entries of tables and vtables, saved callbacks, each opening in Memory.

Things to know:

- One module is searched: the one the address is in, or the one you name in the **in** field (to find what in `app.exe` calls a function of `kernel32.dll`, say).
- Instructions are found on x86 and x64. A candidate is listed only if it disassembles to an instruction that really reaches the address, so what is listed is right; a short jump inside a function, with a one-byte distance, is not looked for. On other processors only pointers are found.
- A call that goes through a pointer (an import, a virtual call) refers to the pointer, not to the function. Look for references to the pointer's address instead: for an imported function that is its address in the Imports list.
- Up to 200 of each kind are listed, and a large module is given 10 seconds.

**The address menu.** Right-click an address anywhere in Fermion (a register, a backtrace frame, a symbol, a hex row, a scan result, an instruction, a function found in Hooks, a caller of a hooked call) for:

| Item | Does |
| --- | --- |
| **Copy address** | Puts it on the clipboard. |
| **Open in Memory** | Shows it in the hex view. |
| **Open in Disassembly** | Shows the instructions there. |
| **Hook this address** | Places a hook there and opens it in the [Hooks](#hooks) tab. |
| **Find references** | Lists the instructions and pointers in its module that refer to it. |
| **Watch reads and writes** | Hands it to the Watch view, to see which code touches the data there. |
| **Find heap block** | Looks it up in the Heap view: which block it is in, who allocated it, who freed it. |
| **Name this address…** | Gives it a name of your own, shown for that address in every view (see below). |
| **Bookmark** | Saves the place under Inspector → Bookmarks. |

The menu key on the keyboard opens it too, and the arrow keys move through it.

**Names for addresses.** A bookmark's label is also a name for its address, and every view uses it. Choose **Name this address…** in the address menu, type a name, and from then on that address is shown by it: in backtraces, as a call target and as a label above the instruction in Disassembly, in the callers of a hooked call, and in the call stacks of a memory watch or a heap block. An address a little after a named one (within 4 KB, so most likely inside the same function) is shown as the name plus an offset, such as `parse_packet+0x40`.

- A name inside a module is kept as module and offset, so it still fits when the module loads at another address, in a later run or on another machine.
- Your name takes the place of what the target says about the address. In a program without symbols that is usually the nearest export, which can be far away and wrong; the tooltip still shows the address and where it is.
- Rename or remove a name under Inspector → Bookmarks. A label that only repeats the address or the place (the default for a plain bookmark of an address with no symbol) is not used as a name.
- Names belong to the set of hooks and bookmarks of the program you are attached to.

**Bookmarks** are places you saved with the address menu. Each has a name and a note you can edit in place, and opens in Memory or Disassembly. A bookmark inside a module is kept as module and offset, so it points at the same code or data when the module is loaded at another address, in a later run or another process; the row shows where that is now, or says the module is not loaded in this process. Bookmarks are saved automatically, in the set of the program they were made in (see **Set** under [Hooks](#hooks)), and are listed with or without a session.

**Threads** lists each thread with its state and where it is. Select one for its register values and a backtrace with symbol names. Click a register value or a frame to open that address in Memory. Register values are a snapshot from the last refresh.

**Follow** (on a selected thread) uses Frida's Stalker to count the calls that thread makes. Press it, let the thread run, then press **Stop**: the functions it called are listed, most-called first, and clicking one opens it in Memory. Only one thread can be followed at a time, and a follow ends by itself after 15 seconds. Following is much heavier than the other views: the thread runs through instrumented copies of its code, so it is slower while followed, and, as with tracing, a fragile target may not tolerate it.

The menu beside **Follow** sets what is followed:

| Choice | What Stalker follows |
| --- | --- |
| **Follow everything** | All the code the thread runs. |
| **Skip system libraries** | Everything except modules under the system directories (`C:\Windows`, `/usr/lib`, `/System`, …). |
| **Only one module** | The module you name (suggestions come from the loaded modules), plus code that belongs to no module, such as JIT-compiled code. |

A call *into* code that is left out is still counted; what that code does inside is not. Leaving code out makes the thread run faster while it is followed and keeps the result to the code you care about. Code that a skipped library calls back into (a callback, for instance) is not seen either.

Above the result, **Filter functions** narrows the list by name, module or address, **By module** groups the functions under their modules with each module's call and function totals (click a module to open it), and the disk button saves the functions shown as a CSV file. Module totals count every function the thread called, including those beyond the 300 most-called that are listed.

An address outside every readable range is refused rather than read. That includes stack guard pages, which must not be touched.

## .NET

The **.NET** tab inspects a managed (.NET) program: it lists the types and methods a target holds, hooks a method to watch its calls with the arguments and return value decoded by type, and reads a class's static values. It works with both **.NET Framework** and modern **.NET** (Core / 5+), on **Windows, 64-bit targets**.

![The .NET tab: a cross-assembly name search, a type's methods with their badges and signatures, and a hooked method](Images/fermion-dotnet.png)

- **Runtime.** On attach, the tab reports which .NET runtime the process is running (or that it is not a .NET program). This only looks at the loaded modules; nothing is loaded into the target.
- **Load .NET helper.** Browsing needs Fermion's small managed helper in the target. **Load .NET helper** asks the runtime already running there to load it (through `mscoree` on .NET Framework, `hostfxr` on modern .NET). This is the one action in the tab that changes the target, so it is deliberate — nothing is loaded until you press it. The helper stays until the program exits.
- **Browse.** After loading, drill **assemblies → types → methods**. Each level has a filter; a method shows a static/instance badge, modifier badges (virtual / abstract / generic / async) and its full signature, and **Hook** is disabled for a method that can't be hooked. A type row expands to show its kind, base class and interfaces. Nothing is compiled while you browse.
- **Search.** The search box finds types, methods, fields and properties by name across *every* loaded assembly, so you don't need to know where something lives. Toggle the **depth** (Types / Methods / Fields / Properties) to narrow what's searched; a result clicks through into the browser at its type. Search only reads metadata — nothing is loaded or run. Long result sets are capped, with a note when they are.
- **Hook.** **Hook** on a method places an interceptor on its native entry. Each call is listed with its arguments and return value shown by declared type — strings as text, `bool` as true/false, numbers and `char` as themselves, `this` for instance methods, and other objects as their type and address. The **Hooked** list shows each hook with a running call count and an × to remove it.
- **Static values.** The **Statics** toggle on a type reads its static fields and properties on demand, without a hook. A value that is a complex object can be expanded one level to its instance fields. Reading static values does not change the target's behaviour.
- **Export.** **Export** writes a JSON snapshot of the current view (the list on screen) and the hook call log to a file you choose. It writes to your disk only; the target is untouched.

What it does not do, for now:

- **Inlined or very small methods** can't be hooked — there is no separate entry to attach to. A method the runtime inlined into its caller never reaches a hook.
- **Floating-point** arguments and return values aren't shown (they travel in registers the hook doesn't read); they read as *(floating-point, not shown)*.
- **Object fields at a hook** aren't expanded. A managed object can move in memory during a call, so Fermion shows an object argument as its type and address rather than reading its fields from that pointer. Static object values are read safely by the helper and *can* be expanded.
- **Single-file** and **native-AOT** programs aren't supported (there is no separate runtime to load the helper through), nor are 32-bit targets or platforms other than Windows.

The helper is a small managed library built from `Fermion/dotnet/helper` by `npm run build:dotnet` and shipped beside the app; it is loaded only when you press **Load .NET helper**.

## Graph

Traces one exported function and draws what it calls.

![Graph: the calls made inside CreateFileW](Images/fermion-graph.png)

1. Enter a **module** and one of its **exported functions**. Both boxes suggest names from the attached process. The module can be left empty to look the function up across all modules.
2. Press **Trace**. Each time the function runs, the calls made inside it are drawn as a graph: a node is a function (`module!symbol`), an arrow is a call, and `×3` on an arrow means it happened three times. The traced function is green and the last function called is red.
3. Press **Stop** to end the trace.

Things to know:

- **Tracing replaces your script.** While a trace runs, the script from the Editor is unloaded and Fermion's tracer is loaded in its place. Stop reloads the Editor's script.
- A trace follows the thread that entered the function until it returns. Work the function hands to another thread is not shown, and two runs of the same function can produce different graphs.
- A function that is called very often is sampled (at most one graph every 0.75 seconds) rather than traced on every call, and a graph is cut off at 400 distinct calls and says so.
- Zoom with − and +, or press **Fit** to shrink the whole graph into the pane. **Save** writes the graph as an SVG file.
- Tracing uses Frida's Stalker, which is heavy. It can slow the target noticeably and, as with any tracing, can destabilise it.

## Remote and USB devices

The **Device** list shows the devices Frida can see: `local`, and USB devices or emulators running `frida-server`.

To reach a `frida-server` over the network, type its address in **Remote host:port** under the device list (for example `192.168.1.20:27042`, or just the host for the default port) and press the + button or `Enter`. It is added to the device list and selected. Selecting another device removes it again.

## Keyboard shortcuts

| Keys | Action |
|---|---|
| `Ctrl-S` | Save the script |
| `Ctrl-O` | Open a script |
| `Ctrl-T` | Reload the script into the attached process |
| `Ctrl-,` | Open Settings |
| `Alt-C` | Clear Output |
| `Tab` (REPL) | Complete the name at the cursor |
| `Enter` / `Shift+Enter` (REPL) | Run the entry / new line |
| `↑` / `↓` (REPL, Output search) | Earlier / later entries; in the REPL, move through listed completions |
| `Esc` (REPL, while an entry runs) | Cancel the entry |
| Right-click an address | The address menu: copy, open in Memory or Disassembly, hook, watch, find its heap block |
| `Esc` (Output search, REPL completions) | Clear / dismiss |

On macOS use `Cmd` in place of `Ctrl`. `F5` and `Ctrl-R` are disabled on purpose: reloading the window would drop the session.

## Settings

Open **Settings** with the gear at the bottom of the rail, or with `Ctrl-,`. It is a dialog with six sections listed on the left; `Esc`, the close button or a click outside closes it. Changes apply as you make them and are remembered.

| Section | Setting | What it changes |
| --- | --- | --- |
| **Appearance** | Color theme | See [Themes](#themes). The arrow keys move from card to card and apply each as they go. |
| | Data font | The fixed-width text outside the editor and Output: addresses, hex dumps, tables, the status bar. |
| **Editor** | Font, font size | The script editor, 9 to 24 pixels. Hook handlers are shown two sizes smaller. |
| | Line spacing | Compact, normal or relaxed. |
| | Line numbers, minimap | Whether each is shown. |
| | Wrap long lines | How the editor starts; the **Wrap** button above the editor still switches it for the moment. |
| | Tab width | 2, 4 or 8 columns. A script that is already indented keeps its own. |
| | Show spaces and tabs | Never, in the selection, or always. |
| | Cursor | Line, block or underline. |
| **Output** | Font, font size, line spacing, cursor | The Output pane, and the detached Output window. |
| **Inspector** | Text size | Everything in the Inspector, in four sizes. |
| | Coverage records, Follow goes into, Memory watch | What each view starts with in a new session. |
| | Auto refresh every | How often **Auto** on Threads and Memory re-reads, 1 to 30 seconds. |
| **Session** | Catch child processes when Fermion starts | Whether that box is already ticked. |
| **Limits** | REPL entry may run for | 5 to 600 seconds (20). |
| | Recordings stop after | Coverage, a memory watch and heap tracking: 1 to 60 minutes (10). |
| | Coverage holds | 500,000 to 5 million distinct blocks (2 million). |
| | An exact memory watch counts | 50,000 to 2 million accesses (200,000). |
| | Heap tracking records, remembers | Up to 500,000 live blocks (200,000) and 200,000 freed ones (20,000). |

**Font size** has minus and plus buttons, which repeat while held. With the field focused the arrow keys step by one, `PageUp` and `PageDown` by two, and `Home` and `End` go to the limits. A number can also be typed.

**Fonts.** IBM Plex Mono is built in. The list also offers the common fixed-width fonts that are installed on this computer, and the system's own; **Another installed font...** takes any family by name. Fermion does not download fonts. A family that is not installed is said so and the built-in font is used; one that is not fixed-width works, with a warning that columns will not line up. The Editor and Output sections show a sample in the chosen font, size and spacing.

**Limits** apply to the next REPL entry or the next recording that is started. Higher ones cost the target memory and time. They are enforced outside the window, which cannot set one beyond the ranges above.

**Reset.** A dot marks a setting that differs from its default, and the section it is in; click the dot to put that one setting back. **Reset** *section* and **Reset everything** are at the bottom, and either can be undone for a few seconds. Resetting does not change the color theme.

Preferences are kept on this computer, in the window's own storage: they are not sent to the target, and a stored value that is not a valid choice is replaced by the default.

## Themes

The Appearance section has the color theme. There are 16, dark and light, each shown in its own colors, and each one restyles the whole app: editor, Output, panels and window frame. The default, Kuroir, is the original Fermion look. The choice is remembered.

![Settings, Appearance: the color themes](Images/fermion-themes.png)

## Writing scripts for Frida 17

Fermion ships Frida 17, which removed some long-standing APIs. Scripts written for older versions need small changes:

| Older scripts | Frida 17 |
|---|---|
| `Module.findExportByName('kernel32.dll', 'CreateFileW')` | `Process.getModuleByName('kernel32.dll').findExportByName('CreateFileW')` |
| `Module.getExportByName(mod, sym)` | `Process.getModuleByName(mod).getExportByName(sym)` |
| `Module.findExportByName(null, 'malloc')` | `Module.findGlobalExportByName('malloc')` |
| `Module.findBaseAddress(mod)` / `Module.getBaseAddress(mod)` | `Process.findModuleByName(mod).base` / `Process.getModuleByName(mod).base` |
| `Memory.readUtf16String(p)`, `Memory.writeU32(p, v)`, … | `p.readUtf16String()`, `p.writeU32(v)`, … |

The `Java`, `ObjC` and `Swift` bridges are also no longer built into the Frida runtime, so `Java.perform(...)` is not available to a plain script loaded here. A script that needs one installs it under [Packages](#packages) and imports it, for example `import ObjC from 'frida-objc-bridge';`. Fermion's own tabs do not use the bridges yet, so Android and iOS targets are not otherwise supported.

The scripts in [`Examples`](Examples) have been updated to the Frida 17 export-lookup API. Several of them depend on a specific Windows build or target program, as their headers say.

## FAQ

### Windows

  * **Q**: I need to inject a SYSTEM level process, how can I do that?
    * **A**: Fermion needs to run as Administrator with `SeDebugPrivilege`. Launch PowerShell as Administrator and start Fermion from there. Running Fermion itself as SYSTEM (for example through psexec) has caused Electron to freeze since Electron 8.

### Linux

  * **Q**: I can't attach to a running process?
    * **A**: The kernel's ptrace restrictions usually block it; the error appears in Output. Run Fermion or the Frida server as `root`, or relax the restriction with `sudo sysctl kernel.yama.ptrace_scope=0`.

### General

  * **Q**: My old script fails with `TypeError: not a function`.
    * **A**: It most likely uses an API that Frida 17 removed. See [Writing scripts for Frida 17](#writing-scripts-for-frida-17).

  * **Q**: Why can't the REPL see the variables in my script?
    * **A**: Every Frida script has its own JavaScript scope, and the REPL is a separate script from the one in the Editor. Define what you want to explore at the prompt, or have your script `send()` or `console.log` it.

  * **Q**: I want to build Fermion against a newer Electron or Frida. Do I need to match a specific Electron prebuild?
    * **A**: No. Frida 17's Node bindings ship runtime-agnostic N-API prebuilds, so bump the versions in `Fermion/package.json` and reinstall.

  * **Q**: Where are my hooks and bookmarks kept?
    * **A**: In `workspace.json` in Fermion's data folder (`%APPDATA%\fermion` on Windows, `~/.config/fermion` on Linux, `~/Library/Application Support/fermion` on macOS). It is written a moment after each change. Delete it to start clean.
  * **Q**: Where do the editor's type definitions, the REPL's `help` text and the Docs window come from?
    * **A**: All three come from `node_modules/@types/frida-gum/index.d.ts`, so they describe the Frida that is installed. The index behind `help` and the Docs window is generated from it during `npm run build`.

  * **Q**: Tracing made the target slow or unstable.
    * **A**: Call tracing is resource intensive. Fermion samples hot functions and caps the size of a graph, but tracing a function that does a great deal of work can still stall or crash a process. Prefer narrower functions.

## Development

Fermion is an Electron app with a strict split between its two halves:

- **Main process** (`Fermion/core.js`, `Fermion/src/frida-service.js`): owns Frida and every privileged operation.
- **Renderer** (`Fermion/src/ui`, React + TypeScript + Redux Toolkit): the interface. It runs with `contextIsolation` on and `nodeIntegration` off, and reaches the main process only through the `window.fermion` bridge defined in `Fermion/src/preload-api.js`. Frida operations go through one allow-list in `Fermion/src/frida-ipc.js`.

The renderer shows text produced by the process being instrumented, so it is treated as untrusted: arguments are validated in the main process, and target-supplied strings are never inserted as HTML.

Fermion's own helper scripts, which run inside the target, live in `Fermion/src/tools`: `repl-agent.js` (REPL), `hooks-agent.js` (Hooks), `inspector-agent.js` (Inspector) and `trace.js` (Graph).

From the `Fermion` folder:

| Command | What it does |
|---|---|
| `npm run build` | Bundles the interface and generates the REPL help index |
| `npm run watch` | Rebuilds the interface on change |
| `npm start` | Builds, then launches the app |
| `npm run typecheck` | TypeScript check |
| `npm run lint` | ESLint |
| `npm run test:unit` | Component tests (Vitest) |
| `node --test src/*.test.js` | Main-process and agent unit tests |
| `node scripts/ui-smoke.js` | Launches the real app and checks that it renders |
| `node scripts/ui-test-*.js` | End-to-end tests that drive the real app (terminal, toolbar, dialogs, editor files, packages, TypeScript, coverage, memory watch, heap tracking, names for addresses, strings and references, hook presets, settings, detach, process tree, REPL, hooks, inspector, graph, launch, child processes, saved hooks and bookmarks, attach), plus `ui-test-workflow.js`, one session that uses them together |
| `node scripts/docs-screenshots.js` | Regenerates the screenshots in this README (Windows) |

The end-to-end tests that attach to a process report `SKIP` where the operating system forbids attaching, which includes GitHub's Linux runners. They run in full on a machine that can attach.

### Cutting a release (maintainers)

Releases are intentional and maintainer-driven. Pushing a version tag runs [`.github/workflows/release.yml`](.github/workflows/release.yml), which builds Windows, Linux and macOS (arm64) packages, launches each one to check that it starts and renders, and publishes a GitHub release with the zipped artifacts:

```
# bump "version" in Fermion/package.json, commit, then:
git tag v2.1.5
git push origin v2.1.5
```

## Notes

### ChangeLog

Version-by-version changes are in the [changelog](CHANGELOG.txt). Ideas that may come next are in the [roadmap](ROADMAP.md).

### Call to action

If Fermion is useful in your work, pull requests, bug reports and feature requests are welcome.

### Roadmap

* ~~Implement a more complete device manager interface.~~
* ~~UI re-design.~~
* ~~More native tools built on top of Fermion~~ (REPL, Process tree, Inspector).
* ~~Follow a thread with Stalker from the Inspector.~~
* ~~Cancel a running REPL entry.~~
* ~~Scripts can import npm packages, including the Java, ObjC and Swift bridges.~~
* Android and iOS support in Fermion's own tabs (Hooks search for Java and ObjC methods, device-side helpers).

### Special thanks

* [Ruben Boonen (@FuzzySec)](https://twitter.com/FuzzySec), who created Fermion.
* [Ole André V. Ravnås](https://twitter.com/oleavr) for Frida, and for his patience answering questions about Frida, NodeJS and Monaco.
* [mattahan](https://www.deviantart.com/mattahan), whose Buuf icon is used for the Windows package.
* @MiscMisty, @lez0sec and @berkayyildi for contributing time and code to Fermion.
