/*
 * ADAPT - Frida API tracing agent (Frida 17 API).
 *
 * The Python side (adapt/plugins/dynamic/_frida_tracer.py) prepends
 *     const ADAPT_OPTIONS = {...};
 * to this file before loading it into every traced process.
 *
 * Every interesting call becomes a record
 *     {t, pid, tid, api, cat, caller, caller_sys, args{}, ret}
 * that is batched and sent to Python as
 *     {type: 'adapt', event: 'batch', pid, calls: [...], stats: {...}}
 */
'use strict';

const OPT = (typeof ADAPT_OPTIONS !== 'undefined' && ADAPT_OPTIONS) ? ADAPT_OPTIONS : {};
const SLEEP_SKIP_MS = num(OPT.sleep_skip_ms, 3000);
const SLEEP_SHORT_MS = num(OPT.sleep_short_ms, 100);
const MAX_STRING = num(OPT.max_string, 1024);
const MAX_PER_API = num(OPT.max_calls_per_api, 500);
const MAX_TOTAL = num(OPT.max_total_calls, 100000);
const BATCH_MS = num(OPT.batch_ms, 250);
const BATCH_SIZE = num(OPT.batch_size, 200);
const KEYSTATE_LIMIT = num(OPT.keystate_report_limit, 20);
const SYSFILTER = OPT.filter_system_callers !== false;
const ALL_CATS = ['process', 'injection', 'file', 'registry', 'network', 'sync', 'service', 'crypto',
                  'anti_analysis', 'discovery', 'privilege', 'loading', 'input', 'sleep'];
const CATS = new Set((Array.isArray(OPT.categories) && OPT.categories.length) ? OPT.categories : ALL_CATS);

const PS = Process.pointerSize;
const IS64 = PS === 8;
const PID = Process.id;
const PNULL = ptr(0);

function num(v, d) { const n = Number(v); return (v === undefined || v === null || isNaN(n)) ? d : n; }

/* ------------------------------------------------------------------ state */
let pending = [];
const stats = { total: 0, dropped: 0, sleep_skipped: 0, sleep_total_ms: 0, keystate_calls: 0,
                dropped_per_api: {}, hooks: 0, hook_failures: 0 };
const perApi = {};
let errorsSent = 0;
let disposed = false;

function sendError(where, e) {
  if (errorsSent >= 50) return;
  errorsSent++;
  try { send({ type: 'adapt', event: 'error', pid: PID, where: String(where), message: String(e && e.stack ? e.stack : e) }); } catch (_) { }
}

/* force: also send when nothing is pending (final stats on flush/dispose) */
function flush(force) {
  if (pending.length === 0 && force !== true) return;
  const calls = pending;
  pending = [];
  try {
    send({ type: 'adapt', event: 'batch', pid: PID, calls: calls, stats: stats });
  } catch (e) { /* runtime going away */ }
}

/* record a call; returns true when it was stored */
function emit(ctx, api, cat, args, ret, extra) {
  if (disposed) return false;
  const n = (perApi[api] || 0) + 1;
  perApi[api] = n;
  if (n > MAX_PER_API || stats.total >= MAX_TOTAL) {
    stats.dropped++;
    stats.dropped_per_api[api] = (stats.dropped_per_api[api] || 0) + 1;
    return false;
  }
  stats.total++;
  const rec = { t: Date.now() / 1000, pid: PID, tid: ctx ? ctx.threadId : Process.getCurrentThreadId(), api: api, cat: cat,
                caller: ctx ? ctx._caller : null, caller_sys: ctx ? !!ctx._callerSys : false, args: args || {}, ret: ret };
  if (extra) for (const k in extra) rec[k] = extra[k];
  pending.push(rec);
  if (pending.length >= BATCH_SIZE) flush();
  return true;
}

const flushTimer = setInterval(flush, BATCH_MS);

/* ---------------------------------------------------------------- helpers */
function isNull(p) { try { return p === null || p === undefined || p.isNull(); } catch (_) { return true; } }
function clip(s) {
  if (s === null || s === undefined) return null;
  s = String(s);
  return s.length > MAX_STRING ? s.substring(0, MAX_STRING) + '...' : s;
}
function wstr(p, len) {
  if (isNull(p)) return null;
  try { return clip(len !== undefined && len >= 0 ? p.readUtf16String(len) : p.readUtf16String()); } catch (_) { return null; }
}
function astr(p, len) {
  if (isNull(p)) return null;
  try { return clip(len !== undefined && len >= 0 ? p.readAnsiString(len) : p.readAnsiString()); } catch (_) { return null; }
}
function str(p, wide) { return wide ? wstr(p) : astr(p); }
/* try/catch: a hook that fires while the script is torn down can see
 * half-finalized NativePointer objects (TypeError: not a function) */
function u32(p) { try { return p.toUInt32 ? p.toUInt32() : (Number(p) >>> 0); } catch (_) { return 0; } }
function i32(p) { try { return p.toInt32 ? p.toInt32() : (Number(p) | 0); } catch (_) { return 0; } }
function hex(p) { try { return p.toString(); } catch (_) { return null; } }
function bool(r) { return u32(r) !== 0 ? 1 : 0; }
function readU32(p) { try { return p.readU32(); } catch (_) { return null; } }
function readPtr(p) { try { return p.readPointer(); } catch (_) { return null; } }
function bytesHex(p, n) {
  if (isNull(p) || !n) return '';
  try {
    const a = new Uint8Array(p.readByteArray(Math.min(n, 64)));
    let s = '';
    for (let i = 0; i < a.length; i++) s += (a[i] < 16 ? '0' : '') + a[i].toString(16);
    return s;
  } catch (_) { return ''; }
}
function isWide(name) { return !/A$/.test(name) && !/ExA$/.test(name); }

/*
 * LOADER-LOCK SAFETY
 * Code that runs inside a hook must never enumerate modules, look a module up
 * by address or name, or resolve exports (Process.findModuleBy*, ModuleMap
 * update(), Module.findExportByName ...). On Windows these need the loader
 * lock, while a thread that already holds the loader lock (DllMain, DLL load
 * notifications, CLR start-up) and enters one of our hooks waits for the JS
 * lock held by that hook: both threads deadlock (seen as powershell.exe
 * hanging forever). Module ranges and native helpers are therefore kept in
 * JS-side tables that are maintained from the module observer, and hooks only
 * read those tables.
 * The module observer itself must not call into the loader either: with the
 * parallel loader of Windows 10+, GetProcAddress (= Module.findExportByName)
 * on a DLL that is still being loaded waits for the load to finish, while the
 * loading thread waits for the JS lock to deliver its own load notification.
 * Exports are therefore resolved by reading the PE export directory straight
 * from memory (findExport below).
 * Never hook the process-exit path behind the point where the other threads
 * are killed (NtTerminateProcess, LdrShutdownProcess): it runs with the
 * loader lock held after all other threads, including Frida's, are gone.
 * The only exit hook is onProcessExit on the ENTRY of RtlExitUserProcess: no
 * lock is held there yet and every thread is still alive. It sends the last
 * batch and removes all of our hooks, so that no thread is killed while it
 * is inside our interceptor (Frida's agent could then spin forever in its
 * DLL_PROCESS_DETACH handler; the host kills such processes after a few
 * seconds - FridaTracer.reap_exit_hangs).
 */

/* native helpers: resolved when their module is (or becomes) loaded */
const NATIVE_DEFS = [
  ['kernelbase.dll', 'GetProcessId', 'uint32', ['pointer']],
  ['kernelbase.dll', 'GetProcessIdOfThread', 'uint32', ['pointer']],
  ['kernelbase.dll', 'GetFullPathNameW', 'uint32', ['pointer', 'uint32', 'pointer', 'pointer']],
  ['ntdll.dll', 'NtQueryKey', 'uint32', ['pointer', 'int', 'pointer', 'uint32', 'pointer']],
  ['ws2_32.dll', 'getsockopt', 'int', ['pointer', 'int', 'int', 'pointer', 'pointer']]
];
const natives = {};
function resolveNatives(m, lname) {
  for (let i = 0; i < NATIVE_DEFS.length; i++) {
    const d = NATIVE_DEFS[i];
    if (d[0] !== lname) continue;
    let f = null;
    try {
      const a = findExport(m, d[1]);
      if (a !== null) f = new NativeFunction(a, d[2], d[3]);
    } catch (_) { f = null; }
    natives[d[0] + '!' + d[1]] = f;
  }
}
function dropNatives(lname) {
  for (let i = 0; i < NATIVE_DEFS.length; i++) {
    if (NATIVE_DEFS[i][0] === lname) delete natives[lname + '!' + NATIVE_DEFS[i][1]];
  }
}
/* lookup only - never resolves anything (see LOADER-LOCK SAFETY) */
function nf(mod, name) { return natives[mod + '!' + name] || null; }

/*
 * Export lookup that reads the module's PE export directory from memory
 * instead of calling GetProcAddress (see LOADER-LOCK SAFETY). The name table
 * is sorted (the Windows loader binary-searches it too). Forwarded exports
 * return null: the DLL they forward to is hooked directly.
 */
const exportDirs = {};
function exportDir(m) {
  const k = m.base.toString();
  if (k in exportDirs) return exportDirs[k];
  let d = null;
  try {
    const b = m.base;
    const nt = b.add(b.add(0x3C).readU32());
    if (nt.readU32() === 0x4550) {                                    // 'PE\0\0'
      const dd = nt.add(nt.add(0x18).readU16() === 0x20B ? 0x88 : 0x78);  // DataDirectory[EXPORT]
      const rva = dd.readU32(), size = dd.add(4).readU32();
      if (rva !== 0 && size !== 0) {
        const e = b.add(rva);
        d = { rva: rva, size: size, nFuncs: e.add(0x14).readU32(), nNames: e.add(0x18).readU32(),
              funcs: b.add(e.add(0x1C).readU32()), names: b.add(e.add(0x20).readU32()), ords: b.add(e.add(0x24).readU32()) };
      }
    }
  } catch (_) { d = null; }
  exportDirs[k] = d;
  return d;
}
function findExport(m, name) {
  const d = exportDir(m);
  if (d === null) return null;
  try {
    let lo = 0, hi = d.nNames - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const s = m.base.add(d.names.add(mid * 4).readU32()).readCString();
      if (s === name) {
        const ord = d.ords.add(mid * 2).readU16();
        if (ord >= d.nFuncs) return null;
        const f = d.funcs.add(ord * 4).readU32();
        if (f === 0 || (f >= d.rva && f < d.rva + d.size)) return null;   // empty slot / forwarder
        return m.base.add(f);
      }
      if (s < name) lo = mid + 1; else hi = mid - 1;
    }
  } catch (_) { }
  return null;
}

/* ------------------------------------------------------------- caller info */
const ntdllPath = Process.getModuleByName('ntdll.dll').path.toLowerCase();
const WINDIR = (function () {
  const m = /^(.*?\\)(system32|syswow64|sysnative)\\/i.exec(ntdllPath);
  return m ? m[1] : 'c:\\windows\\';
})();
const mainPath = (Process.mainModule ? Process.mainModule.path : '').toLowerCase();

/* JS-side module table sorted by base: {base, end, name, sys} */
const modTable = [];
function modIndex(base) {           // first index whose base >= base
  let lo = 0, hi = modTable.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (modTable[mid].base.compare(base) < 0) lo = mid + 1; else hi = mid;
  }
  return lo;
}
function modAdd(m) {
  const p = String(m.path || m.name).toLowerCase();
  const e = { base: m.base, end: m.base.add(m.size), name: m.name, sys: p.startsWith(WINDIR) && p !== mainPath };
  const i = modIndex(e.base);
  if (i < modTable.length && modTable[i].base.equals(e.base)) modTable[i] = e;
  else modTable.splice(i, 0, e);
}
function modRemove(m) {
  const i = modIndex(m.base);
  if (i < modTable.length && modTable[i].base.equals(m.base)) modTable.splice(i, 1);
}
function modFind(addr) {
  if (isNull(addr)) return null;
  try {
    let lo = 0, hi = modTable.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const e = modTable[mid];
      if (addr.compare(e.base) < 0) hi = mid - 1;
      else if (addr.compare(e.end) >= 0) lo = mid + 1;
      else return e;
    }
  } catch (_) { }
  return null;
}
function callerOf(ctx) {
  const m = modFind(ctx.returnAddress);
  ctx._caller = m !== null ? m.name : null;
  ctx._callerSys = m !== null ? m.sys : false;
}

/* ------------------------------------------------------------ hook engine */
/*
 * def(cat, fam, modules, names, factory, opts)
 *   factory(name) -> {enter(args), leave(retval)} executed with the Frida
 *   invocation context as `this`. Calls of the same family nested deeper on
 *   the same thread (A -> W forwards, kernel32 stubs -> KernelBase) are not
 *   reported twice. opts.sys: drop calls whose caller is a system DLL.
 */
const specs = [];
const hookedAddrs = new Set();
const hookFailures = [];
const famGuards = {};
const DEBUG_HOOKS = OPT.debug_hooks === true;
const hookList = [];

function def(cat, fam, mods, names, factory, opts) {
  if (!CATS.has(cat)) return;
  specs.push({ cat: cat, fam: fam, mods: mods.map(function (m) { return m.toLowerCase(); }), names: names,
               factory: factory, sys: !!(opts && opts.sys) });
}

function install(spec, name, addr) {
  const cb = spec.factory(name);
  const fam = spec.fam;
  const sys = spec.sys;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      if (disposed || Cloak.hasCurrentThread()) { this._skip = true; return; }
      if (fam) {
        let g = famGuards[this.threadId];
        if (g === undefined) { g = {}; famGuards[this.threadId] = g; }
        const cur = g[fam];
        const d = this.depth;
        if (cur !== undefined && cur < d) { this._skip = true; return; }
        g[fam] = d;
        this._fam = fam;
      }
      callerOf(this);
      if (sys && SYSFILTER && this._callerSys) { this._skip = true; return; }
      if (cb.enter) {
        try {
          if (cb.enter.call(this, args, name) === false) this._skip = true;
        } catch (e) { this._skip = true; sendError(name + '/enter', e); }
      }
    },
    onLeave: function (retval) {
      if (this._fam) {
        const g = famGuards[this.threadId];
        if (g !== undefined && g[this._fam] === this.depth) delete g[this._fam];
      }
      if (this._skip || !cb.leave) return;
      try { cb.leave.call(this, retval, name); } catch (e) { sendError(name + '/leave', e); }
    }
  });
}

/*
 * Interceptor.attach() follows jmp thunks at the start of a function (e.g. the
 * kernel32/advapi32 stubs that jump into KernelBase) and attaches to the final
 * target, so a stub and its implementation would end up as two listeners on
 * the same code and report every call twice. Resolve the thunk ourselves,
 * hook the final target once and de-duplicate on its address. Resolution
 * stops at addresses we already hooked (their first bytes are now Frida's
 * own jmp to the trampoline). The 32-bit hot-patchable stub form
 * (mov edi,edi; push ebp; mov ebp,esp; pop ebp; jmp [abs]) is resolved too.
 */
function addS(p, n) { return n >= 0 ? p.add(n) : p.sub(-n); }
const X86_STUB = [0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xFF, 0x25];
function isX86Stub(p) {
  for (let i = 0; i < X86_STUB.length; i++) if (p.add(i).readU8() !== X86_STUB[i]) return false;
  return true;
}
function resolveThunk(addr) {
  let a = addr;
  for (let hop = 0; hop < 6; hop++) {
    if (hookedAddrs.has(a.toString())) break;
    let next = null;
    try {
      let p = a;
      let b = p.readU8();
      if (b === 0xE9) next = addS(p.add(5), p.add(1).readS32());
      else if (b === 0xEB) next = addS(p.add(2), p.add(1).readS8());
      else if (!IS64 && b === 0x8B && isX86Stub(p)) next = ptr(p.add(8).readU32()).readPointer();
      else {
        if (IS64 && (b & 0xF0) === 0x40) { p = p.add(1); b = p.readU8(); }   // REX prefix
        if (b === 0xFF && p.add(1).readU8() === 0x25) {
          const disp = p.add(2).readS32();
          next = (IS64 ? addS(p.add(6), disp) : ptr(disp >>> 0)).readPointer();
        }
      }
      if (next !== null && !next.isNull()) next.readU8();   // must be readable code
    } catch (_) { next = null; }
    if (next === null || next.isNull()) break;
    a = next;
  }
  return a;
}

function hookModule(m) {
  const lname = m.name.toLowerCase();
  for (let i = 0; i < specs.length; i++) {
    const spec = specs[i];
    if (spec.mods.indexOf(lname) < 0) continue;
    for (let j = 0; j < spec.names.length; j++) {
      const name = spec.names[j];
      const addr = findExport(m, name);
      if (addr === null) continue;
      const target = resolveThunk(addr);
      const key = target.toString();
      if (hookedAddrs.has(key)) continue;
      hookedAddrs.add(key);
      try {
        install(spec, name, target);
        stats.hooks++;
        if (DEBUG_HOOKS) hookList.push(lname + '!' + name + '@' + addr + (key !== addr.toString() ? '->' + key : ''));
      } catch (e) {
        stats.hook_failures++;
        if (hookFailures.length < 30) hookFailures.push(lname + '!' + name + ': ' + e.message);
      }
    }
  }
}

/* ------------------------------------------------------------ handle maps */
const procHandles = {};    // hProcess -> pid
const threadHandles = {};  // hThread -> pid
function hkey(h) { return h.toString(); }
function isPseudoProcess(h) { return h.equals(ptr(-1)); }

function pidOfProcess(h) {
  if (isNull(h)) return null;
  if (isPseudoProcess(h)) return PID;
  const k = hkey(h);
  if (k in procHandles) return procHandles[k];
  const f = nf('kernelbase.dll', 'GetProcessId');
  if (f) { try { const p = f(h); if (p) { procHandles[k] = p; return p; } } catch (_) { } }
  return null;
}
function pidOfThread(h) {
  if (isNull(h)) return null;
  if (h.equals(ptr(-2))) return PID;
  const k = hkey(h);
  if (k in threadHandles) return threadHandles[k];
  const f = nf('kernelbase.dll', 'GetProcessIdOfThread');
  if (f) { try { const p = f(h); if (p) { threadHandles[k] = p; return p; } } catch (_) { } }
  return null;
}
function remote(pid) { return pid !== null && pid !== PID; }

/* executable page protections */
function isExec(prot) { return (prot & 0xF0) !== 0; }
const PROT_NAMES = { 0x01: 'NOACCESS', 0x02: 'READONLY', 0x04: 'READWRITE', 0x08: 'WRITECOPY', 0x10: 'EXECUTE',
                     0x20: 'EXECUTE_READ', 0x40: 'EXECUTE_READWRITE', 0x80: 'EXECUTE_WRITECOPY' };
function protName(p) { return PROT_NAMES[p & 0xFF] || ('0x' + (p >>> 0).toString(16)); }

/* ================================================================ PROCESS */
function procInfoLeave(piIndex, appIndex, cmdIndex, flagsIndex, cwdIndex) {
  return function (name) {
    const wide = !/A$/.test(name);
    return {
      enter: function (args) {
        this.a = {
          app: appIndex >= 0 ? str(args[appIndex], wide) : null,
          cmdline: cmdIndex >= 0 ? str(args[cmdIndex], wide) : null,
          cwd: cwdIndex >= 0 ? str(args[cwdIndex], wide) : null,
        };
        const flags = u32(args[flagsIndex]);
        this.a.flags = '0x' + flags.toString(16);
        this.a.suspended = (flags & 0x4) ? 1 : 0;
        this.pi = args[piIndex];
      },
      leave: function (retval) {
        const ok = bool(retval);
        if (ok && !isNull(this.pi)) {
          const hp = readPtr(this.pi), ht = readPtr(this.pi.add(PS));
          const cpid = readU32(this.pi.add(2 * PS)), ctid = readU32(this.pi.add(2 * PS + 4));
          this.a.child_pid = cpid;
          this.a.child_tid = ctid;
          if (hp !== null && cpid) procHandles[hkey(hp)] = cpid;
          if (ht !== null && cpid) threadHandles[hkey(ht)] = cpid;
        }
        if (!ok) this.a.error = this.lastError;
        emit(this, name, 'process', this.a, ok);
      }
    };
  };
}
def('process', 'process', ['kernelbase.dll', 'kernel32.dll'], ['CreateProcessInternalW', 'CreateProcessInternalA'],
    procInfoLeave(10, 1, 2, 6, 8));
def('process', 'process', ['advapi32.dll'], ['CreateProcessWithLogonW'], procInfoLeave(10, 4, 5, 6, 8));
def('process', 'process', ['advapi32.dll'], ['CreateProcessWithTokenW'], procInfoLeave(8, 2, 3, 4, 6));

/* SHELLEXECUTEINFO */
const SEI_HINSTAPP = 8 + 5 * PS + (IS64 ? 8 : 4);
const SEI_HPROCESS = SEI_HINSTAPP + 6 * PS;
def('process', 'shellexec', ['shell32.dll', 'windows.storage.dll'], ['ShellExecuteExW', 'ShellExecuteExA'], function (name) {
  const wide = name === 'ShellExecuteExW';
  return {
    enter: function (args) {
      const p = args[0];
      this.sei = p;
      this.a = {};
      if (isNull(p)) return;
      this.mask = readU32(p.add(4)) || 0;
      this.a.verb = str(readPtr(p.add(8 + PS)), wide);
      this.a.file = str(readPtr(p.add(8 + 2 * PS)), wide);
      this.a.params = str(readPtr(p.add(8 + 3 * PS)), wide);
      this.a.dir = str(readPtr(p.add(8 + 4 * PS)), wide);
      this.a.show = readU32(p.add(8 + 5 * PS));
    },
    leave: function (retval) {
      const ok = bool(retval);
      if (ok && !isNull(this.sei) && (this.mask & 0x40)) {
        const hp = readPtr(this.sei.add(SEI_HPROCESS));
        if (hp !== null && !hp.isNull()) { const cp = pidOfProcess(hp); if (cp) this.a.child_pid = cp; }
      }
      if (!ok) this.a.error = this.lastError;
      emit(this, name, 'process', this.a, ok);
    }
  };
});
def('process', 'shellexec', ['shell32.dll'], ['ShellExecuteW', 'ShellExecuteA'], function (name) {
  const wide = name === 'ShellExecuteW';
  return {
    enter: function (args) {
      this.a = { verb: str(args[1], wide), file: str(args[2], wide), params: str(args[3], wide), dir: str(args[4], wide),
                 show: i32(args[5]) };
    },
    leave: function (retval) {
      const r = retval.toUInt32 ? retval.toUInt32() : 0;
      emit(this, name, 'process', this.a, r > 32 ? 1 : 0);
    }
  };
});
def('process', 'winexec', ['kernel32.dll', 'kernelbase.dll'], ['WinExec'], function (name) {
  return {
    enter: function (args) { this.a = { cmdline: astr(args[0]), show: u32(args[1]) }; },
    leave: function (retval) { emit(this, name, 'process', this.a, u32(retval) > 31 ? 1 : 0); }
  };
});
/* TerminateProcess only: ntdll!NtTerminateProcess is on the process-exit path
 * (see LOADER-LOCK SAFETY) and must not be hooked */
def('process', 'terminate', ['kernelbase.dll', 'kernel32.dll'], ['TerminateProcess'], function (name) {
  return {
    enter: function (args) {
      if (isNull(args[0])) return false;
      const target = pidOfProcess(args[0]);
      if (!remote(target)) return false;
      this.a = { target_pid: target, exit_code: u32(args[1]) };
    },
    leave: function (retval) {
      emit(this, name, 'process', this.a, bool(retval));
    }
  };
});

/* ============================================================== INJECTION */
function memCall(name, hIdx, addrIdx, sizeIdx, typeIdx, protIdx, isAlloc) {
  return {
    enter: function (args) {
      const target = hIdx >= 0 ? pidOfProcess(args[hIdx]) : PID;
      const prot = u32(args[protIdx]);
      const rem = remote(target);
      if (!rem && !isExec(prot)) return false;
      if (!rem && SYSFILTER && this._callerSys) return false;
      this.a = { target_pid: target, remote: rem ? 1 : 0, address: hex(args[addrIdx]), size: u32(args[sizeIdx]),
                 protect: protName(prot) };
      if (typeIdx >= 0) this.a.type = '0x' + u32(args[typeIdx]).toString(16);
      if (!isAlloc && !isNull(args[protIdx + 1])) this.oldp = args[protIdx + 1];
    },
    leave: function (retval) {
      let ok;
      if (isAlloc) { ok = retval.isNull() ? 0 : 1; this.a.result = hex(retval); }
      else {
        ok = bool(retval);
        if (ok && this.oldp) { const o = readU32(this.oldp); if (o !== null) this.a.old_protect = protName(o); }
      }
      if (!ok) this.a.error = this.lastError;
      emit(this, name, 'injection', this.a, ok);
    }
  };
}
/* VirtualAlloc/VirtualProtect on the own process are hot paths (the CLR, the
 * JIT and the heap call them thousands of times). Intercepting them made
 * .NET processes such as powershell.exe slow to exit or hang - even with
 * empty callbacks - so they are only hooked on request (hook_self_vmem).
 * Executable memory is still found by the memory monitor; the remote (Ex)
 * variants used for injection are always hooked. */
const HOOK_SELF_VMEM = OPT.hook_self_vmem === true;
def('injection', 'valloc', ['kernelbase.dll', 'kernel32.dll'], ['VirtualAllocEx'], function (name) { return memCall(name, 0, 1, 2, 3, 4, true); });
if (HOOK_SELF_VMEM) def('injection', 'valloc', ['kernelbase.dll', 'kernel32.dll'], ['VirtualAlloc'], function (name) { return memCall(name, -1, 0, 1, 2, 3, true); });
def('injection', 'vprotect', ['kernelbase.dll', 'kernel32.dll'], ['VirtualProtectEx'], function (name) { return memCall(name, 0, 1, 2, -1, 3, false); });
if (HOOK_SELF_VMEM) def('injection', 'vprotect', ['kernelbase.dll', 'kernel32.dll'], ['VirtualProtect'], function (name) { return memCall(name, -1, 0, 1, -1, 2, false); });

def('injection', 'wpm', ['kernelbase.dll', 'kernel32.dll'], ['WriteProcessMemory'], function (name) {
  return {
    enter: function (args) {
      const target = pidOfProcess(args[0]);
      const rem = remote(target);
      if (!rem && SYSFILTER && this._callerSys) return false;
      const size = u32(args[3]);
      const preview = bytesHex(args[2], Math.min(size, 32));
      this.a = { target_pid: target, remote: rem ? 1 : 0, address: hex(args[1]), size: size, preview: preview,
                 has_mz: preview.substring(0, 4) === '4d5a' ? 1 : 0 };
    },
    leave: function (retval) { emit(this, name, 'injection', this.a, bool(retval)); }
  };
});

function threadCall(name, hIdx, startIdx, paramIdx, flagsIdx, ntStatus) {
  return {
    enter: function (args) {
      const target = pidOfProcess(args[hIdx]);
      if (!remote(target)) return false;
      this.a = { target_pid: target, start: hex(args[startIdx]), parameter: hex(args[paramIdx]) };
      if (flagsIdx >= 0) this.a.flags = '0x' + u32(args[flagsIdx]).toString(16);
    },
    leave: function (retval) {
      emit(this, name, 'injection', this.a, ntStatus ? (u32(retval) === 0 ? 1 : 0) : (retval.isNull() ? 0 : 1));
    }
  };
}
def('injection', 'rthread', ['kernelbase.dll', 'kernel32.dll'], ['CreateRemoteThreadEx', 'CreateRemoteThread'],
    function (name) { return threadCall(name, 0, 3, 4, 5, false); });
def('injection', 'rthread', ['ntdll.dll'], ['NtCreateThreadEx'], function (name) { return threadCall(name, 3, 4, 5, 6, true); });
def('injection', 'rthread', ['ntdll.dll'], ['RtlCreateUserThread'], function (name) { return threadCall(name, 0, 6, 7, -1, true); });

def('injection', 'apc', ['kernelbase.dll', 'kernel32.dll', 'ntdll.dll'], ['QueueUserAPC', 'NtQueueApcThread'], function (name) {
  const nt = name === 'NtQueueApcThread';
  return {
    enter: function (args) {
      const h = nt ? args[0] : args[1];
      const target = pidOfThread(h);
      if (target === PID) return false;
      this.a = { target_pid: target, routine: hex(nt ? args[1] : args[0]) };
    },
    leave: function (retval) { emit(this, name, 'injection', this.a, nt ? (u32(retval) === 0 ? 1 : 0) : bool(retval)); }
  };
});

def('injection', 'setctx', ['kernelbase.dll', 'kernel32.dll', 'ntdll.dll'],
    ['SetThreadContext', 'Wow64SetThreadContext', 'NtSetContextThread'], function (name) {
  return {
    enter: function (args) {
      const target = pidOfThread(args[0]);
      if (!remote(target) && SYSFILTER && this._callerSys) return false;
      this.a = { target_pid: target, remote: remote(target) ? 1 : 0 };
      const c = args[1];
      if (!isNull(c)) {
        try {
          if (IS64 && name !== 'Wow64SetThreadContext') { this.a.pc = c.add(0xF8).readU64().toString(16); this.a.rcx = c.add(0x80).readU64().toString(16); }
          else { this.a.pc = c.add(0xB8).readU32().toString(16); this.a.eax = c.add(0xB0).readU32().toString(16); }
        } catch (_) { }
      }
    },
    leave: function (retval) { emit(this, name, 'injection', this.a, name === 'NtSetContextThread' ? (u32(retval) === 0 ? 1 : 0) : bool(retval)); }
  };
});

def('injection', 'unmap', ['ntdll.dll'], ['NtUnmapViewOfSection', 'NtUnmapViewOfSectionEx'], function (name) {
  return {
    enter: function (args) {
      if (isNull(args[0]) || isPseudoProcess(args[0])) return false;
      const target = pidOfProcess(args[0]);
      if (!remote(target)) return false;
      this.a = { target_pid: target, base: hex(args[1]) };
    },
    leave: function (retval) { emit(this, name, 'injection', this.a, u32(retval) === 0 ? 1 : 0); }
  };
});

def('injection', 'openproc', ['kernelbase.dll', 'kernel32.dll'], ['OpenProcess'], function (name) {
  return {
    enter: function (args) { this.access = u32(args[0]); this.target = u32(args[2]); },
    leave: function (retval) {
      if (!retval.isNull() && this.target) procHandles[hkey(retval)] = this.target;
      if (this.target === PID || (SYSFILTER && this._callerSys)) return;
      emit(this, name, 'injection', { target_pid: this.target, access: '0x' + this.access.toString(16) }, retval.isNull() ? 0 : 1);
    }
  };
});
def('injection', 'openproc', ['ntdll.dll'], ['NtOpenProcess'], function (name) {
  return {
    enter: function (args) {
      this.ph = args[0]; this.access = u32(args[1]);
      this.target = isNull(args[3]) ? 0 : (readPtr(args[3]) || PNULL).toUInt32();
    },
    leave: function (retval) {
      const ok = u32(retval) === 0;
      if (ok && !isNull(this.ph) && this.target) { const h = readPtr(this.ph); if (h !== null) procHandles[hkey(h)] = this.target; }
      if (this.target === PID || (SYSFILTER && this._callerSys)) return;
      emit(this, name, 'injection', { target_pid: this.target, access: '0x' + this.access.toString(16) }, ok ? 1 : 0);
    }
  };
});

/* =================================================================== FILES */
const DOS_DEVICE = /^(\\\\[.?]\\)?(nul|con|conin\$|conout\$|aux|prn|com[0-9]|lpt[0-9])$/i;
const INTERESTING_READ = new RegExp([
  '^\\\\\\\\\\.\\\\',                                       // \\.\ devices (VBoxGuest, PhysicalDrive0, pipes ...)
  '\\\\login data$', '\\\\cookies$', '\\\\web data$', '\\\\local state$', 'logins\\.json$', 'key[34]\\.db$',
  'signons\\.sqlite$', 'cookies\\.sqlite$', 'wallet\\.dat$', '\\.kdbx$', '\\\\etc\\\\hosts$',
  'vbox(guest|mouse|sf|video|hook|mrxnp)', 'vmhgfs', 'vmmouse', 'vm3dmp', 'vmci', 'vmtools'
].join('|'), 'i');

function fullPath(p) {
  if (p === null) return null;
  let s = p;
  if (s.indexOf('\\\\?\\UNC\\') === 0) s = '\\\\' + s.substring(8);
  else if (s.indexOf('\\\\?\\') === 0 || s.indexOf('\\??\\') === 0) s = s.substring(4);
  if (/^[a-z]:\\/i.test(s) || s.indexOf('\\\\') === 0) return s;
  const f = nf('kernelbase.dll', 'GetFullPathNameW');
  if (!f) return s;
  try {
    const buf = Memory.alloc(1040);
    const n = f(Memory.allocUtf16String(s), 520, buf, PNULL);
    if (n > 0 && n < 520) return buf.readUtf16String();
  } catch (_) { }
  return s;
}
function fileArg(p, wide) { return fullPath(str(p, wide)); }

const WRITE_ACCESS = 0x40000000 | 0x10000000 | 0x2 | 0x4;
function createFileHook(name) {
  const wide = name !== 'CreateFileA';
  const isCF2 = name === 'CreateFile2';
  return {
    enter: function (args) {
      const raw = str(args[0], wide);
      if (raw === null || DOS_DEVICE.test(raw)) return false;
      this.access = u32(args[1]);
      this.disp = u32(args[isCF2 ? 3 : 4]);
      this.flags = isCF2 ? 0 : u32(args[5]);
      this.raw = raw;
    },
    leave: function (retval) {
      const ok = !retval.equals(ptr(-1)) && !retval.isNull();
      const le = this.lastError;
      const d = this.disp;
      let action = null;
      if (ok) {
        if (d === 1 || ((d === 2 || d === 4) && le !== 183)) action = 'created';
        else if (d === 2) action = 'overwritten';
        else if (d === 5) action = 'truncated';
        else if (this.access & WRITE_ACCESS) action = 'opened_write';
      }
      const path = fullPath(this.raw);
      if (action === null && !INTERESTING_READ.test(path)) return;
      if (action === null) action = ok ? 'opened' : 'failed';
      const a = { path: path, action: action, access: '0x' + this.access.toString(16), disposition: d };
      if (this.flags & 0x04000000) a.delete_on_close = 1;
      if (!ok) a.error = le;
      emit(this, name, 'file', a, ok ? 1 : 0);
    }
  };
}
def('file', 'createfile', ['kernelbase.dll', 'kernel32.dll'], ['CreateFileW', 'CreateFileA', 'CreateFile2'], createFileHook);

def('file', 'delfile', ['kernelbase.dll', 'kernel32.dll'], ['DeleteFileW', 'DeleteFileA'], function (name) {
  return {
    enter: function (args) { this.a = { path: fileArg(args[0], name === 'DeleteFileW') }; },
    leave: function (retval) { const ok = bool(retval); if (!ok) this.a.error = this.lastError; emit(this, name, 'file', this.a, ok); }
  };
});
function moveHook(name) {
  const wide = !/A$/.test(name);
  const flagsIdx = { MoveFileExW: 2, MoveFileExA: 2, MoveFileWithProgressW: 4, MoveFileWithProgressA: 4 }[name];
  return {
    enter: function (args) {
      this.a = { path: fileArg(args[0], wide), new_path: isNull(args[1]) ? null : fileArg(args[1], wide) };
      if (flagsIdx !== undefined) this.a.flags = '0x' + u32(args[flagsIdx]).toString(16);
    },
    leave: function (retval) { const ok = bool(retval); if (!ok) this.a.error = this.lastError; emit(this, name, 'file', this.a, ok); }
  };
}
def('file', 'movefile', ['kernelbase.dll', 'kernel32.dll'],
    ['MoveFileExW', 'MoveFileExA', 'MoveFileWithProgressW', 'MoveFileWithProgressA', 'MoveFileW', 'MoveFileA'], moveHook);
def('file', 'copyfile', ['kernelbase.dll', 'kernel32.dll'],
    ['CopyFileW', 'CopyFileA', 'CopyFileExW', 'CopyFileExA', 'CopyFile2'], function (name) {
  const wide = !/A$/.test(name);
  return {
    enter: function (args) { this.a = { path: fileArg(args[0], wide), new_path: fileArg(args[1], wide) }; },
    leave: function (retval) {
      const ok = name === 'CopyFile2' ? (u32(retval) === 0 ? 1 : 0) : bool(retval);
      if (!ok) this.a.error = name === 'CopyFile2' ? '0x' + u32(retval).toString(16) : this.lastError;
      emit(this, name, 'file', this.a, ok);
    }
  };
});

/* ================================================================ REGISTRY */
const PREDEF = { 0x80000000: 'HKEY_CLASSES_ROOT', 0x80000001: 'HKEY_CURRENT_USER', 0x80000002: 'HKEY_LOCAL_MACHINE',
                 0x80000003: 'HKEY_USERS', 0x80000004: 'HKEY_PERFORMANCE_DATA', 0x80000005: 'HKEY_CURRENT_CONFIG',
                 0x80000006: 'HKEY_DYN_DATA', 0x80000007: 'HKEY_CURRENT_USER_LOCAL_SETTINGS',
                 0x80000050: 'HKEY_PERFORMANCE_TEXT', 0x80000060: 'HKEY_PERFORMANCE_NLSTEXT' };
const REG_TYPES = { 0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD', 5: 'REG_DWORD_BIG_ENDIAN',
                    6: 'REG_LINK', 7: 'REG_MULTI_SZ', 8: 'REG_RESOURCE_LIST', 11: 'REG_QWORD' };
const keyNames = {};
let nqkBuf = null;

function predefName(h) {
  try {
    const lo = h.and(0xFFFFFFFF).toUInt32();
    const hi = IS64 ? h.shr(32).toUInt32() : 0;
    if ((hi === 0 || hi === 0xFFFFFFFF) && (lo in PREDEF)) return PREDEF[lo];
  } catch (_) { }
  return null;
}
function ntKeyName(h) {
  const f = nf('ntdll.dll', 'NtQueryKey');
  if (!f) return null;
  try {
    if (nqkBuf === null) nqkBuf = Memory.alloc(4104);
    const rl = nqkBuf.add(4096);
    if (f(h, 3, nqkBuf, 4096, rl) !== 0) return null;
    const n = nqkBuf.readU32();
    return n > 0 ? nqkBuf.add(4).readUtf16String(n / 2) : null;
  } catch (_) { return null; }
}
function keyName(h, canonical) {
  if (isNull(h)) return null;
  const p = predefName(h);
  if (p) return p;
  const k = hkey(h);
  if (canonical) { const n = ntKeyName(h); if (n) { keyNames[k] = n; return n; } }
  if (k in keyNames) return keyNames[k];
  const n = ntKeyName(h);
  if (n) { keyNames[k] = n; return n; }
  return '<hkey ' + k + '>';
}
function joinKey(base, sub) {
  if (sub === null || sub === undefined || sub === '') return base;
  return (base ? base.replace(/\\+$/, '') + '\\' : '') + sub.replace(/^\\+/, '');
}
function regData(p, type, cb, wide) {
  if (isNull(p)) return null;
  try {
    if (type === 1 || type === 2 || type === 6) {
      let s = wide ? p.readUtf16String(Math.floor(cb / 2)) : p.readAnsiString(cb);
      return clip((s || '').replace(/\u0000+$/, ''));
    }
    if (type === 7) {
      const s = wide ? p.readUtf16String(Math.floor(cb / 2)) : p.readAnsiString(cb);
      return clip((s || '').replace(/\u0000+$/, '').split('\u0000').join('\n'));
    }
    if (type === 4 && cb >= 4) return String(p.readU32());
    if (type === 5 && cb >= 4) { const b = new Uint8Array(p.readByteArray(4)); return String(((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0); }
    if (type === 11 && cb >= 8) return p.readU64().toString();
    return bytesHex(p, Math.min(cb, 64));
  } catch (_) { return null; }
}
function rstatus(retval) { return i32(retval); }
// KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED |
// GENERIC_ALL | GENERIC_WRITE
const REG_WRITE_ACCESS = 0x520D0026;

def('registry', 'regcreate', ['kernelbase.dll', 'advapi32.dll'], ['RegCreateKeyExW', 'RegCreateKeyExA', 'RegCreateKeyW', 'RegCreateKeyA'], function (name) {
  const wide = !/A$/.test(name);
  const ex = name.indexOf('Ex') > 0;
  return {
    enter: function (args) {
      this.parent = keyName(args[0], false);
      this.sub = str(args[1], wide);
      this.phk = args[ex ? 7 : 2];
      if (ex) {
        this.sam = u32(args[5]);
        if (isNull(args[8])) { this.dispBuf = Memory.alloc(4); this.dispBuf.writeU32(0); args[8] = this.dispBuf; }
        this.dispPtr = args[8];
      }
    },
    leave: function (retval) {
      const rc = rstatus(retval);
      let key = joinKey(this.parent, this.sub);
      const a = { key: key };
      if (rc === 0 && !isNull(this.phk)) {
        const h = readPtr(this.phk);
        if (h !== null && !h.isNull()) { const n = ntKeyName(h); if (n) { a.key = n; } keyNames[hkey(h)] = a.key; }
      }
      if (this.dispPtr) { const d = readU32(this.dispPtr); if (d !== null) a.disposition = d; }
      if (this.sam !== undefined) a.sam = '0x' + this.sam.toString(16);
      // Windows DLLs often "create" keys only to read them (REG_OPENED_EXISTING_KEY + read-only access):
      // treat that like RegOpenKeyEx (sys-filtered)
      if (SYSFILTER && this._callerSys && a.disposition === 2 && this.sam !== undefined &&
          (this.sam & REG_WRITE_ACCESS) === 0) return;
      emit(this, name, 'registry', a, rc);
    }
  };
});
def('registry', 'regopen', ['kernelbase.dll', 'advapi32.dll'], ['RegOpenKeyExW', 'RegOpenKeyExA', 'RegOpenKeyW', 'RegOpenKeyA'], function (name) {
  const wide = !/A$/.test(name);
  const ex = name.indexOf('Ex') > 0;
  return {
    enter: function (args) { this.parent = keyName(args[0], false); this.sub = str(args[1], wide); this.phk = args[ex ? 4 : 2]; },
    leave: function (retval) {
      const rc = rstatus(retval);
      const key = joinKey(this.parent, this.sub);
      if (rc === 0 && !isNull(this.phk)) { const h = readPtr(this.phk); if (h !== null && !h.isNull()) keyNames[hkey(h)] = key; }
      if (SYSFILTER && this._callerSys) return;
      emit(this, name, 'registry', { key: key }, rc);
    }
  };
});
def('registry', null, ['kernelbase.dll', 'advapi32.dll'], ['RegCloseKey'], function () {
  return { enter: function (args) { delete keyNames[hkey(args[0])]; return false; } };
});
def('registry', 'regset', ['kernelbase.dll', 'advapi32.dll'],
    ['RegSetValueExW', 'RegSetValueExA', 'RegSetKeyValueW', 'RegSetKeyValueA', 'RegSetValueW', 'RegSetValueA'], function (name) {
  const wide = !/A$/.test(name);
  const kv = name.indexOf('RegSetKeyValue') === 0;
  const legacy = name === 'RegSetValueW' || name === 'RegSetValueA';
  return {
    enter: function (args) {
      let key = keyName(args[0], true), value, type, data;
      if (kv) {
        key = joinKey(key, str(args[1], wide)); value = str(args[2], wide); type = u32(args[3]);
        data = regData(args[4], type, u32(args[5]), wide);
      } else if (legacy) {
        key = joinKey(key, str(args[1], wide)); value = ''; type = u32(args[2]);
        data = regData(args[3], type, u32(args[4]), wide);
      } else {
        value = str(args[1], wide); type = u32(args[3]); data = regData(args[4], type, u32(args[5]), wide);
      }
      this.a = { key: key, value: value || '', type: REG_TYPES[type] || String(type), data: data };
    },
    leave: function (retval) { emit(this, name, 'registry', this.a, rstatus(retval)); }
  };
});
def('registry', 'regdelval', ['kernelbase.dll', 'advapi32.dll'], ['RegDeleteValueW', 'RegDeleteValueA', 'RegDeleteKeyValueW', 'RegDeleteKeyValueA'], function (name) {
  const wide = !/A$/.test(name);
  const kv = name.indexOf('RegDeleteKeyValue') === 0;
  return {
    enter: function (args) {
      const key = keyName(args[0], true);
      this.a = kv ? { key: joinKey(key, str(args[1], wide)), value: str(args[2], wide) || '' } : { key: key, value: str(args[1], wide) || '' };
    },
    leave: function (retval) { emit(this, name, 'registry', this.a, rstatus(retval)); }
  };
});
def('registry', 'regdelkey', ['kernelbase.dll', 'advapi32.dll'],
    ['RegDeleteKeyExW', 'RegDeleteKeyExA', 'RegDeleteKeyW', 'RegDeleteKeyA', 'RegDeleteTreeW', 'RegDeleteTreeA'], function (name) {
  const wide = !/A$/.test(name);
  return {
    enter: function (args) { this.a = { key: joinKey(keyName(args[0], true), str(args[1], wide)) }; },
    leave: function (retval) { emit(this, name, 'registry', this.a, rstatus(retval)); }
  };
});

/* ================================================================= NETWORK */
function ipv4(p) { const b = new Uint8Array(p.readByteArray(4)); return b[0] + '.' + b[1] + '.' + b[2] + '.' + b[3]; }
function ipv6(p) {
  const b = new Uint8Array(p.readByteArray(16));
  let mapped = true;
  for (let i = 0; i < 10; i++) if (b[i] !== 0) mapped = false;
  if (mapped && b[10] === 0xff && b[11] === 0xff) return b[12] + '.' + b[13] + '.' + b[14] + '.' + b[15];
  const parts = [];
  for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
  return parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::').replace(/:{3,}/, '::');
}
function sockaddr(p) {
  if (isNull(p)) return null;
  try {
    const fam = p.readU16();
    const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
    if (fam === 2) return { family: 'ipv4', ip: ipv4(p.add(4)), port: port };
    if (fam === 23) return { family: 'ipv6', ip: ipv6(p.add(8)), port: port };
    return { family: String(fam), ip: null, port: port };
  } catch (_) { return null; }
}
let soBuf = null;
function sockType(s) {
  const f = nf('ws2_32.dll', 'getsockopt');
  if (!f) return null;
  try {
    if (soBuf === null) soBuf = Memory.alloc(8);
    soBuf.writeU32(0); soBuf.add(4).writeS32(4);
    if (f(s, 0xffff, 0x1008, soBuf, soBuf.add(4)) !== 0) return null;
    const t = soBuf.readU32();
    return t === 1 ? 'tcp' : (t === 2 ? 'udp' : String(t));
  } catch (_) { return null; }
}
def('network', 'connect', ['ws2_32.dll'], ['connect', 'WSAConnect'], function (name) {
  return {
    enter: function (args) {
      const sa = sockaddr(args[1]);
      if (sa === null || sa.ip === null) return false;
      this.a = { ip: sa.ip, port: sa.port, family: sa.family, proto: sockType(args[0]) };
    },
    leave: function (retval) {
      const r = i32(retval);
      if (r !== 0) { this.a.error = this.lastError; this.a.pending = this.a.error === 10035 ? 1 : 0; }
      emit(this, name, 'network', this.a, r);
    }
  };
});

function addrinfoList(p, nextOff, addrOff) {
  const out = [];
  let n = 0;
  try {
    while (!isNull(p) && n++ < 32) {
      const sa = sockaddr(readPtr(p.add(addrOff)));
      if (sa && sa.ip && out.indexOf(sa.ip) < 0) out.push(sa.ip);
      p = readPtr(p.add(nextOff));
    }
  } catch (_) { }
  return out;
}
def('network', 'dns', ['ws2_32.dll'], ['getaddrinfo', 'GetAddrInfoW', 'GetAddrInfoExW', 'GetAddrInfoExA'], function (name) {
  const wide = name === 'GetAddrInfoW' || name === 'GetAddrInfoExW';
  const ex = name.indexOf('Ex') > 0;
  return {
    enter: function (args) {
      const host = str(args[0], wide);
      if (host === null) return false;
      this.a = { host: host, service: str(args[1], wide) };
      const hints = args[ex ? 4 : 2];  // ADDRINFO*: ai_flags, ai_family, ...
      if (!isNull(hints)) {
        try {
          const fam = hints.add(4).readS32();
          if (fam === 2) this.a.family = 'ipv4'; else if (fam === 23) this.a.family = 'ipv6';
        } catch (_) { }
      }
      this.res = args[ex ? 5 : 3];
      if (ex && !isNull(args[7])) this.a.async = 1;
    },
    leave: function (retval) {
      const rc = i32(retval);
      if (rc === 0 && !isNull(this.res) && !this.a.async) {
        this.a.answers = addrinfoList(readPtr(this.res), 16 + (ex ? 6 : 3) * PS, 16 + 2 * PS);
      }
      emit(this, name, 'network', this.a, rc);
    }
  };
});
def('network', 'dns', ['ws2_32.dll', 'wsock32.dll'], ['gethostbyname'], function (name) {
  return {
    enter: function (args) { const h = astr(args[0]); if (h === null) return false; this.a = { host: h }; },
    leave: function (retval) {
      if (!retval.isNull()) {
        const list = readPtr(retval.add(IS64 ? 24 : 12));
        const ans = [];
        for (let i = 0; list !== null && !list.isNull() && i < 32; i++) {
          const ap = readPtr(list.add(i * PS));
          if (ap === null || ap.isNull()) break;
          try { ans.push(ipv4(ap)); } catch (_) { break; }
        }
        this.a.answers = ans;
      } else {
        this.a.error = this.lastError;  // WSAGetLastError(): 11001 = host not found, ...
      }
      emit(this, name, 'network', this.a, retval.isNull() ? 0 : 1);
    }
  };
});
const DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 255: 'ANY' };
function dnsRecords(p, wide) {
  const out = [];
  let n = 0;
  try {
    while (!isNull(p) && n++ < 32) {
      const type = p.add(2 * PS).readU16();
      const data = p.add(2 * PS + 16);
      if (type === 1) out.push(ipv4(data));
      else if (type === 28) out.push(ipv6(data));
      else if (type === 5 || type === 12 || type === 2) { const s = str(readPtr(data), wide); if (s) out.push(s); }
      p = readPtr(p);
    }
  } catch (_) { }
  return out;
}
def('network', 'dns', ['dnsapi.dll'], ['DnsQuery_W', 'DnsQuery_A', 'DnsQuery_UTF8'], function (name) {
  const wide = name === 'DnsQuery_W';
  return {
    enter: function (args) {
      const q = str(args[0], wide);
      if (q === null) return false;
      const t = u32(args[1]) & 0xffff;
      this.a = { host: q, qtype: DNS_TYPES[t] || String(t) };
      this.res = args[4];
    },
    leave: function (retval) {
      const rc = i32(retval);
      if (rc === 0 && !isNull(this.res)) this.a.answers = dnsRecords(readPtr(this.res), wide);
      emit(this, name, 'network', this.a, rc);
    }
  };
});
def('network', 'dns', ['dnsapi.dll'], ['DnsQueryEx'], function (name) {
  return {
    enter: function (args) {
      const req = args[0];
      if (isNull(req)) return false;
      const q = wstr(readPtr(req.add(PS)));
      if (q === null) return false;
      const t = req.add(2 * PS).readU16();
      this.a = { host: q, qtype: DNS_TYPES[t] || String(t), async: 1 };
    },
    leave: function (retval) { emit(this, name, 'network', this.a, i32(retval)); }
  };
});

/* WinINet / WinHTTP handle tracking */
const inetSessions = {}, inetConnects = {}, inetRequests = {};
function httpRequestInfo(h) {
  const r = inetRequests[hkey(h)];
  return r ? Object.assign({}, r) : {};
}
function openHook(map, isWinHttp) {
  return function (name) {
    const wide = !/A$/.test(name);
    return {
      enter: function (args) { this.a = { agent: str(args[0], wide), access_type: u32(args[1]), proxy: str(args[2], wide) }; },
      leave: function (retval) {
        if (!retval.isNull()) map[hkey(retval)] = { agent: this.a.agent };
        emit(this, name, 'network', this.a, retval.isNull() ? 0 : 1);
      }
    };
  };
}
def('network', 'inetopen', ['wininet.dll'], ['InternetOpenW', 'InternetOpenA'], openHook(inetSessions, false));
def('network', 'inetopen', ['winhttp.dll'], ['WinHttpOpen'], openHook(inetSessions, true));
function connectHook(isWinHttp) {
  return function (name) {
    const wide = !/A$/.test(name);
    return {
      enter: function (args) {
        const s = inetSessions[hkey(args[0])] || {};
        this.a = { host: str(args[1], wide), port: u32(args[2]) & 0xffff, agent: s.agent || null };
        if (!isWinHttp) this.a.service = u32(args[5]);
      },
      leave: function (retval) {
        if (!retval.isNull()) inetConnects[hkey(retval)] = this.a;
        emit(this, name, 'network', this.a, retval.isNull() ? 0 : 1);
      }
    };
  };
}
def('network', 'inetconnect', ['wininet.dll'], ['InternetConnectW', 'InternetConnectA'], connectHook(false));
def('network', 'inetconnect', ['winhttp.dll'], ['WinHttpConnect'], connectHook(true));
def('network', 'inetrequest', ['wininet.dll', 'winhttp.dll'], ['HttpOpenRequestW', 'HttpOpenRequestA', 'WinHttpOpenRequest'], function (name) {
  const wide = !/A$/.test(name);
  return {
    enter: function (args) {
      const c = inetConnects[hkey(args[0])] || {};
      const flags = u32(args[6]);
      const secure = (flags & 0x00800000) ? 1 : 0;
      let port = c.port || 0;
      if (!port) port = secure ? 443 : 80;
      this.a = { method: str(args[1], wide) || 'GET', uri: str(args[2], wide) || '/', host: c.host || null, port: port,
                 secure: secure || (port === 443 ? 1 : 0), agent: c.agent || null, flags: '0x' + flags.toString(16) };
    },
    leave: function (retval) {
      if (!retval.isNull()) inetRequests[hkey(retval)] = this.a;
      emit(this, name, 'network', this.a, retval.isNull() ? 0 : 1);
    }
  };
});
function bodyPreview(p, n) {
  if (isNull(p) || !n) return null;
  try {
    const a = new Uint8Array(p.readByteArray(Math.min(n, 256)));
    let s = '';
    for (let i = 0; i < a.length; i++) s += (a[i] >= 32 && a[i] < 127) ? String.fromCharCode(a[i]) : '.';
    return s;
  } catch (_) { return null; }
}
def('network', 'http', ['wininet.dll', 'winhttp.dll'],
    ['HttpSendRequestW', 'HttpSendRequestA', 'HttpSendRequestExW', 'HttpSendRequestExA', 'WinHttpSendRequest'], function (name) {
  const wide = !/A$/.test(name);
  const ex = name.indexOf('Ex') > 0;
  return {
    enter: function (args) {
      this.a = httpRequestInfo(args[0]);
      if (!ex) {
        const hl = u32(args[2]);
        if (!isNull(args[1])) this.a.headers = (hl === 0xFFFFFFFF || hl === 0) ? str(args[1], wide) : (wide ? wstr(args[1], hl) : astr(args[1], hl));
        const bl = u32(args[4]);
        if (bl) { this.a.body_size = bl; this.a.body_preview = bodyPreview(args[3], bl); }
      }
    },
    leave: function (retval) {
      const ok = bool(retval);
      if (!ok) this.a.error = this.lastError;
      emit(this, name, 'network', this.a, ok);
    }
  };
});
def('network', 'http', ['wininet.dll'], ['InternetOpenUrlW', 'InternetOpenUrlA'], function (name) {
  const wide = name === 'InternetOpenUrlW';
  return {
    enter: function (args) {
      const s = inetSessions[hkey(args[0])] || {};
      this.a = { url: str(args[1], wide), agent: s.agent || null };
      const hl = u32(args[3]);
      if (!isNull(args[2])) this.a.headers = (hl === 0xFFFFFFFF || hl === 0) ? str(args[2], wide) : (wide ? wstr(args[2], hl) : astr(args[2], hl));
    },
    leave: function (retval) {
      if (retval.isNull()) this.a.error = this.lastError;
      emit(this, name, 'network', this.a, retval.isNull() ? 0 : 1);
    }
  };
});
def('network', 'http', ['urlmon.dll'], ['URLDownloadToFileW', 'URLDownloadToFileA', 'URLDownloadToCacheFileW', 'URLDownloadToCacheFileA'], function (name) {
  const wide = !/A$/.test(name);
  const cache = name.indexOf('Cache') > 0;
  return {
    enter: function (args) {
      this.a = { url: str(args[1], wide) };
      if (!cache) this.a.file = fileArg(args[2], wide); else this.buf = args[2];
    },
    leave: function (retval) {
      const hr = u32(retval);
      if (cache && hr === 0) this.a.file = str(this.buf, wide);
      emit(this, name, 'network', this.a, hr === 0 ? 1 : 0, hr ? { hresult: '0x' + hr.toString(16) } : null);
    }
  };
});
def('network', null, ['wininet.dll', 'winhttp.dll'], ['InternetCloseHandle', 'WinHttpCloseHandle'], function () {
  return { enter: function (args) { const k = hkey(args[0]); delete inetSessions[k]; delete inetConnects[k]; delete inetRequests[k]; return false; } };
});

/* ==================================================================== SYNC */
def('sync', 'mutex', ['kernelbase.dll', 'kernel32.dll'], ['CreateMutexW', 'CreateMutexA', 'CreateMutexExW', 'CreateMutexExA'], function (name) {
  const wide = !/A$/.test(name);
  const ex = name.indexOf('Ex') > 0;
  return {
    enter: function (args) {
      const n = str(args[ex ? 1 : 2], wide);
      if (!n) return false;
      this.a = { name: n, initial_owner: ex ? (u32(args[2]) & 1) : bool(args[1]) };
    },
    leave: function (retval) {
      const ok = retval.isNull() ? 0 : 1;
      if (ok) this.a.already_exists = this.lastError === 183 ? 1 : 0; else this.a.error = this.lastError;
      emit(this, name, 'sync', this.a, ok);
    }
  };
}, { sys: true });
def('sync', 'openmutex', ['kernelbase.dll', 'kernel32.dll'], ['OpenMutexW', 'OpenMutexA'], function (name) {
  return {
    enter: function (args) { const n = str(args[2], name === 'OpenMutexW'); if (!n) return false; this.a = { name: n }; },
    leave: function (retval) { if (retval.isNull()) this.a.error = this.lastError; emit(this, name, 'sync', this.a, retval.isNull() ? 0 : 1); }
  };
}, { sys: true });
def('sync', 'pipe', ['kernelbase.dll', 'kernel32.dll'], ['CreateNamedPipeW', 'CreateNamedPipeA'], function (name) {
  return {
    enter: function (args) { const n = str(args[0], name === 'CreateNamedPipeW'); if (!n) return false; this.a = { name: n }; },
    leave: function (retval) { emit(this, name, 'sync', this.a, retval.equals(ptr(-1)) ? 0 : 1); }
  };
}, { sys: true });

/* ================================================================ SERVICES */
const svcHandles = {};
const SVC_MODS = ['sechost.dll', 'advapi32.dll'];
def('service', 'scm', SVC_MODS, ['OpenSCManagerW', 'OpenSCManagerA'], function (name) {
  const wide = name === 'OpenSCManagerW';
  return {
    enter: function (args) { this.a = { machine: str(args[0], wide), access: '0x' + u32(args[2]).toString(16) }; },
    leave: function (retval) { if (retval.isNull()) this.a.error = this.lastError; emit(this, name, 'service', this.a, retval.isNull() ? 0 : 1); }
  };
});
def('service', 'svccreate', SVC_MODS, ['CreateServiceW', 'CreateServiceA'], function (name) {
  const wide = name === 'CreateServiceW';
  return {
    enter: function (args) {
      this.a = { name: str(args[1], wide), display_name: str(args[2], wide), service_type: u32(args[4]), start_type: u32(args[5]),
                 binary_path: str(args[7], wide), start_name: str(args[11], wide) };
    },
    leave: function (retval) {
      if (!retval.isNull()) svcHandles[hkey(retval)] = this.a.name; else this.a.error = this.lastError;
      emit(this, name, 'service', this.a, retval.isNull() ? 0 : 1);
    }
  };
});
def('service', 'svcopen', SVC_MODS, ['OpenServiceW', 'OpenServiceA'], function (name) {
  return {
    enter: function (args) { this.a = { name: str(args[1], name === 'OpenServiceW'), access: '0x' + u32(args[2]).toString(16) }; },
    leave: function (retval) {
      if (!retval.isNull()) svcHandles[hkey(retval)] = this.a.name; else this.a.error = this.lastError;
      emit(this, name, 'service', this.a, retval.isNull() ? 0 : 1);
    }
  };
}, { sys: true });
function svcByHandle(fam, extra) {
  return function (name) {
    return {
      enter: function (args) {
        this.a = { name: svcHandles[hkey(args[0])] || null };
        if (extra) extra.call(this, args, name);
      },
      leave: function (retval) { const ok = bool(retval); if (!ok) this.a.error = this.lastError; emit(this, name, 'service', this.a, ok); }
    };
  };
}
def('service', 'svcstart', SVC_MODS, ['StartServiceW', 'StartServiceA'], svcByHandle('svcstart'));
def('service', 'svcctl', SVC_MODS, ['ControlService'], svcByHandle('svcctl', function (args) { this.a.control = u32(args[1]); }));
def('service', 'svcdel', SVC_MODS, ['DeleteService'], svcByHandle('svcdel'));
def('service', 'svccfg', SVC_MODS, ['ChangeServiceConfigW', 'ChangeServiceConfigA'], svcByHandle('svccfg', function (args, name) {
  this.a.start_type = u32(args[2]);
  this.a.binary_path = str(args[4], name === 'ChangeServiceConfigW');
}));

/* ================================================================== CRYPTO */
def('crypto', 'encrypt', ['cryptsp.dll', 'advapi32.dll'], ['CryptEncrypt'], function (name) {
  return {
    enter: function (args) {
      const lenp = args[5];
      const n = isNull(lenp) ? 0 : (readU32(lenp) || 0);
      if (isNull(args[4])) return false;
      this.a = { final: bool(args[2]), size: n, preview: bytesHex(args[4], Math.min(n, 32)) };
    },
    leave: function (retval) { emit(this, name, 'crypto', this.a, bool(retval)); }
  };
}, { sys: true });
def('crypto', 'decrypt', ['cryptsp.dll', 'advapi32.dll'], ['CryptDecrypt'], function (name) {
  return {
    enter: function (args) { if (isNull(args[4])) return false; this.buf = args[4]; this.lenp = args[5]; this.a = { final: bool(args[2]) }; },
    leave: function (retval) {
      const ok = bool(retval);
      const n = isNull(this.lenp) ? 0 : (readU32(this.lenp) || 0);
      this.a.size = n;
      if (ok) this.a.preview = bytesHex(this.buf, Math.min(n, 32));
      emit(this, name, 'crypto', this.a, ok);
    }
  };
}, { sys: true });
def('crypto', 'encrypt', ['bcrypt.dll'], ['BCryptEncrypt'], function (name) {
  return {
    enter: function (args) {
      if (isNull(args[6])) return false;
      const n = u32(args[2]);
      this.a = { size: n, preview: bytesHex(args[1], Math.min(n, 32)), iv: bytesHex(args[4], Math.min(u32(args[5]), 32)) };
    },
    leave: function (retval) { emit(this, name, 'crypto', this.a, u32(retval) === 0 ? 1 : 0); }
  };
}, { sys: true });
def('crypto', 'decrypt', ['bcrypt.dll'], ['BCryptDecrypt'], function (name) {
  return {
    enter: function (args) { if (isNull(args[6])) return false; this.out = args[6]; this.res = args[8]; this.a = { size_in: u32(args[2]) }; },
    leave: function (retval) {
      const ok = u32(retval) === 0;
      if (ok && !isNull(this.res)) { const n = readU32(this.res) || 0; this.a.size = n; this.a.preview = bytesHex(this.out, Math.min(n, 32)); }
      emit(this, name, 'crypto', this.a, ok ? 1 : 0);
    }
  };
}, { sys: true });

/* ========================================================== ANTI-ANALYSIS */
def('anti_analysis', 'isdbg', ['kernelbase.dll', 'kernel32.dll'], ['IsDebuggerPresent'], function (name) {
  return { leave: function (retval) { emit(this, name, 'anti_analysis', {}, bool(retval)); } };
}, { sys: true });
def('anti_analysis', 'rdbg', ['kernelbase.dll', 'kernel32.dll'], ['CheckRemoteDebuggerPresent'], function (name) {
  return {
    enter: function (args) { this.a = { target_pid: pidOfProcess(args[0]) }; this.out = args[1]; },
    leave: function (retval) {
      if (!isNull(this.out)) { const v = readU32(this.out); if (v !== null) this.a.present = v ? 1 : 0; }
      emit(this, name, 'anti_analysis', this.a, bool(retval));
    }
  };
}, { sys: true });
const NTQIP_CLASSES = { 0: 'ProcessBasicInformation', 7: 'ProcessDebugPort', 30: 'ProcessDebugObjectHandle', 31: 'ProcessDebugFlags' };
def('anti_analysis', 'ntqip', ['ntdll.dll'], ['NtQueryInformationProcess'], function (name) {
  return {
    enter: function (args) {
      const cls = u32(args[1]);
      if (cls !== 0 && cls !== 7 && cls !== 30 && cls !== 31) return false;
      const target = pidOfProcess(args[0]);
      if (cls === 0 && !remote(target)) return false;
      this.cat = cls === 0 ? 'injection' : 'anti_analysis';
      this.a = { info_class: NTQIP_CLASSES[cls], target_pid: target };
    },
    leave: function (retval) { emit(this, name, this.cat, this.a, u32(retval) === 0 ? 1 : 0); }
  };
}, { sys: true });
def('anti_analysis', 'ntsit', ['ntdll.dll'], ['NtSetInformationThread'], function (name) {
  return {
    enter: function (args) { if (u32(args[1]) !== 17) return false; this.a = { info_class: 'ThreadHideFromDebugger' }; },
    leave: function (retval) { emit(this, name, 'anti_analysis', this.a, u32(retval) === 0 ? 1 : 0); }
  };
}, { sys: true });
def('anti_analysis', 'findwin', ['user32.dll'], ['FindWindowW', 'FindWindowA', 'FindWindowExW', 'FindWindowExA'], function (name) {
  const wide = !/A$/.test(name);
  const ex = name.indexOf('Ex') > 0;
  function cls(p) { if (isNull(p)) return null; return p.compare(ptr(0x10000)) < 0 ? '#' + p.toUInt32() : str(p, wide); }
  return {
    enter: function (args) { this.a = { class_name: cls(args[ex ? 2 : 0]), window_name: str(args[ex ? 3 : 1], wide) }; },
    leave: function (retval) { emit(this, name, 'anti_analysis', this.a, retval.isNull() ? 0 : 1); }
  };
}, { sys: true });

/* =============================================================== DISCOVERY */
function nameQuery(bufIdx, sizeIdx) {
  return function (name) {
    const wide = !/A$/.test(name);
    return {
      enter: function (args) { this.buf = args[bufIdx]; this.a = {}; if (bufIdx === 1) this.a.name_type = u32(args[0]); },
      leave: function (retval) {
        const ok = bool(retval);
        if (ok) this.a.result = str(this.buf, wide);
        emit(this, name, 'discovery', this.a, ok);
      }
    };
  };
}
def('discovery', 'compname', ['kernelbase.dll', 'kernel32.dll'], ['GetComputerNameW', 'GetComputerNameA'], nameQuery(0, 1), { sys: true });
def('discovery', 'compname', ['kernelbase.dll', 'kernel32.dll'], ['GetComputerNameExW', 'GetComputerNameExA'], nameQuery(1, 2), { sys: true });
def('discovery', 'username', ['kernelbase.dll', 'advapi32.dll', 'sechost.dll'], ['GetUserNameW', 'GetUserNameA'], nameQuery(0, 1), { sys: true });
def('discovery', 'username', ['sspicli.dll', 'secur32.dll'], ['GetUserNameExW', 'GetUserNameExA'], nameQuery(1, 2), { sys: true });

/* =============================================================== PRIVILEGE */
const PRIV_NAMES = {
  2: 'SeCreateTokenPrivilege', 3: 'SeAssignPrimaryTokenPrivilege', 4: 'SeLockMemoryPrivilege', 5: 'SeIncreaseQuotaPrivilege',
  6: 'SeMachineAccountPrivilege', 7: 'SeTcbPrivilege', 8: 'SeSecurityPrivilege', 9: 'SeTakeOwnershipPrivilege',
  10: 'SeLoadDriverPrivilege', 11: 'SeSystemProfilePrivilege', 12: 'SeSystemtimePrivilege', 13: 'SeProfileSingleProcessPrivilege',
  14: 'SeIncreaseBasePriorityPrivilege', 15: 'SeCreatePagefilePrivilege', 16: 'SeCreatePermanentPrivilege', 17: 'SeBackupPrivilege',
  18: 'SeRestorePrivilege', 19: 'SeShutdownPrivilege', 20: 'SeDebugPrivilege', 21: 'SeAuditPrivilege',
  22: 'SeSystemEnvironmentPrivilege', 23: 'SeChangeNotifyPrivilege', 24: 'SeRemoteShutdownPrivilege', 25: 'SeUndockPrivilege',
  26: 'SeSyncAgentPrivilege', 27: 'SeEnableDelegationPrivilege', 28: 'SeManageVolumePrivilege', 29: 'SeImpersonatePrivilege',
  30: 'SeCreateGlobalPrivilege', 31: 'SeTrustedCredManAccessPrivilege', 32: 'SeRelabelPrivilege', 33: 'SeIncreaseWorkingSetPrivilege',
  34: 'SeTimeZonePrivilege', 35: 'SeCreateSymbolicLinkPrivilege', 36: 'SeDelegateSessionUserImpersonatePrivilege'
};
function privName(low, high) { return (high === 0 && PRIV_NAMES[low]) || ('luid:' + high + ':' + low); }
def('privilege', 'privilege', ['kernelbase.dll', 'advapi32.dll'], ['AdjustTokenPrivileges'], function (name) {
  return {
    enter: function (args) {
      if (u32(args[1]) !== 0) { this.a = { disable_all: 1, privileges: [] }; return; }
      const privs = [];
      const st = args[2];
      if (!isNull(st)) {
        try {
          const n = Math.min(st.readU32(), 16);
          for (let i = 0; i < n; i++) {
            const e = st.add(4 + i * 12);       // LUID_AND_ATTRIBUTES {DWORD low; LONG high; DWORD attrs}
            const attrs = e.add(8).readU32();
            privs.push({ name: privName(e.readU32(), e.add(4).readS32()), enabled: (attrs & 2) ? 1 : 0, removed: (attrs & 4) ? 1 : 0 });
          }
        } catch (_) { }
      }
      this.a = { privileges: privs };
    },
    leave: function (retval) {
      const ok = bool(retval);
      if (ok && this.lastError === 1300) this.a.not_all_assigned = 1;   // ERROR_NOT_ALL_ASSIGNED
      emit(this, name, 'privilege', this.a, ok);
    }
  };
}, { sys: true });
def('privilege', 'privilege', ['ntdll.dll'], ['RtlAdjustPrivilege'], function (name) {
  return {
    enter: function (args) {
      this.a = { privileges: [{ name: privName(u32(args[0]), 0), enabled: (u32(args[1]) & 0xff) ? 1 : 0 }],
                 current_thread: (u32(args[2]) & 0xff) ? 1 : 0 };
    },
    leave: function (retval) { emit(this, name, 'privilege', this.a, u32(retval) === 0 ? 1 : 0); }
  };
}, { sys: true });

/* ================================================================= LOADING */
const seenLibs = new Set();
def('loading', 'loadlib', ['kernelbase.dll', 'kernel32.dll'], ['LoadLibraryExW', 'LoadLibraryExA', 'LoadLibraryW', 'LoadLibraryA'], function (name) {
  const wide = !/A$/.test(name);
  return {
    enter: function (args) {
      const lib = str(args[0], wide);
      if (lib === null) return false;
      const k = lib.toLowerCase();
      if (seenLibs.has(k)) return false;
      seenLibs.add(k);
      this.a = { library: lib };
      if (name.indexOf('Ex') > 0) this.a.flags = '0x' + u32(args[2]).toString(16);
    },
    leave: function (retval) { if (retval.isNull()) this.a.error = this.lastError; emit(this, name, 'loading', this.a, retval.isNull() ? 0 : 1); }
  };
}, { sys: true });
const seenProcs = new Set();
def('loading', 'getproc', ['kernelbase.dll', 'kernel32.dll'], ['GetProcAddress', 'GetProcAddressForCaller'], function (name) {
  return {
    enter: function (args) {
      const p = args[1];
      if (isNull(p)) return false;
      const fn = p.compare(ptr(0x10000)) < 0 ? '#' + p.toUInt32() : astr(p);
      let mod = null;
      const m = modFind(args[0]);
      mod = m !== null ? m.name : hex(args[0]);
      const k = (String(mod) + '!' + fn).toLowerCase();
      if (seenProcs.has(k)) return false;
      seenProcs.add(k);
      this.a = { module: mod, function: fn };
    },
    leave: function (retval) { emit(this, name, 'loading', this.a, retval.isNull() ? 0 : 1); }
  };
}, { sys: true });

/* =================================================================== INPUT */
const HOOK_TYPES = { 2: 'WH_KEYBOARD', 3: 'WH_GETMESSAGE', 4: 'WH_CALLWNDPROC', 5: 'WH_CBT', 7: 'WH_MOUSE', 13: 'WH_KEYBOARD_LL', 14: 'WH_MOUSE_LL' };
def('input', 'winhook', ['user32.dll'], ['SetWindowsHookExW', 'SetWindowsHookExA'], function (name) {
  return {
    enter: function (args) {
      const id = i32(args[0]);
      let mod = null;
      const m = modFind(args[2]);
      if (m !== null) mod = m.name;
      this.a = { hook_type: HOOK_TYPES[id] || String(id), procedure: hex(args[1]), module: mod, thread_id: u32(args[3]) };
    },
    leave: function (retval) { emit(this, name, 'input', this.a, retval.isNull() ? 0 : 1); }
  };
}, { sys: true });
def('input', 'keystate', ['user32.dll'], ['GetAsyncKeyState'], function (name) {
  return {
    enter: function (args) {
      stats.keystate_calls++;
      if (stats.keystate_calls > KEYSTATE_LIMIT) return false;
      this.a = { vkey: u32(args[0]) & 0xff };
    },
    leave: function (retval) { emit(this, name, 'input', this.a, i32(retval) & 0xffff); }
  };
}, { sys: true });
def('input', 'clipboard', ['user32.dll'], ['OpenClipboard', 'GetClipboardData', 'SetClipboardData'], function (name) {
  return {
    enter: function (args) { this.a = name === 'OpenClipboard' ? {} : { format: u32(args[0]) }; },
    leave: function (retval) { emit(this, name, 'input', this.a, retval.isNull() ? 0 : 1); }
  };
}, { sys: true });

/* =================================================================== SLEEP */
const SHORT_DELAY = Memory.alloc(8);
SHORT_DELAY.writeS64(-10000 * SLEEP_SHORT_MS);
function sleepRecord(ctx, name, ms, skipped) {
  stats.sleep_total_ms += ms;
  if (skipped) stats.sleep_skipped++;
  if (skipped || ms >= 1000) emit(ctx, name, 'sleep', { ms: ms, skipped: skipped ? 1 : 0 }, null);
}
def('sleep', 'sleep', ['kernelbase.dll', 'kernel32.dll'], ['Sleep', 'SleepEx'], function (name) {
  return {
    enter: function (args) {
      const ms = u32(args[0]);
      if (ms === 0xFFFFFFFF) return false;
      const skip = SLEEP_SKIP_MS > 0 && ms >= SLEEP_SKIP_MS;
      if (skip) args[0] = ptr(SLEEP_SHORT_MS);
      sleepRecord(this, name, ms, skip);
      return false;
    }
  };
});
def('sleep', 'sleep', ['ntdll.dll'], ['NtDelayExecution'], function (name) {
  return {
    enter: function (args) {
      if (isNull(args[1])) return false;
      let v;
      try { v = args[1].readS64(); } catch (_) { return false; }
      const n = Number(v);
      if (!(n < 0) || n < -9e18) return false;
      const ms = Math.floor(-n / 10000);
      const skip = SLEEP_SKIP_MS > 0 && ms >= SLEEP_SKIP_MS;
      if (skip) args[1] = SHORT_DELAY;
      sleepRecord(this, name, ms, skip);
      return false;
    }
  };
});

/* ==================================================================== INIT */
/* called for every loaded module at attach time and then on each DLL load,
 * on the loading thread (loader lock held): the only place that may resolve
 * exports or touch module metadata - see LOADER-LOCK SAFETY */
function onModuleAdded(m) {
  let lname = '';
  try { lname = m.name.toLowerCase(); modAdd(m); } catch (e) { sendError('modmap ' + m.name, e); }
  resolveNatives(m, lname);
  try { hookModule(m); } catch (e) { sendError('hook ' + m.name, e); }
}
function onModuleRemoved(m) {
  try { modRemove(m); dropNatives(m.name.toLowerCase()); delete exportDirs[m.base.toString()]; } catch (_) { }
}
try {
  Process.attachModuleObserver({ onAdded: onModuleAdded, onRemoved: onModuleRemoved });
} catch (e) {
  sendError('attachModuleObserver', e);
  Process.enumerateModules().forEach(onModuleAdded);
}

/* entry of RtlExitUserProcess (see LOADER-LOCK SAFETY). Frida's own exit
 * monitor runs first and may already have called rpc dispose(), so this does
 * not depend on `disposed`. */
let exitHandled = false;
function onProcessExit() {
  if (exitHandled) return;
  exitHandled = true;
  if (!disposed) { try { flush(true); } catch (_) { } }
  disposed = true;
  try { clearInterval(flushTimer); } catch (_) { }
  try { Interceptor.detachAll(); } catch (e) { sendError('exit: detachAll', e); }
}
if (OPT.exit_hook !== false) {
  try {
    const rtlExit = findExport(Process.getModuleByName('ntdll.dll'), 'RtlExitUserProcess');
    if (rtlExit !== null) Interceptor.attach(rtlExit, { onEnter: onProcessExit });
    else sendError('exit hook', 'RtlExitUserProcess not found');
  } catch (e) { sendError('exit hook', e); }
}

send({ type: 'adapt', event: 'ready', pid: PID, arch: Process.arch, main: mainPath, hooks: stats.hooks,
       hook_failures: hookFailures, categories: Array.from(CATS), hook_list: DEBUG_HOOKS ? hookList : undefined });

rpc.exports = {
  flush: function () { flush(true); return stats.total; },
  dispose: function () { flush(true); disposed = true; }
};
