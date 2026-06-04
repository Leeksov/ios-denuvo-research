# Anti-tamper detect catalog

Every external API used for runtime checks — with **plaintext blacklists confirmed by Unicorn emulation** (see [`../../data/decoded/blacklist.md`](../../data/decoded/blacklist.md)).

## ★ Confirmed blacklists (from `__mod_init` AT pass)

**Jailbreak file paths** (probed with `access(path, R_OK/W_OK/X_OK)`):
`/tmp`, `/usr/libexec`, `/Applications`, `/Library/Wallpaper`,
`/var/jb/.installed_dopamine`, `/usr/sbin/frida-server`,
`/var/jb/Library/LaunchDaemons/re.frida.server.plist`, `/usr/lib/systemhook.dylib`.

**Tweak / dylib substring blacklist** (probed via `strcasestr(image_name, needle)` for each loaded dyld image; **24 needles** total):
`sslkillswitch`, `tweakinject`, `cydia`, `cynject`, `customwidgeticons`,
`preferenceloader`, `rocketbootstrap`, `weeloader`, `libhooker`, `abypass`,
`flyjb`, `substitute`, `cephei`, `electra`, `appsyncunified-frontboard`, `shadow`, `frida`, `libcycript`,
`zzzzliberty`, `libsparkapplist`, `substrate`, `unsub.dylib`, `ellekit`, `systemhook`.

**Environment-variable probes** (`getenv` + `strstr` of `DYLD_INSERT_LIBRARIES`):
`DYLD_INSERT_LIBRARIES`, `no_proxy`, `NO_PROXY`, `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY` — last 6 are **proxy / MitM detection**.

**Mach API**: `sysctl([1,14,1,getpid()])` (ptrace via KERN_PROC_PID), `task_info(flavor=17)` (TASK_DYLD_INFO), 8 separate `_dyld_image_count`/`_dyld_get_image_name` sweeps per init.

---

## 1 · The resolver table

A central fn-ptr table at `__data:0x1477438` lists every libc/Mach/dyld primitive the AT subsystem can invoke. The table is loaded by VM handler `sub_2EE434` into the VM register file via the secondary AT context at `0x1478C00`.

| Slot | Address (in table) | Import | Detect role |
|---:|---|---|---|
| 0  | `0x1477438` | `_getpid`              | needed for ptrace check (sysctl input) |
| 1  | `0x1477440` | `_sysctl`              | **ptrace detection** via `sysctl({CTL_KERN, KERN_PROC, KERN_PROC_PID, pid}, …)` → check `P_TRACED` in `struct kinfo_proc.kp_proc.p_flag` |
| 2  | `0x1477448` | `_memset`              | scrub temporary strings / detection results |
| 3  | `0x1477450` | `_dlopen`              | **tweak detection** — open candidate dylibs (FridaGadget, MobileSubstrate, libsubstrate, libcycript, …) |
| 4  | `0x1477458` | `_dlsym`               | confirm symbols resolved (test if a tweak is actually live) |
| 5  | `0x1477460` | `_dlclose`             | unwind after probe |
| 6  | `0x1477468` | `_task_info`           | **debugger detection** via `task_info(mach_task_self(), TASK_DYLD_INFO\|TASK_BASIC_INFO, …)` |
| 7  | `0x1477470` | `_fopen`               | **JB-file detection** — open candidate paths |
| 8  | `0x1477478` | `_fclose`              | parent of `fopen` probes |
| 9  | `0x1477480` | `_memcpy`              | copy decrypted strings into stack |
| 10 | `0x1477488` | `_stat`                | **JB-file detection** via `stat()` |
| 11 | `0x1477490` | `_access`              | **JB-file detection** via `access(path, F_OK\|R_OK)` |
| 12 | `0x1477498` | `_abort`               | **reaction** — `SIGABRT` |
| 13 | `0x14774A0` | `_exit`                | **reaction** — terminate process |
| 14 | `0x14774A8` | `_task_threads`        | thread enumeration for Frida-style injector detection |
| 15 | `0x14774B0` | `_thread_resume`       | manipulate suspect threads |
| 16 | `0x14774B8` | `_thread_suspend`      | same |
| 17 | `0x14774C0` | `_abort` (dup)         | duplicate of slot 12 — used by a different VM opcode-instance |
| 18 | `0x14774C8` | sentinel `0x100000001` | end-of-table marker |

> `_mach_task_self_` is **not** in this table — it's bound separately at `0x1477668` (a different small resolver, presumably for the mach-API subset).

Also referenced as plain xref data (not in the table): `_mprotect`, `_dyld_image_count`, `_dyld_get_image_name`, `_dyld_get_image_header`, `_dladdr`, `_signal`, `_isatty`, `_CCCrypt`, `_CC_SHA256`, `_CC_MD5_Init` — these have native wrapper-thunks (see §F of [handler_patterns.md](../vm/handler_patterns.md)).

---

## 2 · Detect-by-detect

### 2.1 Ptrace anti-debug (`sysctl + KERN_PROC`)

- Resolver slot **1** (`_sysctl`) + **0** (`_getpid`).
- The canonical iOS-friendly ptrace check (since `ptrace(PT_DENY_ATTACH)` is heavily abused for false-positives):
  ```c
  int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
  struct kinfo_proc info;
  size_t len = sizeof(info);
  sysctl(mib, 4, &info, &len, NULL, 0);
  if (info.kp_proc.p_flag & P_TRACED) abort();
  ```
- Reaction: jump to resolver slot **12** (`_exit`) or **13** (`_abort`).

### 2.2 Mach-port debugger detect (`task_info`)

- Resolver slots **6** (`_task_info`) + **17** (`_mach_task_self_`).
- Two `task_info` flavors are typically used together:
  - `TASK_DYLD_INFO` (= 17) — returns `task_dyld_info` with `all_image_info_addr` (validates Mach-O integrity at runtime);
  - `TASK_BASIC_INFO` (= 20) — returns `task_basic_info` containing `suspend_count` (non-zero → debugger attached).
- The handler invoking this is the one that loads from `0x1477468` and `0x14774C0` and passes the resulting structs through MBA arithmetic to set an "alarm" bit in the scattered ctx register file.

### 2.3 Thread anomaly detect (`task_threads`)

- Resolver slot **14** (`_task_threads`) + **17** (`_mach_task_self_`).
- Iterates `thread_act_array_t` returned by `task_threads()`. Each thread's `thread_basic_info`/`thread_info` is examined. A common heuristic: detect "extra" threads that didn't exist at app startup (Frida injector creates a thread).
- `_thread_resume` and `_thread_suspend` (slots 15/16) can be used to defensively pause suspect threads.

### 2.4 Dylib / tweak detect (multi-path)

Three parallel mechanisms:

(a) **`dyld_image_*` walk**: iterate `_dyld_image_count` × `_dyld_get_image_name` → match name against an encrypted blacklist:
  ```c
  for (uint32_t i = 0, n = _dyld_image_count(); i < n; ++i) {
      const char *name = _dyld_get_image_name(i);
      if (in_blacklist(name)) abort();
  }
  ```
  The blacklist is in the encrypted region `0x14773C0..0x14774D0`.

(b) **`dlopen(RTLD_NOLOAD)` probe**: try to `dlopen` each candidate dylib with `RTLD_NOLOAD` (returns non-NULL only if the dylib was already loaded).
  ```c
  if (dlopen("libsubstrate.dylib", RTLD_NOLOAD)) abort();
  ```

(c) **`dladdr` reverse lookup**: `dladdr(some_function_in_ctx, &dli)` returns the containing image. Compare `dli.dli_fname` against blacklist. This catches tweaks that hook our own symbols (`dli_fname` then names the tweak's dylib).

The 28 wrappers around `_dyld_get_image_header` (`0x12573E8..0x12608D0`) suggest the binary also performs **Mach-O header validation** (compare runtime headers to bundled hashes).

### 2.5 JB-file probe (`stat` / `access` / `fopen`)

- Resolver slots **7** (`_fopen`), **10** (`_stat`), **11** (`_access`).
- Typical iOS jailbreak file probe set (commonly probed against): `/Applications/Cydia.app`, `/Library/MobileSubstrate/MobileSubstrate.dylib`, `/bin/bash`, `/usr/sbin/sshd`, `/etc/apt`, `/private/var/lib/apt/`, `/var/cache/apt`, `/var/log/apt`, `/var/lib/cydia`, `/var/lib/dpkg`, `/var/mobile/Library/Preferences/com.saurik.Cydia.plist`, `/usr/libexec/sftp-server`, etc.
- Paths live encrypted in `0x14773C0..0x14774D0` blob until decryption is reversed.

### 2.6 Signal trap (`signal`)

- Native wrappers: `0x11DEBF0`, `0x11E14D8`.
- Installs handlers on `SIGTRAP`, `SIGSTOP`, `SIGBUS`, `SIGSEGV`. If a handler fires while a debugger is attached, LLDB's breakpoint intercept races the app's handler → the app's handler increments a counter / aborts.

### 2.7 Code integrity (`CCCrypt` / `CC_SHA256` / `mprotect`)

- `_CCCrypt` wrappers @ `sub_11A09E8` (DES-ECB, NTLM auth — not AT) and `sub_11A0D50` (NTLM).
- `_CC_SHA256` wrapper @ `sub_1242E34` — hashes code regions to verify integrity.
- `_mprotect` wrappers @ `0x1251C3C`, `0x125F264` — used to make code RW for self-modification / RX after decryption.

The integrity-check loop walks Mach-O segments named `__TEXT`, `__DATA`, `__LINKEDIT`, `__PAGEZERO` (the segment names appear plaintext at `0x12CE4F8..0x12CE51F`) and compares running SHA-256 to bundled hashes (which live in `0x12CF958` and similar — high-entropy 32-byte blobs).

### 2.8 isatty / getppid (terminal & parent process)

- Native wrappers: `_isatty` × 2 (`0x125B0A0`, `0x125F274`), `_getppid` × 2 (`0x1251CFC`, `0x125F4C4`).
- `isatty(0)` returns 1 only when the process inherits a tty — used in dev/sandbox detection.
- `getppid()` != 1 (launchd) on real devices → if non-launchd parent, the app is run via `lldb`/`gdb`/`debugserver`.

---

## 3 · How the detects route back to "abort"

After a detect fires, the VM doesn't always abort *immediately*. Common patterns we expect (to be confirmed dynamically):

1. **Immediate abort**: handler reads detection result, calls resolver slot **13** (`_abort`) directly via `BLR Xn`.
2. **Deferred memory corruption**: detection sets a bit in ctx; later handlers branch on the bit to write `0xDEADC0DE` into return addresses / data pointers, causing a far-deferred crash with no obvious link to the check.
3. **Telemetry-only**: the detect result is appended to the JSON payload (`a/b/c/f/g/h/i` template at `0x12CE534`) and POSTed to a backend; the app keeps running. This makes detection invisible to the user but allows backend banning.

The three reactions are not mutually exclusive — many DRMs use all three on different checks.

---

## 4 · Reverse-engineering attack plan

To map each VM opcode to a specific detect:

1. **Static side** — for every handler that loads from `0x1477438+N*8` (the resolver), classify by slot `N`. That gives you a "this opcode calls `_sysctl`" map.
2. **Dynamic side** — Frida hook each resolver slot to log the arguments. Combine with VM IP trace to learn which opcode is paired with which arguments (paths, dylib names, sysctl mib).
3. **Trace the blacklist** — after step 2, the strings appear in the trace logs. Compare to the bytes in the encrypted blob to derive the cipher.

---

## 5 · Quick-reference addresses

```
resolver fn-ptr table         0x1477438  (data/dumps/at_resolver.bin)
secondary AT context          0x1478C00  (data/dumps/at_struct.bin)
encrypted blob A (xor-like)   0x14773C0..0x14774D0
encrypted blob B (aes-like)   0x14774D0..0x1477544
candidate key (8B, ×4 repeat) 0x12D04D0
mach-o segment names          0x12CE4F8..0x12CE51F
JSON template fields          0x12CE534..0x12CE56D
SHA-256 ref blobs (probable)  0x12CF958, 0x12CFAB3, 0x12CFBB3, 0x12CFE0F …
```
