# bqmhouj — decoded blacklist (Chomper emulation)

Captured by `tools/emu/chomper_run.py` running the binary's `__mod_init` (`exec_init_array`) under [Chomper](https://github.com/sledgeh4w/chomper) on the iOS 14.4 rootfs (`rootfs/ios`). The binary completes initialization cleanly because every probe sees a "clean" device — every fingerprint check turns up nothing.

| Stage | Output | Total |
|---|---|---|
| First-pass file probes (`access`) | 8 unique paths × R/W/X | 23 calls |
| Tweak-name substring blacklist (`strcasestr`) | 24 needles | 24 calls |
| Env-var probes (`getenv` + `strstr`) | 7 var names | 7 calls |
| Mach-port debugger check (`task_info`) | flavor 17 = TASK_DYLD_INFO | 1 call |
| Ptrace check (`sysctl`) | `[1, 14, 1, getpid()]` | 1 call |
| Dyld-image walk | `_dyld_image_count` × 8, `_dyld_get_image_name` × 28 | 8 sweeps |
| Signal probe (`signal`) | SIGPIPE (13) | 1 call |
| RNG (`open /dev/urandom`) | std::random_device entropy | 4 calls |

---

## ★ Jailbreak / file-path blacklist (probed via `access()` with R_OK=4 → W_OK=2 → X_OK=1)

| Path | What it detects |
|---|---|
| `/tmp` | Any writable root-fs presence (also probed once at the end, just `access(/tmp, R_OK)`) |
| `/usr/libexec` | Generic root-fs presence |
| `/Applications` | Classic Cydia / sideload marker |
| `/Library/Wallpaper` | Custom-themes marker |
| `/var/jb/.installed_dopamine` | **Dopamine** (rootless 2023+) install flag |
| `/usr/sbin/frida-server` | Classic Frida server binary location |
| `/var/jb/Library/LaunchDaemons/re.frida.server.plist` | Frida LaunchDaemon (rootless layout) |
| `/usr/lib/systemhook.dylib` | Dopamine root-hook dylib |

Coverage: legacy Cydia → modern Dopamine + Frida.

## ★ Tweak-name substring blacklist (`strcasestr(image_name, needle)`)

The binary walks `_dyld_image_count() / _dyld_get_image_name(i)` for every loaded image and checks the name against these 24 substrings:

| Token | Tool |
|---|---|
| `sslkillswitch`        | SSL Kill Switch (cert-pinning bypass) |
| `tweakinject`          | TweakInject (rootless loader) |
| `cydia`                | Cydia |
| `cynject`              | Cycript injector |
| `customwidgeticons`    | CustomWidgetIcons tweak |
| `preferenceloader`     | PreferenceLoader |
| `rocketbootstrap`      | RocketBootstrap (RPC) |
| `weeloader`            | WeeLoader (today widgets) |
| `libhooker`            | LibHooker (Substrate alt) |
| `abypass`              | A-Bypass anti-detect |
| `flyjb`                | FlyJB anti-detect |
| `substitute`           | Substitute (Substrate alt) |
| `cephei`               | Cephei utility libs |
| `electra`              | Electra JB |
| `appsyncunified-frontboard` | AppSync Unified |
| `shadow`               | Shadow anti-JB-detection |
| `frida`                | Frida runtime |
| `libcycript`           | Cycript |
| `zzzzliberty`          | Liberty Lite (anti-AJB) |
| `libsparkapplist`      | SparkAppList utility |
| `substrate`            | MobileSubstrate |
| `unsub.dylib`          | Unsub (Substrate bypass) |
| `ellekit`              | ElleKit (modern rootless hooking) |
| `systemhook`           | Dopamine root-hook |

> 24 distinct tweaks/hooking frameworks recognised. Heavy emphasis on **modern Dopamine-era rootless JBs** (`ellekit`, `systemhook`, `appsyncunified-frontboard`, `substitute`, `unsub.dylib`).

## ★ Environment-variable probes

Each is queried via `_getenv()` (and `_strstr` for `DYLD_INSERT_LIBRARIES`):

| Variable | Detect |
|---|---|
| `DYLD_INSERT_LIBRARIES` | dyld injection (Frida-gadget, dev-cert sideload tweaks) |
| `no_proxy`, `NO_PROXY` | Proxy bypass list — used to *detect MitM proxy*, not to honour it |
| `https_proxy`, `HTTPS_PROXY` | Active HTTPS proxy → likely Burp/Charles/mitmproxy |
| `all_proxy`, `ALL_PROXY` | Any all-protocol proxy |

The proxy-detection block is the modern "your traffic is being intercepted" check. iOS apps that ship with embedded HTTPS pinning routinely sniff for these env vars (they're picked up by `libcurl` automatically — and this SDK statically links curl).

## ★ Mach / kernel probes

| Call | Arguments | Detect |
|---|---|---|
| `sysctl(mib=[1, 14, 1, getpid()], …)` | CTL_KERN / KERN_PROC / KERN_PROC_PID | `kinfo_proc.kp_proc.p_flag & P_TRACED` — **ptrace detect** |
| `task_info(mach_task_self(), flavor=17, …)` | flavor 17 = **TASK_DYLD_INFO** | Returns `task_dyld_info` (all_image_info, format version) — used both for **debugger detection** and for **Mach-O self-image walk** |
| `signal(SIGPIPE=13, SIG_IGN=1)` | typical libcurl-style network setup | Network code; not an AT signal-handler |

## ★ Side observations

- **8 separate `dyld_image_count` sweeps** in this single init pass. The binary walks the loaded image list **multiple times in parallel**, presumably each looking for a different needle subset (we capture all 24 needles regardless).
- **28 `dyld_get_image_name(0)` calls** with only 1 fake image — each sweep takes ~4 reads of the same image (one per check stage).
- The binary **does not call `_dlopen` during `__mod_init`** — that suggests `dlopen`-based active probes are reserved for a later runtime stage (e.g. when an SDK API is invoked).
- **`/dev/urandom` is opened 4 times** — std::random_device is initialised four separate times (likely UUID generation + crypto entropy).

## What we did NOT see (and what to look at next)

- **`_dlopen` probes** for specific dylibs (FridaGadget.dylib etc.) — likely deferred to SDK API call sites.
- **`_task_threads` thread enumeration** — only fires on demand.
- **Code-integrity SHA-256 walk** — likely on first network call.
- **`stat()` probes** — none in this pass (Chomper hook just wasn't triggered, the binary used `access()` exclusively).

To trigger these later checks, the host app would need to call into the SDK's public entry points (telemetry submit / authenticate). See `HANDOFF.md` for the plan.

---

## Raw artefacts

- [`data/decoded/strings_chomper.json`](./strings_chomper.json) — Chomper run, full capture
- [`data/decoded/trace_chomper.log`](./trace_chomper.log) — execution trace + syscalls
- [`data/decoded/strings.json`](./strings.json) — hand-rolled Unicorn run (earlier, smaller)
- [`data/decoded/trace.log`](./trace.log) — hand-rolled trace

## Reproduce

```bash
cd /Users/leeksov/Desktop/denuvomobile-research
# Need rootfs for Chomper:
test -d rootfs || git clone --depth 1 https://github.com/sledgeh4w/rootfs.git
python3 tools/emu/chomper_run.py
```

Requires: `chomper>=0.3.8`, `unicorn>=2.0.0`, `capstone>=5.0.0.post1`, `lief>=0.16.0`, `pyelftools>=0.29`.
