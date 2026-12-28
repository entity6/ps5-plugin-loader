# ploader

A PRX/SPRX injector for PS5 with separate code paths for:

- **`CUSAxxxxx` titles** (PS4-style): ptrace attach plus the title's own
  `sceKernelLoadStartModule` loader, called on a remote `pthread_create`
  thread or directly on the held, stopped thread depending on `blocking`.
- **`PPSAxxxxx` titles** (PS5 protected): a pad GOT hook plus a manual PRX
  mapper that runs inside the title. `PPSA` titles refuse `PT_ATTACH`; their
  credentials and `rootdir`/`jaildir` are never changed.

Both `CUSAxxxxx` and `PPSAxxxxx` titles are supported.

### Plugin format

- **`CUSAxxxxx` (PS4) titles** accept both the fake-signed ELF/SELF (`.sprx`)
  and the raw ELF/PRX (`.prx`), loaded through the title's own
  `sceKernelLoadStartModule`.
- **`PPSAxxxxx` (PS5) titles** accept only the raw ELF/PRX (`.prx`), loaded
  directly through the manual mapper; the fake-signed `.sprx` is not supported.

If a plugin uses the wrong format for the title (for example, a `.sprx`
configured for a `PPSAxxxxx` title), `ploader` notifies you and skips that
plugin.

## Usage

1. Put your plugins in `/data/plugins/`.
2. Edit `/data/plugins/ploader.toml`.
3. Send `ploader.elf`, then boot the game. With `timeout_s = 0` the loader
   waits indefinitely; the order is not critical.
4. Re-send the payload after every console reboot.

> `debug_log` and `console_log` are disabled by default. Only enable both if
> `ploader` is crashing or a plugin fails unexpectedly; reproduce the issue
> with the logs on and open a GitHub issue with the relevant
> `/data/plugins/ploader.log` lines. The log is rotated when it passes 4 MB.

## Configuration (`ploader.toml`)

```toml
[loader]
timeout_s = 0
delay_ms = 1000
debug_log = false
console_log = false
expose_data = true

[[plugin]]
title = "CUSA00000"
path = "example.sprx"
delay_ms = 1000
inject = true
blocking = false

[[plugin]]
title = "CUSA00000"
path = "example_blocking.sprx"
delay_ms = 250
inject = true
blocking = true

[[plugin]]
title = "PPSA00000"
path = "example.prx"
inject = true
```

### `[loader]` options

| Option        | Default | Description                                                |
| ------------- | ------- | ---------------------------------------------------------- |
| `timeout_s`   | `0`     | Seconds to wait for titles; `0` waits forever.             |
| `delay_ms`    | `1000`  | Default plugin delay in ms (0-60000).                      |
| `debug_log`   | `false` | Write `/data/plugins/ploader.log`.                         |
| `console_log` | `false` | Print log lines and status messages to the terminal.       |
| `expose_data` | `false` | Bind-mount `/data` into the game's sandbox.                |
| `blocking`    | `false` | Default blocking flag for plugins; keep `false` unless a plugin must hook a module's GOT at startup. |

### Injection modes

`blocking = false` is the default and the recommended mode for most plugins:
the title keeps running while the plugin loads. Use `blocking = true` only when
the plugin needs to install something very early during title startup that
modifies a module's GOT (for example, hooking a GOT entry before the game calls
it). Both modes respect the normal readiness gates:

1. Wait for the title image to be ready (for CUSA: `eboot.bin`, main module
   mapped, and at least one game module such as `eboot.bin`,
   `/app0/eboot.bin`, `libSceFios2.prx` or `libSceNet.sprx` mapped, so the
   system-owned helper process is not mistaken for the game; for PPSA: main
   module mapped) and start `delay_ms` from that point.
2. Wait until both `sceKernelLoadStartModule` and `pthread_create` resolve.
3. Wait for the declared `DT_NEEDED` libraries for up to 15 s, then continue
   even if some are still missing.

| Mode | Behavior |
| ---- | -------- |
| `blocking = false` (default, recommended) | CUSA creates a remote loader thread via `pthread_create`; the title keeps running while the plugin starts. PPSA arms the pad GOT hook and maps the PRX on the next pad read. |
| `blocking = true` | For plugins that must install something very early at title startup, such as modifying a module's GOT. CUSA stops the title with `PT_ATTACH` and calls `sceKernelLoadStartModule` directly on the held thread using a dedicated private stack. Every other thread stays frozen while the plugin loads, initializes and installs its hooks. The interrupted registers and extended SIMD state are saved with ptrace and restored when the call returns, the temporary stub and stack are unmapped, and the process is detached so the title resumes from the interrupted instruction. PPSA cannot be ptrace-frozen, so it still uses the pad hook after the same readiness gates. |

Keep `blocking = false` unless the plugin has to run very early in the title's
startup and modify a module's GOT. With `blocking = true`, readiness,
`delay_ms`, loader symbols and declared dependencies still apply; place the
plugin first in the config and tune `delay_ms` so the plugin loads and installs
its hooks while the title is paused, before the game reaches the hooked code.
PPSA cannot be ptrace-frozen, so `blocking = true` has no effect there and the
pad-hook path is used.

> Keep `expose_data = true` for plugins that read files; otherwise they fall
> back to a default/disabled state.

### `[[plugin]]` options

| Option        | Default | Description                                                      |
| ------------- | ------- | ---------------------------------------------------------------- |
| `title`       | (none)  | Title ID (`CUSAxxxxx`, `PPSAxxxxx`) or `*` for all titles.       |
| `path`        | (none)  | `.prx` (CUSA/PPSA) or `.sprx` (CUSA only) path; relative names resolve under `/data/plugins/`. |
| `inject`      | `true`  | `false` skips the plugin.                                        |
| `delay_ms`    | loader  | Delay before injection after the title image is ready (0-60000). |
| `blocking`    | loader  | `false`: asynchronous remote-thread load through `pthread_create` (default; recommended for most plugins). `true`: CUSA waits for normal readiness, then holds the title while its stopped thread runs `sceKernelLoadStartModule` directly for the plugin; use only for plugins that must modify a module's GOT very early at startup (ignored for PPSA). |

## Troubleshooting

| Problem | Fix |
| ------- | --- |
| Nothing in the log | Enable `debug_log = true` and `console_log = true`; check that `ploader.elf` is running, `/data/plugins/ploader.toml` exists, and `timeout_s` is set. |
| Crash or unexpected failure | Enable `debug_log = true` and `console_log = true`, reproduce the issue, and open a GitHub issue with `/data/plugins/ploader.log`. |
| Plugin not loading | Check the format (`.prx` for PPSA, `.sprx` or `.prx` for CUSA), `path`, the exact `title` ID, and the `plugin`/`deps` lines in the log. |
| Loader does not see the game | Look for `process scan #N` in the log; it lists pids, app ids, titles and plugin state. |
| `/data` files missing in the game | Set `expose_data = true`; the log shows `bind: /data mounted at /mnt/sandbox/<TITLE>_xxx/data`. |
| Plugin needs UI or login flow | Use `blocking = true`; CUSA freezes the title while the plugin loads synchronously. |
| Plugin must hook a GOT slot at startup | Use `blocking = true` and reduce `delay_ms` if needed; normal readiness and dependency waits still apply. |
| PPSA injection stays `Pending` | The title has not read the pad yet; the hook stays armed and retries until the next pad poll or timeout. |
| Injection too early | Increase `delay_ms`; all modes wait for the title, loader symbols and declared dependencies first. |
| `ploader` exits immediately | Another instance holds `/data/plugins/ploader.lock`. |
| CUSA process was killed after a failed load | Credential restore failed; the loader kills the process to prevent a filesystem escape. |

## Technical details

### Detection and orchestration

Targets are detected from the system/lnc running-app APIs with a process-scan
fallback. Titles are then routed by prefix:

- `cusa.cpp`: `CUSA*` detection, readiness and ptrace injection.
- `ppsa.cpp`: `PPSA*` detection and pad-hook injection.
- `service.cpp`: per-plugin state machine, delays, backoff, mounts and logging.
- `target.cpp`, `process.cpp`, `deps.cpp`, `config.cpp`, `sandbox.cpp`,
  `remote.cpp`, `common.cpp`: shared target state, process/module queries,
  dependency parsing, config, sandbox credentials, ptrace helpers and logging.
- `padhook*.cpp`: protected-title pad hook and manual PRX loader.

### CUSA injection

1. Capture credentials, grant the target temporary credentials, then check
   whether the configured plugin path is readable through the title's native
   sandbox.
2. If not readable, point `rootdir`/`jaildir` at the kernel root for the load
   and restore everything afterwards. Credentials are always restored and
   verified; if restore fails, the process is killed with `SIGKILL` to avoid a
   filesystem escape.
3. `blocking = false` (async): create a remote loader thread via
   `pthread_create`; the title keeps running while the plugin starts.
4. `blocking = true` (held): after the normal readiness gates, stop the process
   with `PT_ATTACH`, map a dedicated private stack and point the held thread at
   a small call stub. The interrupted registers and extended SIMD state are
   saved, the stub calls `sceKernelLoadStartModule` on the private stack and
   ends in `int3`. Every other thread stays frozen while the plugin initializes
   and installs its hooks. When the trap arrives, the result is read from `rax`,
   the interrupted registers and XSTATE are restored, the stub region and stack
   are unmapped, and the process is detached and resumes from the interrupted
   instruction. A load that outlives the `120000` ms budget is reported as
   `Starting`; the stub and stack stay mapped so the thread can finish.

### PPSA injection (pad hook + manual PRX mapper)

`PPSA` titles refuse `PT_ATTACH`, so the pad-hook path is used instead:

1. **Stage** the configured PRX into every `/mnt/sandbox/<TITLE>_*/data/...`
   where the title must see it. Copies go through a temporary file and
   `rename()`; the source file is never truncated.
2. **Read/write target memory** through the target's page tables (`CR3`/DMAP
   walk) with `mdbg` as the fallback, using the correct 0x20/0x40/0x20 argument
   layouts.
3. Locate the main module's GOT relocation slots for a pad entry point
   (`scePadReadState`, `scePadRead`, `scePadGetDataInternal`,
   `scePadGetControllerInformation`), plant a small stub and context in usable
   scratch memory, and patch the GOT slots to the stub.
4. The next time the game reads the pad, the stub calls the real pad function,
   then maps the PRX inside the target with `sceKernelMmap`. The manual loader
   builds the image, applies relocations, raises the mapping to RWX, and
   invokes `module_start` inside the title. On failure or timeout the original
   GOT slots are restored.

### Synchronous example

With `blocking = true`, a CUSA plugin waits for the title image, `delay_ms`,
both loader symbols and declared libraries, then holds the title while the
attached thread calls `sceKernelLoadStartModule` on a dedicated private stack.
The interrupted registers and extended SIMD state are preserved with ptrace,
the load result is read when the stub traps, and the title resumes from the
interrupted instruction. PPSA titles keep the pad-hook path after the same
readiness gates because they refuse `PT_ATTACH`.

### Module load logging

For every tracked title, `ploader.log` records each module from a watched list
(`eboot.bin`, `/app0/eboot.bin`, `libkernel*`, `libc*`,
`libSceLibcInternal.sprx`, `libSceFios2.prx`, `libSceNet.sprx`,
`libScePad.sprx`, `libSceSysmodule.sprx`, `libSceUserService.sprx`,
`libSceSystemService.sprx`, `libSceAppContent.sprx`) the first time it becomes
mapped in the target, with its handle, base address and elapsed/absolute time:

```text
[CUSA00000] module: eboot.bin handle=0 base=0x... at +120 ms (absolute 5120 ms, pid 123)
```

This shows when the title image and the loader libraries appear relative to
detection, the readiness gates and the injection attempt. Module arrivals are
logged only; the normal readiness gates are unchanged.

## Files created at runtime

```text
/data/plugins/ploader.log   (debug log)
/data/plugins/ploader.lock  (single-instance lock)
```

## Build

Requires the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk):

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make clean && make
```

## References

* [etaHEN](https://github.com/LightningMods/etaHEN)
* [elfldr](https://github.com/ps5-payload-dev/elfldr)

## Credits

The idea, project structure, and implementation guidance came from me. AI
assistance was used to speed up development.

Use at your own risk. For educational and homebrew purposes only.
