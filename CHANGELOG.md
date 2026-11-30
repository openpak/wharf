# Changelog

## v0.1.3 (2026-11-30)

- Reliable 17559 dashboard start-up & My Games library scan (`openpak/prds#165`):
  - `Emulator::PrepareLaunch` now waits (up to 10 s) for both XAM's internal HDD device entry (`0x81A9CB30`) and XAM's stage-2 init worker (`LAB_81696558`: app `0xFE` at `0x81AA0BA8` and background-mode registration at `0x81A9B230`) before firing title notifications and starting the dashboard, preventing empty device enumeration (`0x80070057`).
  - `UserModule` / `KernelState`: defer `OnThreadExecute` / `OnThreadExit` `DllMain` calls until `FinishLoadingUserModule` finishes precompilation and `DLL_PROCESS_ATTACH` (`is_ready_`), and release `global_critical_region_` before running guest `DllMain`. Eliminates hijacked `Xam.Community.xex` init (dropped `0x8000000D` notification) and intermittent frame-0 deadlocks.
  - Verified 13/13 consecutive headless boots (10/10 on the `#165` fix + 3/3 regression boots after cherry-picking the upstream fixes).
- Cherry-picked 13 upstream `xenia-edge` fixes:
  - Kernel notifications & waits: fix notify listeners queueing repeats and staying signaled; deliver top-bit notifications only to system listeners; fix `XamWaitForSingleObjectEx` timeout/wait handling; reject `WaitAll` naming an object twice; fix POSIX multi-object waits spinning forever on a repeated handle.
  - Kernel/XCrypt/Base stability: fix dereferencing an enumerator corrupting its guest struct; fix non-ASCII package file names crashing on macOS and Linux; fix SHA-256/512 Final leaving the hash out of context and SHA-512 state count width; fix overruns in `RtlCopyUnicodeString`, `XamReadTile`, TLS, and `select`.
  - GPU/APU: fix Vulkan present pipeline being rebuilt every frame; fix XMA output buffers with no blocks dividing by zero; fix `XMABlockWhileInUse` hanging on a disabled context.
- Networking & build (landed on `wharf` since `v0.1.2`): shared LAN between consoles with per-console guest IP and guest-side pcap (`907afa41e`); Windows `xe_strncasecmp` build fix (`39cca4d8e`).

## v0.1.2 (2026-11-05)

- Slot-0 RSA verify is strict for XAM's manifest check (FUN_816EBE40, detected by the caller LR) when `--xsigner_public_key` is set: PKCS#1 v1.5 SHA-1 against the OpenPak content key, like the console patch that replaces slot 0. The firmware's Microsoft-signed `system.manifest` is accepted only by pinned digest (`--xsigner_firmware_digests`, comma-separated SHA-1 hex); other slot-0 callers (firmware content packages, retail key not in this tree) stay permissive. Verified: the online manifest passes (`key 0 verified true`, stored, refresh exit 0); one flipped signature byte is rejected (`key 0 verified false`, XAM exit code 8B050012, nothing stored).
- Scripted pad input restored: `WHARF_PAD_FILE=<path>` is read for comma-separated button names (`A,RIGHT,LB`, optional `NAME:polls`), each press held for `WHARF_PAD_HOLD` polls (default 1) then released for `WHARF_PAD_GAP` polls (default 12). Counting polls, not seconds, stops double steps and swallowed presses on a loaded host. It applies to the type 0 pad when no type 3 keystroke device exists (that was why it was dead).
- The `.lex` module fetch is not exercised yet: the 17559 dash never names `Dash.Social.lex`; modules load through XAM's demand-file layer (`XdfCacheItem` export 0x654, name lookup in the online manifest).

## v0.1.1 (2026-11-04)

- `WHARF_NIC_HTTPLOG=1` logs the first bytes of port-80 TCP payloads in both directions (dev aid, off by default).
- Writable host directory for `\Device\Harddisk0\Cache` (XAM stages TK_* temp files there).
- Verified end to end after a Live sign-in: `sap/online/system.online.manifest.<SOMRevision>` is downloaded from x360-som, passes XAM verification (container and body magic, SHA1, revision) and is stored; the refresh thread then exits 0. The `.lex` module fetch is lazy and not yet exercised. The scripted `pad` file input is not available in this build.

## v0.1.0 (2026-11-04)

First tagged Wharf release (Xbox 360 emulator fork of Xenia Edge, real 17559 dash).

- Mount a writable host directory (storage root `sap`) at `\Device\Harddisk0\SystemAuxPartition`, the target of XAM's `\sap` link, so the online module manifest can be stored at `\sap\online`.
- real_xam: a helper thread calls XAM export 0x65A (`XampDemandUpdateRefreshManifestDuringLogon`, 0x8168BD30) every 15 s once app 0xFE exists, until `sap/online` exists. Needs the Live config (SOMRevision, UpdateUriRoot1), so it only succeeds after a sign-in. Disable with `WHARF_NOSOMREFRESH=1`.
- Log the exit code of real_xam helper threads (`XThread '...' exit code`), which showed the refresh failing with 8007065B before sign-in and D000003A (path not found) without the SystemAuxPartition mount.
