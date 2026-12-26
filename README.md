# TheSep Guard v0.47.2 Alpha

Functional alpha of the Windows resource filter and cache monitor for StarCraft II. Independent project; not a Blizzard product, antivirus, sandbox, or verified security patch.

**Alpha status (24 Dec 2026):** user testing confirmed match history, an Unranked game and Melee lobby creation, including Gemgarden and another map in v0.46. Three previews (two DDS and one TGA) passed the checks, were fully sent and had matching cache hashes; 262 own WFP drop events were observed. No session interruption or known-indicator alert was reported. This is compatibility evidence, not a security proof. v0.46.1 changes presentation only; Ranked, extended sessions and adversarial testing remain open. Use only on an isolated test PC.

[Русская версия](README.ru.md)

## Purpose

In December 2026, players reported unwanted files in the Battle.net cache after opening Arcade. Community investigation identified abnormal files under the map-preview extension `.s2mv`. Blizzard reported removing associated maps and temporarily disabling Arcade map publishing while investigating, without evidence of execution at the time of its statement.

No Previews reduces exposure to the observed preview delivery route rather than trying to decode every StarCraft data format.

- [Blizzard statement](https://us.forums.blizzard.com/en/sc2/t/map-publishing-disabled/33305)
- [Community investigation](https://www.reddit.com/r/starcraft/comments/1yrf34o/investigation_update_sc2_arcade_malware_recovered/)

## Architecture

```text
SC2 — exact supported executable path
  │
  ├─ WFP: direct external TCP 1119; Checked also 24.105.57.0/24 on TCP/UDP 3724
  └─ localhost:8573 — attributed HTTP request
       │
       ├─ strict .s2mv from SC2 → local 404, empty body, no upstream
       ├─ unknown / other host / CONNECT → 403, no upstream
       └─ .s2gs / .s2ma / .s2mh / .s2ml / .s2md
            │
            ├─ HTTPS GET to fixed EU CDN, exact request shape
            ├─ deny image MIME before reading response body
            ├─ bounded complete buffer, SHA-256, known hash IOC
            ├─ recognized image/executable signatures, raw AMSI
            └─ counted HTTP response or deny

Cache audit + event monitor → stop on suspicious indicators or
observed creation/change/rename-in of .s2mv during the test.
```

No preview fetch occurs in the live proxy. Recognized image media types are denied before reading the body; recognized image signatures (including PNG, DDS, JPEG, GIF, WebP, TIFF and selected others) are denied before delivery even under an allowed extension. This is a signature-based filter, not a complete image detector or decoder; ambiguous headers and coincidental byte patterns may cause false positives. A malformed or unsupported request is denied, rather than forwarded. The allowed resource types are not semantically parsed. This is a narrower protection model than the previous pinned-only prototypes, and allows new game data that those versions would reject. A hash match, an AMSI result, and a filename extension are not proof that data or the game parser is safe.

Requests are restricted to the supported SC2 process and strict content-addressed GETs to the fixed EU CDN; no arbitrary upstream forwarding, CONNECT tunnels or redirects. The launcher/Agent, port 1119, local IPC, alternate paths and existing caches are not comprehensively controlled. Maps may contain embedded images or other user content. The cache monitor is asynchronous and does not block filesystem reads. Nothing is automatically deleted; existing previews are counted, not disabled.

Limits: 4 MiB per metadata/summary resource, 64 MiB per map archive, 64 attempts and 256 MiB of response bodies read per session. Transfers are bounded and raw AMSI is used before delivery. False positives, limits, a server response format, or unsupported routes may still break features. No claims of safe Arcade.

## Usage

Test only on a dedicated isolated machine without personal accounts or access to the home network; keep Windows security enabled. Close SC2 and Battle.net first.

1. Run Guard as a normal user; select **No Previews — без загрузки превью** for the strict mode or explicitly select **Checked Previews — с проверкой превью** for the higher-risk lab mode. Approve only the WFP helper elevation.
2. Wait for automatic preflight and launcher startup. Start SC2 from Battle.net. The session window reports whether the proxy and helper are active; it is not a sandbox status indicator.
3. On the isolated test machine, test ordinary ladder compatibility, without a wall-clock session limit, subject to the resource limits. Do not open public Arcade.
4. Close SC2 and Battle.net, then select **End session and show report** (Завершить сеанс и показать отчёт). Closing the session window also requests completion; Guard waits for SC2 to exit before normal rollback. If the helper stops unexpectedly, close the game immediately.
5. Copy the consolidated report if needed. No manual menu/history assertions are collected. The report aggregates observed SC2 proxy requests across the entire session; it does not prove successful game features. If helper or rollback fails, close SC2 and reboot the test PC.

**Cache audit** (Аудит кеша) runs read-only local diagnostics, including bounded samples. **Local self-test** (Локальный самотест) runs local fixture tests. Existing previews are not deleted. Successful startup self-tests are silent; errors are still reported.

## Build and status

Native C/Win32 x64. Build using Linux GCC, binutils and Python 3: `sh build.sh`. Main files: `no_preview.h`, `no_preview_win.h`, `listener.h`, `wfp_worker.h`, `cache_watch.h`, `cache_audit.h`. Historical tests and changes are retained in the source archive.

v0.39 Windows test: all three requested .s2gs resources were fully sent (57,668 body bytes), and the tester confirmed match-history details loaded. No .s2mv request was observed; the 625 existing previews were unchanged in count, with no observed preview write events. This does not establish live preview denial.

v0.40: 31/31 policy, image and counted-send checks and all previous Linux regression suites passed. A Windows startup self-test also checks the production .s2mv refusal branch without contacting the CDN; this self-test and the new Windows integration have not yet been run on Windows.

Windows v0.40 result: repeated match-history compatibility and one completed Unranked game were reported by the tester. That match had zero CDN fetches, zero observed preview requests and unchanged preview count. v0.41 changes the UI and report workflow, not the resource allowlist or network limits. New UI built on Linux; Windows runtime testing pending.

## v0.42 — lobby compatibility diagnostics

A v0.41 Melee test on Sentinel failed to create a lobby after Downloading. The session denied three previews before CDN access and fully sent 32 allowed resources (3,598,638 bytes). It is not known which request, if any, caused the error. v0.42 records the most recent 128 attributed SC2 proxy transactions in order, with relative start/end times, outcome, strict request code, policy decision, upstream HTTP/stage and body byte counts. The optional Mark game error button records the user-reported moment without requiring another dialog. No URLs, resource IDs, credentials or response bodies are included in the timeline. No policy or timeout changes; direct WFP-denied attempts and game parser results are not observed by this timeline. Native timeline tests passed; Windows integration pending.

## v0.43 — absent preview compatibility experiment

The v0.42 Sentinel run sent the 3,455,760-byte map archive, then immediately rejected a strict .s2mv request. The tester marked a download error 10.172 seconds after the denial; this is correlation, not a proof of cause. v0.43 returns a synthetic local HTTP 404 with Content-Length: 0 and Cache-Control: no-store for strict attributed SC2 .s2mv requests only. No CDN fetch, replacement image, forged digest or new allowed resource type. Other rejections remain HTTP 403. The report counts local 404 separately. This is a compatibility experiment, not a claim that the CDN resource is missing or that the client will tolerate an absent preview. 40/40 policy/reply tests passed; Windows behavior pending.


## v0.44 — optional Checked Previews

Strict No Previews remains the first and recommended option: strict SC2 preview requests receive an empty local 404, with no CDN fetch. Checked Previews explicitly permits up to eight strict attributed SC2 .s2mv processing attempts in a session (4 MiB each, within the existing total limits). No additional hosts, direct ports, resource extensions, or redirects are allowed. HTTPS response length, completion, SHA-256 match to the requested ID, known hash/body IOCs, executable signatures, raw AMSI and narrow image-format checks must all pass before original bytes are sent. PNG profiles are limited to simple stored-zlib RGB/RGBA or the existing 800×600 raster profile without ICC; TGA is restricted to the existing uncompressed and exact shadow profiles; DDS uses the existing bounded DXT profile. JPEG, ICC-bearing PNG, unknown variants and malformed images are denied. No new trusted independent digest list is shipped; hash integrity does not establish provenance.

The cache monitor remains active. A checked preview write/create/rename-in must have a canonical filename ID registered before sending in this session; the observed file is read and rehashed against the registered size and digest. Unknown writes, stable mismatches or exhausted busy retries cause a stop. This is asynchronous observation, not a filesystem read barrier. Existing cache files are not automatically trusted or deleted. A client creating a preview file before delivery may cause a fail-closed stop. Report includes per-format results, sent counts and matched cache observations. Existing helper duration and limits remain unchanged.

**Experimental, dedicated isolated test machine only.** The guard and SC2 are not sandboxed, and a structurally valid image may still exploit a decoder. Do not open public Arcade. New mode has been built and tested on Linux with synthetic fixtures; Windows runtime and game compatibility are unverified. A refused profile can still prevent lobby creation.

## v0.45 — DDS compatibility and per-preview diagnostics

Emerald City CE v0.44: two preview bodies (260,224 and 65,664 bytes) passed download/hash/IOC/raw AMSI checks but failed the narrow image profile; none were sent. Sizes are consistent with some DDS layouts but do not identify the actual format. v0.45 adds a restricted legacy DDS path in Checked Previews only: flags 0x1007, no mipmaps/pitch/depth, block-aligned bounded dimensions, DXT1/3/5, fixed caps, zero reserved fields and exact block payload length. Synthetic fixtures of both observed sizes and malformed variants are tested. The old DDS profile, strict mode, PNG/ICC restrictions, WFP and cache ledger remain unchanged. Metadata-only diagnostics now identify the actual detected format, dimensions and rejection code, with numeric DDS header fields and legacy result if inspected. No preview bodies or identifiers stored. Windows game compatibility remains unverified.

## v0.46 — Gemgarden diagnostics

Gemgarden session: 2/2 DDS previews and 1/1 map archive fully sent; two cache hashes matched. One unknown SC2 process path was observed and the session stopped, but the ordering versus the game error was not established. A process that disappears between snapshot and query is now distinguished only with a confirmed exit or a successful fresh snapshot without that PID after a specific not-found error. Other unknown or changed paths still terminate the session. The first stop reason and timestamp are logged. The elevated helper optionally reads existing classification-drop events after confirmed rollback, scoped to the exact SC2 application and session time interval, with bounded aggregation by protocol, remote port and own filter ID match. Does not enable collection, change rules, log IPs, or grant new permissions. Existing events may be unavailable or incomplete; zero does not establish absence of blocked connections. Windows integration remains untested.

## v0.46.2 — session lifetime

The v0.46.1 extended test ended at 900,203 ms with helper code 15: the old fixed 15-minute wait expired. Code 15 was distinct from failed rollback (16), although the old parent report marked it unconfirmed. The helper now waits indefinitely for the verified parent process to exit or its stop event to be signalled. Normal termination still waits for SC2 to close. Unexpected wait failure is reported; verified removal is distinguished from failure to verify. If the parent dies, filters are removed, so close SC2 immediately if Guard disappears. All network/resource rules and safety budgets (8 checked preview attempts, 64 CDN attempts, 256 MiB read per session) are unchanged. A session duration and budget counters are now shown. Long Windows tests are pending.

## v0.46.3 — Ranked endpoint diagnostics

In v0.46.2 the 78-minute session ended normally, but Ranked disconnected when a match was found. The existing WFP log showed 10 UDP and 2 TCP drops for destination port 3724. Historical Blizzard guidance lists 3724 for SC2; this correlation does not establish cause or server identity. The helper now makes a second bounded read-only query of existing events for exact SC2 application and remote port 3724, reporting only drops attributed to this session’s own filters and externally scoped destination addresses. Local addresses and packet bodies are not recorded. Entries are unverified counterparties, not a trusted server list. No new traffic permissions or other policy changes. Windows integration pending.

## v0.47 — Ranked compatibility experiment

Two failed Ranked attempts in v0.46.3 produced 18 TCP/UDP 3724 drops to 24.105.57.82 and 24.105.57.89, in Blizzard-originated prefix 24.105.57.0/24 (AS57976). Checked Previews excludes only those two exact IPv4 destinations at port 3724 from its own deny filters; no permit filters are added. The 12 filters are transactionally installed and read back; No Previews retains four. Other IPs, ports and IPv6 are unchanged, as are CDN and preview checks. Port 3724 payloads are not validated; network attribution is not a safety proof. Other servers may still be blocked. Host-model tests are not Windows WFP integration tests.

## v0.47.1 — WFP startup hotfix

Corrected the SDK GUID for FWPM_CONDITION_IP_REMOTE_ADDRESS (v0.47 returned FWP_E_CONDITION_NOT_FOUND, 0x80320002). Added filter-install stage/index reporting and SDK GUID regression assertion. No change to the network or preview policy. Windows startup must be retested.

## v0.47.2 — fixed Ranked prefix

Windows v0.47.1 installed and removed all 12 filters successfully, but Ranked selected two new addresses, 24.105.57.214 and .240. Checked now excludes the single fixed Blizzard-originated 24.105.57.0/24 prefix on TCP/UDP 3724 from its own deny rules (10 filters); no dynamic address learning, adjacent prefixes, other ports or IPv6 expansion. No Previews remains at four filters. Direct 3724 traffic is not content-validated; prefix attribution is not a safety proof. CDN/preview/cache rules unchanged. Windows compatibility requires further testing.
