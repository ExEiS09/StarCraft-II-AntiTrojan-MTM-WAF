# TheSep Guard

**An experimental security companion for StarCraft II on Windows.**

TheSep Guard aims to reduce the risks associated with downloading and processing user-generated content in StarCraft II, particularly in the Arcade and custom games. It combines network filtering, resource validation before delivery, file cache monitoring, and experimental process isolation.

This is an independent project. It is not affiliated with Blizzard Entertainment, does not patch the game, and is not a replacement for Microsoft Defender.

[Русская версия](README.ru.md)

## 1. Background

When handling user-generated content, StarCraft II downloads metadata, previews, maps, and other resources. Some of these files may be cached automatically, even before a match begins. Content received from external sources should be treated as untrusted input.

On December 22–23, 2026, players reported suspicious files and antivirus detections after opening the Arcade. At the time of writing, public reports describe the delivery of suspicious resources but do not establish widespread successful execution of malicious code. An antivirus detection alone does not mean that a computer has been compromised.

- [Player reports on the official StarCraft II forums](https://us.forums.blizzard.com/en/sc2/t/viruses-being-auto-downloaded-when-opening-arcade-tab/33294)
- [Independent community investigation](https://www.reddit.com/r/starcraft/comments/1yrf34o/investigation_update_sc2_arcade_malware_recovered/)

The project aims to restrict selected delivery paths, check resources against known indicators of compromise (IOCs), and reduce the game's access to system resources. It cannot fix an unknown vulnerability inside the game client itself.

## 2. What TheSep Guard does

| Component | Purpose | Limitations |
|---|---|---|
| Windows Filtering Platform (WFP) | Applies temporary network rules to a specific SC2_x64.exe | Does not cover all Battle.net traffic, local TCP connections, or traffic on the permitted port 1119 |
| Local HTTP proxy | Handles a narrowly defined request path to the EU CDN | Not a general-purpose proxy; unrecognized requests are rejected |
| Resource preflight | Holds supported resources until size, SHA-256, IOC, AMSI, and structural checks are complete | Passing a restricted format validator does not establish that content is safe |
| Cache audit and monitoring | Checks accessible files for known indicators before, during, and after a session | Does not prevent the game from reading files; race conditions, missed events, and locked files are possible |
| AppContainer (v0.32) | Experiments with native Windows process isolation | Separate offline mode; integration with Battle.net and the network guard remains unverified |

Guard does not deliberately download or execute malware for its self-tests, delete the game cache, install a driver, disable Defender, or inject code into the game process. AMSI scanning may involve the antivirus vendor's cloud services.

## 3. Architecture

### Network mode (preflight)

```text
                         Windows
                            |
                  +---------+---------+
                  |   TheSep Guard    |
                  |  Standard user    |
                  +---+-----------+---+
                      |           |
           WFP helper (UAC)    Cache audit
           Temporary filters   + file event monitor
                      |           |
                      v           v
             SC2_x64.exe ------ File cache
                 |                  ^
                 | Restricted HTTP  | Game/launcher writes
                 v                  |
          127.0.0.1:8573 ------ Guard observes
                 |
                 v
          Request validation
                 |
          HTTPS to fixed EU CDN
                 |
                 v
          Buffer up to 4 MiB
                 |
          HTTP status / length /
          SHA-256 / IOC / AMSI /
          Restricted format validation
                 |
             +---+---+
           Allow    Reject
             |       |
             v       v
            SC2    HTTP 403
```

WFP restricts external TCP connections from the client to port 1119 and blocks UDP. Local TCP remains available. Filters are created in a dynamic session and verified during installation and removal. They apply to the exact executable path of the supported SC2 version; other processes are not restricted by these rules.

The proxy listens only on loopback and accepts strictly validated GET requests to the known EU CDN after verifying the requesting process's executable path. An entire `.s2mv` object is buffered in memory. Upstream requests use HTTPS without redirects, cookies, or automatic authentication. Size, timeout, and retry limits apply. Only narrow subsets of TGA, PNG without ICC profiles, and DDS are eligible for delivery.

Maps, archives, `.wows` files, PNG files with ICC profiles, and other unsupported resources are not served through this proxy. They may still be available through other paths that Guard does not control.

Cache monitoring uses Windows file change notifications. It checks file names and headers, selected `.s2mh` and `.s2ml` metadata, and specific SHA-256 hashes. Temporarily locked ordinary files are retried rather than treated as safe before they can be read. If known suspicious indicators are found or a critical failure occurs, the monitor stops the proxy and prompts the user to close the game. It is not a file system minifilter.

### AppContainer mode (new, separate experiment)

```text
        TheSep Guard (standard user)
                     |
          Temporary AppContainer profile
          SECURITY_CAPABILITIES: 0
                     |
          STARTUPINFOEX + Job Object
          Child process starts suspended
                     |
          Verify SID, token, low integrity,
          zero capabilities and job membership
                     |
             All checks passed?
                |          |
               Yes         No
                |          +--- Abort
                v
           Harmless child process
           - Try reading a control file
           - Try connecting to loopback
                |
           Both operations denied?
                |
           Only after a successful test
                v
           Separate user confirmation
           SC2 directly, without Battle.net,
           for up to 20 seconds
                |
           Terminate job, remove profile
```

AppContainer restricts the process using native operating system mechanisms. Guard does not change the installed game's ACLs, grant network capabilities, add loopback exemptions, or elevate the test process. For the harmless self-test it creates a disposable profile, a copy of its own executable inside the profile's directory, and a separate control file. On completion it removes the test files and profile and verifies that the child process has terminated. Any unconfirmed cleanup is reported.

The offline mode **does not include WFP or network preflight**. Before attempting to launch the game, the user must disconnect the machine from the network. Compatibility with direct game launch, graphics, Battle.net, and authentication is unknown. This mode is neither a substitute for a fully isolated virtual machine nor verified protection for the Arcade.

## 4. Usage

### Requirements

- 64-bit Windows. This build targets Windows 10/11. The previous network test setup was tested on Windows 11 Home; the new AppContainer branch has not yet been tested on Windows. Windows 8 is not a verified configuration.
- The installed game executable at `C:\Program Files (x86)\StarCraft II\Versions\Base98745\SC2_x64.exe`. Other paths or game builds require adaptation.
- Up-to-date Windows and Microsoft Defender.
- A dedicated test machine without personal data or personal accounts, access to home or work networks, or shared folders.

No Python, Visual Studio, or additional driver installation is required on the client machine. The executable is unsigned; do not disable Windows security features to run it. The source code and build script are included.

**Interface language:** v0.32 currently uses Russian dialogs. In the instructions below, **Yes (Да)** and **No (Нет)** refer to the corresponding buttons in the current build.

### 4.1. AppContainer: first test in v0.32

1. Close SC2, Battle.net, and Agent normally.
2. Run `TheSepGuard-v0.32-RU.exe` as a **standard user**, not as administrator.
3. In the first dialog, select **Yes (Да) — AppContainer**. Confirm the harmless self-test.
4. If the self-test passes, Guard offers to launch SC2 directly. On the dedicated test machine, disconnect Wi-Fi and Ethernet before confirming. Select **No (Нет)** if you are not ready.
5. The game has up to 20 seconds to start. Do not sign in or open the Arcade. A report displays the stage code, token verification result, process lifetime, and cleanup result.

A successful self-test establishes only that the specific test process could not access the control file or loopback. It does not demonstrate isolation of every possible resource or establish that SC2 is safe.

### 4.2. Network experiment

1. Close the game and launcher.
2. In the first dialog, select **No (Нет) — regular Guard modes**.
3. Select **Yes (Да) → Yes (Да)** and confirm the experiment. A UAC prompt may appear for the WFP helper; the main executable does not need to run as administrator.
4. After the initial cache audit, Guard starts Battle.net. Test only as far as the main menu.
5. Close SC2 and the launcher, then click OK and review the final report. The network mode is limited to 15 minutes. If filter removal cannot be confirmed, close the game and reboot the dedicated test machine.

**Do not open the Arcade or start a match as part of this test.** If the experiment fails, do not disable built-in security features or manually weaken the filters.

### 4.3. Other modes

After selecting **No (Нет) — regular Guard modes** in the first dialog:

| Selection | Function |
|---|---|
| No → Yes | Local cache audit; no files are deleted |
| No → No | Analyzer and AMSI self-tests |
| Yes → No | Controlled HTTPS download of known CDN samples and test delivery over local TCP, without launching the game |

## 5. Project status

Previous versions were tested on a dedicated Windows 11 Home machine. The tests confirmed that the game could reach its main menu, that all four WFP filters were installed and removed, that a validated TGA could be delivered over local TCP to a test receiver, and that cache monitoring and retries of locked files worked.

In v0.31, startup and shutdown completed without errors. All five deferred reads were recovered, one temporary file disappeared, and the post-session audit found no known indicators in the inspected data across 24,115 files.

None of these results establishes comprehensive protection while loading the Arcade. The cache can change between inspection and use; other network paths and processes remain outside the current coverage.

Version 0.32 introduces 19 new AppContainer admission-logic tests. These tests and the previous regression suite passed on Linux. The actual AppContainer APIs and isolated game launch still need to be tested on Windows.

If you suspect a compromise, prioritize established antivirus tools, system updates, and incident investigation rather than this experiment. Until a verified fix or reliable isolation is available, do not treat Guard as authorization to play potentially unsafe user-generated content.

## 6. Source code and build

The client is written in C using native Win32 APIs. The build script (`build.sh`) runs on Linux and uses GCC, binutils, and Python 3 for object-file conversion. Python is not required on the end user's machine.

| File | Responsibility |
|---|---|
| `appcontainer.h`, `ac_core.h` | AppContainer experiment, token verification, Job Object |
| `listener.h`, `wfp_worker.h`, `ipc.h` | Network test setup, WFP, and helper communication |
| `quarantine_win.h`, `live_policy.h`, format validators | Resource validation before delivery |
| `cache_audit.h`, `cache_watch.h`, `retry_queue.h` | Cache audit, monitoring, and deferred reads |
| `*_test.c` | Test suite |
| `CHANGELOG.md`, `DESIGN-HISTORY.md` | Version history and technical design details (currently in Russian) |

Microsoft documentation:

- [AppContainer isolation](https://learn.microsoft.com/windows/win32/secauthz/appcontainer-isolation)
- [Creating an AppContainer profile](https://learn.microsoft.com/windows/win32/api/userenv/nf-userenv-createappcontainerprofile)
- [Process creation attributes](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [Job Objects](https://learn.microsoft.com/windows/win32/procthread/job-objects)
- [File change notifications](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-readdirectorychangesw)
