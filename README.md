# latro

latro is a defined scope for forensic triage collection from Windows (incident
response / DFIR): the artefacts (artifacts) whose records build a timeline, from
Microsoft's components and from browsers, and records rather than payload. It
comes in three formats:

| Format | Use it with |
|---|---|
| [`collector.ps1`](#usage) | **Microsoft Defender for Endpoint (MDE) Live Response**: one self-contained PowerShell script, no binaries to upload, one zip back with its SHA-256 |
| [`latro_Microsoft` and `latro_Browsers`](#kape-targets) | KAPE: two targets, run separately or together |
| [`Windows.Triage.Latro`](#velociraptor-artefact) | Velociraptor: one artefact, on a client or in an offline collector |

Each looks for the same artefacts, so what a collection covers doesn't depend on
which tool a host allows. What they obtain differs: KAPE and Velociraptor also
read locked files and the NTFS metafiles, which the script can't. The script is
for when a script is all you can run.

![Live Response console: connect, run collector.ps1 and Live Response's transcript line, then latro 2.4.1, its header fields (the UTC start time, the host, the OS, the run log's path and the drives searched), the Warnings section reading none, and the first 27 of its 54 progress lines, one per artefact](docs/images/live-response-run.webp)

A run in a Live Response session (Windows 11 Enterprise 24H2, as SYSTEM).

## Table of contents

- [What it does](#what-it-does)
- [Install](#install)
- [Usage](#usage)
- [KAPE targets](#kape-targets)
- [Velociraptor artefact](#velociraptor-artefact)
- [What it collects](#what-it-collects)
- [What it can't collect](#what-it-cant-collect)
- [How it works](#how-it-works)
- [Reading the summary](#reading-the-summary)
- [What the output shows](#what-the-output-shows)
- [What it does not do](#what-it-does-not-do)
- [Contributing](#contributing)
- [Licence](#licence)

## What it does

### The scope

- **50 timeline-relevant artefacts**, and the four NTFS metafiles: event logs
  and event trace logs, Prefetch, Amcache and PCA, registry hives, SRUM, BITS,
  scheduled tasks, LNK files and JumpLists, the thumbnail cache index, the
  Windows Search index, the shadow copy catalogue, INF files, Credential
  Manager's vault, browser history for every maintained browser and, for most
  of them, bookmarks, cookies, form data, sessions and preferences, Recycle Bin
  `$I` records, PowerShell history and transcripts, Defender, OneDrive, Teams,
  Configuration Manager and MSRT logs, the DHCP, DNS, IIS, SQL Server and
  Exchange Server logs on hosts that run them, a domain controller's
  `ntds.dit`, and more ([What it collects](#what-it-collects)).
- **Timeline value first.** Artefacts are chosen for timestamped evidence of
  execution, file access, persistence, device use, browsing and command-line
  activity. Microsoft's and browsers' sources only, and records rather than
  payload: records are entries a parser reads one at a time, each an action
  or a state; payload, here, is an object opened whole by its own
  application, which a timeline shows only by its file's times (`$I`
  records, not the deleted `$R` files; `.wer` reports, not memory dumps; the
  thumbnail cache index, not the thumbnails; browser history, not caches).
- **Legacy forms included.** Older-Windows forms of each artefact (e.g. `.evt`,
  `RecentFileCache.bcf`, XP profile paths) and the previous install kept in
  `Windows.old` are collected as part of the same artefact.

### The script

Upload `collector.ps1` to the Live Response library, run it on a Windows device,
and pull back one zip.

**The problem it solves:**

- **`getfile` is one file at a time**, with no wildcards or folders. Pulling
  event logs, Prefetch, registry hives, LNK files, JumpLists and browser
  history for every user means hundreds of individual `getfile` commands. This
  script gathers them into one zip in a single `run`, so you need one
  `getfile` per zip volume (plus a short, printed list of ready-to-paste
  commands for the few locked files it can't read).
- **Full collectors need binaries and supporting files.** Staging KAPE or a
  Velociraptor collector through Live Response means uploading and running
  executables, which is not always possible or permitted. A multi-file toolkit
  can collect more; this script aims to do as much as one script can, for when
  a script is all you can run.
- **The built-in investigation package falls short for timelining.** Defender's
  *Collect investigation package* is a point-in-time snapshot of system state
  (processes, services, network connections, autoruns), much of it exported as
  text or CSV rather than raw artefacts. It omits key timeline sources such as
  registry hives, Amcache, SRUM, LNK files, JumpLists, browser history and most
  event logs. This script collects those raw, ready for your own parsers.

It is a **lightweight, best-effort first pass**, for when all you have is a
Live Response session. It uses ordinary file reads only, with **no raw disk
access (no NTFS parser) and no Volume Shadow Copy**. It copies what Windows lets
it open, says exactly what it couldn't, and moves on. Where KAPE or
Velociraptor can run, the [KAPE targets](#kape-targets) or the
[Velociraptor artefact](#velociraptor-artefact) also get the locked files and raw
NTFS artefacts.

**Its features:**

- **One run** for all 50 artefacts. It lists `$MFT` for `getfile`, and has a
  summary line for each artefact and metafile (54).
- **Every local drive** for per-drive artefacts (Recycle Bin; on NTFS, the
  shadow copy catalogue, and `$MFT` for `getfile`): fixed or removable,
  NTFS, FAT or exFAT.
- **SHA-256 of the zip** (or of each volume), printed under its `getfile`
  lines in `sha256sum` format, so the download can be checked.
- **A per-file record**, `collection.csv` at the zip's root: one row per file
  attempted, with its outcome, size, bytes copied, the SHA-256 of the bytes in
  the zip, and its created, modified and accessed times (UTC), and one per
  folder that couldn't be listed.
- **Says what it couldn't collect, and why.** One Warnings section, a summary
  line per artefact with the reason where a gap is normal for the host, the
  folders it couldn't list and the copies that changed or failed part-way, and
  ready-to-paste `getfile` commands for locked files the Defender sensor can
  fetch.
- **A run log** beside the zip, with everything the console showed.
- **Split volumes** for a zip over 1 GiB, so each `getfile` stays well within
  Live Response's limits.
- **Nothing but Windows PowerShell 5.1** and its in-box modules: nothing
  downloaded or installed, no child processes.

## Install

```powershell
# Download the files you need from the latest release, then check them against
# the SHA-256 values in the release notes:
Get-FileHash .\collector.ps1 -Algorithm SHA256
```

Latest release: https://github.com/rbqbjyur/latro/releases/latest

| File | For |
|---|---|
| `collector.ps1` | Live Response |
| `latro_Microsoft.tkape`, `latro_Browsers.tkape` | KAPE |
| `Windows.Triage.Latro.yaml` | Velociraptor; `Windows.Triage.Latro.zip` holds the same file, for Velociraptor's import |

Upload `collector.ps1` to the Live Response library in the Defender portal.
The script is unsigned: either enable *Allow unsigned script execution* in the
Live Response settings for your tenant, or sign it with your own code-signing
certificate.

Where the KAPE targets and the Velociraptor artefact go is under
[KAPE targets](#kape-targets) and
[Velociraptor artefact](#velociraptor-artefact).

### Requirements

For the script:

- Windows PowerShell 5.1 on the device: it runs where Live Response and
  Windows PowerShell 5.1 run. The XP and Windows 7 forms it collects are
  found on disks and in `Windows.old` of newer installs.
- Microsoft Defender for Endpoint Live Response, which runs the script as
  SYSTEM. Run any other way, files only SYSTEM can read are counted as not
  accessible, and the run says so in its Warnings.
- Free space on the system drive for the zip, above a 1 GiB reserve left for
  the host (and one volume more when it is split).

## Usage

The script, in a Live Response session:

```
run collector.ps1
```

No parameters. When it finishes, it prints the commands to retrieve its
output in the same session:

```
Retrieve the zip with:
getfile "C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Temp\Collections\<HOSTNAME>_<yyyyMMdd_HHmmss>Z.zip"
SHA-256 of the zip:
<sha-256>  <HOSTNAME>_<yyyyMMdd_HHmmss>Z.zip
Retrieve the run log with:
getfile "C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Temp\Collections\<HOSTNAME>_<yyyyMMdd_HHmmss>Z.log"
```

- A zip over 1 GiB comes as `.zip.001`, `.zip.002`, ... with one `getfile`
  line and one SHA-256 line each: open `.001` in 7-Zip or concatenate them.
- `getfile` may deliver a file gzip-wrapped (`.gz`); the zip inside is
  unchanged, and the SHA-256 is the zip's.
- If it lists **Additional inaccessible artefacts**, those are files
  PowerShell could not read (e.g. `$MFT`, locked hives): paste the printed
  `getfile` lines into the same session to retrieve them through the Defender
  sensor.
- `collection.csv`, at the zip's root, is the per-file record: every file
  collected or found but not readable, with its outcome (`collected`,
  `size changed`, `incomplete`, `not accessible`, `not local`), size, bytes
  copied, SHA-256, times and, for a failure, the error; every folder that
  couldn't be listed (`folder not listed`, with the reason); any artefact
  whose collection failed as a whole (`artefact failed`); and, in a partial
  collection, the artefacts the run didn't reach (`not collected`).
- `getfile` lines are printed only for a complete output: the whole zip, or
  every one of its volumes. A run that stopped to keep the free-space reserve
  prints none (see [How it works](#how-it-works)).

The console and the run log open with `latro <version>`, a blank line and the
header fields as `Label : value`: `Started` (UTC), `Host`, `OS`, `Log` (the
run log's path) and `Drives` (the drives searched). `OS` reads `not
determined` (with the build, where it is known) when the OS name can't be
read, with a warning; `Log` is left out when there is no run log. Next come the Warnings
known by then (`none` when there are none) and one progress line per artefact,
`[01/54] Collecting $LogFile` to `[54/54] Collecting Windows Timeline`. The
end of the run is under [Reading the summary](#reading-the-summary).

## KAPE targets

Where KAPE can be used, two targets in [`kape/`](kape) give it the same scope,
without `collector.ps1`. KAPE also reads what the script can't: the NTFS
metafiles, locked hives and other files held open.

| Target | Collects |
|---|---|
| [`latro_Microsoft.tkape`](kape/latro_Microsoft.tkape) | everything under [What it collects](#what-it-collects) except the browser rows |
| [`latro_Browsers.tkape`](kape/latro_Browsers.tkape) | the browser rows |

Copy them to KAPE's `Targets\!Local\` and run either or both:

```
kape.exe --tsource C: --tdest <folder> --target latro_Microsoft,latro_Browsers --tdd false
```

- They reference the [KapeFiles](https://github.com/EricZimmerman/KapeFiles)
  targets that bring in an artefact without payload, so KAPE's own targets
  have to be present (`kape.exe --sync`). Everything else is single lines.
  Checked with KAPE 1.3.0.2 and KapeFiles of 2026-12-23 (`cd902ce`).
- Some referenced targets take a little more than the script: packaged apps'
  hives, `BBI`, `DRIVERS` and similar hives, registry transaction files, more
  event trace logs, the rest of the DHCP server, NTDS and Windows Search
  folders, `netlogon.*`, and all of Internet Explorer's local and roaming
  folders.
- The one for the Startup folders takes less: not their subfolders.
- `--tdd false` copies every file, as the script does. Without it KAPE leaves
  out a file whose content it has already copied and lists it in its SkipLog.
- KAPE reads one drive per run. The script takes the Recycle Bin, and lists
  the NTFS metafiles, on every local drive: run KAPE once per drive for those.
- PowerShell transcripts in a folder set by policy are not collected: a target
  can't read the registry.

## Velociraptor artefact

[`Windows.Triage.Latro`](velociraptor/Windows.Triage.Latro.yaml) collects the
files of the two [KAPE targets](#kape-targets) with Velociraptor, on a client
or in an offline collector. It is a shorter fork of Velocidex's
[`Windows.Triage.Targets`](https://triage.velocidex.com/docs/windows.triage.targets/),
whose list of targets is fixed when it is built.

Add the file to the server's artefacts, or run it from the command line:

```
velociraptor.exe --definitions <folder of the .yaml> artifacts collect Windows.Triage.Latro --output <full path of the zip>
```

| Parameter | Default | Meaning |
|---|---|---|
| `Targets` | `["latro_Microsoft"]` | add `latro_Browsers` for the browser rows |
| `Devices` | `[]` | every ready local drive, fixed and removable, network drives left out; or the drives named, e.g. `["C:"]` |
| `VSS_MAX_AGE_DAYS` | `0` | above 0, volume shadow copies up to that many days old are searched too, those of every volume whichever drives are named |
| `UPLOAD_IS_RESUMABLE` | `Y` | an upload from a client resumes if the flow times out or fails |
| `WORKERS` | `5` | files uploaded at once |

- Every file found is collected, signed executables included. The original's
  collection policy, size limits, path exclusions and slow-rule filter are
  gone, and so are its signature checks, with `DISABLE_DANGEROUS_API_CALLS`.
- In the original, `Devices` is `["C:"]` by default and an empty list searches
  nothing.
- Every path is looked for on every drive, so a second Windows installation is
  collected too. The script looks only for the Recycle Bin, the shadow copy
  catalogue and the NTFS metafiles beyond the system drive.
- Velociraptor stores a sparse file without its empty ranges and lists them in
  an `.idx` file beside it. In an offline collector's zip that includes hives
  and databases read while Windows had them open: rebuild them from the `.idx`
  before another tool parses them. `StoredSize` and `StoredSha256` in `Uploads`
  are of the stored bytes; the original's `SourceFileSha256` is empty on every
  row.
- A file made only of empty ranges is stored as 0 bytes, with no error. In the
  tests that included the shadow copy catalogue on a volume with shadow copies:
  look for `StoredSize` 0.
- The NTFS metafiles are read from the live volume only, also when shadow
  copies are searched.
- Empty files are listed in `All_Matches_Metadata` and not uploaded.
- What the KAPE targets take beyond the script, or leave out, applies here too.
  Checked with Velociraptor 0.77.6.

## What it collects

These are the locations it attempts, in the order the script runs them.
Anything locked is skipped and counted. The NTFS metafiles that open the
summary are covered under [What it can't collect](#what-it-cant-collect).

- `%UserProfile%` stands for every folder under `%SystemDrive%\Users` (and,
  on XP-era layouts, `%SystemDrive%\Documents and Settings`), not only the
  running account's. A profile the registry's ProfileList places elsewhere
  (e.g. on another drive) is not searched; it is named under Warnings.
- Service accounts (SYSTEM's `%SystemRoot%\System32\config\systemprofile`,
  LocalService, NetworkService) are not `%UserProfile%`; their locations are
  listed explicitly.
- `<profile>` is any browser profile folder.
- Within each artefact, locations run from current Windows to legacy forms and
  then `Windows.old`.
- Folder junctions and symbolic links are not followed, including Windows' own
  compatibility links (`Default User`, `All Users`, `Documents and Settings`);
  they only point back to folders already covered. File symbolic links are
  not followed either.
- Empty (0-byte) files and file symbolic links are left out of the zip, of
  `collection.csv` and of every count.
- Paths are resolved from `%SystemDrive%`, so non-`C:` installs work too.
  `%SystemRoot%` and `%ProgramData%` in the table stand for `%SystemDrive%\Windows`
  and `%SystemDrive%\ProgramData`, the same folders on a standard install:
  the script keeps every location relative to a drive root, one form for the
  system drive and for the per-drive artefacts alike, so a Windows folder
  installed under another name is not searched.
- Per-drive artefacts (Recycle Bin; on NTFS, the shadow copy catalogue and
  the NTFS metafiles) are taken from every local drive, fixed or removable
  (NTFS, FAT or exFAT), e.g. `C:`, `D:` and a USB drive; network drives are
  not.
- Inside the zip, files keep their original path
  (e.g. `C/Windows/Prefetch/...`), including names that end with a dot or a
  space; `collection.csv` sits at the root beside the drive folders.

| Artefact | Location |
|---|---|
| Application Compatibility | `%SystemRoot%\AppCompat\Programs\Amcache.hve`<br>`%SystemRoot%\appcompat\pca\*` (Windows 11 22H2+)<br>`%SystemRoot%\AppCompat\Programs\Inventory*.db` (Windows 11; seen on 25H2 and 26H2)<br>`%SystemRoot%\AppCompat\Programs\RecentFileCache.bcf` (Windows 7)<br>`%SystemDrive%\System Volume Information\Syscache.hve` (Windows 7 / Server 2008 R2)<br>`%SystemDrive%\Windows.old\Windows\AppCompat\Programs\{Amcache.hve,RecentFileCache.bcf}`<br>the hives and `RecentFileCache.bcf` with their `.LOG`/`.LOG1`/`.LOG2` |
| BITS | `%ProgramData%\Microsoft\Network\Downloader\` (recursive) |
| Defender Logs | `%ProgramData%\Microsoft\Windows Defender\Support\` (recursive)<br>`%ProgramData%\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\` (recursive)<br>`%ProgramData%\Microsoft\Windows Defender\Scans\History\Service\Detections.log`<br>`%SystemRoot%\Temp\MpCmdRun.log`<br>`%ProgramData%\Microsoft\Microsoft AntiMalware\Support\` (recursive; older Defender / SCEP)<br>`%SystemDrive%\Windows.old\Windows\Temp\MpCmdRun.log` |
| DHCP Server Logs | `%SystemRoot%\System32\dhcp\DhcpSrvLog-*.log` (DHCP Server role, with its audit logging on) |
| DNS Server Logs | `%SystemRoot%\System32\dns\` (recursive, every file; the debug log among them once enabled)<br>`%SystemRoot%\System32\winevt\Logs\Microsoft-Windows-DNSServer%4Analytical.etl`<br>both with the DNS Server role |
| Event Logs | `%SystemRoot%\System32\winevt\logs\*.evtx`<br>`%SystemRoot%\System32\config\*.evt` (XP)<br>`%SystemDrive%\Windows.old\Windows\System32\winevt\logs\*.evtx` |
| Event Trace Logs | `%SystemRoot%\System32\LogFiles\WMI\` (recursive, every file; the `.etl` trace logs, `RtBackup` among them) |
| Exchange Server Logs | `%SystemDrive%\Program Files\Microsoft\Exchange Server\*\TransportRoles\Logs\` (recursive, `*.log`; transport logs) |
| Firewall Log | `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.*`<br>`%SystemDrive%\Windows.old\Windows\System32\LogFiles\Firewall\pfirewall.*` |
| Group Policy | `%SystemRoot%\System32\GroupPolicy\` (recursive)<br>`%ProgramData%\Microsoft\Group Policy\History\` (recursive; cached domain GPOs)<br>`%UserProfile%\AppData\Local\Microsoft\Group Policy\History\` (recursive)<br>`%SystemDrive%\Windows.old\Windows\System32\GroupPolicy\` `*.ini`, `*.pol` and `*\Scripts\` (recursive) |
| IIS Logs | `%SystemDrive%\inetpub\logs\LogFiles\*.log` and its site folders (recursive, `*.log`)<br>`%SystemRoot%\System32\LogFiles\HTTPERR\*.log` (HTTP.sys)<br>`%SystemRoot%\System32\LogFiles\W3SVC*\*.log`<br>`%SystemDrive%\Windows.old\Windows\System32\LogFiles\W3SVC*\*.log` |
| INF files | `%SystemRoot%\INF\*.inf` |
| MSRT Log | `%SystemRoot%\debug\mrt.log` |
| NTDS | `%SystemRoot%\NTDS\ntds.dit` (domain controllers) |
| Prefetch | `%SystemRoot%\Prefetch\*.pf`<br>`%SystemDrive%\Windows.old\Windows\Prefetch\*.pf` |
| Registry Hives (system) | `%SystemRoot%\System32\config\{SAM,SECURITY,SOFTWARE,SYSTEM,COMPONENTS,ELAM}`<br>`%SystemRoot%\System32\AppLocker\AppCache.dat`<br>`%SystemRoot%\System32\config\RegBack\{SAM,SECURITY,SOFTWARE,SYSTEM,SYSTEM1}`<br>`%SystemDrive%\System Volume Information\_restore*\RP*\snapshot\_REGISTRY_*` (XP restore points)<br>`%SystemDrive%\Windows.old\Windows\System32\config\{SAM,SECURITY,SOFTWARE,SYSTEM}` and `...\config\RegBack\`, the same RegBack hives<br>each with its `.LOG`/`.LOG1`/`.LOG2` |
| Restore Point Logs | `%SystemDrive%\System Volume Information\_restore*\RP*\rp.log` (XP) |
| SCCM Client Logs | `%SystemRoot%\CCM\Logs\*` |
| Scheduled Tasks | `%SystemRoot%\{System32,SysWOW64}\Tasks\` (recursive)<br>`%UserProfile%\AppData\Local\Microsoft\Windows\PowerShell\ScheduledJobs\` (recursive)<br>`%SystemRoot%\{System32,SysWOW64}\config\systemprofile\AppData\Local\Microsoft\Windows\PowerShell\ScheduledJobs\` (recursive)<br>`%SystemRoot%\Tasks\*.job`, `%SystemRoot%\Tasks\SchedLgU.txt`, `%SystemRoot%\SchedLgU.txt` (legacy)<br>`%SystemDrive%\Windows.old\Windows\System32\Tasks\` (recursive), `%SystemDrive%\Windows.old\Windows\Tasks\*.job`, `%SystemDrive%\Windows.old\Windows\SchedLgU.txt` |
| SetupAPI | `%SystemRoot%\INF\setupapi*.log`<br>`%SystemRoot%\setupapi.log` (XP)<br>`%SystemDrive%\Windows.old\Windows\INF\setupapi*.log` |
| Shadow Copy Catalog | `<drive>\System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}` on every local NTFS drive (the catalogue, not the shadow copies' stores) |
| SQL Server Logs | `%SystemDrive%\{Program Files,Program Files (x86)}\Microsoft SQL Server\*\MSSQL\LOG\ERRORLOG*` |
| SRUM | `%SystemRoot%\System32\SRU\` (recursive: `SRUDB.dat` and its ESE logs)<br>`%SystemDrive%\Windows.old\Windows\System32\SRU\` (recursive) |
| User Access Logging (SUM) | `%SystemRoot%\System32\LogFiles\Sum\` (recursive; Windows Server) |
| Windows Search index | `%ProgramData%\Microsoft\Search\Data\Applications\Windows\Windows.edb`, with `edb.chk`, `edb*.log` and `edbres*.jrs` beside it<br>`%ProgramData%\Microsoft\Search\Data\Applications\Windows\{Windows,Windows-gather}.db`, each with its `-wal` |
| Browser Bookmarks | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\Bookmarks*`<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\Bookmarks*`<br>`Spartan.edb` under `%UserProfile%\AppData\Local\Packages\Microsoft.MicrosoftEdge_*\` (legacy Edge)<br>The equivalent paths for Chromium, Brave, Vivaldi, Yandex, Arc, Coc Coc, QQ Browser, UC Browser, Wave, Prisma Access Browser and Supermium, with their XP forms: the Browser Bookmarks row of `$artefacts` in [collector.ps1](collector.ps1) |
| Browser Cookies | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\Network\Cookies*`<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\Cookies*`, and `Network\Cookies*` for Chrome's stable channel<br>`%UserProfile%\AppData\Roaming\Mozilla\Firefox\Profiles\*\cookies.sqlite*`<br>`%UserProfile%\AppData\Roaming\Microsoft\Windows\Cookies\` (recursive; IE)<br>The equivalent paths for Chromium, Brave, Vivaldi, Yandex, Arc (`Network\Cookies*`), Coc Coc, QQ Browser, UC Browser, 360 Secure Browser, Wave, Prisma Access Browser and Supermium, with their XP forms: the Browser Cookies row of `$artefacts` in [collector.ps1](collector.ps1)<br>Not collected: Opera's cookies, and `<profile>\Network\Cookies*` of browsers other than Edge, Chrome's stable channel and Arc |
| Browser Extensions | `%UserProfile%\AppData\Local\Google\Chrome\User Data\<profile>\Extension Activity` (Chrome)<br>`%UserProfile%\AppData\Roaming\Mozilla\Firefox\Profiles\*\{extensions.json,addons.sqlite*}` (Firefox)<br>`%UserProfile%\Application Data\Mozilla\Firefox\Profiles\*\addons.sqlite*` (XP) |
| Browser Form Data | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\Web Data*`<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\Web Data*`<br>`%UserProfile%\AppData\Roaming\Mozilla\Firefox\Profiles\*\formhistory.sqlite*`<br>The equivalent paths for Chromium, Brave, Vivaldi, Yandex, Arc, Coc Coc, QQ Browser, UC Browser, 360 Secure Browser, Wave, Prisma Access Browser and Supermium, with their XP forms: the Browser Form Data row of `$artefacts` in [collector.ps1](collector.ps1) |
| Browser History | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\{History*,Shortcuts*}`<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\{History*,Shortcuts*}`, and `Archived History*` for Chrome's stable channel<br>`%UserProfile%\AppData\Local\Chromium\User Data\<profile>\{History*,Shortcuts*}`<br>`%SystemRoot%\System32\config\systemprofile\AppData\Local\` paths for Chrome (all channels), Chromium, Prisma Access Browser, Supermium and Wave<br>`%UserProfile%\AppData\Local\Microsoft\Windows\WebCache\*` (IE 10/11, legacy Edge)<br>`index.dat` under `%UserProfile%\AppData\Local\Microsoft\Windows\History\` (recursive; IE 9 and earlier)<br>`%UserProfile%\AppData\Roaming\Microsoft\Windows\IEDownloadHistory\index.dat` (IE 9 downloads)<br>XP: `%UserProfile%\Local Settings\Application Data\` paths for Chrome (all channels) and Chromium; `index.dat` under `%UserProfile%\Local Settings\History\History.IE5\` (recursive)<br>The equivalent paths for Brave, Vivaldi, Opera, Yandex, Coc Coc, QQ Browser, UC Browser, 360 Secure Browser, Arc, Wave, Supermium, Prisma Access Browser, Firefox and Safari for Windows (`History.plist`, `Downloads.plist`), with their legacy and XP forms: the Browser History row of `$artefacts` in [collector.ps1](collector.ps1) |
| Browser Preferences | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\{Preferences,Secure Preferences,Sync Data\SyncData.sqlite3}`<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\{Preferences,Secure Preferences,Sync Data\SyncData.sqlite3}`<br>`%UserProfile%\AppData\Roaming\Mozilla\Firefox\Profiles\*\{prefs.js,signedinuser.json}`<br>The equivalent paths for Chromium, Brave, Vivaldi, Yandex, Arc, Coc Coc, QQ Browser, UC Browser, 360 Secure Browser, Wave, Prisma Access Browser and Supermium (not every file for every browser; the whole `Sync Data\` folder for some), with their XP forms: the Browser Preferences row of `$artefacts` in [collector.ps1](collector.ps1) |
| Browser Saved Logins | `%UserProfile%\AppData\Local\BraveSoftware\Brave-Browser\User Data\<profile>\Login Data`<br>`%UserProfile%\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json`<br>The equivalent paths for Vivaldi, Wave and Prisma Access Browser, and the XP forms for Chrome (all channels), Chromium, Prisma Access Browser and Firefox: the Browser Saved Logins row of `$artefacts` in [collector.ps1](collector.ps1)<br>Not collected: the `Login Data*` files of current Chrome (all channels), Chromium and Edge, and of browsers not named here (see [What it can't collect](#what-it-cant-collect)) |
| Browser Sessions | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\{Sessions\*,Current Session,Current Tabs,Last Session,Last Tabs}`<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\{Sessions\*,Current Session,Current Tabs,Last Session,Last Tabs}`<br>`%UserProfile%\AppData\Roaming\Mozilla\Firefox\Profiles\*\sessionstore*` and `...\sessionstore-backups\` (recursive)<br>`%UserProfile%\AppData\Local\Microsoft\Internet Explorer\{Recovery,TabRoaming}\` (recursive; IE)<br>The equivalent paths for Chromium, Brave, Vivaldi, Yandex, Arc, Coc Coc, QQ Browser, UC Browser, 360 Secure Browser, Wave, Prisma Access Browser and Supermium (not every file for every browser), with their XP forms: the Browser Sessions row of `$artefacts` in [collector.ps1](collector.ps1) |
| Browser Web Storage | `%UserProfile%\AppData\Local\Microsoft\Edge{, Beta, Dev, SxS}\User Data\<profile>\Local Storage\leveldb\` (recursive)<br>`%UserProfile%\AppData\Local\Google\Chrome{, Beta, Dev, SxS}\User Data\<profile>\Local Storage\leveldb\` (recursive), and the whole `Local Storage\` for Chrome's stable channel<br>`%UserProfile%\AppData\Local\Chromium\User Data\<profile>\Local Storage\leveldb\` (recursive)<br>`%UserProfile%\AppData\{Local,LocalLow}\Microsoft\Internet Explorer\DOMStore\` (recursive; IE)<br>`%UserProfile%\Local Settings\Application Data\Microsoft\Internet Explorer\DOMStore\` (recursive; XP) |
| Credential Manager | `%UserProfile%\AppData\Local\Microsoft\Vault\*\*.vcrd` |
| File History Catalogs | `%UserProfile%\AppData\Local\Microsoft\Windows\FileHistory\Configuration\Catalog*.edb` |
| JumpLists | `%UserProfile%\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms`<br>`%UserProfile%\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\*.customDestinations-ms` |
| LNK | `%UserProfile%\AppData\Roaming\Microsoft\Windows\Recent\*.lnk`<br>`%UserProfile%\AppData\Roaming\Microsoft\Office\Recent\` (recursive)<br>`%UserProfile%\Desktop\*.lnk`<br>`%UserProfile%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\*.lnk`<br>`%ProgramData%\Microsoft\Windows\Start Menu\Programs\*.lnk`<br>`%UserProfile%\Recent\` (recursive; XP)<br>`%SystemDrive%\System Volume Information\_restore*\RP*\*.lnk` (XP restore points) |
| .NET CLR Usage Logs | `%UserProfile%\AppData\Local\Microsoft\CLR_*\` (recursive, `*.log`)<br>`%SystemRoot%\System32\config\systemprofile\AppData\Local\Microsoft\CLR_*\` (recursive, `*.log`)<br>`%SystemDrive%\Windows.old\Windows\System32\config\systemprofile\AppData\Local\Microsoft\CLR_*\` (recursive, `*.log`) |
| OneDrive ETL Traces | `%UserProfile%\AppData\Local\Microsoft\Windows\SkyDrive\logs\*.etl` (Windows 8.1) |
| OneDrive Metadata | `%UserProfile%\AppData\Local\Microsoft\OneDrive\settings\` (recursive)<br>`%UserProfile%\AppData\Local\Microsoft\OneDrive\logs\` (recursive: `*.odl*`, `*.aodl`, `*.loggz`, `*.keystore`; not the `.etlgz` traces), and `...\logs\Personal\SyncDiagnostics.log`<br>`%UserProfile%\AppData\Local\Microsoft\SkyDrive\logs\` (recursive; SkyDrive)<br>`%UserProfile%\AppData\Local\Microsoft\Windows\OneDrive\logs\` (recursive; Windows 8.1)<br>`%UserProfile%\AppData\Local\Microsoft\Windows\SkyDrive\logs\SyncDiagnostics.log` (Windows 8.1) |
| PowerShell History | `%UserProfile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt`<br>`%SystemRoot%\{System32,SysWOW64}\config\systemprofile\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt` |
| PowerShell Transcripts | `%UserProfile%\Documents\PowerShell_transcript.*.txt` and `%UserProfile%\Documents\20*\PowerShell_transcript.*.txt`<br>`%UserProfile%\OneDrive*\Documents\PowerShell_transcript.*.txt` and `...\Documents\20*\PowerShell_transcript.*.txt`<br>`%SystemRoot%\{System32,SysWOW64}\*\PowerShell_transcript.*.txt`<br>`%SystemDrive%\PSTranscript\20*\PowerShell_transcript.*.txt`<br>the machine-wide policy transcription folders of Windows PowerShell and PowerShell 7, if on a local drive (recursive) |
| Recycle Bin | `<drive>\$Recycle.Bin\<SID>\$I*` on every local drive (FAT/exFAT: `<drive>\$Recycle.Bin\$I*`)<br>`INFO2` under `<drive>\RECYCLE*\` (recursive; XP `RECYCLER`/`RECYCLED`) |
| Registry Hives (user) | `%UserProfile%\NTUSER.DAT`<br>`%UserProfile%\AppData\Local\Microsoft\Windows\UsrClass.dat`<br>`%UserProfile%\Local Settings\Application Data\Microsoft\Windows\UsrClass.dat` (XP)<br>`%SystemRoot%\System32\config\DEFAULT` (SYSTEM)<br>`%SystemRoot%\System32\config\systemprofile\NTUSER.DAT`<br>`%SystemRoot%\ServiceProfiles\{LocalService,NetworkService}\NTUSER.DAT`<br>`%SystemDrive%\Windows.old\Windows\`, the same four service-account hives<br>each with its `.LOG`/`.LOG1`/`.LOG2` |
| Startup Folders | `%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp\` (recursive)<br>`%UserProfile%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\` (recursive) |
| Teams Logs | `%UserProfile%\AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\Logs\*`<br>`%UserProfile%\AppData\Local\Packages\MicrosoftTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\Logs\*` (Windows 11 built-in Teams)<br>`%UserProfile%\AppData\Roaming\Microsoft\Teams\{logs.txt,old_logs_*.txt}` (classic Teams) |
| Thumbcache | `%UserProfile%\AppData\Local\Microsoft\Windows\Explorer\thumbcache_idx.db` (the index only, not the cached thumbnails) |
| WER | `%ProgramData%\Microsoft\Windows\WER\` (recursive, `*.wer`)<br>`%UserProfile%\AppData\Local\Microsoft\Windows\WER\` (recursive, `*.wer`) |
| Windows Timeline | `ActivitiesCache.db*` under `%UserProfile%\AppData\Local\ConnectedDevicesPlatform\` (recursive) |

## What it can't collect

Some high-value artefacts cannot be read with ordinary file access. Full
collectors such as the Velociraptor Offline Collector read them through raw
volume access with their own NTFS parser, which is out of scope for a single
script that uses only built-in tools. These artefacts appear in the summary as
*Not accessible*. Where the Defender sensor can fetch them, the script prints a
ready-to-paste `getfile` command at the end.

| Artefact | Why | What it would take | Alternative |
|---|---|---|---|
| `$MFT` (each NTFS drive) | NTFS metafile | NTFS parser | `getfile` (printed) |
| `$MFTMirr` (each NTFS drive) | NTFS metafile | NTFS parser | `getfile` manually (not printed) |
| `$LogFile` (each NTFS drive) | NTFS metafile | NTFS parser | Not possible via `getfile` (reported as an empty file); Velociraptor Offline Collector |
| `$UsnJrnl:$J` (each NTFS drive) | NTFS metafile (alternate data stream) | NTFS parser | Not possible via `getfile`; Velociraptor Offline Collector |
| File-system metadata of FAT and exFAT drives (allocation table, directory entries) | Not stored as files | FAT/exFAT parser | Not possible via `getfile`; a raw-disk collector |
| System hives (`SAM`, `SECURITY`, `SOFTWARE`, `SYSTEM`) and their transaction logs | Held exclusively by the kernel while loaded | NTFS parser | `getfile` for the hives (printed) |
| Shadow copy catalogue (`System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}`, each NTFS drive) | Access denied, even to SYSTEM | NTFS parser | Not possible via `getfile` (reported as an empty file) |
| SRUM (`SRUDB.dat` and its ESE files) | Sometimes held open by the system (collected when it isn't) | NTFS parser | `getfile` (printed) |
| BITS (`qmgr.db` and its ESE files) | Held by the BITS service while it runs: a demand-start service that stops itself when idle (collected when stopped) | NTFS parser | `getfile` (printed) |
| Service account hives (`DEFAULT`, LocalService and NetworkService `NTUSER.DAT`) and their transaction logs | Loaded while Windows runs | NTFS parser | `getfile` manually (not printed) |
| User Access Logging `Current.mdb` (servers) | Usually held open by the UAL service | NTFS parser | `getfile` (printed) |
| User hives of logged-on users (`NTUSER.DAT`, `UsrClass.dat`) and their transaction logs | Held exclusively while the user is logged on | NTFS parser | `getfile` for the hives (printed) |
| `WebCacheV01.dat` of logged-on users | Usually held open in the user's session | NTFS parser | `getfile` manually (not printed) |
| A running browser's current session files (Browser Sessions, e.g. Edge's `Sessions\Session_*` and `Tabs_*`) | Held by the running browser | NTFS parser | `getfile` manually (not printed) |
| Internet Explorer's cookie `index.dat` (Browser Cookies) | Locked from boot | NTFS parser | `getfile` manually (not printed) |
| `ntds.dit` (NTDS, domain controllers) | Held open while the domain controller runs | NTFS parser | `getfile` (printed; not tried on a domain controller) |

Hives of users who are not logged on, and most other in-use files (EVTX, a
running browser's History), are collected normally. If any other
machine-wide file turns out to be locked, it is added to the printed `getfile`
list (registry transaction logs excepted).

The BCD store (`Boot\BCD`, `EFI\Microsoft\Boot\BCD` and
`EFI\Microsoft\Recovery\BCD`, on the system partition) is not collected and
has no summary line: the collector has no row for the system partition's
files, and reads only drives with a letter.

The collector looks for artefacts only at the paths under
[What it collects](#what-it-collects): a location a setting names (a
registry value, a policy) is not read or searched, for example the
per-user transcription folder of PowerShell 7
(its `PowerShellCore` policy) or SetupAPI's `LogPath`. The one exception:
the machine-wide policy transcription folders of Windows PowerShell and
PowerShell 7 are searched when on a local drive (PowerShell Transcripts).

The `Login Data*` files of current Chrome, Chromium and Edge, and of the
browsers Browser Saved Logins doesn't name, are not collected: whether
they hold only records is not yet settled.

## How it works

- **Best effort.** Anything that can't be read is skipped and counted in the
  summary; the run never stops on an error, except to protect the output or
  the host: a full system drive, free space below the 1 GiB reserve, a zip
  that can't be finished or read back, or a split that fails and can't be
  undone. It then deletes the output and asks you to run it again, with one
  exception: stopped to keep the reserve, the zip of what was collected until
  then is finished, read back and kept, with `collection.csv` naming the
  artefacts not reached (`not collected`, and *Not collected* in the
  summary). It is a partial collection: the Warnings give its path; no
  `getfile` line and no SHA-256 are printed for it.
- **Checked before it is offered.** Once the zip is closed it is read back:
  every entry written must be in its index, with `collection.csv` last.
  Only then is it split, hashed and printed for `getfile`.
- **Cloud-only files.** A file whose content isn't on the disk (a OneDrive
  Files On-Demand placeholder, an offline file) is not read, so nothing is
  downloaded; it is in `collection.csv` as `not local` and counted as not
  accessible.
- **Warnings.** Anything worth a closer look is listed in one Warnings
  section: shown at the start with what is known by then, and again before
  the summary, reading `none` when empty. It covers unusual gaps (artefacts
  that should exist on this host but are missing, and unexplained locks), not
  running as SYSTEM, a fallback output folder, folders that couldn't be
  listed, copies that failed part-way, a zip that couldn't be split into
  volumes, a file over `getfile`'s per-file limit (3 GB in Microsoft's
  documentation), a SHA-256 that couldn't be
  calculated, files not read because their content isn't on the disk, user
  profiles outside the folders searched, and a run that had to stop.
- **Fail closed.** A folder that exists but can't be listed counts as *Not
  accessible*, never *Missing*, and is named under the summary. A copy that
  fails part-way stays in the zip, incomplete (a zip can't drop an entry once
  written), and is named under the summary with the bytes copied; so is a
  live file whose size changed while it was copied. Both carry their outcome
  in `collection.csv`.
- **Per-file record.** `collection.csv` is written into the zip last, one row
  per file collected or found but not readable: artefact, outcome, source
  path, zip entry, size when opened, bytes copied, the SHA-256 of the bytes
  written (hashed as they are copied), the file's own created, modified and
  accessed times (read just before it is opened, UTC with `Z`), and the error
  for a failure. A folder that couldn't be listed has a row per artefact that
  met it (`folder not listed`, the folder and the reason), so every
  *Not accessible* count in the summary has a row behind it.
  Every cell is quoted; UTF-8 without BOM, CRLF.
- **Locked files.** Files are opened with shared read access, so in-use files
  are copied where Windows allows it. Files held exclusively are skipped (see
  [What it can't collect](#what-it-cant-collect)).
- **Names as they are.** Every file is opened through an extended-length path
  (`\\?\`), so names Windows would otherwise alter (a trailing dot or space,
  `nul`, paths over 260 characters) are read as the file they name.
- **Single pass.** Files are streamed straight into the zip
  (`System.IO.Compression`, fastest compression) with no temporary copies and
  hashed on the way. Zip entry times are each file's last-write time in UTC.
- **Split volumes.** A zip over 1 GiB is split in place at the end into
  standard split volumes, `<name>.zip.001`, `.002`, ... (a byte split of the
  one zip, all but the last exactly 1 GiB). Splitting needs free space for one
  volume, not a second copy. Each volume's length on disk is checked before
  that part is cut off the zip; a volume (or the final rename) that fails is
  tried once more, and if that fails too the split is undone and the zip,
  read back again, is offered whole. The output is always every volume or the
  whole zip. A zip up to 1 GiB stays a single `.zip`.
- **Output location.** A `Collections` folder under the Defender for Endpoint
  sensor's own Temp folder,
  `%SystemDrive%\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Temp\Collections\`,
  where Live Response also keeps its script transcripts. If that can't be
  written, it falls back to a `LiveResponseCollector` folder in
  `%SystemDrive%\Windows\SystemTemp\` (newer Windows; SYSTEM and Administrators
  only), then in the running account's temp folder (`%SystemRoot%\Temp\` for
  SYSTEM). Only the collector's own folder is created; a location whose parent
  folder doesn't exist is skipped. Each run adds a new
  `<HOSTNAME>_<UTC timestamp>Z.zip` (or its volumes) and a `.log` of the same
  name with the run's console output. The collector doesn't delete its output.
- **Footprint.** Writes the output folder, the zip (or its volumes) and its
  log, and stops collecting once less than 1 GiB is free on the drive (checked
  before each file and after each 1 MiB copied); nothing is downloaded or
  installed, and no child processes are started.
- **Live Response limits.** `getfile` retrieves up to 3 GB per file (in
  Microsoft's documentation), and slow links can time out first; `run`
  commands time out after 30 minutes. Split volumes keep each `getfile` well
  within its size and time limits; the script doesn't stop itself early, so a
  `run` over 30 minutes times out.

## Reading the summary

![Live Response console: near the end of the run - the last 19 lines of the artefact summary (Browser Saved Logins to Windows Timeline: counts collected, not accessible with the note requires NTFS parser, and Missing), the number of files collected with the zip's size in MiB, the getfile command for the zip, its SHA-256 and the getfile command for the run log](docs/images/live-response-summary.webp)

The same run's summary, up to the getfile line for the run log.

At the end come the Warnings again, the artefact summary and the lists under
it (folders not listed, copies whose size differs), the total
(`Collected <n> files total (<size> MiB compressed)`, where the size is the
zip's; `Collected <n> files before the run stopped (...)` for a partial
collection) and, if the collection is complete, the `getfile` lines and any
**Additional inaccessible artefacts**; last comes
`Finished <UTC>, after <h>:<mm>:<ss>`. Counts use a comma as the thousands
separator; sizes are in binary units (KiB, MiB, GiB) with two decimals.

- **N collected:** copied into the zip.
- **Not accessible:** the file (or a folder holding it) exists but could not
  be read.
- **Missing:** not present on this host.
- **Failed:** the artefact's collection failed as a whole (the error is in
  `collection.csv`); always under Warnings.
- **Not collected:** the run stopped to keep the free-space reserve before
  reaching it; the artefact it stopped in is noted *(the run stopped here)*,
  and the file it was copying then is `incomplete` in `collection.csv` but
  not counted in the status.

A note in its own column explains a gap that is normal for this host: for
Missing, the reason, where the artefact is absent by default on this
Windows release and role ("off by default" for the Firewall Log, "Windows
Server only" for User Access Logging on a workstation, "not on this Windows
version" for JumpLists before Windows 7); for files that are normally
locked, **(requires NTFS parser)** (see
[What it can't collect](#what-it-cant-collect)), only when at least one file
failed the way that lock does (held by another process; for the NTFS
metafiles and the shadow copy catalogue, access denied) and every file that
couldn't be opened did. Any other failure, such as a
file gone before it was opened or access denied to an account other than
SYSTEM, leaves the gap unexplained, under Warnings. A Missing status without
a note is listed under Warnings only where the artefact is present by
default on this Windows release and role, client or server (e.g. event
logs, Prefetch on Windows 8 and later workstations, SRUM on Windows Server
2019 and later); many artefacts may simply be absent (e.g. PowerShell
transcripts) and are not warned about, nor is any artefact when the
Windows version or role can't be read. A
folder that couldn't be listed, or a copy that failed part-way, always puts
its artefact under Warnings, whatever its note.

Browser Bookmarks, Cookies, Extensions, Form Data, History, Preferences,
Saved Logins and Web Storage count folders, not files (Browser Sessions
counts files): mostly one per browser profile, but a profile's `Network\`
and `Sync Data\` folders count on their own, so a profile with files both
there and in the profile folder counts twice. A folder counts as
collected only if every main file in it was read, e.g. its history
database and `Shortcuts` (a locked history database with
readable journal or logs is *Not accessible*). Empty files are not counted:
an artefact whose only files are empty reads *Missing*. File symbolic links
are not counted either.

## What the output shows

This is the script's output. KAPE and Velociraptor write their own.

<table>
  <tr>
    <td><img src="docs/images/zip-layout.webp" alt="Explorer: the zip's top level: collection.csv, the per-file record, beside one folder per drive searched (C, and F for a second drive's Recycle Bin)"></td>
    <td><img src="docs/images/zip-layout-c.webp" alt="Explorer: inside the zip's C folder, the original paths: $Recycle.Bin, ProgramData, Users and Windows"></td>
  </tr>
</table>

![Notepad: the run log beside the zip - latro and its version, the header fields (the UTC start time, the host, the OS, the run log's path and the drives searched), the Warnings section and the first 48 of its 54 progress lines, one per artefact](docs/images/run-log.webp)

The zip in Explorer, from a test machine run before 2.3.0, and the run log
in Notepad, from 2.4.0 (an elevated run, so its one warning).

- The zip holds the files as they were read during the run, at that point in
  time, under their original paths. The SHA-256 printed with it identifies
  that zip: a downloaded copy with the same SHA-256 is the zip the script
  wrote, and a file extracted from it can be shown to come from that zip.
- The run log and the console say what was collected, what wasn't and why, on
  which host, under which Windows version, from which drives, and when (UTC),
  with the script's version.
- `collection.csv` names every folder that couldn't be listed, and says, for
  every file collected or found but not readable, what happened to it: the
  outcome, the size when opened and the bytes copied, the SHA-256 of what the
  zip holds for it, and its created, modified and accessed times as the file
  system reported them just before the file was opened, in UTC. Each zip
  entry's time is the file's last-write time in UTC, written as a DOS time,
  which has no time zone and a 2-second resolution; the MFT change time is
  not recorded.
- A file that was being written to while it was copied is in the zip as it was
  read, and is named under the summary and in `collection.csv` as
  `size changed`. `collected` means the read completed; a change that keeps
  the file's size isn't detected.
- The run says nothing about the source after it ended: the device is live,
  and the same files will not hash the same later.
- The SHA-256 is printed by the script on the device; it shows the download
  arrived intact, not that the device itself was trustworthy.

## What it does not do

The script's limits:

- No raw disk access, NTFS parsing or Volume Shadow Copy: locked files and
  NTFS metafiles come through `getfile` or a full collector
  ([What it can't collect](#what-it-cant-collect)).
- No chain of custody after collection: no sealed records, no history of
  copies.
- No verification against the source: the hashes in `collection.csv` are of
  the bytes as read, and the sources are live, so they can't be checked again
  later. The zip's SHA-256 fixes what was collected.
- No following of links: folder links and file symbolic links are skipped,
  and not recorded.
- No third-party application artefacts beyond browsers', and no browser
  caches.
- No cleanup: the output stays in its folder until you remove it.
- No time-limit handling: a run that reaches Live Response's 30-minute limit
  is cut off by Live Response.

## Contributing

Questions and bug reports are welcome as GitHub issues, and pull requests are
welcome.

- **Adding an artefact** is a row in the `$artefacts` table in `collector.ps1`
  (its fields are documented above the table) and a row in this README's
  table; a legacy form of an existing artefact is another path pattern in its
  row, after the current one. The same path goes into its [KAPE
  target](#kape-targets), unless a KapeFiles target it references has it. The
  paths in the [Velociraptor artefact](#velociraptor-artefact) are generated
  from the two targets.
- **Conventions:** Windows PowerShell 5.1 and Microsoft's in-box modules
  only, nothing installed first; no child processes, and `Add-Type` only to
  load .NET's `System.IO.Compression` assemblies; PSScriptAnalyzer-clean;
  times in UTC; British spelling in output and documentation. Full-word
  names; a function returns its outcome rather than setting shared state.
  Every failure is isolated to its own location and reported.
- Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Licence

[0BSD](LICENSE) (Zero-Clause BSD). Copyright (C) 2026 by outis.
Use it for anything, with no attribution required; provided as is, with no
warranty.

The [KAPE targets](kape) and the [Velociraptor artefact](velociraptor) also
contain lines copied from
[KapeFiles](https://github.com/EricZimmerman/KapeFiles), which are under the
MIT licence, Copyright (c) 2023 Eric Zimmerman. The artefact's VQL is adapted
from the [Velociraptor Triage
Collector](https://github.com/Velocidex/velociraptor-triage-collector), under
the MIT licence, Copyright (c) 2025 Mike Cohen, Rapid7. The licence's text is
in each file.
