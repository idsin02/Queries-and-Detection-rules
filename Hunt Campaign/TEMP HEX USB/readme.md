# TEMP.Hex / SOGU USB campaign detection

Author: Dhruv Singh  
Date: 2026-12-02  
Scope: Windows endpoint telemetry

## Summary

| Field | Assessment |
|---|---|
| Campaign | CAMP.26.008, TEMP.Hex Distributes SOGU Malware Via USB Flash Drives |
| Product / component | Windows endpoints; removable media, process creation, DLL loading, Run keys and network telemetry |
| CVE / root cause | No CVE identified in the supplied intel. The reported behaviors are malicious file execution, DLL side-loading and persistence, not evidence of exploitation of a named vulnerability. |
| CVSS / affected versions / fixed versions | Not applicable. No exposed-version, EOL or backport inference can be made from this intel. |
| Exploit status / PoC / working or failing configurations | Not applicable. The intel describes observed campaign activity, not a PoC, vulnerable configuration or failed exploit test. |
| In-the-wild activity | GTIG reports widespread attempted compromises and describes execution, persistence and C2 on affected hosts. One EVENT.dll instance was reportedly mitigated; that does not establish host-wide eradication. |
| Reported campaign activity | 2025-06-01 to 2026-10-02. Indicator first/last-seen timestamps are separate from the campaign activity dates. |

## Reported attack flow

These steps combine observations from different dates and potentially different hosts.
They are not a reconstructed timeline for a single infection.

1. GTIG reports malicious USB delivery. In one incident, Explorer launched
   `D:\Removable Disk(57GB).exe`. An `E:` USB mount was reported separately.
2. A `wsc.dll` payload was found under `RECYCLER.BIN\1`; GTIG reports
   `cmd.exe` launching `CEFHelper.exe` and the loader loading `wsc.dll`.
3. Other reported activity involved `UsbConfig.exe` spawning `SPrintDialog.exe`
   and `EVENT.dll` being dropped in Public Libraries. Intel-like ProgramData
   staging and the `UsbConfig.exe` / `u2ec.dll` side-load pair were also reported.
4. GTIG reports the `AvastSvcpCP` Run value in user and WOW6432Node machine
   hives, with `AvastSvc.exe` named in the machine value data. `wsc.dll`
   and `AvastAuth.dat` were reported in the associated ProgramData directory.
5. Cobalt Strike C2 was reported for the lure process in one case. In a
   separate event, staged `SPrintDialog.exe` was reported connecting to
   `103.15.29.17` on port 443, associated with `asiacloudserver.com`.

A file creation is not an image load. A co-located image load is not by itself
proof of malicious search-order hijacking. A DNS lookup is not a connection.
The ordered Sigma correlation is a hunt hypothesis, not a reported sequence:
the source does not establish that a drop preceded a later load within 30 minutes.

## ATT&CK

| Tactic | Technique ID + name |
|---|---|
| Initial Access / Lateral Movement | T1091 Replication Through Removable Media |
| Execution | T1204.002 User Execution: Malicious File |
| Execution | T1059.003 Command and Scripting Interpreter: Windows Command Shell |
| Execution / Persistence / Stealth | T1574.001 Hijack Execution Flow: DLL |
| Stealth | T1564.001 Hide Artifacts: Hidden Files and Directories |
| Stealth | T1036.005 Masquerading: Match Legitimate Resource Name or Location |
| Persistence | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |
| Command and Control | T1071 Application Layer Protocol, reported campaign behavior; port 443 alone does not identify the application protocol |

The wider campaign export includes additional associations. No standalone
Appinfo, Explorer, userinit or msiexec detector is included: the supplied
details do not make those events campaign-specific. The EVENT.dll quarantine
event does not itself substantiate an event-log-clear detection.

## Detection coverage

| Layer | Signal | File(s) | Fidelity |
|---|---|---|---|
| 01 Execution | Exact lure with Explorer parent; Recycler shell/loader; observed staged process paths | `kql/execution.kql`, `cql/execution.cql`, `sigma/recycler_shell.yml` | Medium |
| 02 Staging | Artifact name and staging directory; PE-write proxy in Falcon | `kql/02_staging.kql`, `cql/staging.cql`, `sigma/event_dll_staging.yml` | Medium |
| 03 Module load | Named loader actually loads the paired DLL from the same staging directory | `kql/module_load.kql`, `cql/0module_load.cql` | High |
| 03 Correlation | Dialogui EVENT.dll file event, then matching module load on the same host | `sigma/dialogui_ordered_correlation.yml` | High |
| 04 Run key | Exact AvastSvcpCP value set under a reported Run-key shape | `kql/runkey.kql`, `cql/runkey.cql`, `sigma/0runkey.yml` | High |
| 05 Network | Destination IOC; Defender raises priority for the staged process and port combination | `kql/network.kql`, `cql/network.cql` | Hunting; Medium for Defender contextual match |
| 06 File identity | Exact supplied file digests; CSV includes the source digest aliases | `kql/hash_sweep.kql`, `cql/hash_sweep.cql`, `yara/exact_hashes.yar`, `iocs/campaign_indicators.csv` | High for identity, not attribution or execution |
| 07 USB context | Same endpoint and drive after a mount; Falcon drive-root proxy only | `kql/usb_context.kql`, `cql/usb_context.cql` | Hunting |
| 08 Content hunt | Observed shell/path strings in non-PE, non-ELF content | `yara/command_content_hunting.yar` | Hunting |

## Triage checklist

1. Open the raw event. Confirm host ID, UTC timestamp, action type,
   user and path. Distinguish creation, execution, image load, DNS,
   connection and prevention.
2. For a possible USB entry point, validate the mount and execution on the
   same endpoint and drive letter. Check device identifiers and intervening
   unmount/remount events. A non-system drive letter does not prove USB.
3. Acquire or look up the actual file hash and signature. Check prevalence
   and installation history. For side-loading, verify the full paths of
   both the loader and DLL and the process instance that loaded the DLL.
4. For persistence, inspect the exact Run value, previous/new data, writer,
   registry view and user SID. Resolve the executable path and check
   whether it ran after logon.
5. For network activity, validate the initiating process instance, direction,
   destination and outcome. Correlate DNS/proxy evidence if available.
   Neither host-level timing nor IP reputation proves process attribution.
6. Scope related hosts with exact hashes and corroborated behaviors. Review
   prevention and quarantine outcomes independently before concluding the
   host is contained.

## Known false positives and tuning

- Fixed data disks, virtual media, portable apps and vendor installers can
  resemble USB activity. Validate mount context and allowlist only approved
  signer + hash + path combinations.
- The normal `$RECYCLE.BIN` and deleted `$R*` files are not the reported
  `RECYCLER.BIN` path. Do not collapse them into one indicator.
- Legitimate Avast and Trend Micro components use `wsc.dll`; FortiClient
  and SAFECONF use `EVENT.dll`; HMS tooling can use `u2ec.dll`. Do not
  alert on basename alone or allowlist a vendor name regardless of path.
- ProgramData installs, approved packages, and hunt/replay fixtures can
  match isolated behaviors. Check deployment records and the paired signal.
- IP reuse, shared hosting, user browsing, and defensive lookup activity
  can match network indicators. Require process context before escalation.
- Reports, scripts, exported logs and this repository itself can match the
  content YARA rule. Scan collected artifacts, not the rule repository.

## Deployment and acceptance checks

- Defender XDR: run as Advanced Hunting queries. Sentinel: use a workspace
  where the named Defender tables are available with these schemas.
  These are summarized hunts, not drop-in custom detection rules.
- Falcon: use a raw endpoint-event repository or map the fields to your
  NG-SIEM parser. Check each event type and field before enabling the hunt.
  Missing telemetry is a coverage gap, not a negative result.
- Sigma: convert with the intended backend and Windows pipeline. The
  correlation additionally requires support for ordered temporal rules
  and consistently mapped `Computer` fields.
- Test the positive path/parent and module pairs against authorized replay
  data. Test negatives for normal `$RECYCLE.BIN`, genuine Program Files
  product paths, mismatched loader/DLL directories and unrelated Run values.
  Check that DNS-only activity stays distinct from network connections.
- Compile both YARA rules. Use harmless text fixtures for the content rule
  and a nonmatching file for the hash rule. Test an exact-hash positive only
  if an authorized sample is already available; no sample was supplied.
- Lookbacks, host grouping and the 30-minute joins are analyst choices,
  not claims about actor timing. A zero-result hunt is not proof of absence.
