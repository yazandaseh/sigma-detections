# TESTING — Per-Rule Evidence

How every number in this repo was produced, and what each rule's test
status actually means. Toolchain: sigma-cli **4.2.0**, pySigma Splunk
backend with the `sysmon` / `windows` pipelines. SIEM: Splunk
Enterprise **9.2.1**, index `botsv3` (BOTS v3 dataset, 2,083,056
events, pre-indexed app; install per the `splunk-bots-investigations`
project's SETUP.md). Splunk was stopped after the runs.

## The two execution forms — read this first

The BOTS v3 install used for this portfolio deliberately has **no
Windows / Sysmon technology add-on** (a documented choice in the
companion project, made so the queries demonstrate field extraction).
Consequences for testing:

- **Verbatim form** — the pySigma-converted SPL exactly as produced,
  run unchanged (only `index=botsv3 earliest=0` scoping prepended).
  For Sysmon rules this matches **0 events for every rule**, because
  fields such as `Image` and `CommandLine` are never extracted from
  the raw-XML Sysmon sourcetype without the TA. For Security rules
  the `source`/`EventCode` conditions do match the data layout, but
  `Channel`, `Status` and `TargetUserName` are likewise unextracted,
  so those verbatim queries also returned 0. All 15 verbatim outputs
  are committed (`evidence/*__verbatim.csv`) — the zeros are part of
  the record, not hidden.
- **Adapted form** — the same detection logic with the trademark
  fields extracted in SPL via `rex` from the raw XML (Sysmon) or the
  Message body (Security), the technique the companion project uses
  throughout. This is the form whose match counts are reported as
  EXECUTED–MATCHED. The adaptation changes *where the fields come
  from*, never the rule's selection logic.

An Event-ID census of the dataset's Sysmon capture
(`evidence/sysmon_eventid_census.csv`) contains Event IDs
1, 2, 3, 4, 5, 6, 8, 11, 12, 13, 15 only. That single fact decides
which rules could possibly match in Splunk.

Validation: `sigma check rules/` →
`Found 0 errors, 0 condition errors and 14 issues.` All 14 issues are
medium `InvalidATTACKTagIssue` warnings from the validator's bundled
ATT&CK dataset (full output: `evidence/sigma_check_output.txt`).

---

## Rules executed in Splunk — matched

### win_sysmon_netsh_firewall_disable — EXECUTED–MATCHED (1)
Adapted output (`__adapted.csv`): 1 event — FYODOR-L, 2018-08-20
10:46:29 UTC, `netsh.exe advfirewall set allprofiles state off`,
user AzureAD\FyodorMalteskesko. Exactly the action in
splunk-bots-investigations scenario 04.

### win_sysmon_net_account_creation_admin_grant — EXECUTED–MATCHED (4 events / 2 commands)
Adapted output: 4 Sysmon 1 events on FYODOR-L — each of the two
commands (`net user /add svcvnc Password123!` at 10:08:17 and
`net localgroup administrators svcvnc /add` at 10:08:35) appears
twice, once as `net.exe` and once as `net1.exe`, because Windows
logs the net.exe stub and the net1.exe worker as separate process
creations. Counted honestly as 4 events covering 2 commands.

### win_security_local_account_created — EXECUTED–MATCHED (3, adapted)
Adapted output: 3 Security events on FYODOR-L — 4720 at 10:08:17
(SAM Account Name extracted from the Message: `svcvnc`) and 4732 at
10:08:17 and 10:08:35. This is the audit-log view of the net.exe
commands above, one minute of attacker activity seen by two rules
in two logsources — the corroboration the pair of rules was written
for. Caveat: the rule's 4732 branch also conditions on
`TargetUserName = Administrators`; that field is not extracted in
this dataset, so the adapted run matched the 4732 events on
EventCode alone and the group condition could not be field-verified
here. The verbatim query returned 0 for the same extraction reason.

### win_sysmon_fodhelper_ms_settings_registry_hijack — EXECUTED–MATCHED (4)
Adapted output: 4 Sysmon 13 events on FYODOR-L — the hijack was
performed twice (10:07:05 and 11:32:12 UTC); each action wrote the
`(Default)` value (the PowerShell launcher) and emptied
`DelegateExecute` under `ms-settings\Shell\Open\command`.

### win_sysmon_powershell_registry_staged_payload — EXECUTED–MATCHED (2)
Adapted output: the 2 `(Default)` writes above — their Details
contain `(gp HKCU:Software\Microsoft\Windows Update).Update` and
`-enc $x`, the registry-staged-payload pattern of
splunk-bots-investigations scenario 02. The DelegateExecute writes
do not match (their Details are `(Empty)`), which is the rule
working as intended. The rule's ImagePath exclusion keeps it
disjoint from the service-ImagePath rule.

### win_sysmon_tar_data_staging — EXECUTED–MATCHED (1)
Adapted output: 1 event — FYODOR-L, 2018-08-20 11:52:16 UTC,
`tar.exe -cvzf archive.tar *` as NT AUTHORITY\SYSTEM.

### win_sysmon_whoami_discovery — EXECUTED–MATCHED (6) · SAMPLE-MATCHED
Adapted output (grouped): 6 Sysmon 1 events on FYODOR-L, all with
parent powershell.exe — `whoami /groups` ×4 and bare `whoami` ×2
(one as SYSTEM). Also sample-matched: the
babyshark_mimikatz_powershell EVTX capture contains 2
`whoami /user` process creations from powershell.exe (see the
home-soc-lab triage output).

## Rules executed in Splunk — 0 matches

### win_sysmon_mimikatz_commandline_indicators — EXECUTED–0
Adapted output: 0 events. Independently confirmed by a whole-index
string census (`mimikatz OR sekurlsa OR logonpasswords OR
PSEXESVC` → 0 events in all 100 sourcetypes): BOTS v3's credential
theft is fileless, so the literal strings never appear on a command
line. Not sample-matched either — neither EVTX capture contains a
Mimikatz process creation (the standalone mimikatz.exe capture is a
Sysmon 10 event). Kept in the library as a high-fidelity rule for
environments whose Sysmon 1 telemetry would contain it; its
`status: experimental` says exactly that.

### win_sysmon_service_install_encoded_powershell — EXECUTED–0 · SAMPLE-MATCHED
Adapted output: 0 events. BOTS v3's 162 Sysmon 13 events include
service ImagePath writes only for legitimate AV components
(WinDefend, WdBoot, WdFilter, IDSVia64), none with PowerShell
payload markers. Sample-matched against
LM_sysmon_psexec_smb_meterpreter.evtx (services.exe writing the
`hello` service ImagePath with the encoded Meterpreter stager) —
see the home-soc-lab DETECTION_NOTES.

### win_security_audit_log_cleared — EXECUTED–0 · SAMPLE-MATCHED
Verbatim output: 0 events — the dataset's Security census contains
no 1102 (it does contain the related 1100, service start, ×2).
Sample-matched against kerberos_pwd_spray_4771.evtx, which opens
with a 1102 on the domain controller nine seconds before the spray.

### win_security_kerberos_preauth_failure — EXECUTED–0 · SAMPLE-MATCHED
Verbatim output: 0 events — BOTS v3's Security logs are endpoint
logs; they contain no 4771/4768 DC authentication events at all.
Sample-matched against kerberos_pwd_spray_4771.evtx (2 events,
4771/0x18, users Administrator and backdoor from 172.16.66.1).

## Converted only — cannot be executed against this dataset

### win_security_kerberos_password_spraying — CONVERTED ONLY · SAMPLE-MATCHED (pattern)
The Splunk backend converts correlation rules only when the base
rule is converted in the same collection; done that way it produces
a valid SPL pipeline (`... | bin _time span=5m | stats
dc(TargetUserName) as value_count by _time IpAddress | search
value_count >= 5`, committed in `converted/`). It was run verbatim
and returned 0 — necessarily, since the dataset contains no 4771
events for the base rule to count. Sample status is pattern-level
and deliberately not overstated: the EVTX capture's spray spans 10
distinct usernames in 9 seconds across 4768+4771, but its 4771/0x18
events alone (2 accounts) are below this rule's threshold of 5 — the
full discussion is in the home-soc-lab DETECTION_NOTES.

### win_sysmon_lsass_access_by_non_system_process — CONVERTED ONLY · SAMPLE-MATCHED
No Sysmon 10 events exist in BOTS v3 (census above), so the
converted query has nothing to match. Sample-matched against two
EVTX captures: powershell.exe → lsass.exe GrantedAccess 0x1010 ×2
(babyshark_mimikatz_powershell) and mimikatz.exe → lsass.exe ×1
(sysmon_10_lsass_mimikatz) — home-soc-lab INV-002.

### win_sysmon_powershell_credential_dll_load — CONVERTED ONLY · SAMPLE-MATCHED
No Sysmon 7 events exist in BOTS v3. Sample-matched against
babyshark_mimikatz_powershell.evtx: 8 of its 10 powershell.exe
ImageLoad events load DLLs in the rule's list (samlib, vaultcli,
cryptdll, WinSCard ×2 each).

### win_sysmon_psexec_named_pipe — CONVERTED ONLY · SAMPLE-MATCHED
No Sysmon 17/18 events exist in BOTS v3; the conversion also
produces a field-only query (`PipeName IN (...)`) with no source
condition, noted here because it makes the verbatim form unscoped.
Sample-matched against LM_sysmon_psexec_smb_meterpreter.evtx:
Sysmon 18, System process connecting to pipe `\ntsvcs` at
2019-04-30 20:26:51 UTC — home-soc-lab INV-003.

---

## Evidence files

- `evidence/sigma_check_output.txt` — full `sigma check` output.
- `evidence/sysmon_eventid_census.csv` — Event-ID census of the
  BOTS v3 Sysmon capture (the basis for every CONVERTED ONLY call).
- `evidence/<rule>__verbatim.csv` — output of the verbatim converted
  SPL for all 15 rules (header-only/empty where the count is 0).
- `evidence/<rule>__adapted.csv` — output of the rex-adapted
  execution for the 9 rules whose telemetry exists in the dataset.

## Limitations

- All Splunk execution is against one dataset (BOTS v3) plus
  field-level matching against four EVTX captures. No rule here has
  been tuned against production traffic; false-positive notes are
  reasoned, not measured.
- The adapted executions validate each rule's *logic* against real
  events; they do not validate the verbatim converted SPL in a
  TA-equipped Splunk, where the trademark fields would exist. In
  such an environment the verbatim queries are the deployable form.
- The correlation rule's SPL conversion is a `stats`-pipeline
  equivalent of the Sigma correlation, produced by the backend; its
  threshold behaviour was not exercised (no qualifying data).
