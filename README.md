# Sigma Detections — Detection-as-Code Portfolio

**Author:** Yazan Daseh
**Contact:** yazandaseh@gmail.com · San Diego, CA

A library of **15 Sigma rules** written, validated, converted to Splunk
SPL, and — wherever the test data allows — **executed in a live Splunk
Enterprise instance** against real attack telemetry. Every rule in this
repo carries an honest, per-rule test status (see the index below and
[TESTING.md](TESTING.md)): nothing is described as "tested" that was
not actually run, and the rules that could not be executed say why.

This repo is the canonical detection library for my SOC portfolio. It
consolidates the six rules originally developed in the
`home-soc-lab` project (written against the public
EVTX-ATTACK-SAMPLES captures) and adds nine rules developed against
Splunk's **Boss of the SOC (BOTS) v3** dataset — the same dataset
analysed in the companion `splunk-bots-investigations` project.

## Method — detection as code

1. **Author** in Sigma YAML against the generic logsource model
   (process_creation, registry_set, image_load, …), with ATT&CK tags,
   level, false positives, and a `status` field used honestly
   (`test` where the rule has matched real telemetry in Splunk,
   `experimental` where it has not yet).
2. **Validate** with the Sigma toolchain:
   `sigma check rules/` (sigma-cli 4.2.0) →
   **0 errors, 0 condition errors**, 14 medium
   `InvalidATTACKTagIssue` warnings. Those warnings come from the
   validator's bundled ATT&CK dataset and fire on long-standing tags
   used across the SigmaHQ corpus (e.g. `attack.credential_access`,
   `attack.defense_evasion`, `attack.t1562.004`); they are recorded
   here and in `evidence/sigma_check_output.txt`, not silently
   worked around.
3. **Convert** to Splunk SPL with pySigma + the Splunk backend
   (`sysmon` / `windows` pipelines) — all 15 conversions are in
   [`converted/`](converted/).
4. **Execute** in Splunk Enterprise 9.2.1 against BOTS v3
   (2,083,056 events, index `botsv3`): the verbatim converted SPL for
   all 15 rules, plus a rex-adapted form for the 9 rules whose
   telemetry exists in the dataset — because that install deliberately
   has **no Windows/Sysmon technology add-on**, so trademark fields
   (Image, CommandLine, …) are not extracted and the verbatim queries
   match 0. The adapted queries apply the rule's logic over fields
   extracted with `rex` from the raw XML, the same technique used in
   the `splunk-bots-investigations` project. Raw outputs for every
   execution are in [`evidence/`](evidence/). Full per-rule detail:
   [TESTING.md](TESTING.md).

## Rule index

Test-status key — **EXECUTED–MATCHED**: converted SPL run in Splunk,
matched events (count given). **EXECUTED–0**: converted SPL run in
Splunk, matched 0 events in the dataset. **CONVERTED ONLY**: converts
cleanly but cannot be executed against this dataset (reason given).
**SAMPLE-MATCHED**: field-checked event-by-event against an
EVTX-ATTACK-SAMPLES capture. A rule can hold more than one status.

| # | Rule | ATT&CK | Logsource | Test status |
|---|------|--------|-----------|-------------|
| 1 | `win_sysmon_netsh_firewall_disable` | T1562.004 | Sysmon 1 | EXECUTED–MATCHED (1) |
| 2 | `win_sysmon_net_account_creation_admin_grant` | T1136.001 | Sysmon 1 | EXECUTED–MATCHED (4 events, 2 commands) |
| 3 | `win_security_local_account_created` | T1136.001 / T1078.003 | Security 4720/4732 | EXECUTED–MATCHED (3, adapted form) |
| 4 | `win_sysmon_fodhelper_ms_settings_registry_hijack` | T1548.002 | Sysmon 13 | EXECUTED–MATCHED (4) |
| 5 | `win_sysmon_powershell_registry_staged_payload` | T1547.001 / T1059.001 | Sysmon 13 | EXECUTED–MATCHED (2) |
| 6 | `win_sysmon_tar_data_staging` | T1560.001 | Sysmon 1 | EXECUTED–MATCHED (1) |
| 7 | `win_sysmon_whoami_discovery` | T1033 | Sysmon 1 | EXECUTED–MATCHED (6) · SAMPLE-MATCHED |
| 8 | `win_sysmon_mimikatz_commandline_indicators` | T1003.001 | Sysmon 1 | EXECUTED–0 |
| 9 | `win_sysmon_service_install_encoded_powershell` | T1569.002 / T1021.002 | Sysmon 13 | EXECUTED–0 · SAMPLE-MATCHED |
| 10 | `win_security_audit_log_cleared` | T1070.002 | Security 1102 | EXECUTED–0 · SAMPLE-MATCHED |
| 11 | `win_security_kerberos_preauth_failure` | T1110.003 | Security 4771 | EXECUTED–0 · SAMPLE-MATCHED |
| 12 | `win_security_kerberos_password_spraying` | T1110.003 | Security (correlation) | CONVERTED ONLY · SAMPLE-MATCHED (pattern) |
| 13 | `win_sysmon_lsass_access_by_non_system_process` | T1003.001 | Sysmon 10 | CONVERTED ONLY · SAMPLE-MATCHED |
| 14 | `win_sysmon_powershell_credential_dll_load` | T1003.001 / T1059.001 | Sysmon 7 | CONVERTED ONLY · SAMPLE-MATCHED |
| 15 | `win_sysmon_psexec_named_pipe` | T1021.002 / T1569.002 | Sysmon 18 | CONVERTED ONLY · SAMPLE-MATCHED |

**Totals:** 15 rules · 7 rules matched in Splunk (21 events) ·
4 executed with 0 matches · 3 converted-only (dataset lacks the
Event IDs) · 1 correlation converted-only · 25 Splunk searches run
for this repo (15 verbatim + 9 adapted + 1 Event-ID census).

## Why three rules are CONVERTED ONLY

A census of the BOTS v3 Sysmon capture (committed as
`evidence/sysmon_eventid_census.csv`) shows it contains Event IDs
1, 2, 3, 4, 5, 6, 8, 11, 12, 13, 15 — and **no 7 (image load),
10 (process access), 17 or 18 (pipe)** events. Rules 13–15 target
exactly those Event IDs, so no query against this dataset can
exercise them; they are instead field-matched against the EVTX
captures where those events exist. Claiming a Splunk match for them
would be fabrication, so this repo doesn't.

## Repository layout

```
rules/       — 15 Sigma YAML rules (source of truth)
converted/   — pySigma → Splunk SPL for every rule
evidence/    — sigma check output, Event-ID census, and the raw CSV
               output of every executed query (__verbatim / __adapted)
README.md    — this file
TESTING.md   — per-rule testing evidence and reasoning
```

## Reproduce

```bash
python3 -m venv .venv && .venv/bin/pip install sigma-cli pysigma-backend-splunk \
    pysigma-pipeline-sysmon pysigma-pipeline-windows

.venv/bin/sigma check rules/
.venv/bin/sigma convert -t splunk -p sysmon -p splunk_windows rules/win_sysmon_netsh_firewall_disable.yml
.venv/bin/sigma convert -t splunk -p windows-logsources -p windows-audit -p splunk_windows rules/win_security_local_account_created.yml
# Correlation rule: convert together with its base rule —
.venv/bin/sigma convert -t splunk -p windows-logsources -p windows-audit -p splunk_windows \
    rules/win_security_kerberos_preauth_failure.yml rules/win_security_kerberos_password_spraying.yml
```

Executing the SPL additionally requires a Splunk instance with the
BOTS v3 dataset; the exact install used is documented in the
`splunk-bots-investigations` project's SETUP.md.

## Honesty note

Both datasets are public training/sample data (Splunk BOTS v3;
sbousseaden/EVTX-ATTACK-SAMPLES). What is real here is the work: the
rules were authored against that telemetry, the conversions are the
toolchain's actual output, and every execution result in TESTING.md
is the actual output of the query, committed under `evidence/`.
