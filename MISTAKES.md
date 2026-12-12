# MISTAKES.md

A log of mistakes made while planning, building or PR'ing changes here.
Read it in full before starting new work. Add an entry whenever something
turns out to have been based on a misunderstanding.

## Entry format

```markdown
### YYYY-MM-DD — <area/slug>

- **Trigger:** wrong assumption / CI failed / PR rejected / misunderstood request
- **What happened:** one or two sentences, factual
- **Root cause:** why it happened
- **Fix applied:** what was changed
- **Rule going forward:** one concrete, checkable rule (or a pointer to CLAUDE.md)
```

## Carried over from kaywoz/home0ps

- Place a workload by what it executes or handles, not by its topic (log analysis without code execution or malware isn't "risky"). *(home0ps 2026-11-22)*
- Every step for kaywoz is a copy-paste command or a checked click path; say so when a UI path is unconfirmed. *(home0ps 2026-11-20)*
- Check an app's issue tracker as well as its docs before relying on a flag's behaviour. *(home0ps 2026-11-22)*

---

## New entries

### 2026-11-23 — install (RAM check rounded down)

- **Trigger:** wrong result on a host
- **What happened:** `install.sh --check` on WSL2 reported `FAIL ram 7 GB total; need 8 GB`. The RAM figure was `MemTotal` floored to whole GiB, and the kernel reserves memory, so an 8 GB machine or WSL VM reports about 7.6-7.9 GiB and always floored to 7.
- **Root cause:** compared a floored, reserved-memory figure against a nominal size without checking what `MemTotal` reports on a machine of that size.
- **Fix applied:** RAM compared in MiB with 0.5 GiB slack (fail under 7.5 GiB, warn under 11.5 GiB), shown with one decimal.
- **Rule going forward:** size checks against nominal hardware sizes allow for kernel-reserved memory and never floor before comparing.

### 2026-11-23 — chat (checkout assumed to exist)

- **Trigger:** command failed on the host
- **What happened:** the release-tag command started with `cd masque-ir` in kaywoz's `github` folder; there was no masque-ir checkout there, so `cd` failed. A clone was only mentioned as an afterthought.
- **Root cause:** assumed a local checkout existed instead of making the command create or find it (repeat of home0ps 2026-11-23, guessed checkout path).
- **Fix applied:** the command clones into a temporary folder when no checkout is given.
- **Rule going forward:** commands for kaywoz's machines never assume a checkout or folder exists; they clone into `mktemp -d`, or test for the path first and say what to do if it's missing.

### 2026-11-23 — chat (manual step inside a command block)

- **Trigger:** command failed on the host
- **What happened:** the walkthrough's command block had the manual step (paste into chat, save the answer) as a comment between commands. Pasted whole, `masquer restore` ran before `inbox-1.md` existed and printed a Python traceback.
- **Root cause:** wrote one block for a flow with a human step in the middle; the CLI had no friendly error for a missing inbox.
- **Fix applied:** `restore` defaults to the newest `inbox-N.md` and exits 2 with a clear message (and how to save the clipboard) when none exists.
- **Rule going forward:** a command block handed to kaywoz stops at the first manual step; the commands after it go in a separate block.

### 2026-11-23 — pipeline (accounts tokenised as domains; NETBIOS left in clear)

- **Trigger:** found by the cloud model's review of a synthetic outbox
- **What happened:** dotted account names (`anna.lindqvist`) matched the domain detector and became `«DOMAIN_…»`; the store's one-token-per-original rule then made the same account a DOMAIN everywhere (`C:\Users\«DOMAIN_0043»`). A NETBIOS domain before `\` (`/ru NORDVIND\user`) was only tokenised when already known from another column.
- **Root cause:** the domain regex accepted any last label of 2-24 letters as a TLD; no detector for `DOMAIN\account`; leak tests passed because over-matching still hid the values, so the wrong kind went unnoticed.
- **Fix applied:** domains need a real or internal TLD; new detectors for `DOMAIN\account` (also after an already-tokenised domain), `net user NAME` / `/user:NAME`, and standalone `first.last` names as ACCOUNT; tests per case.
- **Rule going forward:** leak tests check that a value is hidden *and* tests check the token kind for each detector; a detector change runs the full synthetic leak check before the PR.

### 2026-11-23 — synth (ActionType in the wrong table)

- **Trigger:** found by the cloud model's review of a synthetic outbox
- **What happened:** the generator put `OpenProcessApiCall` in `DeviceProcessEvents`; it's a `DeviceEvents` ActionType.
- **Root cause:** the hand-kept "common ActionType" list was written from memory, not checked against the schema reference.
- **Fix applied:** moved to `DeviceEvents`.
- **Rule going forward:** hand-kept schema facts in the generator get a source or are marked unverified in the code.

### 2026-11-23 — docs (logo edited without asking)

- **Trigger:** misunderstood request
- **What happened:** kaywoz shared a logo image for the README. The copy that reached the session was an RGB WebP with no alpha channel and a grey checkerboard baked into the pixels. Claude keyed the checkerboard out and committed its own cleaned version. kaywoz: "it should be transparent already".
- **Root cause:** Claude edited the asset to fit what it received instead of reporting that the received copy had lost its transparency.
- **Fix applied:** none to the logo; kaywoz's original file can replace `docs/logo.png`.
- **Rule going forward:** if a supplied asset doesn't match what it should be (no alpha, wrong size or format), report what was received (`mode`, `format`) and ask for the original file before editing it.

### 2026-11-23 — tui (export folder chosen for kaywoz)

- **Trigger:** correction from kaywoz
- **What happened:** the TUI listed exports from `~/Downloads` and accepted any typed path, a default Claude chose and only noted as an assumption in the PR. kaywoz: "the tui should only look in a designated folder decided on when you run masquer with a flag".
- **Root cause:** Claude picked a convenient default for where real exports are read from, instead of asking. That's a data-handling decision.
- **Fix applied:** `masquer --exports DIR` (or `$MASQUER_EXPORTS`) is the only folder the TUI reads. Without it, Import is disabled. Typed paths outside it are refused, `..` and symlinks included.
- **Rule going forward:** where the tool reads real data from, or writes it to, is kaywoz's decision. Propose it, don't default it.

### 2026-12-01 — chat (SIEM field case taken from a reformatted view)

- **Trigger:** query returned nothing on the host
- **What happened:** a Falcon NG-SIEM query used `ngsiem.event.type` and `ngsiem.detection.id`. The real fields are `Ngsiem.*` (capital N); CQL field names are case-sensitive, so the filter matched no events.
- **Root cause:** field names were copied from the detection view, which lower-cases and reformats names (`vendor.caller ip address`), instead of from the raw view, which shows the real case (`Ngsiem.alert.id`, `Vendor.caller`).
- **Fix applied:** corrected query uses `Ngsiem.*`; a free-text step comes first to confirm the events exist before filtering on fields.
- **Rule going forward:** SIEM queries take field names from the raw event view or a `head(1)` result, never from a reformatted display; a field-filtered query is preceded by a free-text query that proves the events exist.

### 2026-12-01 — chat (field names taken from the detection copy, not the raw repo)

- **Trigger:** wrong assumption, shown by the raw event kaywoz pasted
- **What happened:** queries against raw Azure Activity events filtered on `resource.id[0]`. That field exists only on the NG-SIEM detection copy in `xdr_indicatorsrepo`; the raw event in `3pi_ms_azure_activity_logs` carries `cloud.target.Resource.id[0]` and `Vendor.properties.entity`. Queries were also not pinned to the raw repo.
- **Root cause:** treated the detection event's field set as the raw event's field set without seeing a raw event.
- **Fix applied:** queries rebuilt from the raw event's field list, pinned with `#repo=3pi_ms_azure_activity_logs`; detection and raw event linked by `Ngsiem.event.id` = `@id`.
- **Rule going forward:** a SIEM query names the repo it targets and uses only fields seen in a raw event from that repo; fields from a derived copy (detection, alert) are not assumed on the source.

### 2026-12-01 — chat (epoch converted wrong; triage rule too strict for an IaC identity)

- **Trigger:** wrong assumption, shown by the full export kaywoz supplied
- **What happened:** (1) a token `iat` was reported as 14:32:31 UTC; it is 14:28:05 (event epoch minus 307 s). (2) the "risky operations" query said any `listKeys`, `diagnosticSettings` or `roleAssignments` hit means escalate; a Terraform identity does all three in normal runs (the provider reads keys on refresh, and onboarding creates diagnostic settings).
- **Root cause:** (1) did the epoch arithmetic in my head without anchoring it to a known event time. (2) wrote the escalation criterion from a generic attacker playbook, not from what the identity's normal runs look like.
- **Fix applied:** times recomputed against the event's own `@timestamp`; triage now compares each sensitive operation with its run (token, correlation ID, matching PR) and checks what a role assignment grants, instead of flagging the operation type.
- **Rule going forward:** epoch values are converted relative to an event with a known UTC time, and the method is shown; escalation criteria for an automation identity are based on a baseline of its own runs, not on operation type alone.

### 2026-12-11 — chat (local time labelled as UTC in CQL output)

- **Trigger:** wrong result on the host; kaywoz: "this does not line up in time"
- **What happened:** CQL queries formatted `@timestamp` with `formatTime("%Y-%m-%dT%H:%M:%SZ", …, timezone="UTC")`. The output came back in the console's local time (UTC+1) with a literal `Z` appended, so every `time_utc` column was one hour late while claiming to be UTC.
- **Root cause:** hard-coded `Z` in the format string and trusted the `timezone` argument without checking one output row against a known UTC value (`Vendor.time`).
- **Fix applied:** timelines show `Vendor.time` (Azure's own UTC timestamp) as the time column; any formatted time is checked against it.
- **Rule going forward:** never put a literal zone suffix in a time format; every timeline query includes a source-provided UTC field, and the first result row is compared with it before the timeline is interpreted.

### 2026-12-11 — chat (timeline shifted twice; cluster subscription assumed)

- **Trigger:** wrong result, shown by the raw events kaywoz pasted
- **What happened:** (1) the "corrected" timeline subtracted one hour from events that were already in UTC: a cluster write was given as 15:28:37 and node pool deletes as 15:49:25 / 16:00:45 / 16:02:58; `Vendor.time` shows 16:28:37, 16:49:25, 17:00:45, 17:02:58. (2) the rule review assumed dev and prod clusters sit in different subscriptions; they share one, so a subscription filter cannot separate them.
- **Root cause:** (1) applied the one-hour fix to every row instead of reading `Vendor.time` per row. (2) scoped the rule from resource-group names without a query showing which clusters live in which subscription.
- **Fix applied:** timeline rebuilt from `Vendor.time` only; rule scope moved from subscription ID to cluster name.
- **Rule going forward:** a time correction is never applied in bulk; each timeline row quotes its own source UTC field. Rule scope is set from a query of what is actually in each subscription.

### 2026-12-11 — chat (function call inside a CQL filter expression)

- **Trigger:** query failed on the host: "Function calls are not supported in filter expressions"
- **What happened:** a `case` branch combined a field filter and `test(...)` in one filter expression (`env="prod" test(blocked_ops >= 3)`). In CQL a branch's leading condition is a filter expression; function calls there are rejected.
- **Root cause:** treated `test()` as a filter term instead of a pipeline function; the query was not run or checked against the filter syntax page before handing it over.
- **Fix applied:** the function moved behind a pipe inside the branch: `env="prod" | test(blocked_ops >= 3) | ...`.
- **Rule going forward:** inside `case`/filter positions use only plain filter terms; any function (`test`, `in`, `regex`) goes in its own pipeline step after `|`.

### 2026-12-12 — chat (blocked admin-credential calls attributed to a CLI habit)

- **Trigger:** wrong assumption, shown by the next day's rule output
- **What happened:** blocked `listClusterAdminCredential` calls were explained as a user or tool running `az aks get-credentials --admin`. Every blocked call (dev, prod-we on 2026-12-11; prod-swc on 2026-12-12) carries the Azure Portal app ID; the CLI app ID appears only on the node-pool operations.
- **Root cause:** explained the action from what the operation usually means, without reading the `appid` claim already present in each event.
- **Fix applied:** attribution now follows `Vendor.identity.claims.appid`; the client that issued the call is checked before the intent is described.
- **Rule going forward:** before saying how or why a cloud API call was made, read the client app ID on the event and name the client it belongs to.
