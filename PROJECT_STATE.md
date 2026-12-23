# KAIA — Project State

The handover note. Read this first, and update it whenever behaviour changes.
It separates what is **verified** (tests exist and pass) from what is merely
**present** or **intended**, because the two are easy to confuse.

Last updated: 23 December 2026.

## In one paragraph

KAIA today is a security and bookkeeping foundation, not yet an assistant.
It can keep memory, tasks, agents and reports in SQLite; decide whether an
agent may run a tool; require the CEO's signed, single-use approval for
changes to permissions; let the CEO hand KAIA limited, expiring authority;
and keep the CEO's keys encrypted behind a passphrase. It has **no language
model, no user interface, no network code and no real tools** yet. Every tool
in the tests is a stand-in.

## Status

| Area | State | Where it lives | Evidence |
| --- | --- | --- | --- |
| Challenge–response authentication (Ed25519, single-use, 120 s) | Verified | `agents/authentication.py` | `tests/test_authentication.py` |
| Signed authority grants (one action, one target, 120 s, single-use) | Verified | `agents/authority_manager.py` | `tests/test_authority_manager.py`, `tests/test_authority_grants.py` |
| Permission catalogue, default-deny checks, audit trail | Verified | `agents/permissions.py`, `agents/permission_manager.py` | `tests/test_authority_grants.py`, `tests/test_engine_permissions.py`, `tests/test_delegation.py` |
| CEO → KAIA delegation (scoped, expiring, revocable, cascading) | Verified | `agents/authority_manager.py`, `agents/permission_manager.py` | `tests/test_delegation.py`, `tests/test_delegation_grants.py`, `tests/test_engine_delegation.py` |
| Engine-issued agent sessions (identity not chosen by the caller) | Verified | `agents/sessions.py` | `tests/test_sessions.py` |
| Tool registry, executor, tool audit | Verified | `tools/` | `tests/test_tool_registry.py`, `tests/test_tool_executor.py`, `tests/test_tool_audit.py`, `tests/test_engine_tools.py` |
| Encrypted CEO key storage | Verified | `ceo/keystore.py` | `tests/test_keystore.py` |
| CEO console (`python3 -m ceo`) | Verified | `ceo/` | `tests/test_ceo_console.py`, `tests/test_ceo_cli.py` |
| Trusted public keys for the engine | Verified | `core/trust.py` | `tests/test_trust.py`, `tests/test_engine_trust.py` |
| Agent registry | Verified | `agents/manager.py` | `tests/test_agent_manager.py` |
| Persistent memory | Verified | `memory/store.py` | `tests/test_memory_store.py` |
| Task management | Verified | `core/tasks.py` | `tests/test_task_manager.py` |
| Agent reports | Verified | `core/reports.py` | `tests/test_report_manager.py` |
| Engine task and report workflow (who may be assigned a task, who may report on it, how a report moves the task's status) | Verified | `core/engine.py` | `tests/test_engine_workflow.py` |
| Language model, reasoning, planning | **Not built** | — | — |
| Natural-language or voice interface | **Not built** | `interface/` is an empty folder | — |
| Real tools (files, web, shell, …) | **Not built** | — | — |
| Configuration | **Not built** | `config/` is an empty folder | — |
| Key rotation or recovery | **Not built** | — | — |

Tests: run `python3 -m unittest discover -s tests -t .`. All tests use
temporary databases; none may write `.db` files into the source folders (CI
checks this).

"Verified" for memory, tasks, reports and the registry means their *current*
behaviour is pinned by tests. It does not mean that behaviour is ideal: see
limits 7 and 8 below. Each of those test files ends with a `KnownGapTests`
class that describes today's behaviour where it is probably wrong. When one
of those is fixed on purpose, its test is changed in the same commit.

## How authority works

There are three kinds of permission (22 in total, in `agents/permissions.py`):

- **9 KAIA-delegable:** `memory.read`, `tasks.read`, `tasks.create`,
  `tasks.update`, `agents.read`, `reports.read`, `reports.submit`,
  `research.web`, `files.read`. The CEO can delegate each to KAIA for a
  limited time, and KAIA can then grant it to staff.
- **1 management:** `agents.permissions.manage`. Reserved for KAIA's own
  authority. It can no longer be granted to staff by anyone.
- **12 CEO-only:** everything else (`system.execute_shell`,
  `finance.transact`, `files.write`, …). Only the CEO can grant these, one
  agent at a time, and they last until revoked.

**A CEO action** (grant, revoke, delegate, undelegate) goes through the CEO
console, a separate process:

1. The console shows exactly what will happen. Kai types `yes`.
2. Kai enters the passphrase. The console opens `ceo.key` and `grant.key`.
3. The CEO key signs a fresh, single-use challenge.
4. The authority verifies that signature and issues a grant signed by the
   grant key. The grant covers one action on one target and lasts 120 s.
5. The permission manager verifies the grant with only the grant *public*
   key, consumes it once, applies the change and writes the audit row in
   one transaction.

**KAIA acting on a delegation** (`kaia_grant_permission`,
`kaia_revoke_permission`) needs no signature per call, but needs an active,
unexpired, unrevoked delegation for that exact permission, and the
permission must be one of the nine. Rows she grants carry the delegation's
expiry and vanish with it. She can revoke only rows she granted herself.
Refused attempts are written to `delegation_audit`.

**Agent identity at tool time:** `engine.open_agent_session(agent_id)` returns
a handle. The engine looks the real agent up from its own table, ignoring
what the handle claims, so a caller cannot choose to be someone else.
Sessions are in memory, last 3600 s by default, and end when the agent is
paused or retired.

**Keys:** `python3 -m ceo init` makes two Ed25519 keys (CEO identity and
grant signer), each encrypted with the passphrase (scrypt, then
ChaCha20-Poly1305). They live in `~/.kaia` (or `$KAIA_HOME`) with mode 600.
The engine reads only `grant.pub`; `core/engine.py`, `agents/`, `tools/` and
`memory/` must never import the `ceo` package (a test enforces this).

Key numbers: challenge 120 s, grant 120 s, session 3600 s, delegation 60 s
to 90 days, passphrase at least 12 characters, scrypt N=32768 r=8 p=1.

## Known limits — read before trusting it

1. **Anything that can write the files can bypass everything.** The
   databases and `~/.kaia` are ordinary files owned by the same user as the
   engine. Code running as that user can edit permission rows directly. The
   design stops KAIA's *own code paths* minting authority; it does not stop a
   process that writes the database file. When file or shell tools are built
   they must refuse to touch `~/.kaia` and every `*.db` file.
   A stronger fix, not started: store signed permission records and verify
   them at check time.
2. **Permissions are enforced in one place only:** `ToolExecutor`, when a
   registered tool declares a `required_permission`. The engine's own
   methods (`register_agent`, `create_task`, `assign_task`, `remember`,
   `update_agent_status`, …) are host-level calls and are not permission
   checked. Several catalogue entries (for example `tools.execute`) are not
   enforced anywhere yet.
3. **Nothing authenticates the caller of `kaia_grant_permission`,
   `kaia_revoke_permission` or `open_agent_session`.** They trust the host
   code that calls them. The CEO's delegation bounds what they can do.
4. **Databases default to the source folders** (`agents/`, `core/`,
   `memory/`, `tools/`), git-ignored. They should move to a data folder.
5. **No key recovery.** A lost passphrase means new keys. Key rotation is not
   built. Python cannot reliably wipe a passphrase from memory.
6. **A newer delegation does not extend grants made under an older one.**
   Those lapse on their own schedule and KAIA must grant again.
7. **Agent names are not reserved and tasks are tied to agents by name.** A
   staff agent can be registered as `KAIA`, `kaia` or `CEO` (names are only
   unique when the case matches). New tasks default to the assignee `KAIA`,
   so an agent called `KAIA` is allowed to report on every task nobody has
   assigned.
8. **Some input checks are still missing.** A task deadline is stored
   without being checked as a date. A task's assignee can be any text, not
   only a real agent. The database does not link reports to tasks or
   agents, so a report can outlive its task and `ReportManager` on its own
   accepts a report for a task or agent that does not exist (the engine adds
   those checks). Lookups by ID quietly convert `"1"`, `1.0` and `True` to
   the number 1 (sessions refuse them). A task can be moved between any two
   statuses by the engine, and a retired agent can be made active again.

## Working agreements

- Python standard library only, plus `cryptography`. Say so before adding
  anything else, and never add paid tooling without asking.
- Nothing consequential happens without Kai's approval.
- Give exact, copy-paste Termux commands.
- Verify the current local tree before changing it. Preserve working code.
- Tests must use temporary databases, and an injectable clock for anything
  involving time.
- Security-critical logic is checked by deliberately breaking it and
  confirming a test fails. These checks are run by hand and are not in CI.
- Describe what is verified separately from what is intended, in docs and in
  replies.
- When an assistant cannot push to GitHub, changes are delivered as patches:
  `git apply --check`, then `git apply`, then run the tests.
- If Kai answers "NO" as an instruction, it means "No Output".

## How to run things

```
pip install -r requirements.txt
python3 -m unittest discover -s tests -t .       # the whole suite
python3 -m ceo init                              # once: create your keys
python3 -m ceo status                            # keys, fingerprints (no passphrase)
python3 -m ceo show                              # delegations and what each agent holds
python3 -m ceo permissions                       # who may grant what
python3 -m ceo grant AGENT_ID PERMISSION
python3 -m ceo revoke AGENT_ID PERMISSION
python3 -m ceo delegate PERMISSION 2h            # also 30m, 7d, …
python3 -m ceo undelegate PERMISSION
python3 -m core.engine                           # start KAIA's core
```

## History

1. Tests converted from scripts into real, failing-when-broken unit tests.
2. Sessions: the tool executor takes identity from the engine, not the caller.
3. CEO → KAIA delegation, with expiry, cascading revocation and audit. The CEO
   can no longer grant `agents.permissions.manage` to staff.
4. Encrypted CEO key storage and the signing console.
5. GitHub Actions workflow running the tests on Python 3.12–3.14, plus
   checks that no database, key file or private key text is committed.
6. Tests for memory, tasks, reports, the agent registry and the engine's
   task and report workflow (213 tests), including a frozen-clock helper
   for the modules that stamp rows with the current time.
7. Fixes found by those tests: a refused duplicate agent name no longer
   leaves the shared database locked (before, the next permission grant
   failed with "database is locked"); memory search no longer treats `%` and
   `_` as wildcards; wrong-typed text input (including bytes) is refused with
   a clear `ValueError`; a non-list `capabilities` such as `""` or `0` is
   refused instead of quietly becoming an empty list.

## Next steps, roughly in order

1. Close the gaps in limits 7 and 8, each with its test changed alongside.
   Each needs a decision first: whether the names `KAIA` and `CEO` are
   reserved, whether names are unique ignoring case, whether a retired
   agent may ever be made active again, what format a deadline must have,
   and whether reports should be tied to real tasks and agents in the
   database.
2. Decide how KAIA herself authenticates when calling the `kaia_*` methods.
3. Move databases out of the source folders into a data folder.
4. Build the first real tool, behind a permission, with the key and database
   folders fenced off from it.
5. Signed permission records (limit 1 above).
6. Choose the model layer: which runtime, and whether any model runs on the
   phone. This is undecided.
7. Interface (text first, then voice).
8. Key rotation and a recovery story.

## Verification record

Update this when you run the checks.

- 23 Dec 2026: the memory, task, report, registry and engine-workflow tests
  (219 new, 521 in total after the fixes in history item 7) pass on Python
  3.12 and 3.13 in the assistant's workspace and leave no database files
  behind. They were checked by deliberately breaking the code 178 ways, one
  at a time. All were caught except three that cannot be seen from outside:
  the `priority` column default in `core/tasks.py` (the code always supplies
  a priority), the engine's second outcome check (it repeats the one inside
  `ReportManager` and gives the same error), and a commit added after a
  rollback. These tests have not yet been run on the phone or in GitHub
  Actions.
- 23 Dec 2026: the first GitHub Actions run (commit `fd596fd`) passed all
  four jobs: the tests on Python 3.12, 3.13 and 3.14, and the repository
  hygiene checks. A fresh clone of that commit also passes all 302 tests with
  no database files left behind.
- 22 Dec 2026: on Python 3.14 in Termux, all but one test passed. That test
  was fixed afterwards (it was reading the phone's real terminal). The fixed
  version has not been re-run on the phone itself.
