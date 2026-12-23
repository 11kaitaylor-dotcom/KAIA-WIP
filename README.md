
# KAIA
## Kai's Artificial Intelligence Assistant

KAIA is a personal AI operating system designed to act as an intelligent assistant and, eventually, an AI-operated organisation.

## Organisational Structure

- **CEO:** Kai — owner, strategic authority and final decision-maker.
- **COO:** KAIA — central intelligence, operational coordinator and executive assistant.
- **Departments:** Organised areas of responsibility.
- **Specialist Agents:** AI workers assigned specific roles and tasks.

## Core Objectives

1. Provide a natural text and voice interface.
2. Maintain persistent, organised memory.
3. Plan, manage and track tasks.
4. Create and coordinate specialist AI agents.
5. Research, analyse and produce useful work.
6. Build and manage software, websites and applications.
7. Integrate with external tools and services.
8. Automate approved workflows.
9. Operate across multiple devices and operating systems.

## Architectural Principles

- Local-first wherever practical.
- Free and open-source components preferred.
- User ownership of code, data and infrastructure.
- Portable across Android, macOS and Windows.
- Modular components that can be replaced independently.
- Centralised coordination with distributed computing.
- Security and permissions built in from the beginning.
- Incremental development with tested milestones.

## Authority and Safety

- The CEO retains ultimate authority.
- KAIA may plan and execute tasks within granted permissions.
- Specialist agents operate within their assigned responsibilities.
- Sensitive, financial, irreversible or externally consequential actions require appropriate approval.
- Credentials and private information must be protected.
- All important automated actions should be traceable.

### How authority works today

- Agents can do nothing by default. A permission must be granted before an
  agent can run a tool that needs it.
- Granting or revoking a permission needs the CEO's signed approval: a
  one-time challenge signed with the CEO's key, turned into a short-lived,
  single-use grant for that one action.
- The CEO can delegate a limited set of permissions to KAIA for a limited
  time. What KAIA grants under a delegation ends when the delegation ends,
  or immediately if the CEO takes it back.
- The CEO's keys are stored encrypted behind a passphrase and are opened
  only by a separate console (`python3 -m ceo`), never by the engine.
- Every permission change, every attempt by KAIA to grant outside her
  delegation, and every tool run is recorded.

This is a foundation, not a finished defence. Its limits are listed in
[PROJECT_STATE.md](PROJECT_STATE.md).

## Initial Development Environment

- Primary development device: Samsung Galaxy S23 Ultra.
- Initial environment: Termux on Android.
- Initial programming language: Python.
- Version control: Git.
- Future optional compute worker: macOS.
- Future primary HQ: Windows-compatible environment.

## Project Structure

- `core/` — Central application logic, tasks, reports and trusted keys.
- `memory/` — Persistent memory.
- `agents/` — Agent registry, permissions, authentication, authority and sessions.
- `tools/` — Tool registry, execution and audit.
- `ceo/` — The CEO console: key storage and signing (`python3 -m ceo`).
- `tests/` — Automated tests.
- `interface/` — User interaction (planned, not yet built).
- `config/` — Configuration (planned, not yet built).

## Getting Started

Requires Python 3.12 or later and the `cryptography` package.

```
pip install -r requirements.txt
python3 -m unittest discover -s tests -t .
python3 -m ceo init
python3 -m ceo status
python3 -m core.engine
```

`python3 -m ceo init` creates your keys in `~/.kaia`. Choose a long
passphrase: there is no recovery. See [PROJECT_STATE.md](PROJECT_STATE.md)
for every console command and how it all fits together.

## Development Status

Current version: KAIA Core v0.1.0

Current milestone: Core infrastructure and authority framework.

The security foundation is in place and tested. KAIA does not yet have a
language model, a user interface or any real tools.

Working and tested:

- Central application engine and identity.
- Agent registry, persistent memory, task management and agent reports,
  including the engine's rules for who may be assigned a task and who may
  report on it.
- Default-deny permissions with an audit trail.
- Ed25519 challenge–response authentication.
- Signed, single-use, action-specific authority grants.
- CEO-to-KAIA delegation: scoped, expiring and revocable.
- Engine-issued agent sessions, so a caller cannot choose its identity.
- Tool registry, permission-checked execution and tool auditing.
- Encrypted CEO key storage and the signing console.
- Automated tests on every push to `master` through GitHub Actions
  (Python 3.12 to 3.14).

Not yet built:

- Language model integration.
- Natural language and voice interfaces.
- Real tools (files, web research, and so on).
- Advanced autonomous staff coordination.
- Cross-platform deployment.

KAIA is actively developed. Features and architecture remain subject to change.
See [PROJECT_STATE.md](PROJECT_STATE.md) for the detailed status, the known
limits and the next steps.
