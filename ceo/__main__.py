"""
Run the CEO console:  python3 -m ceo COMMAND

  init                              create your keys (once)
  status                            which keys exist
  show                              delegations and what each agent holds
  permissions                       every permission and who may grant it
  grant AGENT_ID PERMISSION         give one permission to one agent
  revoke AGENT_ID PERMISSION        take one permission away
  delegate PERMISSION DURATION      let KAIA grant it, e.g. 2h or 7d
  undelegate PERMISSION             take that authority back
"""

import argparse
import sys

from ceo.console import Console, ConsoleError, parse_duration
from ceo.keystore import KeystoreError
from core.trust import TrustError


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m ceo",
        description="KAIA CEO console: the only place your keys are opened.",
    )
    parser.add_argument(
        "--home",
        help="key folder (default: $KAIA_HOME, or ~/.kaia)",
    )
    parser.add_argument(
        "--agent-db",
        help="agent database (default: the one the engine uses)",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="create your keys")
    commands.add_parser("status", help="show which keys exist")
    commands.add_parser("show", help="show delegations and permissions")
    commands.add_parser("permissions", help="list every permission")

    for name in ("grant", "revoke"):
        command = commands.add_parser(
            name, help=f"{name} one permission, for one agent"
        )
        command.add_argument("agent_id", type=int)
        command.add_argument("permission")

    delegate = commands.add_parser(
        "delegate", help="let KAIA grant one permission for a while"
    )
    delegate.add_argument("permission")
    delegate.add_argument("duration", help="such as 30m, 12h or 7d")

    undelegate = commands.add_parser(
        "undelegate", help="take that authority back"
    )
    undelegate.add_argument("permission")

    return parser


def run(args, console):
    if args.command == "init":
        console.init()
    elif args.command == "status":
        console.status()
    elif args.command == "show":
        console.show()
    elif args.command == "permissions":
        console.permissions_catalogue()
    elif args.command == "grant":
        console.grant(args.agent_id, args.permission)
    elif args.command == "revoke":
        console.revoke(args.agent_id, args.permission)
    elif args.command == "delegate":
        console.delegate(args.permission, parse_duration(args.duration))
    elif args.command == "undelegate":
        console.undelegate(args.permission)


def main(argv=None, console_factory=Console):
    """Run one command. Returns the exit code."""

    args = build_parser().parse_args(argv)

    console = console_factory(
        home=args.home,
        agent_db_path=args.agent_db,
    )

    try:
        run(args, console)

    except (KeyboardInterrupt, EOFError):
        print("\nCancelled. Nothing was changed.", file=sys.stderr)
        return 130

    except (
        ConsoleError,
        KeystoreError,
        TrustError,
        PermissionError,
        ValueError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
