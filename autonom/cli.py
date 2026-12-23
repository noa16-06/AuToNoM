"""The autonom command. Without a subcommand it opens the workspace screen."""

import argparse
import sys

from recon_server import scope as scope_mod
from recon_server.scope import ScopeError

from . import tui, workspaces


def _parser():
    parser = argparse.ArgumentParser(
        prog="autonom", description="Bug bounty and CTF workspaces on OpenCode. "
        "Without a command, opens the workspace screen.")
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.add_parser("list", help="show workspaces and their status")
    for name, text in (("new", "create a workspace (asks questions)"),
                       ("open", "open a workspace in OpenCode"),
                       ("edit", "edit a workspace's scope.txt")):
        commands.add_parser(name, help=text).add_argument("name")
    return parser


def _existing(name):
    if not scope_mod.engagement_dir(tui.ROOT, name).is_dir():
        raise ScopeError(f"no workspace named {name!r}; see 'autonom list'")
    return workspaces.describe(tui.ROOT, name)


def _new(name):
    if scope_mod.engagement_dir(tui.ROOT, name).exists():
        raise ScopeError(f"workspace {name!r} already exists")
    answers = {"name": name}
    for key, question in workspaces.FIELDS:
        if key != "name":
            answers[key] = input(f"{question}: ").strip()
    workspaces.create_from_answers(tui.ROOT, answers)
    print(f"created {name}: {workspaces.describe(tui.ROOT, name).status}")


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.command is None:
            tui.main()
        elif args.command == "list":
            items = workspaces.list_workspaces(tui.ROOT)
            for item in items:
                print(f"{item.name:<28} {item.kind:<8} {item.status}")
            if not items:
                print("no workspaces yet: autonom new <name>")
        elif args.command == "new":
            _new(args.name)
        elif args.command == "edit":
            print(tui.edit_workspace(_existing(args.name)))
        else:
            problem = tui.open_workspace(_existing(args.name))
            if problem:
                print(problem, file=sys.stderr)
                return 1
    except (ScopeError, OSError) as exc:
        print(f"autonom: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\ncancelled", file=sys.stderr)
        return 130
    return 0
