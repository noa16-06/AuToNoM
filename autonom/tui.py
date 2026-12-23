"""curses screens: the workspace list and the new-workspace form."""

import curses
import locale
import os
import shlex
import subprocess
from pathlib import Path

from recon_server.scope import ScopeError

from . import logo, workspaces
from .opencode import OpenCodeError, session_for

PROJECT = Path(__file__).resolve().parent.parent
ROOT = PROJECT / "engagements"
REDS = [52, 88, 124, 160, 196, 203, 217]
HELP = "enter open   n new   e edit scope   q quit"
ESC = "\x1b"


def _colors():
    curses.start_color()
    curses.use_default_colors()
    rich = curses.COLORS >= 256
    for shade in range(logo.SHADES):
        curses.init_pair(shade + 1, REDS[shade] if rich else curses.COLOR_RED, -1)


def _red(shade):
    return curses.color_pair(shade + 1)


def _put(screen, y, x, text, attr=0):
    height, width = screen.getmaxyx()
    if 0 <= y < height and 0 <= x < width - 1:
        screen.addstr(y, x, text[:width - 1 - x], attr)


def _draw_logo(screen, step, stars):
    height, width = screen.getmaxyx()
    if width <= logo.WIDTH or height < logo.HEIGHT + 9:
        _put(screen, 0, 2, "AuToNoM", _red(4) | curses.A_BOLD)
        return 2
    for x, y, char, shade in logo.cells(step, stars):
        _put(screen, y, x, char, _red(shade))
    return logo.HEIGHT + 1


def _list_screen(screen, selected, message):
    """Show the list until the operator picks an action: (action, index)."""
    _colors()
    curses.curs_set(0)
    screen.timeout(60)
    stars, step = logo.make_stars(), 0
    while True:
        items = workspaces.list_workspaces(ROOT) if step % 40 == 0 else items
        selected = max(0, min(selected, len(items) - 1))
        screen.erase()
        top = _draw_logo(screen, step, stars)
        _put(screen, top, 2, "WORKSPACES", _red(4) | curses.A_BOLD)
        rows = max(1, screen.getmaxyx()[0] - top - 5)
        first = max(0, selected - rows + 1)
        if not items:
            _put(screen, top + 2, 4, "none yet: press n")
        for line, item in enumerate(items[first:first + rows]):
            chosen = first + line == selected
            text = f"{'>' if chosen else ' '} {item.name[:28]:<28} {item.kind:<8} {item.status}"
            _put(screen, top + 2 + line, 2, text,
                 (_red(5) | curses.A_BOLD) if chosen else 0)
        bottom = screen.getmaxyx()[0] - 1
        _put(screen, bottom - 1, 2, message, _red(5))
        _put(screen, bottom, 2, HELP, curses.A_DIM)
        screen.refresh()
        step += 2
        key = screen.getch()
        if key in (ord("q"), 27):
            return "quit", selected, None
        if key in (curses.KEY_UP, ord("k")):
            selected -= 1
        elif key in (curses.KEY_DOWN, ord("j")):
            selected += 1
        elif key == ord("n"):
            return "new", selected, None
        elif key == ord("e") and items:
            return "edit", selected, items[selected]
        elif key in (10, 13, curses.KEY_ENTER) and items:
            return "open", selected, items[selected]


def _ask(screen, line, question):
    """Read one line of text. Esc returns None."""
    curses.curs_set(1)
    screen.timeout(-1)
    _put(screen, line, 2, question, _red(5))
    screen.move(line + 1, 4)
    text = ""
    while True:
        key = screen.get_wch()
        if key == ESC:
            return None
        if key in ("\n", "\r", curses.KEY_ENTER):
            return text.strip()
        if key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
            text = text[:-1]
        elif isinstance(key, str) and key.isprintable() and len(text) < 200:
            text += key
        width = screen.getmaxyx()[1]
        screen.move(line + 1, 4)
        screen.clrtoeol()
        _put(screen, line + 1, 4, text[-(width - 6):])


FIELDS = (
    ("name", "Name (letters, digits, . _ -)"),
    ("kind", "Type: bounty or ctf"),
    ("allow", "Allowed hosts, IPs or CIDRs, comma separated (e.g. *.example.com)"),
    ("deny", "Off-limits hosts, comma separated (empty for none)"),
    ("rate", "Max requests per second (empty for 5)"),
    ("notes", "Program rules or notes (empty for none)"),
    ("authorized", "Are you authorized to test these targets? Type yes to confirm"),
)


def _new_screen(screen):
    """Return a message for the list screen."""
    _colors()
    answers = {}
    screen.erase()
    _put(screen, 0, 2, "NEW WORKSPACE   (Esc cancels)", _red(4) | curses.A_BOLD)
    line = 2
    for key, question in FIELDS:
        if line + 2 > screen.getmaxyx()[0]:
            screen.erase()
            line = 0
        value = _ask(screen, line, question)
        if value is None:
            return "cancelled"
        answers[key] = value
        line += 3
    answers["kind"] = answers["kind"].lower()
    answers["authorized"] = answers["authorized"].lower() == "yes"
    try:
        workspaces.create(ROOT, **answers)
    except (ScopeError, OSError) as exc:
        return f"not created: {exc}"
    return f"created {answers['name']}"


def _edit(item):
    path = ROOT / item.name / "scope.txt"
    if not path.exists():
        path.write_text((ROOT / "scope.example.txt").read_text())
    editor = shlex.split(os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi")
    try:
        subprocess.run([*editor, str(path)])
    except OSError as exc:
        return f"cannot start the editor: {exc}"
    return f"{item.name}: {workspaces.describe(ROOT, item.name).status}"


def _open(item):
    # Re-read: the list on screen may be a few seconds old.
    item = workspaces.describe(ROOT, item.name)
    if not item.ready:
        return f"{item.name}: {item.status}. Press e to fix scope.txt."
    print(f"Opening {item.name} in OpenCode...")
    try:
        session = session_for(PROJECT, ROOT / item.name, item)
        subprocess.run(["opencode", "--session", session], cwd=PROJECT)
    except (OpenCodeError, OSError) as exc:
        return str(exc)
    return ""


def main():
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")
    selected, message = 0, ""
    try:
        while True:
            action, selected, item = curses.wrapper(_list_screen, selected, message)
            if action == "quit":
                return
            if action == "new":
                message = curses.wrapper(_new_screen)
            elif action == "edit":
                message = _edit(item)
            else:
                message = _open(item)
    except KeyboardInterrupt:
        pass
