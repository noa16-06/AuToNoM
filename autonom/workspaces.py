"""Workspaces are the folders under engagements/; scope.txt is the only truth."""

from dataclasses import dataclass

from recon_server import scope as scope_mod
from recon_server.scope import Scope, ScopeError


@dataclass(frozen=True)
class Workspace:
    name: str
    kind: str
    status: str

    @property
    def ready(self):
        return self.status == "authorized"


FIELDS = (
    ("name", "Name (letters, digits, . _ -)"),
    ("kind", "Type: bounty or ctf"),
    ("allow", "Allowed hosts, IPs or CIDRs, comma separated (e.g. *.example.com)"),
    ("deny", "Off-limits hosts, comma separated (empty for none)"),
    ("rate", "Max requests per second (empty for 5)"),
    ("notes", "Program rules or notes (empty for none)"),
    ("authorized", "Are you authorized to test these targets? Type yes to confirm"),
)


def describe(root, name):
    if not (root / name / "scope.txt").exists():
        return Workspace(name, "?", "scope missing")
    try:
        scope = scope_mod.load(root, name)
    except ScopeError:
        return Workspace(name, "?", "scope invalid")
    return Workspace(name, scope.kind,
                     "authorized" if scope.authorized else "not authorized")


def list_workspaces(root):
    if not root.is_dir():
        return []
    found = []
    for path in sorted(root.iterdir()):
        try:
            scope_mod.engagement_dir(root, path.name)
        except ScopeError:
            continue
        if path.is_dir() and not path.is_symlink():
            found.append(describe(root, path.name))
    return found


def _split(text):
    return [part.strip() for part in text.split(",") if part.strip()]


def create(root, name, kind, allow="", deny="", rate="5", authorized=False, notes=""):
    """Validate everything first, so a bad entry leaves nothing behind."""
    path = scope_mod.engagement_dir(root, name)
    if path.exists():
        raise ScopeError(f"workspace {name!r} already exists")
    for value in (kind, allow, deny, rate, notes):
        if "\n" in value or "#" in value:
            raise ScopeError("'#' and line breaks are not allowed")
    lines = [f"type: {kind}", f"program: {name}",
             f"authorized: {'yes' if authorized else 'no'}",
             *(f"allow: {item}" for item in _split(allow)),
             *(f"deny: {item}" for item in _split(deny)),
             f"rate_limit: {rate.strip() or '5'} req/s", "hours: any",
             f"notes: {notes}"]
    text = "\n".join(lines) + "\n"
    Scope.parse(text)
    for folder in ("raw", "findings", "reports"):
        (path / folder).mkdir(parents=True)
    (path / "scope.txt").write_text(text, encoding="utf-8")


def create_from_answers(root, answers):
    """Create from typed answers. Only a literal 'yes' marks it authorized."""
    create(root, **{**answers, "kind": answers["kind"].lower(),
                    "authorized": answers["authorized"].strip().lower() == "yes"})
