"""One OpenCode session per workspace, on the agent that matches its type."""

import json
import subprocess

AGENTS = {"bounty": "bughunter", "ctf": "ctf"}


class OpenCodeError(Exception):
    pass


def _api(project, operation, *args):
    try:
        done = subprocess.run(["opencode", "api", operation, *args], cwd=project,
                              capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise OpenCodeError("opencode is not installed or not on PATH") from None
    except subprocess.TimeoutExpired:
        raise OpenCodeError(f"opencode did not answer {operation}") from None
    return done.returncode, done.stdout


def session_for(project, folder, workspace, api=_api, model=None):
    """Return the workspace's session id, creating the session if needed."""
    agent = AGENTS[workspace.kind]
    marker = folder / ".session"
    try:
        saved_id, saved_agent = marker.read_text().split()
    except (OSError, ValueError):
        saved_id = saved_agent = None
    if saved_agent == agent and saved_id.startswith("ses_"):
        if api(project, "session.get", "--param", f"sessionID={saved_id}")[0] == 0:
            _set_model(project, saved_id, model, api)
            return saved_id

    code, out = api(project, "session.create", "-d", json.dumps({
        "agent": agent, "title": workspace.name,
        "location": {"directory": str(project)}}))
    try:
        session = json.loads(out)["data"]["id"]
    except (ValueError, KeyError, TypeError):
        raise OpenCodeError(f"could not create a session: {out[:200]}") from None

    # Queued without starting the agent, so opening a workspace costs nothing.
    note = (f"Active workspace: {workspace.name} (type: {workspace.kind}). Its folder "
            f"is engagements/{workspace.name}/. Read scope.txt there before acting, "
            "and work on no other workspace.")
    code, out = api(project, "session.synthetic", "--param", f"sessionID={session}",
                    "-d", json.dumps({"text": note, "resume": False}))
    if code:
        raise OpenCodeError(f"could not tell the agent its workspace: {out[:200]}")
    marker.write_text(f"{session} {agent}\n")
    _set_model(project, session, model, api)
    return session


def _set_model(project, session, model, api):
    if model is None:
        return
    code, out = api(project, "session.switchModel", "--param", f"sessionID={session}",
                    "-d", json.dumps({"model": model}))
    if code:
        raise OpenCodeError(f"could not select the model from .env: {out[:200]}")
