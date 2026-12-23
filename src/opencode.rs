//! One OpenCode session per workspace, on the agent that matches its type.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::scope::{Kind, Result};
use crate::workspaces::Workspace;

/// (project, operation, arguments) -> (succeeded, stdout)
pub type Api<'a> = dyn FnMut(&Path, &str, &[&str]) -> Result<(bool, String)> + 'a;

pub fn api(project: &Path, operation: &str, args: &[&str]) -> Result<(bool, String)> {
    let mut child = Command::new("opencode")
        .args(["api", operation])
        .args(args)
        .current_dir(project)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "opencode is not installed or not on PATH".to_string())?;
    let mut pipe = child.stdout.take().expect("stdout is piped");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = pipe.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok((status.success(), reader.join().unwrap_or_default()));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("opencode did not answer {operation}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn head(text: &str) -> String {
    text.chars().take(200).collect()
}

fn set_model(
    project: &Path,
    session: &str,
    model: Option<(&str, &str)>,
    api: &mut Api,
) -> Result<()> {
    let Some((provider, id)) = model else {
        return Ok(());
    };
    let body = json!({"model": {"providerID": provider, "id": id}}).to_string();
    let param = format!("sessionID={session}");
    let (ok, out) = api(
        project,
        "session.switchModel",
        &["--param", &param, "-d", &body],
    )?;
    if !ok {
        return Err(format!(
            "could not select the model from .env: {}",
            head(&out)
        ));
    }
    Ok(())
}

/// The workspace's session id, creating the session if needed.
pub fn session_for(
    project: &Path,
    folder: &Path,
    workspace: &Workspace,
    model: Option<(&str, &str)>,
    api: &mut Api,
) -> Result<String> {
    let kind = workspace
        .kind
        .ok_or("the workspace has no valid scope.txt")?;
    let agent = match kind {
        Kind::Bounty => "bughunter",
        Kind::Ctf => "ctf",
    };
    let marker = folder.join(".session");
    let saved = fs::read_to_string(&marker).unwrap_or_default();
    if let [id, saved_agent] = saved.split_whitespace().collect::<Vec<_>>()[..] {
        let param = format!("sessionID={id}");
        if saved_agent == agent
            && id.starts_with("ses_")
            && api(project, "session.get", &["--param", &param])?.0
        {
            set_model(project, id, model, api)?;
            return Ok(id.to_string());
        }
    }

    let body = json!({
        "agent": agent,
        "title": workspace.name,
        "location": {"directory": project.to_string_lossy()},
    });
    let (_, out) = api(project, "session.create", &["-d", &body.to_string()])?;
    let session = serde_json::from_str::<Value>(&out)
        .ok()
        .and_then(|v| v["data"]["id"].as_str().map(str::to_string))
        .ok_or_else(|| format!("could not create a session: {}", head(&out)))?;

    // Queued without starting the agent, so opening a workspace costs nothing.
    let note = format!(
        "Active workspace: {name} (type: {kind}). Its folder is engagements/{name}/. \
         Read scope.txt there before acting, and work on no other workspace.",
        name = workspace.name,
        kind = kind.name(),
    );
    let param = format!("sessionID={session}");
    let body = json!({"text": note, "resume": false}).to_string();
    let (ok, out) = api(
        project,
        "session.synthetic",
        &["--param", &param, "-d", &body],
    )?;
    if !ok {
        return Err(format!(
            "could not tell the agent its workspace: {}",
            head(&out)
        ));
    }
    fs::write(&marker, format!("{session} {agent}\n")).map_err(|e| e.to_string())?;
    set_model(project, &session, model, api)?;
    Ok(session)
}
