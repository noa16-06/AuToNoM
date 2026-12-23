//! The autonom command. Without a subcommand it opens the workspace screen.

use std::io::{BufRead, Write};

use crate::scope::{self, Result};
use crate::{mcp, tui, workspaces};

const USAGE: &str = "Usage: autonom [command]

Bug bounty and CTF workspaces on OpenCode. Without a command, opens the
workspace screen.

Commands:
  list          show workspaces and their status
  new <name>    create a workspace (asks questions)
  open <name>   open a workspace in OpenCode
  edit <name>   edit a workspace's scope.txt
  mcp           run the recon MCP server on stdio";

fn existing(name: &str) -> Result<workspaces::Workspace> {
    let root = tui::root();
    if !scope::engagement_dir(&root, name)?.is_dir() {
        return Err(format!("no workspace named {name:?}; see 'autonom list'"));
    }
    Ok(workspaces::describe(&root, name))
}

fn create(name: &str) -> Result<()> {
    let root = tui::root();
    if scope::engagement_dir(&root, name)?.exists() {
        return Err(format!("workspace {name:?} already exists"));
    }
    let mut answers = vec![name.to_string()];
    let mut lines = std::io::stdin().lock().lines();
    for (_, question) in &workspaces::FIELDS[1..] {
        print!("{question}: ");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        match lines.next() {
            Some(Ok(line)) => answers.push(line.trim().to_string()),
            _ => return Err("cancelled".into()),
        }
    }
    workspaces::create(&root, &answers)?;
    println!(
        "created {name}: {}",
        workspaces::describe(&root, name).status
    );
    Ok(())
}

fn list() {
    let items = workspaces::list(&tui::root());
    for item in &items {
        println!("{:<28} {:<8} {}", item.name, item.kind_name(), item.status);
    }
    if items.is_empty() {
        println!("no workspaces yet: autonom new <name>");
    }
}

/// Run one command and return the exit code.
pub fn run(args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match words[..] {
        [] => tui::run().map_err(|e| e.to_string()),
        ["-h" | "--help"] => {
            println!("{USAGE}");
            Ok(())
        }
        ["list"] => {
            list();
            Ok(())
        }
        ["new", name] => create(name),
        ["edit", name] => existing(name)
            .and_then(|item| tui::edit_workspace(&item))
            .map(|message| println!("{message}")),
        ["open", name] => {
            existing(name).and_then(|item| tui::open_workspace(&tui::project(), &item.name))
        }
        ["mcp"] => {
            mcp::serve();
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    match outcome {
        Ok(()) => 0,
        Err(reason) => {
            eprintln!("autonom: {reason}");
            1
        }
    }
}
