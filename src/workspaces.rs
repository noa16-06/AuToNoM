//! Workspaces are the folders under engagements/; scope.txt is the only truth.

use std::fs;
use std::path::Path;

use crate::scope::{self, Kind, Result, Scope};

pub const FIELDS: [(&str, &str); 7] = [
    ("name", "Name (letters, digits, . _ -)"),
    ("kind", "Type: bounty or ctf"),
    (
        "allow",
        "Allowed hosts, IPs or CIDRs, comma separated (e.g. *.example.com)",
    ),
    ("deny", "Off-limits hosts, comma separated (empty for none)"),
    ("rate", "Max requests per second (empty for 5)"),
    ("notes", "Program rules or notes (empty for none)"),
    (
        "authorized",
        "Are you authorized to test these targets? Type yes to confirm",
    ),
];

#[derive(Debug, Clone)]
pub struct Workspace {
    pub name: String,
    pub kind: Option<Kind>,
    pub status: &'static str,
}

impl Workspace {
    pub fn ready(&self) -> bool {
        self.status == "authorized"
    }

    pub fn kind_name(&self) -> &'static str {
        self.kind.map_or("?", Kind::name)
    }
}

pub fn describe(root: &Path, name: &str) -> Workspace {
    let (kind, status) = if !root.join(name).join("scope.txt").exists() {
        (None, "scope missing")
    } else {
        match scope::load(root, name) {
            Err(_) => (None, "scope invalid"),
            Ok(s) if s.authorized => (Some(s.kind), "authorized"),
            Ok(s) => (Some(s.kind), "not authorized"),
        }
    };
    Workspace {
        name: name.to_string(),
        kind,
        status,
    }
}

pub fn list(root: &Path) -> Vec<Workspace> {
    let mut names: Vec<String> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        // file_type() does not follow symlinks.
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| scope::engagement_dir(root, name).is_ok())
        .collect();
    names.sort();
    names.iter().map(|name| describe(root, name)).collect()
}

/// Create from typed answers, in FIELDS order after the name. Everything is
/// validated first, and only a literal "yes" marks the workspace authorized.
pub fn create(root: &Path, answers: &[String]) -> Result<()> {
    let [name, kind, allow, deny, rate, notes, authorized] = answers else {
        return Err("expected one answer per field".into());
    };
    let path = scope::engagement_dir(root, name)?;
    if path.exists() {
        return Err(format!("workspace {name:?} already exists"));
    }
    let kind = kind.to_lowercase();
    for value in [&kind, allow, deny, rate, notes] {
        if value.contains(['\n', '\r', '#']) {
            return Err("'#' and line breaks are not allowed".into());
        }
    }
    let split = |key: &str, text: &str| -> Vec<String> {
        text.split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| format!("{key}: {item}"))
            .collect()
    };
    let yes = if authorized.trim().to_lowercase() == "yes" {
        "yes"
    } else {
        "no"
    };
    let rate = if rate.trim().is_empty() {
        "5"
    } else {
        rate.trim()
    };
    let mut lines = vec![
        format!("type: {kind}"),
        format!("program: {name}"),
        format!("authorized: {yes}"),
    ];
    lines.extend(split("allow", allow));
    lines.extend(split("deny", deny));
    lines.extend([
        format!("rate_limit: {rate} req/s"),
        "hours: any".to_string(),
        format!("notes: {notes}"),
    ]);
    let text = lines.join("\n") + "\n";
    Scope::parse(&text)?;
    let fail = |e: std::io::Error| format!("cannot create the workspace: {e}");
    for folder in ["raw", "findings", "reports"] {
        fs::create_dir_all(path.join(folder)).map_err(fail)?;
    }
    fs::write(path.join("scope.txt"), text).map_err(fail)
}
