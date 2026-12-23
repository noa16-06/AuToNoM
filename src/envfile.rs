//! The settings AuToNoM understands from .env. Other names are ignored.

use std::collections::BTreeMap;
use std::path::Path;

const KEYS: [&str; 5] = [
    "OPENCODE_API_KEY",
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "AUTONOM_MODEL",
];

pub fn load(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read .env: {e}")),
    };
    let mut values = BTreeMap::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, mut value) = (key.trim(), value.trim());
        for quote in ['"', '\''] {
            if let Some(inner) = value
                .strip_prefix(quote)
                .and_then(|v| v.strip_suffix(quote))
            {
                value = inner;
                break;
            }
        }
        if KEYS.contains(&key) && !value.is_empty() {
            values.insert(key.to_string(), value.to_string());
        }
    }
    Ok(values)
}

/// Split "provider/model".
pub fn model_ref(name: &str) -> Result<(&str, &str), String> {
    match name.split_once('/') {
        Some((provider, model)) if !provider.is_empty() && !model.is_empty() => {
            Ok((provider, model))
        }
        // Never repeat the value: a key pasted on the wrong line would be shown.
        _ => Err("AUTONOM_MODEL must be provider/model; keys go on the *_API_KEY lines".into()),
    }
}
