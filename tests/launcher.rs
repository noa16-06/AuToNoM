use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use autonom::opencode::session_for;
use autonom::{envfile, workspaces};

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let path = std::env::temp_dir().join(format!("autonom-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("engagements")).unwrap();
        Home(path)
    }

    fn cli(&self, args: &[&str], input: &str) -> (i32, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_autonom"))
            .args(args)
            .env("AUTONOM_HOME", &self.0)
            // No OpenCode on PATH: a refusal must happen before it is needed.
            .env("PATH", "/nonexistent")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code().unwrap(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn new_then_list() {
    let home = Home::new("new");
    assert_eq!(home.cli(&["new", "box"], "ctf\n10.0.0.5\n\n\n\nyes\n").0, 0);
    let listed = home.cli(&["list"], "").1;
    let words: Vec<&str> = listed.split_whitespace().collect();
    assert_eq!(words, ["box", "ctf", "authorized"]);
}

#[test]
fn only_yes_authorizes_and_unauthorized_is_not_opened() {
    let home = Home::new("unauthorized");
    home.cli(&["new", "box"], "ctf\n\n\n\n\ny\n");
    assert!(home.cli(&["list"], "").1.contains("not authorized"));
    let (code, out) = home.cli(&["open", "box"], "");
    assert_eq!(code, 1);
    assert!(out.contains("not authorized"), "{out}");
}

#[test]
fn bad_names_and_bad_input_leave_nothing() {
    let home = Home::new("bad");
    for args in [["open", "missing"], ["edit", "../x"], ["new", "../x"]] {
        assert_eq!(home.cli(&args, "").0, 1, "{args:?}");
    }
    for input in [
        "pentest\n\n\n\n\nyes\n",
        "ctf\na.test/path\n\n\n\nyes\n",
        "ctf\n\n\n\nx # authorized\nyes\n",
        "ctf\n",
    ] {
        assert_eq!(home.cli(&["new", "a"], input).0, 1, "{input:?}");
    }
    assert_eq!(fs::read_dir(home.0.join("engagements")).unwrap().count(), 0);
}

#[test]
fn session_is_created_then_reused() {
    let home = Home::new("session");
    let root = home.0.join("engagements");
    let answers = ["box", "ctf", "", "", "", "", "yes"].map(str::to_string);
    workspaces::create(&root, &answers).unwrap();
    let item = workspaces::describe(&root, "box");
    let mut calls = Vec::new();
    for _ in 0..2 {
        let session = session_for(
            &home.0,
            &root.join("box"),
            &item,
            None,
            &mut |_, op, args| {
                calls.push((op.to_string(), args.join(" ")));
                Ok((true, r#"{"data": {"id": "ses_1"}}"#.to_string()))
            },
        );
        assert_eq!(session.unwrap(), "ses_1");
    }
    let operations: Vec<&str> = calls.iter().map(|c| c.0.as_str()).collect();
    assert_eq!(
        operations,
        ["session.create", "session.synthetic", "session.get"]
    );
    assert!(calls[0].1.contains(r#""agent":"ctf""#));
    assert!(calls[1].1.contains(r#""resume":false"#));
}

#[test]
fn env_file_settings() {
    let home = Home::new("env");
    let path = home.0.join(".env");
    let text = "# note\nexport OPENROUTER_API_KEY=\"sk-or-test\"\n\
                AUTONOM_MODEL=openrouter/vendor/model\nOPENAI_API_KEY=\nPATH=/tmp/evil\n";
    fs::write(&path, text).unwrap();
    let keys: Vec<String> = envfile::load(&path).unwrap().into_keys().collect();
    assert_eq!(keys, ["AUTONOM_MODEL", "OPENROUTER_API_KEY"]);
    assert!(envfile::load(&home.0.join("missing")).unwrap().is_empty());
    assert_eq!(
        envfile::model_ref("openrouter/vendor/model"),
        Ok(("openrouter", "vendor/model"))
    );
    let error = envfile::model_ref("oc_sk_not_a_real_key").unwrap_err();
    assert!(!error.contains("oc_sk"));
}
