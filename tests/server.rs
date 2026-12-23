use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;

use autonom::mcp::handle;
use autonom::recon::Recon;
use serde_json::{json, Value};

#[derive(Default)]
struct Log {
    calls: Vec<Vec<String>>,
    listed: Vec<String>,
    output: Vec<u8>,
}

struct Fixture {
    root: PathBuf,
    log: Rc<RefCell<Log>>,
    recon: Recon,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("autonom-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("demo")).unwrap();
        let log = Rc::new(RefCell::new(Log::default()));
        let seen = log.clone();
        let recon = Recon::new(
            &root,
            Box::new(move |argv, _| {
                let mut log = seen.borrow_mut();
                if let Some(i) = argv.iter().position(|a| a == "-l") {
                    let text = fs::read_to_string(&argv[i + 1]).unwrap();
                    log.listed = text.split_whitespace().map(str::to_string).collect();
                }
                log.calls.push(argv.to_vec());
                Ok((log.output.clone(), String::new()))
            }),
        );
        let fixture = Fixture { root, log, recon };
        fixture.scope("authorized: yes\nallow: *.example.com\ndeny: admin.example.com\n");
        fixture
    }

    fn scope(&self, text: &str) {
        fs::write(self.root.join("demo/scope.txt"), text).unwrap();
    }

    fn call(&self, name: &str, mut arguments: Value) -> (bool, String) {
        arguments["target"] = json!("demo");
        let message = json!({"id": 1, "method": "tools/call",
                             "params": {"name": name, "arguments": arguments}});
        let result = &handle(&self.recon, &message).unwrap()["result"];
        (
            result["isError"].as_bool().unwrap(),
            result["content"][0]["text"].as_str().unwrap().to_string(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn refusals_run_nothing() {
    let f = Fixture::new("refusals");
    for (name, arguments) in [
        ("scan", json!({"url": "https://admin.example.com"})),
        ("fuzz", json!({"url": "evil.test"})),
        ("probe", json!({"hosts": ["evil.test"]})),
        ("subdomains", json!({"domain": "evil.test"})),
        ("scan", json!({"url": "a.example.com", "extra": 1})),
        ("load", json!({})),
    ] {
        assert!(f.call(name, arguments).0, "{name}");
    }
    f.scope("authorized: no\nallow: *.example.com\n");
    assert!(f.call("scan", json!({"url": "a.example.com"})).0);
    assert!(f.log.borrow().calls.is_empty());
}

#[test]
fn probe_sends_only_in_scope_hosts() {
    let f = Fixture::new("probe");
    let (failed, text) = f.call(
        "probe",
        json!({"hosts": ["a.example.com", "admin.example.com", "evil.test"]}),
    );
    assert!(!failed, "{text}");
    assert_eq!(f.log.borrow().listed, ["a.example.com"]);
    let result: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(result["refused"].as_array().unwrap().len(), 2);
}

#[test]
fn scan_limits_and_raw_output() {
    let f = Fixture::new("scan");
    f.log.borrow_mut().output = b"{\"template-id\": \"t\"}\n".to_vec();
    let (failed, text) = f.call("scan", json!({"url": "https://a.example.com/x"}));
    assert!(!failed, "{text}");
    let log = f.log.borrow();
    let argv = &log.calls[0];
    let rate = argv.iter().position(|a| a == "-rl").unwrap();
    assert_eq!(argv[rate + 1], "5");
    for flag in ["-ni", "-dr", "-etags"] {
        assert!(argv.iter().any(|a| a == flag), "{flag}");
    }
    let result: Value = serde_json::from_str(&text).unwrap();
    let saved = result["raw_file"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();
    assert_eq!(
        fs::read(f.root.join("demo/raw").join(saved)).unwrap(),
        log.output
    );
}

#[test]
fn subdomains_split_by_scope() {
    let f = Fixture::new("subdomains");
    f.log.borrow_mut().output =
        b"{\"host\":\"a.example.com\"}\n{\"host\":\"admin.example.com\"}\n".to_vec();
    let (_, text) = f.call("subdomains", json!({"domain": "example.com"}));
    let result: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(result["in_scope"], json!(["a.example.com"]));
    assert_eq!(
        result["out_of_scope_discovered"],
        json!(["admin.example.com"])
    );
}
