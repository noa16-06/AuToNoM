use autonom::scope::{engagement_dir, parse_target, Scope};
use std::path::Path;

const TEXT: &str = "
program: test
authorized: yes   # comment
allow: *.example.com
allow: api.other.test
allow: 10.0.0.0/30
deny: admin.example.com
deny: *.internal.example.com
rate_limit: 300 req/min
";

#[test]
fn matching() {
    let scope = Scope::parse(TEXT).unwrap();
    for host in [
        "a.example.com",
        "x.y.example.com",
        "api.other.test",
        "10.0.0.1",
    ] {
        assert!(scope.check_host(host).0, "{host}");
    }
    for host in [
        "example.com",
        "evilexample.com",
        "a.example.com.evil.test",
        "admin.example.com",
        "internal.example.com",
        "db.internal.example.com",
        "10.0.0.9",
        "other.test",
    ] {
        assert!(!scope.check_host(host).0, "{host}");
    }
}

#[test]
fn rate_and_authorization() {
    let scope = Scope::parse(TEXT).unwrap();
    assert_eq!(scope.rate, 5);
    assert!(scope.authorized);
    assert!(!Scope::parse("authorized: no").unwrap().authorized);
    assert!(!Scope::parse("").unwrap().authorized);
}

#[test]
fn fails_closed() {
    for text in [
        "denny: a.example.com",
        "deny: example.com/login",
        "deny: 10.0.0.1/24",
        "rate_limit: fast",
        "rate_limit: 10 req/min",
        "hours: nights",
        "type: pentest",
        "authorized: no\nauthorized: yes",
    ] {
        assert!(Scope::parse(text).is_err(), "{text}");
    }
}

#[test]
fn targets() {
    let target = parse_target("HTTPS://A.Example.com.:8443/x").unwrap();
    assert_eq!(
        (target.host.as_str(), target.port, target.scheme.as_str()),
        ("a.example.com", Some(8443), "https")
    );
    for bad in [
        "-oX",
        "a.com,b.com",
        "a b",
        "ftp://a.example.com",
        "https://a.example.com@evil.test",
        "https://evil.test\\@a.example.com",
        "127.1",
        "0x7f000001",
        "a.example.com/path",
        "ａ.example.com",
        "",
    ] {
        assert!(parse_target(bad).is_err(), "{bad}");
    }
}

#[test]
fn engagement_names() {
    for bad in ["..", "../x", "a/b", ""] {
        assert!(
            engagement_dir(Path::new("engagements"), bad).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn window_wraps_midnight() {
    let scope = Scope::parse("hours: 23:00-01:00 UTC").unwrap();
    let at = |hour: u64| scope.seconds_left_at(hour * 3600 + 1800);
    assert_eq!((at(0), at(23), at(12)), (Some(1800), Some(5400), Some(0)));
}

#[test]
fn enumeration() {
    let scope = Scope::parse(TEXT).unwrap();
    assert!(scope.check_enumeration("example.com").0);
    assert!(!scope.check_enumeration("other.test").0);
    assert!(!scope.check_enumeration("internal.example.com").0);
}
