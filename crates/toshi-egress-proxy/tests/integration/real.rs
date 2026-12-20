//! The `real` cases of `tests/data/proxy/rebinding-real.json`, over real TCP.
//!
//! `PUBLIC` is a public address the dialer routes to a local listener; `VICTIM` is loopback, routed to another.
//! A proxy that resolved twice, or skipped the address check, would reach the victim's listener.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use serde_json::Value;

use super::support::{cases, ip, origin, policy, start, status};

const PUBLIC: &str = "93.184.216.34";
const VICTIM: &str = "127.0.0.1";

#[test]
fn the_real_cases_pass() {
    let mut played = 0;
    for case in cases(include_str!("../data/proxy/rebinding-real.json"))
        .iter()
        .filter(|case| case["real"] == Value::Bool(true))
    {
        played += 1;
        let name = case["name"].as_str().expect("a name");
        let (public, _, _) = origin();
        let (victim, victim_connections, _) = origin();
        let answers = case["answers"]
            .as_array()
            .expect("answers")
            .iter()
            .map(|list| {
                list.as_array()
                    .expect("an answer list")
                    .iter()
                    .map(|token| match token.as_str() {
                        Some("PUBLIC") => ip(PUBLIC),
                        Some("VICTIM") => ip(VICTIM),
                        other => panic!("{name}: an unknown answer {other:?}"),
                    })
                    .collect()
            })
            .collect();
        let running = start(
            policy(case),
            answers,
            &[(ip(PUBLIC), public), (ip(VICTIM), victim)],
        );
        let host = case["host"].as_str().expect("a host");
        let reply = running.exchange(
            format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        let expect = &case["expect"];

        assert_eq!(
            u64::from(running.resolver.lookups()),
            expect["lookups"].as_u64().unwrap_or(1),
            "{name}: lookups"
        );
        assert_eq!(
            u64::from(status(&reply)),
            expect["client_status"].as_u64().expect("a status"),
            "{name}: {reply}"
        );
        assert_eq!(
            u64::from(victim_connections.load(Ordering::SeqCst)),
            expect["victim_connections"].as_u64().expect("a count"),
            "{name}: the victim was reached"
        );
        assert!(
            running
                .dialer
                .dialed()
                .iter()
                .all(|address| address.ip() != ip(VICTIM)),
            "{name}: the victim was dialed"
        );
        if expect["connected"].as_str() == Some("PUBLIC:PORT") {
            assert_eq!(
                running.dialer.dialed(),
                vec![SocketAddr::new(ip(PUBLIC), 80)],
                "{name}: connected"
            );
            assert!(
                reply.ends_with("ok"),
                "{name}: the origin's body came back: {reply}"
            );
        }
        if let Some(reason) = expect["reason"].as_str() {
            let reasons: Vec<&str> = running
                .refusals()
                .iter()
                .map(|refused| refused.reason.name())
                .collect();
            assert_eq!(reasons, vec![reason], "{name}: the reason");
            assert!(
                running.dialer.dialed().is_empty(),
                "{name}: a refused request dialed"
            );
        }
    }
    assert_eq!(played, 3);
}
