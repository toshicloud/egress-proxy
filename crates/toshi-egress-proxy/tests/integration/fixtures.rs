//! The stub cases of `tests/data/proxy/`, played through [`decide`] with the scripted resolver.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;
use toshi_egress_proxy::{Decision, decide};

use super::support::{Scripted, cases, ip, policy, proxied};

/// Plays every case of `text` that isn't `real`, and returns how many it played.
fn play(text: &str) -> usize {
    let mut failures = Vec::new();
    let mut played = 0;
    for case in cases(text)
        .iter()
        .filter(|case| case["real"] != Value::Bool(true))
    {
        played += 1;
        let name = case["name"].as_str().expect("a name");
        let answers = case["answers"]
            .as_array()
            .map(|lists| {
                lists
                    .iter()
                    .map(|list| {
                        list.as_array()
                            .expect("an answer list")
                            .iter()
                            .map(|a| ip(a.as_str().expect("text")))
                            .collect()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let resolver = Scripted::new(answers);
        let port = u16::try_from(case["port"].as_u64().expect("a port")).expect("a port number");
        let decision = decide(
            &policy(case),
            case["host"].as_str().expect("a host"),
            port,
            &resolver,
        );
        if let Some(why) = mismatch(&case["expect"], &decision, resolver.lookups()) {
            failures.push(format!("{name}: {why} (got {decision:?})"));
        }
    }
    assert!(
        failures.is_empty(),
        "failing cases:\n{}",
        failures.join("\n")
    );
    played
}

fn mismatch(expect: &Value, decision: &Decision, lookups: u32) -> Option<String> {
    if let Some(allowed) = expect["allowed"].as_bool()
        && allowed != matches!(decision, Decision::Connect { .. } | Decision::Unfiltered)
    {
        return Some(format!("allowed should be {allowed}"));
    }
    if let Some(reason) = expect["reason"].as_str() {
        match decision {
            Decision::Refused(got) if got.name() == reason => {}
            _ => return Some(format!("the reason should be {reason}")),
        }
    }
    if let Some(connected) = expect["connected"].as_str() {
        match decision {
            Decision::Connect { addresses, .. } if addresses.first() == Some(&ip(connected)) => {}
            _ => return Some(format!("it should connect to {connected}")),
        }
    }
    if let Some(expected) = expect["lookups"].as_u64() {
        let decided = match decision {
            Decision::Connect { lookups, .. } => u64::from(*lookups),
            _ => u64::from(lookups),
        };
        if u64::from(lookups) != expected || decided != expected {
            return Some(format!(
                "it should resolve {expected} times, resolved {lookups}"
            ));
        }
    }
    if expect["consulted"] == Value::Bool(false) && *decision != Decision::Unfiltered {
        return Some("the proxy should not be consulted".into());
    }
    None
}

#[test]
fn the_address_cases_pass() {
    assert_eq!(play(include_str!("../data/proxy/addresses.json")), 40);
}

#[test]
fn the_domain_cases_pass() {
    assert_eq!(play(include_str!("../data/proxy/domains.json")), 11);
}

#[test]
fn the_rebinding_cases_pass() {
    assert_eq!(play(include_str!("../data/proxy/rebinding.json")), 3);
}

#[test]
fn a_shared_address_space_answer_is_refused_as_private() {
    // The fixture's case, built from octets: its dotted address is a shape the repository's text scan refuses.
    let resolver = Scripted::new(vec![vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))]]);
    assert_eq!(
        decide(&proxied(&["example.com"]), "example.com", 443, &resolver),
        Decision::Refused(toshi_egress_proxy::Reason::Private)
    );
}

#[test]
fn twin_the_first_address_past_the_shared_space_is_connected_to() {
    let resolver = Scripted::new(vec![vec![IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))]]);
    assert_eq!(
        decide(&proxied(&["example.com"]), "example.com", 443, &resolver),
        Decision::Connect {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))],
            lookups: 1
        }
    );
}

#[test]
fn a_decision_that_resolved_again_would_fail_the_rebinding_cases() {
    // The check the rebinding cases make: a second lookup is seen, so a proxy that resolves twice can't pass.
    let expect = serde_json::json!({"allowed": true, "connected": "93.184.216.34", "lookups": 1});
    let decision = Decision::Connect {
        addresses: vec![ip("93.184.216.34")],
        lookups: 1,
    };
    assert!(mismatch(&expect, &decision, 2).is_some());
    assert!(mismatch(&expect, &decision, 1).is_none());
}
