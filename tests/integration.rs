//! The egress proxy against its conformance cases, over real TCP, and its credential bindings.

#[path = "integration/support.rs"]
mod support;

#[path = "integration/credentials.rs"]
mod credentials;
#[path = "integration/fixtures.rs"]
mod fixtures;
#[path = "integration/goproxy.rs"]
mod goproxy;
#[path = "integration/hardening.rs"]
mod hardening;
#[path = "integration/real.rs"]
mod real;
#[path = "integration/scoped.rs"]
mod scoped;
#[path = "integration/server.rs"]
mod server;
#[path = "integration/tls.rs"]
mod tls;
#[path = "integration/unlisted_hook.rs"]
mod unlisted_hook;
