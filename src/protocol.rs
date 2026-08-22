//! The contract between the cli and a running server.
//!
//! Owned by neither side: the client names the endpoint it posts to and the server names the
//! route it serves from the same constants, so the two cannot disagree about either.

use hyper::StatusCode;

/// Endpoint that applies one [`crate::config::mutation::Mutation`].
pub const MUTATE_PATH: &str = "mutate";

/// Carries `ADMIN_TOKEN` on requests to the endpoints that change state.
pub const ADMIN_HEADER: &str = "x-rauthy-admin";

/// The only status an admin endpoint answers on success, and the only one the cli accepts.
///
/// Never `200`: the catch-all auth route matches any method on any path, so a caller that
/// reached an older rauthy, or fell through the admin guard, would be told `200` by an auth
/// check and read it as success.
pub const ADMIN_OK: StatusCode = StatusCode::NO_CONTENT;
