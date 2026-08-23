use crate::config::mutation::Mutation;
use crate::error::RauthyError;
use crate::protocol::{ADMIN_HEADER, ADMIN_OK, MUTATE_PATH};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

const TIMEOUT: Duration = Duration::from_secs(5);

/// What became of a change the cli tried to hand to a server.
pub enum Delivery {
    /// The server applied it and wrote the auth file.
    Applied,
    /// Nothing was listening, so the caller may write the auth file itself.
    NothingListening,
}

/// `LISTEN` is a *bind* address, and `0.0.0.0` / `[::]` mean "every interface" — which is not
/// something you can dial. Reach a server bound that way over loopback.
fn dial_address(listen: SocketAddr) -> SocketAddr {
    if listen.ip().is_unspecified() {
        let ip = match listen.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(ip, listen.port())
    } else {
        listen
    }
}

/// Asks the health endpoint whether the server is up, for a container healthcheck.
///
/// Here rather than in a `curl` the image installs: a healthcheck is the only reason that binary
/// was in the runtime image at all, and a general purpose http client is a useful thing to find
/// on a host you have just got execution on.
pub async fn healthcheck(health_listen: Option<SocketAddr>) -> Result<(), RauthyError> {
    let Some(address) = health_listen.map(dial_address) else {
        return Err(RauthyError::Client(
            "HEALTH_LISTEN is not set, so there is no health endpoint to ask".to_string(),
        ));
    };

    tokio::time::timeout(TIMEOUT, async {
        let stream = TcpStream::connect(address)
            .await
            .map_err(|e| RauthyError::Client(format!("Could not connect to {}: {}", address, e)))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| RauthyError::Client(e.to_string()))?;
        tokio::spawn(connection);

        let request = Request::builder()
            .method("GET")
            .uri("/status")
            .header("host", address.to_string())
            .body(Full::new(Bytes::new()))
            .map_err(|e| RauthyError::Client(e.to_string()))?;
        let status = sender
            .send_request(request)
            .await
            .map_err(|e| RauthyError::Client(e.to_string()))?
            .status();

        match status.is_success() {
            true => Ok(()),
            false => Err(RauthyError::Client(format!(
                "{} answered /status with {}",
                address, status
            ))),
        }
    })
    .await
    .map_err(|_| RauthyError::Client(format!("Timed out asking {}", address)))?
}

/// Hands `mutation` to a running server so that it, and only it, writes the auth file.
pub async fn send(
    listen: SocketAddr,
    admin_token: Option<&str>,
    mutation: &Mutation,
) -> Result<Delivery, RauthyError> {
    let addr = dial_address(listen);
    let body = serde_json::to_vec(mutation)?;

    tokio::time::timeout(TIMEOUT, async {
        let Some(stream) = connect(addr).await? else {
            return Ok(Delivery::NothingListening);
        };
        let (status, body) = exchange(stream, addr, admin_token, body).await?;
        interpret(addr, status, body)
    })
    .await
    .map_err(|_| RauthyError::Client(format!("Timed out talking to {}", addr)))?
}

/// `Ok(None)` when nothing is listening — the caller's cue that it is safe to edit the auth file
/// directly. Every other failure is an error rather than a fallback: if something *is* answering
/// on that port, editing the file behind its back would be lost the moment it writes.
async fn connect(addr: SocketAddr) -> Result<Option<TcpStream>, RauthyError> {
    match TcpStream::connect(addr).await {
        Ok(stream) => Ok(Some(stream)),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            log::debug!("Nothing listening on {}", addr);
            Ok(None)
        }
        Err(e) => Err(RauthyError::Client(format!(
            "Could not connect to {}: {}",
            addr, e
        ))),
    }
}

async fn exchange(
    stream: TcpStream,
    addr: SocketAddr,
    admin_token: Option<&str>,
    body: Vec<u8>,
) -> Result<(StatusCode, String), RauthyError> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| RauthyError::Client(e.to_string()))?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            log::debug!("Connection to the server closed: {}", e);
        }
    });

    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/{}", MUTATE_PATH))
        .header("host", addr.to_string())
        .header("content-type", "application/json");
    // There is no way in without this. Unset, `Config::from_env` will have read the secret rauthy
    // generated for itself from beside the auth file - which the cli can do because it runs on
    // the same host as the same user, and which is exactly what nothing else can do.
    if let Some(token) = admin_token {
        request = request.header(ADMIN_HEADER, token);
    }
    let request = request
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| RauthyError::Client(e.to_string()))?;

    let response = sender
        .send_request(request)
        .await
        .map_err(|e| RauthyError::Client(e.to_string()))?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map(|b| snippet(&b.to_bytes()))
        .unwrap_or_default();
    Ok((status, body))
}

/// As much of a response body as is worth quoting back at the user.
///
/// Only ever reaches an error message, and whatever answered on that port may not be rauthy at
/// all, so this is untrusted text: cut it at a character boundary rather than pasting a whole
/// html error page into the terminal.
fn snippet(bytes: &[u8]) -> String {
    let body = String::from_utf8_lossy(bytes).trim().to_string();
    match body.char_indices().nth(200) {
        Some((cut, _)) => format!("{}...", &body[..cut]),
        None => body,
    }
}

fn interpret(addr: SocketAddr, status: StatusCode, body: String) -> Result<Delivery, RauthyError> {
    if status == ADMIN_OK {
        return Ok(Delivery::Applied);
    }

    // The admin guard rejects rather than refuses, so a bad token lands on the auth route and
    // comes back as an auth response. Name the likely cause instead of reporting a bare 401.
    let hint = if status == StatusCode::UNAUTHORIZED || status == StatusCode::OK {
        format!(
            "; {} did not accept it as an admin request - check ADMIN_TOKEN, or that this user \
             can read $AUTH_FILE.admin",
            addr
        )
    } else {
        String::new()
    };
    Err(RauthyError::Client(format!(
        "{} rejected the change with {}{}{}",
        addr,
        status,
        if body.is_empty() {
            String::new()
        } else {
            format!(": {}", body)
        },
        hint
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippets_are_cut_at_a_character_boundary() {
        assert_eq!(snippet(b"  hi  "), "hi");
        assert_eq!(snippet(b""), "");

        let long = "e".repeat(500);
        assert_eq!(snippet(long.as_bytes()).chars().count(), 203);

        // multi-byte, so a naive byte slice at 200 would panic
        let wide = "\u{00e9}".repeat(500);
        let cut = snippet(wide.as_bytes());
        assert!(cut.ends_with("..."));
        assert_eq!(cut.chars().count(), 203);
    }

    #[test]
    fn unspecified_bind_addresses_are_dialled_over_loopback() {
        let dialled = |raw: &str| dial_address(raw.parse().unwrap()).to_string();

        assert_eq!(dialled("0.0.0.0:3031"), "127.0.0.1:3031");
        assert_eq!(dialled("[::]:3031"), "[::1]:3031");
        assert_eq!(dialled("192.168.1.10:3031"), "192.168.1.10:3031");
        assert_eq!(dialled("127.0.0.1:3031"), "127.0.0.1:3031");
    }
}
