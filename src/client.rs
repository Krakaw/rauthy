use crate::config::mutation::Mutation;
use crate::error::RauthyError;
use crate::server::ADMIN_HEADER;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

pub const MUTATE_PATH: &str = "mutate";

const TIMEOUT: Duration = Duration::from_secs(5);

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

/// Hands `mutation` to a running server so that it, and only it, writes the auth file.
///
/// Returns `Ok(false)` only when nothing is listening — the caller's cue that it is safe to edit
/// the file directly. Every other failure is an error rather than a fallback: if something *is*
/// answering on that port, editing the file behind its back would be lost the moment it writes.
pub async fn send(
    listen: SocketAddr,
    admin_token: Option<&str>,
    mutation: &Mutation,
) -> Result<bool, RauthyError> {
    let addr = dial_address(listen);
    let stream = match tokio::time::timeout(TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            log::debug!("Nothing listening on {}", addr);
            return Ok(false);
        }
        Ok(Err(e)) => {
            return Err(RauthyError::Client(format!(
                "Could not connect to {}: {}",
                addr, e
            )));
        }
        Err(_) => {
            return Err(RauthyError::Client(format!(
                "Timed out connecting to {}",
                addr
            )));
        }
    };

    let body = serde_json::to_vec(mutation)?;
    let exchange = async {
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
        // Without a token the server accepts admin requests from loopback clients only, which is
        // where we already are in the usual case of the cli running alongside the server.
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
        // Only ever shown in an error message, and whatever is on the port may not be rauthy —
        // keep enough to identify it without pasting a whole html error page at the user.
        let body = response
            .into_body()
            .collect()
            .await
            .map(|b| {
                let body = String::from_utf8_lossy(&b.to_bytes()).trim().to_string();
                match body.char_indices().nth(200) {
                    Some((cut, _)) => format!("{}...", &body[..cut]),
                    None => body,
                }
            })
            .unwrap_or_default();
        Ok::<_, RauthyError>((status, body))
    };

    let (status, body) = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| RauthyError::Client(format!("Timed out talking to {}", addr)))??;

    // Only ever 204. The server's catch-all auth route answers *any* method on *any* path, so a
    // 200 here means we reached something that is not a /mutate handler — an older rauthy that
    // authorized us by IP, say — and treating that as success would silently drop the change.
    if status == StatusCode::NO_CONTENT {
        return Ok(true);
    }

    // The admin guard rejects rather than refuses, so a bad token lands on the auth route and
    // comes back as an auth response. Name the likely cause instead of reporting a bare 401.
    let hint = if status == StatusCode::UNAUTHORIZED || status == StatusCode::OK {
        format!(
            "; {} did not accept it as an admin request - check ADMIN_TOKEN",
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
    fn unspecified_bind_addresses_are_dialled_over_loopback() {
        let dialled = |raw: &str| dial_address(raw.parse().unwrap()).to_string();

        assert_eq!(dialled("0.0.0.0:3031"), "127.0.0.1:3031");
        assert_eq!(dialled("[::]:3031"), "[::1]:3031");
        assert_eq!(dialled("192.168.1.10:3031"), "192.168.1.10:3031");
        assert_eq!(dialled("127.0.0.1:3031"), "127.0.0.1:3031");
    }
}
