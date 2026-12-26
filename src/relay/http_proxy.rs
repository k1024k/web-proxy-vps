//! HTTP/HTTPS forward-proxy (CONNECT) protocol exchange.
use super::upstream::{FailureKind, Stage, UpstreamError};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Builds a rustls client configuration backed by the ring provider and `roots`.
pub(crate) fn client_config(
    roots: rustls::RootCertStore,
) -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    ))
}

/// Performs a TLS handshake with the HTTPS proxy itself (verified against
/// the webpki root store). The returned stream is ready for a CONNECT request.
pub(crate) async fn tls_connect(
    socket: TcpStream,
    host: &str,
) -> Result<TlsStream<TcpStream>, UpstreamError> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = client_config(roots).map_err(|error| {
        UpstreamError::new(
            FailureKind::Protocol,
            Stage::Connect,
            false,
            format!("HTTPS proxy TLS configuration failed: {error}"),
        )
    })?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| {
        UpstreamError::new(
            FailureKind::Protocol,
            Stage::Connect,
            false,
            "invalid HTTPS proxy hostname",
        )
    })?;
    TlsConnector::from(config)
        .connect(server_name, socket)
        .await
        .map_err(|error| {
            UpstreamError::new(
                FailureKind::Protocol,
                Stage::Connect,
                false,
                format!("HTTPS proxy TLS handshake failed: {error}"),
            )
        })
}

/// Sends an HTTP CONNECT request for `destination` and parses the response
/// headers. Any bytes following `\r\n\r\n` remain unread for the tunnel.
pub(crate) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut S,
    credentials: Option<(&str, &str)>,
    destination: SocketAddr,
) -> Result<(), UpstreamError> {
    let mut request = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n");
    if let Some((user, password)) = credentials {
        let encoded = STANDARD.encode(format!("{user}:{password}"));
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&encoded);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    socket
        .write_all(request.as_bytes())
        .await
        .map_err(|error| {
            UpstreamError::io(
                FailureKind::ConnectRejected,
                Stage::ConnectTarget,
                true,
                error,
            )
        })?;
    socket.flush().await.map_err(|error| {
        UpstreamError::io(
            FailureKind::ConnectRejected,
            Stage::ConnectTarget,
            true,
            error,
        )
    })?;
    let mut header = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let read = socket.read(&mut byte).await.map_err(|error| {
            UpstreamError::io(
                FailureKind::ConnectRejected,
                Stage::ConnectTarget,
                true,
                error,
            )
        })?;
        if read == 0 {
            return Err(UpstreamError::new(
                FailureKind::ConnectRejected,
                Stage::ConnectTarget,
                true,
                "HTTP proxy closed the connection before responding",
            ));
        }
        header.push(byte[0]);
        if header.len() > MAX_HEADER_BYTES {
            return Err(UpstreamError::new(
                FailureKind::Protocol,
                Stage::ConnectTarget,
                false,
                "HTTP proxy response headers too large",
            ));
        }
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = std::str::from_utf8(&header).map_err(|_| {
        UpstreamError::new(
            FailureKind::Protocol,
            Stage::ConnectTarget,
            false,
            "invalid HTTP proxy response",
        )
    })?;
    let status_line = text.split("\r\n").next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_text = parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || code_text.len() != 3 {
        return Err(UpstreamError::new(
            FailureKind::Protocol,
            Stage::ConnectTarget,
            false,
            "invalid HTTP proxy response",
        ));
    }
    let code: u16 = code_text.parse().map_err(|_| {
        UpstreamError::new(
            FailureKind::Protocol,
            Stage::ConnectTarget,
            false,
            "invalid HTTP proxy response",
        )
    })?;
    match code {
        200..=299 => Ok(()),
        407 => Err(UpstreamError::new(
            FailureKind::AuthFailed,
            Stage::Auth,
            false,
            format!("HTTP proxy authentication required (status {code})"),
        )),
        _ => Err(UpstreamError::new(
            FailureKind::ConnectRejected,
            Stage::ConnectTarget,
            false,
            format!("HTTP proxy CONNECT rejected (status {code})"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, DuplexStream};

    const USER: &str = "user-1";
    const PASSWORD: &str = "secret";
    const SENTINEL: u8 = 0xa5;

    fn destination() -> SocketAddr {
        "93.184.216.34:443".parse().unwrap()
    }

    async fn read_request(server: &mut DuplexStream) -> String {
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            server.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(request).unwrap()
    }

    async fn exchange(
        credentials: Option<(&str, &str)>,
        destination: SocketAddr,
        response: Vec<u8>,
    ) -> (Result<(), UpstreamError>, String) {
        let run = async move {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let script = tokio::spawn(async move {
                let request = read_request(&mut server).await;
                let _ = server.write_all(&response).await;
                request
            });
            let result = handshake(&mut client, credentials, destination).await;
            let request = script.await.unwrap();
            (result, request)
        };
        tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn authenticated_connect_request_and_success() {
        let run = async {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let script = tokio::spawn(async move {
                let request = read_request(&mut server).await;
                server
                    .write_all(b"HTTP/1.1 200 Connection established\r\nX-Test: 1\r\n\r\n")
                    .await
                    .unwrap();
                server.write_all(&[SENTINEL]).await.unwrap();
                request
            });
            handshake(&mut client, Some((USER, PASSWORD)), destination())
                .await
                .unwrap();
            let mut rest = [0u8; 1];
            client.read_exact(&mut rest).await.unwrap();
            assert_eq!(rest[0], SENTINEL);
            script.await.unwrap()
        };
        let request = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap();
        assert_eq!(
            request,
            "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\nProxy-Authorization: Basic dXNlci0xOnNlY3JldA==\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn anonymous_and_ipv6_requests() {
        let run = async {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let script = tokio::spawn(async move {
                let request = read_request(&mut server).await;
                server.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await.unwrap();
                request
            });
            let target: SocketAddr = "[2606:4700::1111]:80".parse().unwrap();
            handshake(&mut client, None, target).await.unwrap();
            script.await.unwrap()
        };
        let request = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap();
        assert_eq!(
            request,
            "CONNECT [2606:4700::1111]:80 HTTP/1.1\r\nHost: [2606:4700::1111]:80\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn proxy_authentication_required_is_auth_failed() {
        let response =
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"
                .to_vec();
        let (result, request) = exchange(Some((USER, PASSWORD)), destination(), response).await;
        assert!(request.contains("Proxy-Authorization: Basic "));
        let error = result.unwrap_err();
        assert_eq!(error.kind, FailureKind::AuthFailed);
        assert_eq!(error.stage, Stage::Auth);
        assert!(!error.transient);
        assert_eq!(
            error.to_string(),
            "HTTP proxy authentication required (status 407)"
        );
    }

    #[tokio::test]
    async fn rejected_connect_is_connect_rejected() {
        for (status, code) in [("403 Forbidden", 403u16), ("502 Bad Gateway", 502)] {
            let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").into_bytes();
            let (result, _) = exchange(None, destination(), response).await;
            let error = result.unwrap_err();
            assert_eq!(error.kind, FailureKind::ConnectRejected);
            assert_eq!(error.stage, Stage::ConnectTarget);
            assert!(!error.transient);
            assert_eq!(
                error.to_string(),
                format!("HTTP proxy CONNECT rejected (status {code})")
            );
        }
    }

    #[tokio::test]
    async fn malformed_or_oversized_responses_are_protocol_errors() {
        for response in [
            b"NOT HTTP\r\n\r\n".to_vec(),
            b"HTTP/2 200 OK\r\n\r\n".to_vec(),
            b"HTTP/1.1 2000 OK\r\n\r\n".to_vec(),
            b"\xff\xfe\r\n\r\n".to_vec(),
        ] {
            let (result, _) = exchange(None, destination(), response).await;
            let error = result.unwrap_err();
            assert_eq!(error.kind, FailureKind::Protocol, "{error}");
            assert_eq!(error.stage, Stage::ConnectTarget);
            assert!(!error.transient);
        }
        let (result, _) = exchange(None, destination(), vec![b'a'; MAX_HEADER_BYTES + 1]).await;
        let error = result.unwrap_err();
        assert_eq!(error.kind, FailureKind::Protocol);
        assert_eq!(error.to_string(), "HTTP proxy response headers too large");
    }

    #[tokio::test]
    async fn truncated_response_is_a_transient_connect_rejection() {
        let (result, _) = exchange(None, destination(), b"HTTP/1.1 200".to_vec()).await;
        let error = result.unwrap_err();
        assert_eq!(error.kind, FailureKind::ConnectRejected);
        assert_eq!(error.stage, Stage::ConnectTarget);
        assert!(error.transient);
        assert!(error.source().is_none());
    }
}
