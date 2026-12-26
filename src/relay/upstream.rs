//! Shared upstream connector: user SOCKS5/HTTP/HTTPS proxy, configured upstream, or direct.
use crate::{State, proxy::ProxyKind, store::Session};
use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufStream, ReadBuf},
    net::TcpStream,
    time::{Instant, timeout_at},
};
use wisp_mux::packet::ConnectPacket;

use super::{http_proxy, socks};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureKind {
    Unreachable,
    AuthFailed,
    ConnectRejected,
    Protocol,
    NoData,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Connect,
    Auth,
    ConnectTarget,
    FirstByte,
}

impl Stage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Auth => "auth",
            Self::ConnectTarget => "connect_target",
            Self::FirstByte => "first_byte",
        }
    }
}

#[derive(Debug)]
pub(crate) struct UpstreamError {
    pub kind: FailureKind,
    pub stage: Stage,
    pub transient: bool,
    message: String,
    source: Option<std::io::Error>,
}

impl UpstreamError {
    pub(crate) fn new(
        kind: FailureKind,
        stage: Stage,
        transient: bool,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            stage,
            transient,
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn io(
        kind: FailureKind,
        stage: Stage,
        transient: bool,
        error: std::io::Error,
    ) -> Self {
        Self {
            kind,
            stage,
            transient,
            message: error.to_string(),
            source: Some(error),
        }
    }

    pub(crate) fn not_transient(mut self) -> Self {
        self.transient = false;
        self
    }
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpstreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}

/// Stable failure code stored on the session for the control page.
pub(crate) fn failure_code(proxy: bool, kind: FailureKind) -> &'static str {
    match (proxy, kind) {
        (true, FailureKind::Unreachable) => "PROXY_UNREACHABLE",
        (true, FailureKind::AuthFailed) => "PROXY_AUTH_FAILED",
        (true, FailureKind::ConnectRejected) => "PROXY_CONNECT_REJECTED",
        (true, FailureKind::Protocol) => "PROXY_PROTOCOL_ERROR",
        (true, FailureKind::NoData) => "PROXY_NO_DATA",
        (false, FailureKind::Unreachable) => "UPSTREAM_UNREACHABLE",
        (false, FailureKind::AuthFailed) => "UPSTREAM_AUTH_FAILED",
        (false, FailureKind::ConnectRejected) => "UPSTREAM_CONNECT_REJECTED",
        (false, FailureKind::Protocol) => "UPSTREAM_PROTOCOL_ERROR",
        (false, FailureKind::NoData) => "UPSTREAM_NO_DATA",
    }
}

/// An established byte tunnel to a destination. Buffered so proxy handshakes
/// can read headers without losing bytes that already belong to the tunnel.
pub(crate) enum Tunnel {
    Tcp(BufStream<TcpStream>),
    Tls(Box<BufStream<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Opens the tunnel to `ip` and the packet's port for this session.
/// A validated user-supplied proxy is used when present; otherwise an
/// explicitly configured upstream keeps the Shifter-style routing, and with no
/// upstream configured the gateway connects directly from its local network.
pub(crate) async fn connect(
    packet: &ConnectPacket,
    ip: IpAddr,
    state: &State,
    session: &Session,
) -> Result<Tunnel, UpstreamError> {
    let deadline = Instant::now() + Duration::from_secs(state.cfg.connect_timeout);
    if let Some(proxy) = &session.proxy {
        let upstream =
            match timeout_at(deadline, crate::proxy::resolve(&state.resolver, proxy)).await {
                Ok(Ok(addresses)) => addresses,
                Ok(Err(crate::proxy::ResolveError::Dns)) => {
                    return Err(UpstreamError::new(
                        FailureKind::Unreachable,
                        Stage::Connect,
                        false,
                        "proxy DNS unavailable",
                    ));
                }
                Ok(Err(crate::proxy::ResolveError::Blocked)) => {
                    return Err(UpstreamError::new(
                        FailureKind::Unreachable,
                        Stage::Connect,
                        false,
                        "proxy address blocked",
                    ));
                }
                Err(_) => {
                    return Err(UpstreamError::new(
                        FailureKind::Unreachable,
                        Stage::Connect,
                        false,
                        "proxy lookup timed out",
                    ));
                }
            };
        let mut socket = match timeout_at(deadline, TcpStream::connect(upstream.as_slice())).await {
            Ok(Ok(socket)) => socket,
            Ok(Err(error)) => {
                return Err(UpstreamError::io(
                    FailureKind::Unreachable,
                    Stage::Connect,
                    false,
                    error,
                ));
            }
            Err(_) => {
                return Err(UpstreamError::new(
                    FailureKind::Unreachable,
                    Stage::Connect,
                    false,
                    "proxy connection timed out",
                ));
            }
        };
        socket.set_nodelay(true).map_err(|error| {
            UpstreamError::io(FailureKind::Unreachable, Stage::Connect, false, error)
        })?;
        // A user-supplied proxy has no SID-based routing to rotate: retrying
        // recovery would only repeat the same failure slowly.
        let destination = SocketAddr::new(ip, packet.port);
        match proxy.kind {
            ProxyKind::Socks5 => {
                match timeout_at(deadline, socks::negotiate(&mut socket, proxy.credentials())).await
                {
                    Ok(result) => result.map_err(UpstreamError::not_transient)?,
                    Err(_) => {
                        return Err(UpstreamError::new(
                            FailureKind::AuthFailed,
                            Stage::Auth,
                            false,
                            "SOCKS5 authentication timed out",
                        ));
                    }
                }
                match timeout_at(deadline, socks::request_connect(&mut socket, destination)).await {
                    Ok(result) => result.map_err(UpstreamError::not_transient)?,
                    Err(_) => {
                        return Err(UpstreamError::new(
                            FailureKind::NoData,
                            Stage::ConnectTarget,
                            false,
                            "SOCKS5 CONNECT timed out",
                        ));
                    }
                }
                Ok(Tunnel::Tcp(BufStream::new(socket)))
            }
            ProxyKind::Http => {
                let mut stream = BufStream::new(socket);
                match timeout_at(
                    deadline,
                    http_proxy::handshake(&mut stream, proxy.credentials(), destination),
                )
                .await
                {
                    Ok(result) => result.map_err(UpstreamError::not_transient)?,
                    Err(_) => {
                        return Err(UpstreamError::new(
                            FailureKind::NoData,
                            Stage::ConnectTarget,
                            false,
                            "HTTP proxy CONNECT timed out",
                        ));
                    }
                }
                Ok(Tunnel::Tcp(stream))
            }
            ProxyKind::Https => {
                let tls = match timeout_at(deadline, http_proxy::tls_connect(socket, &proxy.host))
                    .await
                {
                    Ok(result) => result.map_err(UpstreamError::not_transient)?,
                    Err(_) => {
                        return Err(UpstreamError::new(
                            FailureKind::Unreachable,
                            Stage::Connect,
                            false,
                            "proxy TLS handshake timed out",
                        ));
                    }
                };
                let mut stream = BufStream::new(tls);
                match timeout_at(
                    deadline,
                    http_proxy::handshake(&mut stream, proxy.credentials(), destination),
                )
                .await
                {
                    Ok(result) => result.map_err(UpstreamError::not_transient)?,
                    Err(_) => {
                        return Err(UpstreamError::new(
                            FailureKind::NoData,
                            Stage::ConnectTarget,
                            false,
                            "HTTPS proxy CONNECT timed out",
                        ));
                    }
                }
                Ok(Tunnel::Tls(Box::new(stream)))
            }
        }
    } else if state.cfg.upstream_host.is_empty() {
        let socket = match timeout_at(
            deadline,
            TcpStream::connect(SocketAddr::new(ip, packet.port)),
        )
        .await
        {
            Ok(Ok(socket)) => socket,
            Ok(Err(error)) => {
                return Err(UpstreamError::io(
                    FailureKind::Unreachable,
                    Stage::Connect,
                    true,
                    error,
                ));
            }
            Err(_) => {
                return Err(UpstreamError::new(
                    FailureKind::Unreachable,
                    Stage::Connect,
                    true,
                    "destination connection timed out",
                ));
            }
        };
        socket.set_nodelay(true).map_err(|error| {
            UpstreamError::io(FailureKind::Unreachable, Stage::Connect, true, error)
        })?;
        Ok(Tunnel::Tcp(BufStream::new(socket)))
    } else {
        let user = state
            .cfg
            .username(&session.country, &session.sid)
            .map_err(|_| {
                UpstreamError::new(
                    FailureKind::AuthFailed,
                    Stage::Auth,
                    false,
                    "invalid upstream routing",
                )
            })?;
        // This hostname is shared by every destination stream. Resolving it again
        // inside TcpStream::connect would still flood DNS despite destination caching.
        let upstream: Vec<_> =
            match timeout_at(deadline, state.resolver.lookup(&state.cfg.upstream_host)).await {
                Ok(Ok(addresses)) => addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, state.cfg.upstream_port))
                    .collect(),
                Ok(Err(error)) => {
                    return Err(UpstreamError::io(
                        FailureKind::Unreachable,
                        Stage::Connect,
                        true,
                        error,
                    ));
                }
                Err(_) => {
                    return Err(UpstreamError::new(
                        FailureKind::Unreachable,
                        Stage::Connect,
                        true,
                        "upstream DNS lookup timed out",
                    ));
                }
            };
        let mut socket = match timeout_at(deadline, TcpStream::connect(upstream.as_slice())).await {
            Ok(Ok(socket)) => socket,
            Ok(Err(error)) => {
                return Err(UpstreamError::io(
                    FailureKind::Unreachable,
                    Stage::Connect,
                    true,
                    error,
                ));
            }
            Err(_) => {
                return Err(UpstreamError::new(
                    FailureKind::Unreachable,
                    Stage::Connect,
                    true,
                    "upstream connection timed out",
                ));
            }
        };
        socket.set_nodelay(true).map_err(|error| {
            UpstreamError::io(FailureKind::Unreachable, Stage::Connect, true, error)
        })?;
        match timeout_at(
            deadline,
            socks::negotiate(&mut socket, Some((&user, &state.cfg.password))),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(UpstreamError::new(
                    FailureKind::AuthFailed,
                    Stage::Auth,
                    true,
                    "SOCKS5 authentication timed out",
                ));
            }
        }
        match timeout_at(
            deadline,
            socks::request_connect(&mut socket, SocketAddr::new(ip, packet.port)),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(UpstreamError::new(
                    FailureKind::NoData,
                    Stage::ConnectTarget,
                    true,
                    "SOCKS5 CONNECT timed out",
                ));
            }
        }
        Ok(Tunnel::Tcp(BufStream::new(socket)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_codes_and_transient_override() {
        assert_eq!(failure_code(true, FailureKind::NoData), "PROXY_NO_DATA");
        assert_eq!(
            failure_code(false, FailureKind::ConnectRejected),
            "UPSTREAM_CONNECT_REJECTED"
        );
        let error = UpstreamError::new(FailureKind::NoData, Stage::ConnectTarget, true, "x");
        assert!(!error.not_transient().transient);
    }
}
