//! Server-side proxy diagnostics for the control page: connect, authenticate,
//! CONNECT to port 443, then read the first byte returned through the tunnel.
use super::{
    http_proxy, socks,
    upstream::{FailureKind, Stage, Tunnel, UpstreamError, failure_code},
};
use crate::{
    State,
    proxy::{Proxy, ProxyKind},
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream},
    net::TcpStream,
    time::{Instant, timeout},
};

const STEP_TIMEOUT: Duration = Duration::from_secs(5);
const STEP_NAMES: [&str; 4] = ["connect", "auth", "connect_target", "first_byte"];

struct Step {
    name: &'static str,
    status: &'static str,
    ms: Option<u64>,
}

impl Step {
    fn ok(name: &'static str, elapsed: Duration) -> Self {
        Self {
            name,
            status: "ok",
            ms: Some(elapsed.as_millis() as u64),
        }
    }
}

pub(crate) struct Report {
    ok: bool,
    failure: Option<&'static str>,
    stage: Option<&'static str>,
    message: String,
    steps: Vec<Step>,
    total_ms: u64,
}

impl Report {
    pub(crate) fn into_json(self) -> serde_json::Value {
        serde_json::json!({
            "ok": self.ok,
            "failure": self.failure,
            "stage": self.stage,
            "message": self.message,
            "totalMs": self.total_ms,
            "steps": self.steps.iter().map(|step| serde_json::json!({
                "name": step.name,
                "status": step.status,
                "ms": step.ms,
            })).collect::<Vec<_>>(),
        })
    }
}

fn finish(
    steps: &mut Vec<Step>,
    ok: bool,
    failure: Option<&'static str>,
    stage: Option<Stage>,
    message: impl Into<String>,
    total: Instant,
) -> Report {
    for name in STEP_NAMES.iter().skip(steps.len()) {
        steps.push(Step {
            name,
            status: "skipped",
            ms: None,
        });
    }
    Report {
        ok,
        failure,
        stage: stage.map(Stage::as_str),
        message: message.into(),
        steps: std::mem::take(steps),
        total_ms: total.elapsed().as_millis() as u64,
    }
}

#[allow(clippy::too_many_arguments)]
fn fail(
    steps: &mut Vec<Step>,
    name: &'static str,
    started: Instant,
    stage: Stage,
    kind: FailureKind,
    message: impl Into<String>,
    total: Instant,
) -> Report {
    steps.push(Step {
        name,
        status: "failed",
        ms: Some(started.elapsed().as_millis() as u64),
    });
    let code = failure_code(true, kind);
    finish(steps, false, Some(code), Some(stage), message, total)
}

/// Produces a TLS ClientHello without completing a handshake. Any public HTTPS
/// endpoint answers with a ServerHello, giving the probe a real first byte.
fn client_hello() -> Result<Vec<u8>, String> {
    let config = http_proxy::client_config(rustls::RootCertStore::empty())
        .map_err(|error| format!("TLS probe configuration failed: {error}"))?;
    let name = rustls::pki_types::ServerName::try_from("example.com".to_owned())
        .map_err(|_| "invalid TLS probe server name".to_owned())?;
    let mut connection = rustls::ClientConnection::new(config, name)
        .map_err(|error| format!("TLS probe setup failed: {error}"))?;
    let mut hello = Vec::new();
    while connection.wants_write() {
        connection
            .write_tls(&mut hello)
            .map_err(|error| format!("TLS probe setup failed: {error}"))?;
    }
    if hello.is_empty() {
        return Err("TLS probe produced no ClientHello".into());
    }
    Ok(hello)
}

enum Connection {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

async fn http_steps<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &Proxy,
    destination: SocketAddr,
    steps: &mut Vec<Step>,
    total: Instant,
) -> Result<(), Report> {
    let started = Instant::now();
    match timeout(
        STEP_TIMEOUT,
        http_proxy::handshake(stream, proxy.credentials(), destination),
    )
    .await
    {
        Ok(Ok(())) => {
            steps.push(Step::ok("auth", Duration::ZERO));
            steps.push(Step::ok("connect_target", started.elapsed()));
            Ok(())
        }
        Ok(Err(error)) if error.kind == FailureKind::AuthFailed => Err(fail(
            steps,
            "auth",
            started,
            error.stage,
            error.kind,
            error.to_string(),
            total,
        )),
        Ok(Err(error)) => {
            steps.push(Step::ok("auth", Duration::ZERO));
            Err(fail(
                steps,
                "connect_target",
                started,
                error.stage,
                error.kind,
                error.to_string(),
                total,
            ))
        }
        Err(_) => {
            steps.push(Step::ok("auth", Duration::ZERO));
            Err(fail(
                steps,
                "connect_target",
                started,
                Stage::ConnectTarget,
                FailureKind::NoData,
                "proxy CONNECT timed out",
                total,
            ))
        }
    }
}

fn error_report(
    steps: &mut Vec<Step>,
    name: &'static str,
    started: Instant,
    error: UpstreamError,
    total: Instant,
) -> Report {
    fail(
        steps,
        name,
        started,
        error.stage,
        error.kind,
        error.to_string(),
        total,
    )
}

pub(crate) async fn check(state: &State, proxy: &Proxy) -> Report {
    let total = Instant::now();
    let mut steps = Vec::with_capacity(STEP_NAMES.len());
    let connect_start = Instant::now();
    let addresses = match timeout(STEP_TIMEOUT, crate::proxy::resolve(&state.resolver, proxy)).await
    {
        Ok(Ok(addresses)) => addresses,
        Ok(Err(error)) => {
            return fail(
                &mut steps,
                "connect",
                connect_start,
                Stage::Connect,
                FailureKind::Unreachable,
                error.to_string(),
                total,
            );
        }
        Err(_) => {
            return fail(
                &mut steps,
                "connect",
                connect_start,
                Stage::Connect,
                FailureKind::Unreachable,
                "proxy lookup timed out",
                total,
            );
        }
    };
    let tcp = match timeout(STEP_TIMEOUT, TcpStream::connect(addresses.as_slice())).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(error)) => {
            return fail(
                &mut steps,
                "connect",
                connect_start,
                Stage::Connect,
                FailureKind::Unreachable,
                error.to_string(),
                total,
            );
        }
        Err(_) => {
            return fail(
                &mut steps,
                "connect",
                connect_start,
                Stage::Connect,
                FailureKind::Unreachable,
                "proxy connection timed out",
                total,
            );
        }
    };
    if let Err(error) = tcp.set_nodelay(true) {
        return fail(
            &mut steps,
            "connect",
            connect_start,
            Stage::Connect,
            FailureKind::Unreachable,
            error.to_string(),
            total,
        );
    }
    let connection = if proxy.kind == ProxyKind::Https {
        match timeout(STEP_TIMEOUT, http_proxy::tls_connect(tcp, &proxy.host)).await {
            Ok(Ok(tls)) => Connection::Tls(Box::new(tls)),
            Ok(Err(error)) => {
                return error_report(&mut steps, "connect", connect_start, error, total);
            }
            Err(_) => {
                return fail(
                    &mut steps,
                    "connect",
                    connect_start,
                    Stage::Connect,
                    FailureKind::Unreachable,
                    "proxy TLS handshake timed out",
                    total,
                );
            }
        }
    } else {
        Connection::Plain(tcp)
    };
    steps.push(Step::ok("connect", connect_start.elapsed()));

    // Fixed public destination on port 443; it never depends on user input and
    // stays within the web-port policy.
    let destination = SocketAddr::from(([1, 1, 1, 1], 443));
    let mut tunnel = match proxy.kind {
        ProxyKind::Socks5 => {
            let Connection::Plain(mut socket) = connection else {
                unreachable!();
            };
            let auth_start = Instant::now();
            match timeout(
                STEP_TIMEOUT,
                socks::negotiate(&mut socket, proxy.credentials()),
            )
            .await
            {
                Ok(Ok(())) => steps.push(Step::ok("auth", auth_start.elapsed())),
                Ok(Err(error)) => {
                    return error_report(&mut steps, "auth", auth_start, error, total);
                }
                Err(_) => {
                    return fail(
                        &mut steps,
                        "auth",
                        auth_start,
                        Stage::Auth,
                        FailureKind::AuthFailed,
                        "SOCKS5 authentication timed out",
                        total,
                    );
                }
            }
            let target_start = Instant::now();
            match timeout(
                STEP_TIMEOUT,
                socks::request_connect(&mut socket, destination),
            )
            .await
            {
                Ok(Ok(())) => steps.push(Step::ok("connect_target", target_start.elapsed())),
                Ok(Err(error)) => {
                    return error_report(&mut steps, "connect_target", target_start, error, total);
                }
                Err(_) => {
                    return fail(
                        &mut steps,
                        "connect_target",
                        target_start,
                        Stage::ConnectTarget,
                        FailureKind::NoData,
                        "SOCKS5 CONNECT timed out",
                        total,
                    );
                }
            }
            Tunnel::Tcp(BufStream::new(socket))
        }
        ProxyKind::Http => {
            let Connection::Plain(socket) = connection else {
                unreachable!();
            };
            let mut stream = BufStream::new(socket);
            if let Err(report) =
                http_steps(&mut stream, proxy, destination, &mut steps, total).await
            {
                return report;
            }
            Tunnel::Tcp(stream)
        }
        ProxyKind::Https => {
            let Connection::Tls(tls) = connection else {
                unreachable!();
            };
            let mut stream = BufStream::new(*tls);
            if let Err(report) =
                http_steps(&mut stream, proxy, destination, &mut steps, total).await
            {
                return report;
            }
            Tunnel::Tls(Box::new(stream))
        }
    };

    let first_start = Instant::now();
    let hello = match client_hello() {
        Ok(hello) => hello,
        Err(message) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::Protocol,
                message,
                total,
            );
        }
    };
    match timeout(STEP_TIMEOUT, tunnel.write_all(&hello)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                format!("probe write failed: {error}"),
                total,
            );
        }
        Err(_) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                "probe write timed out",
                total,
            );
        }
    }
    match timeout(STEP_TIMEOUT, tunnel.flush()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                format!("probe write failed: {error}"),
                total,
            );
        }
        Err(_) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                "probe write timed out",
                total,
            );
        }
    }
    let mut byte = [0u8; 1];
    match timeout(STEP_TIMEOUT, tunnel.read(&mut byte)).await {
        Ok(Ok(1)) => steps.push(Step::ok("first_byte", first_start.elapsed())),
        Ok(Ok(_)) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                "proxy tunnel closed before returning data",
                total,
            );
        }
        Ok(Err(error)) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                format!("probe read failed: {error}"),
                total,
            );
        }
        Err(_) => {
            return fail(
                &mut steps,
                "first_byte",
                first_start,
                Stage::FirstByte,
                FailureKind::NoData,
                "no data returned within timeout",
                total,
            );
        }
    }
    finish(&mut steps, true, None, None, "ok", total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_always_include_four_steps_and_stable_codes() {
        let total = Instant::now();
        let mut steps = vec![Step::ok("connect", Duration::from_millis(3))];
        let report = fail(
            &mut steps,
            "auth",
            Instant::now(),
            Stage::Auth,
            FailureKind::AuthFailed,
            "denied",
            total,
        );
        let json = report.into_json();
        assert_eq!(json["ok"], false);
        assert_eq!(json["failure"], "PROXY_AUTH_FAILED");
        assert_eq!(json["stage"], "auth");
        assert_eq!(json["message"], "denied");
        let names: Vec<_> = json["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| {
                (
                    step["name"].as_str().unwrap(),
                    step["status"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("connect", "ok"),
                ("auth", "failed"),
                ("connect_target", "skipped"),
                ("first_byte", "skipped")
            ]
        );
    }

    #[test]
    fn probe_client_hello_is_a_tls_handshake_record() {
        let hello = client_hello().unwrap();
        assert!(hello.len() > 50);
        assert_eq!(hello[0], 0x16, "TLS handshake content type");
        assert_eq!(&hello[1..3], &[0x03, 0x01], "TLS record version");
    }
}
