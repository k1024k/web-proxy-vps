//! Optional user-supplied SOCKS5 proxy entered on the control page.
//!
//! An empty input selects the gateway's local network. A non-empty value must
//! be `socks5://[user:password@]host:port`; private, loopback and reserved
//! proxy addresses are rejected so the proxy address cannot bypass destination
//! policy into internal services.
use crate::{dns::Resolver, relay::policy::public_ip};
use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddr};

pub const MAX_LENGTH: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl Proxy {
    pub fn credentials(&self) -> Option<(&str, &str)> {
        match (&self.username, &self.password) {
            (Some(user), Some(password)) => Some((user, password)),
            _ => None,
        }
    }
}

fn invalid() -> anyhow::Error {
    anyhow::anyhow!("invalid proxy address")
}

fn decode_component(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = bytes
                .get(index + 1..index + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .ok_or_else(invalid)?;
            out.push(u8::from_str_radix(pair, 16).map_err(|_| invalid())?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    // RFC 1929 credentials are bytes; keep them printable ASCII for logging safety.
    if out.iter().any(|byte| !(0x21..=0x7e).contains(byte)) {
        bail!("invalid proxy credentials");
    }
    String::from_utf8(out).map_err(|_| invalid())
}

fn normalize_host(host: &str) -> Result<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        || host.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
        })
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "shifter.io"
        || host.ends_with(".shifter.io")
    {
        bail!("invalid proxy address");
    }
    Ok(host)
}

fn parse_authority(authority: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(invalid)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
        (
            host.to_ascii_lowercase(),
            tail.strip_prefix(':').ok_or_else(invalid)?,
        )
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
        if host.contains(':') || host.contains('[') || host.contains(']') {
            bail!("invalid proxy address");
        }
        (normalize_host(host)?, port)
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid proxy address");
    }
    let port: u16 = port.parse().map_err(|_| invalid())?;
    if port == 0 {
        bail!("invalid proxy address");
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !public_ip(ip)
    {
        bail!("proxy address blocked");
    }
    Ok((host, port))
}

/// Parses `socks5://[user:password@]host:port`. The error never includes the input.
pub fn parse(input: &str) -> Result<Proxy> {
    let value = input.trim();
    if value.is_empty()
        || value.len() > MAX_LENGTH
        || value.len() <= 9
        || !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || !value[..9].eq_ignore_ascii_case("socks5://")
    {
        bail!("invalid proxy address");
    }
    let rest = &value[9..];
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        bail!("invalid proxy address");
    }
    let (userinfo, authority) = match rest.rsplit_once('@') {
        Some((userinfo, authority)) => (Some(userinfo), authority),
        None => (None, rest),
    };
    let (username, password) = match userinfo {
        Some(info) => {
            let (user, password) = info.split_once(':').ok_or_else(invalid)?;
            let user = decode_component(user)?;
            let password = decode_component(password)?;
            if user.is_empty() || password.is_empty() || user.len() > 255 || password.len() > 255 {
                bail!("invalid proxy credentials");
            }
            (Some(user), Some(password))
        }
        None => (None, None),
    };
    let (host, port) = parse_authority(authority)?;
    Ok(Proxy {
        host,
        port,
        username,
        password,
    })
}

/// Resolves and validates the proxy host at session start and before every
/// connection. Every answer must be globally routable; IPv4 is preferred.
pub async fn resolve(resolver: &Resolver, proxy: &Proxy) -> Result<Vec<SocketAddr>> {
    let mut addresses = if let Ok(ip) = proxy.host.parse::<IpAddr>() {
        vec![ip]
    } else {
        resolver
            .lookup(&proxy.host)
            .await
            .map_err(|_| anyhow::anyhow!("proxy DNS unavailable"))?
    };
    if addresses.is_empty() || addresses.iter().any(|ip| !public_ip(*ip)) {
        bail!("proxy address blocked");
    }
    addresses.sort_by_key(|ip| !ip.is_ipv4());
    Ok(addresses
        .into_iter()
        .map(|ip| SocketAddr::new(ip, proxy.port))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_authenticated_and_anonymous_proxies() {
        let proxy = parse(" socks5://user:p%40ss@Proxy.Example.com:1080 ").unwrap();
        assert_eq!(
            proxy,
            Proxy {
                host: "proxy.example.com".into(),
                port: 1080,
                username: Some("user".into()),
                password: Some("p@ss".into()),
            }
        );
        assert_eq!(proxy.credentials(), Some(("user", "p@ss")));
        let anonymous = parse("socks5://1.1.1.1:1080").unwrap();
        assert_eq!((anonymous.username, anonymous.password), (None, None));
        assert_eq!(
            parse("socks5://[2606:4700:4700::1111]:1080").unwrap().host,
            "2606:4700:4700::1111"
        );
        assert_eq!(parse("SOCKS5://8.8.8.8:9050").unwrap().port, 9050);
    }

    #[test]
    fn rejects_private_reserved_and_malformed_proxy_addresses() {
        for input in [
            "",
            "user:pass@1.1.1.1:1080",
            "http://1.1.1.1:1080",
            "socks5://",
            "socks5://1.1.1.1",
            "socks5://1.1.1.1:0",
            "socks5://1.1.1.1:99999",
            "socks5://1.1.1.1:1080/path",
            "socks5://1.1.1.1:1080?x=1",
            "socks5://1.1.1.1:1080#frag",
            "socks5://10.0.0.1:1080",
            "socks5://127.0.0.1:1080",
            "socks5://169.254.169.254:80",
            "socks5://192.168.1.1:1080",
            "socks5://[::1]:1080",
            "socks5://[fc00::1]:1080",
            "socks5://localhost:1080",
            "socks5://foo.local:1080",
            "socks5://foo.internal:1080",
            "socks5://example.shifter.io:1080",
            "socks5://user:pass@:1080",
            "socks5://user@1.1.1.1:1080",
            "socks5://user:pass@1.1.1.1:1080;",
        ] {
            assert!(parse(input).is_err(), "{input}");
        }
        let long = format!("socks5://1.1.1.1:1080/{}", "x".repeat(MAX_LENGTH));
        assert!(parse(&long).is_err());
    }

    #[test]
    fn errors_do_not_echo_credentials() {
        let error = parse("socks5://user:super-secret@10.0.0.1:1080")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("super-secret"), "{error}");
    }
}
