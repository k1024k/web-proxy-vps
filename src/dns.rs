use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, OnceCell};

const TTL: Duration = Duration::from_secs(30);
const CAPACITY: usize = 512;
const DOH_TIMEOUT: Duration = Duration::from_secs(8);
type Answer = Arc<OnceCell<Vec<IpAddr>>>;

struct DohResolver {
    client: reqwest::Client,
    endpoint: String,
}

#[derive(serde::Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(serde::Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

impl DohResolver {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let (v4, v6) = tokio::join!(self.query(host, 1), self.query(host, 28));
        let mut addresses = v4?;
        addresses.extend(v6?);
        addresses.sort_unstable();
        addresses.dedup();
        Ok(addresses)
    }

    async fn query(&self, host: &str, kind: u16) -> std::io::Result<Vec<IpAddr>> {
        let response = self
            .client
            .get(&self.endpoint)
            .query(&[("name", host.to_owned()), ("type", kind.to_string())])
            .header("accept", "application/dns-json")
            .send()
            .await
            .map_err(std::io::Error::other)?;
        if !response.status().is_success() {
            return Err(std::io::Error::other(format!(
                "DoH HTTP {}",
                response.status()
            )));
        }
        let body = response.text().await.map_err(std::io::Error::other)?;
        parse_doh_answers(&body, kind)
    }
}

fn parse_doh_answers(body: &str, kind: u16) -> std::io::Result<Vec<IpAddr>> {
    let response: DohResponse =
        serde_json::from_str(body).map_err(|_| std::io::Error::other("invalid DoH response"))?;
    if response.status != 0 {
        return Err(std::io::Error::other(format!(
            "DoH status {}",
            response.status
        )));
    }
    let mut addresses = Vec::new();
    for answer in response.answer {
        if answer.kind != kind {
            continue;
        }
        let ip: IpAddr = answer
            .data
            .parse()
            .map_err(|_| std::io::Error::other("invalid DoH address"))?;
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    Ok(addresses)
}

// Coalesce page bursts for the same hostname. Returned addresses still pass
// the caller's full destination policy and are pinned in the SOCKS request.
#[derive(Default)]
pub struct Resolver {
    entries: Mutex<HashMap<String, (Instant, Answer)>>,
    doh: Option<DohResolver>,
}

impl Resolver {
    pub fn new(doh_url: Option<String>) -> anyhow::Result<Self> {
        let doh = match doh_url {
            Some(endpoint) => Some(DohResolver {
                client: reqwest::Client::builder()
                    .timeout(DOH_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|_| anyhow::anyhow!("cannot build DoH client"))?,
                endpoint,
            }),
            None => None,
        };
        Ok(Self {
            entries: Mutex::default(),
            doh,
        })
    }

    pub async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.lookup_with(host, || async {
            // A transient resolver failure must not discard a site's
            // critical module immediately. The caller's timeout covers both tries.
            for attempt in 0..2 {
                let result = match &self.doh {
                    Some(doh) => doh.lookup(host).await,
                    None => tokio::net::lookup_host((host, 0))
                        .await
                        .map(|addresses| addresses.map(|a| a.ip()).collect()),
                };
                match result {
                    Ok(addresses) => return Ok(addresses),
                    Err(error) if attempt == 1 => return Err(error),
                    Err(_) => tokio::time::sleep(Duration::from_millis(150)).await,
                }
            }
            unreachable!()
        })
        .await
    }

    async fn lookup_with<F, Fut>(&self, host: &str, lookup: F) -> std::io::Result<Vec<IpAddr>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = std::io::Result<Vec<IpAddr>>>,
    {
        let answer = {
            let mut entries = self.entries.lock().await;
            entries.retain(|_, (created, _)| created.elapsed() < TTL);
            if let Some((_, answer)) = entries.get(host) {
                answer.clone()
            } else {
                let answer = Arc::new(OnceCell::new());
                // At capacity, resolve without retaining another entry. Active
                // stream admission still bounds concurrent outstanding lookups.
                if entries.len() < CAPACITY {
                    entries.insert(host.to_owned(), (Instant::now(), answer.clone()));
                }
                answer
            }
        };
        answer.get_or_try_init(lookup).await.cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn burst_shares_one_lookup_and_expired_answers_are_refreshed() {
        let resolver = Resolver::default();
        let calls = AtomicUsize::new(0);
        let lookups = (0..64).map(|_| {
            resolver.lookup_with("fixture.test", || async {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
                Ok(vec!["1.1.1.1".parse().unwrap()])
            })
        });
        for result in futures_util::future::join_all(lookups).await {
            assert_eq!(result.unwrap(), vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        resolver
            .entries
            .lock()
            .await
            .get_mut("fixture.test")
            .unwrap()
            .0 = Instant::now() - TTL;
        let refreshed = resolver
            .lookup_with("fixture.test", || async {
                Ok(vec!["8.8.8.8".parse().unwrap()])
            })
            .await
            .unwrap();
        assert_eq!(refreshed, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn failed_lookups_do_not_poison_cache_and_capacity_is_bounded() {
        let resolver = Resolver::default();
        assert!(
            resolver
                .lookup_with("fixture.test", || async {
                    Err(std::io::Error::other("temporary lookup failure"))
                })
                .await
                .is_err()
        );
        assert!(
            resolver
                .lookup_with("fixture.test", || async {
                    Ok(vec!["1.1.1.1".parse().unwrap()])
                })
                .await
                .is_ok()
        );
        for i in 0..CAPACITY + 10 {
            assert!(
                resolver
                    .lookup_with(&format!("{i}.test"), || async { Ok(vec![]) })
                    .await
                    .is_ok()
            );
        }
        assert_eq!(resolver.entries.lock().await.len(), CAPACITY);
    }

    #[test]
    fn doh_answers_ignore_other_record_types_and_reject_errors() {
        let body = r#"{"Status":0,"Answer":[
            {"name":"example.com","type":5,"data":"alias.example.com"},
            {"name":"example.com","type":1,"data":"104.20.23.154"},
            {"name":"example.com","type":1,"data":"172.66.147.243"},
            {"name":"example.com","type":1,"data":"104.20.23.154"}
        ]}"#;
        assert_eq!(
            parse_doh_answers(body, 1).unwrap(),
            vec![
                "104.20.23.154".parse::<IpAddr>().unwrap(),
                "172.66.147.243".parse::<IpAddr>().unwrap()
            ]
        );
        let v6 = r#"{"Status":0,"Answer":[{"type":28,"data":"2606:4700::1"}]}"#;
        assert_eq!(
            parse_doh_answers(v6, 28).unwrap(),
            vec!["2606:4700::1".parse::<IpAddr>().unwrap()]
        );
        assert!(parse_doh_answers(r#"{"Status":0}"#, 1).unwrap().is_empty());
        assert!(parse_doh_answers(r#"{"Status":3}"#, 1).is_err());
        assert!(parse_doh_answers("not json", 1).is_err());
        assert!(
            parse_doh_answers(
                r#"{"Status":0,"Answer":[{"type":1,"data":"not-an-ip"}]}"#,
                1
            )
            .is_err()
        );
    }
}
