//! The public `/api/v1/config` answer for one integration.
use super::*;

const RUNTIME: &str = "https://proxy.example.net";

#[test]
fn config_lists_countries_and_public_origin_only() {
    let site = Integration {
        origin: "https://example.com".into(),
        site: "shifter".into(),
    };
    let body = config_body(&site, RUNTIME);
    assert_eq!(body["site"], "shifter");
    assert_eq!(body["runtimeOrigin"], RUNTIME);
    assert_eq!(body["protocolVersion"], 1);
    assert_eq!(
        body["countries"].as_array().map(Vec::len),
        Some(countries().len())
    );
    assert!(body.get("captchaSiteKey").is_none());
    assert!(body.get("captchaProvider").is_none());
    assert!(body.get("capEndpoint").is_none());
}
