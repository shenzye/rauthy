use crate::common::{
    check_status, cookie_csrf_headers_from_res_direct, get_auth_headers, get_backend_url,
    get_solved_pow,
};
use actix_web::{App, HttpResponse, HttpServer, web};
use pretty_assertions::assert_eq;
use rauthy_api_types::auth_providers::{ProviderCallbackRequest, ProviderLoginRequest};
use rauthy_common::sha256;
use rauthy_common::utils::base64_url_encode;
use reqwest::header::{self, HeaderValue, LOCATION};
use std::error::Error;

mod common;

const PKCE_VERIFIER: &str = "Ajk3hfdVsDu8DpYuZeYbUfNIWSYdq5sKjpDcTWgM7RBsXQEkSmTNXV6wLvHUmJYQ";

async fn provider_login_request(provider_id: &str) -> ProviderLoginRequest {
    let backend_url = get_backend_url();
    ProviderLoginRequest {
        email: None,
        client_id: "rauthy".to_string(),
        redirect_uri: format!("{backend_url}/oidc/callback"),
        scopes: None,
        state: None,
        nonce: None,
        code_challenge: None,
        code_challenge_method: None,
        resource: None,
        pow: get_solved_pow().await,
        provider_id: provider_id.to_owned(),
        pkce_challenge: base64_url_encode(sha256!(PKCE_VERIFIER.as_bytes())),
        handle: None,
        fwda: None,
    }
}

async fn pending_callback(
    http: &reqwest::Client,
    provider_id: &str,
) -> Result<(header::HeaderMap, ProviderCallbackRequest), Box<dyn Error>> {
    let backend_url = get_backend_url();
    let res = http
        .post(format!("{backend_url}/oidc/session"))
        .send()
        .await?;
    let mut session_headers = cookie_csrf_headers_from_res_direct(res).await?;

    let res = http
        .post(format!("{backend_url}/providers/login"))
        .headers(session_headers.clone())
        .json(&provider_login_request(provider_id).await)
        .send()
        .await?;
    assert_eq!(res.status(), 202);

    assert!(
        res.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|cookie| {
                let cookie = cookie.to_str().unwrap();
                cookie.contains("rauthy-provider-link=") && cookie.contains("Max-Age=0")
            })
    );

    let callback_cookie = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok()?.split_once(';').map(|(c, _)| c.to_string()))
        .find(|c| c.contains("UpstreamAuthCallback="))
        .expect("the upstream callback cookie");
    let location = reqwest::Url::parse(res.headers().get(LOCATION).unwrap().to_str()?)?;
    let callback_id = location
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state in the upstream Location");
    let xsrf_token = res.text().await?;

    let cookies = format!(
        "{}; {callback_cookie}",
        session_headers.get(header::COOKIE).unwrap().to_str()?
    );
    session_headers.insert(header::COOKIE, HeaderValue::from_str(&cookies)?);

    Ok((
        session_headers,
        ProviderCallbackRequest {
            state: callback_id,
            code: "upstream_code".into(),
            xsrf_token,
            pkce_verifier: PKCE_VERIFIER.into(),
            iss_atproto: None,
        },
    ))
}

/// The upstream callback is single-use: once a callback request has been made, any further one
/// with the same callback fails, whatever the outcome of the first one was.
#[tokio::test]
async fn test_provider_callback_single_use() -> Result<(), Box<dyn Error>> {
    let auth_headers = get_auth_headers().await?;
    let backend_url = get_backend_url();
    let http = reqwest::Client::new();

    // The endpoints are never reached: the token request only happens after a fully validated
    // callback, and nothing listens on this port.
    let upstream = "http://localhost:1";
    let res = http
        .post(format!("{backend_url}/providers/create"))
        .headers(auth_headers.clone())
        .json(&serde_json::json!({
            "name": "Callback Test",
            "typ": "custom",
            "enabled": true,
            "issuer": format!("{upstream}/issuer"),
            "authorization_endpoint": format!("{upstream}/authorize"),
            "token_endpoint": format!("{upstream}/token"),
            "userinfo_endpoint": format!("{upstream}/userinfo"),
            "use_pkce": true,
            "client_secret_basic": false,
            "client_secret_post": false,
            "auto_onboarding": false,
            "auto_link": false,
            "client_id": "rauthy",
            "scope": "openid",
        }))
        .send()
        .await?;
    assert_eq!(res.status(), 200);
    let mut provider = res.json::<serde_json::Value>().await?;
    let provider_id = provider["id"]
        .as_str()
        .expect("the provider id")
        .to_string();

    let res = http
        .post(format!("{backend_url}/providers/{provider_id}/link"))
        .headers(auth_headers.clone())
        .json(&provider_login_request(&provider_id).await)
        .send()
        .await?;
    check_status(res, 202).await?;

    let (session_headers, mut callback) = pending_callback(&http, &provider_id).await?;
    let url_callback = format!("{backend_url}/providers/callback");

    callback.pkce_verifier = "invalidVerifier".into();
    let res = http
        .post(&url_callback)
        .headers(session_headers.clone())
        .json(&callback)
        .send()
        .await?;
    assert_eq!(res.status(), 401);
    assert!(res.text().await?.contains("invalid PKCE verifier"));

    callback.pkce_verifier = PKCE_VERIFIER.into();
    let res = http
        .post(&url_callback)
        .headers(session_headers.clone())
        .json(&callback)
        .send()
        .await?;
    assert_eq!(res.status(), 404);
    assert!(res.text().await?.contains("Callback Code not found"));

    let (headers, callback) = pending_callback(&http, &provider_id).await?;
    provider["enabled"] = false.into();
    let res = http
        .put(format!("{backend_url}/providers/{provider_id}"))
        .headers(auth_headers.clone())
        .json(&provider)
        .send()
        .await?;
    check_status(res, 200).await?;

    let res = http
        .post(&url_callback)
        .headers(headers.clone())
        .json(&callback)
        .send()
        .await?;
    assert!(
        check_status(res, 403)
            .await?
            .text()
            .await?
            .contains("Auth provider is disabled")
    );
    let res = http
        .post(format!("{backend_url}/providers/login"))
        .headers(headers)
        .json(&provider_login_request(&provider_id).await)
        .send()
        .await?;
    assert!(
        check_status(res, 403)
            .await?
            .text()
            .await?
            .contains("Auth provider is disabled")
    );

    let res = http
        .delete(format!("{backend_url}/providers/{provider_id}"))
        .headers(auth_headers)
        .send()
        .await?;
    assert_eq!(res.status(), 200);

    Ok(())
}

#[actix_web::test]
async fn test_telegram_provider_without_userinfo() -> Result<(), Box<dyn Error>> {
    let auth_headers = get_auth_headers().await?;
    let backend_url = get_backend_url();
    let http = reqwest::Client::new();
    let upstream = HttpServer::new(|| {
        App::new().route(
            "/discovery",
            web::get().to(|| async {
                HttpResponse::Ok().json(serde_json::json!({
                    "issuer": "https://oauth.telegram.org",
                    "authorization_endpoint": "https://oauth.telegram.org/auth",
                    "token_endpoint": "https://oauth.telegram.org/token",
                    "jwks_uri": "https://oauth.telegram.org/.well-known/jwks.json",
                    "scopes_supported": ["openid", "profile", "phone"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                    "code_challenge_methods_supported": ["S256"],
                }))
            }),
        )
    })
    .workers(1)
    .bind(("127.0.0.1", 0))?;
    let discovery = format!("http://{}/discovery", upstream.addrs()[0]);
    let server = upstream.run();
    let handle = server.handle();
    actix_web::rt::spawn(server);

    let res = http
        .post(format!("{backend_url}/providers/lookup"))
        .headers(auth_headers.clone())
        .json(&serde_json::json!({ "metadata_url": discovery }))
        .send()
        .await?;
    let mut provider = check_status(res, 200)
        .await?
        .json::<serde_json::Value>()
        .await?;
    assert_eq!(
        provider["userinfo_endpoint"], "",
        "Telegram discovery has no UserInfo"
    );
    provider["name"] = "Telegram Test".into();
    provider["typ"] = "custom".into();
    provider["enabled"] = true.into();
    provider["client_id"] = "12345".into();
    provider["client_secret"] = "test-secret".into();
    provider["auto_onboarding"] = true.into();
    provider["auto_link"] = false.into();
    let res = http
        .post(format!("{backend_url}/providers/create"))
        .headers(auth_headers.clone())
        .json(&provider)
        .send()
        .await?;
    let created = check_status(res, 200)
        .await?
        .json::<serde_json::Value>()
        .await?;
    assert!(created["jwks_endpoint"].is_null());
    let id = created["id"].as_str().expect("the Telegram provider id");
    let providers = http
        .get(format!("{backend_url}/providers/minimal"))
        .send()
        .await?
        .json::<Vec<serde_json::Value>>()
        .await?;
    let telegram = providers.iter().find(|p| p["id"] == id).unwrap();
    assert_eq!(telegram["supports_linking"], false);

    let res = http
        .post(format!("{backend_url}/providers/{id}/link"))
        .headers(auth_headers.clone())
        .json(&provider_login_request(id).await)
        .send()
        .await?;
    assert!(!res.headers().contains_key(LOCATION));
    assert!(!res.headers().contains_key(header::SET_COOKIE));
    assert!(
        check_status(res, 400)
            .await?
            .text()
            .await?
            .contains("does not support account linking")
    );

    let res = http
        .delete(format!("{backend_url}/providers/{id}"))
        .headers(auth_headers)
        .send()
        .await?;
    check_status(res, 200).await?;
    handle.stop(true).await;
    Ok(())
}
