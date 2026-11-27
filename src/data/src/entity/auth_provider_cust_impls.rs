use crate::entity::auth_providers::AuthProviderIdClaims;
use crate::entity::jwk::{JWKSPublicKey, JwkKeyPairAlg};
use chrono::Utc;
use rauthy_common::constants::{APPLICATION_JSON, PROVIDER_TELEGRAM};
use rauthy_common::http_client;
use rauthy_common::utils::base64_url_no_pad_decode;
use rauthy_error::{ErrorResponse, ErrorResponseType};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use serde::Deserialize;
use serde_json::Value;
use tracing::debug;

pub(super) const TELEGRAM_AUTH_URL: &str = "https://oauth.telegram.org/auth";
pub(super) const TELEGRAM_TOKEN_URL: &str = "https://oauth.telegram.org/token";
const TELEGRAM_JWKS_URL: &str = "https://oauth.telegram.org/.well-known/jwks.json";
const TELEGRAM_IAT_SKEW_SECS: i64 = 30;

pub(super) async fn verify_telegram_token(token: &str) -> Result<Vec<u8>, ErrorResponse> {
    let invalid_token =
        || ErrorResponse::new(ErrorResponseType::Unauthorized, "Invalid Telegram ID token");
    let (header, rest) = token.split_once('.').ok_or_else(invalid_token)?;
    let (payload, signature) = rest.split_once('.').ok_or_else(invalid_token)?;
    if signature.is_empty() || signature.contains('.') {
        return Err(invalid_token());
    }

    let header: Value = serde_json::from_slice(&base64_url_no_pad_decode(header)?)?;
    let kid = header["kid"]
        .as_str()
        .filter(|kid| !kid.is_empty() && kid.len() <= 255)
        .ok_or_else(invalid_token)?;
    if header["alg"] != "RS256" || header.get("crit").is_some() || header.get("b64").is_some() {
        return Err(invalid_token());
    }

    let key = JWKSPublicKey::fetch_remote(TELEGRAM_JWKS_URL, kid.to_string()).await?;
    if key.alg()? != &JwkKeyPairAlg::RS256 {
        return Err(invalid_token());
    }
    key.validate_token_signature(token, &mut Vec::with_capacity(256))?;
    base64_url_no_pad_decode(payload)
}

pub(super) fn validate_telegram_claims(
    payload: &[u8],
    client_id: &str,
) -> Result<(), ErrorResponse> {
    #[derive(Deserialize)]
    struct TelegramClaims {
        iss: String,
        sub: String,
        aud: Value,
        azp: Option<String>,
        iat: i64,
        exp: i64,
        nbf: Option<i64>,
    }

    let claims: TelegramClaims = serde_json::from_slice(payload)?;
    let valid_audience = match &claims.aud {
        Value::String(aud) => aud == client_id,
        Value::Array(aud) => aud.len() == 1 && aud[0].as_str() == Some(client_id),
        _ => false,
    };
    let now = Utc::now().timestamp();
    let invalid_claims = || {
        ErrorResponse::new(
            ErrorResponseType::Unauthorized,
            "Invalid Telegram ID token claims",
        )
    };
    if claims.iss != PROVIDER_TELEGRAM
        || claims.sub.is_empty()
        || claims.sub.len() > 255
        || !claims.sub.bytes().all(|byte| byte.is_ascii_graphic())
        || !valid_audience
        || claims.azp.is_some_and(|azp| azp != client_id)
        || claims.iat > now + TELEGRAM_IAT_SKEW_SECS
        || claims.exp <= now.max(claims.iat)
        || claims.nbf.is_some_and(|nbf| nbf > now)
    {
        return Err(invalid_claims());
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
struct GitHubEmailPrivateResponse {
    email: String,
    primary: bool,
    verified: bool,
    // The visibility exists as well, but we don't care about it at all - no need to deserialize
    // visibility: Option<String>,
}

/// GitHub is very special and does its own thing, which is super annoying.
/// If a user has no public E-Mail and changed the visibility settings, the
/// user info endpoint will not return any address, even if a valid access token
/// has been provided. In this case, there is another special endpoint only for
/// E-Mail addresses which needs to be used to actually retrieve the address.
/// This means we need a 3rd request to GitHub.
///
/// Note: The user endpoint is hardcoded because it is very unlikely to ever
/// change in the future. If we allowed this to be customizable, everything
/// would get super messy. If the GitHub API ever updates, we just need to update
/// the URL here as well.
pub async fn get_github_private_email(
    access_token: &str,
    claims: &mut AuthProviderIdClaims<'_>,
) -> Result<(), ErrorResponse> {
    debug!("Trying to get User E-Mail via GitHub /user/emails endpoint");

    let res = http_client()
        .get("https://api.github.com/user/emails")
        .header(AUTHORIZATION, format!("Bearer {access_token}"))
        .header(ACCEPT, APPLICATION_JSON)
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await?;

    let status = res.status().as_u16();
    debug!("GET /user/emails status: {status}\n{res:?}");

    if status < 300 {
        let mut emails = res.json::<Vec<GitHubEmailPrivateResponse>>().await?;
        debug!("GET /user/emails status: {status}");

        if emails.len() == 1 {
            let email = emails.swap_remove(0);
            claims.email = Some(email.email.into());
            claims.email_verified = Some(email.verified);
            return Ok(());
        }

        for email in emails {
            if email.primary {
                claims.email = Some(email.email.into());
                claims.email_verified = Some(email.verified);
                return Ok(());
            }
        }

        Err(ErrorResponse::new(
            ErrorResponseType::Internal,
            "Could not find a the primary user E-Mail in GitHub response",
        ))
    } else {
        let text = res.text().await?;
        Err(ErrorResponse::new(
            ErrorResponseType::Connection,
            format!("Error during User E-Mails lookup: {text}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_identity_accepts_escaped_json_strings() -> Result<(), ErrorResponse> {
        let now = Utc::now().timestamp();
        let exp = now + 60;
        let claims = format!(
            r#"{{"iss":"https:\/\/oauth.telegram.org","sub":"telegram\u002dsub","aud":"bot-id","azp":"bot\u002did","iat":{now},"exp":{exp}}}"#
        );
        validate_telegram_claims(claims.as_bytes(), "bot-id")
    }

    #[test]
    fn telegram_identity_requires_valid_oidc_claims() -> Result<(), ErrorResponse> {
        let now = Utc::now().timestamp();
        let mut claims = serde_json::json!({
            "iss": PROVIDER_TELEGRAM,
            "aud": ["bot-id"],
            "sub": "telegram-sub",
            "iat": now,
            "exp": now + 60,
        });
        validate_telegram_claims(&serde_json::to_vec(&claims)?, "bot-id")?;

        for (field, value) in [
            ("iss", serde_json::json!("https://example.test")),
            ("aud", serde_json::json!(["bot-id", "other-bot"])),
            ("azp", serde_json::json!("other-bot")),
            ("exp", serde_json::json!(now)),
            ("iat", serde_json::json!(now + 60)),
            ("nbf", serde_json::json!(now + 60)),
            ("sub", serde_json::json!("")),
        ] {
            let mut invalid = claims.clone();
            invalid[field] = value;
            assert!(
                validate_telegram_claims(&serde_json::to_vec(&invalid)?, "bot-id").is_err(),
                "must reject invalid {field}"
            );
        }

        claims["aud"] = serde_json::json!("bot-id");
        validate_telegram_claims(&serde_json::to_vec(&claims)?, "bot-id")
    }
}
