use crate::models::live::ExchangeUserTokenOutcome;
use crate::models::secrets::{LegacyToken, Token};
use crate::models::soap;
use crate::models::xbox::XstsResponse;

pub mod auth;
pub mod claims;
pub mod signing;
pub mod title;
pub use auth::{
    authenticate_xbox_device, authenticate_xbox_title, authenticate_xbox_title_win,
    authenticate_xbox_user, get_xsts_auth_header, request_xsts_token,
};
pub use signing::{ProofKey, RequestSigner, path_and_query};

pub async fn run(
    client: &reqwest::Client,
    dev_token: LegacyToken,
    legacy: LegacyToken,
    relying_party: &str,
) -> XstsResponse {
    run_with_signer(client, dev_token, legacy, relying_party, None).await
}

/// Whether to attach a device claim. On by default; set
/// XODUS_DEVICE_TOKEN=0 to mint plain user-only tokens.
fn claims_wanted() -> bool {
    !std::env::var("XODUS_DEVICE_TOKEN").is_ok_and(|v| v == "0")
}

/// Which step of [`authenticate_user`], [`crate::auth::authenticate_sisu`] or
/// [`crate::auth::authenticate_win32`] failed, so a caller can tell an expired sign-in from a dead network. The
/// messages carry no token.
#[derive(Debug, thiserror::Error)]
pub enum UserAuthError {
    #[error("could not read the sign-in: {0}")]
    Store(#[from] crate::tokens::store::TokenStoreError),
    #[error("MSA user token exchange failed: {0}")]
    Exchange(#[from] crate::api::live::RSTError),
    /// Microsoft answered the stored sign-in with a fault. The status is the
    /// `reqstatus` of the answer, when it has one.
    #[error("MSA returned a fault")]
    Fault { status: Option<u32> },
    #[error("{0}")]
    UnexpectedMsa(&'static str),
    #[error("Xbox user authentication failed: {0}")]
    User(#[source] reqwest::Error),
    #[error("Xbox device authentication failed: {0}")]
    Device(#[source] reqwest::Error),
    #[error("{0}")]
    Title(String),
    #[error("XSTS authorize failed for {relying_party}: {error}")]
    Xsts {
        relying_party: String,
        #[source]
        error: reqwest::Error,
    },
    #[error("SISU failed: {0}")]
    Sisu(#[from] xal::Error),
}

/// [`authenticate_user`], with the failure as text.
pub async fn try_run_with_signer(
    client: &reqwest::Client,
    dev_token: LegacyToken,
    legacy: LegacyToken,
    relying_party: &str,
    signer: Option<&signing::RequestSigner>,
) -> Result<XstsResponse, String> {
    authenticate_user(client, dev_token, legacy, relying_party, signer)
        .await
        .map_err(|e| e.to_string())
}

/// Authenticate the signed-in user and optional device without a title claim.
/// Reports authentication failures instead of panicking.
pub async fn authenticate_user(
    client: &reqwest::Client,
    dev_token: LegacyToken,
    legacy: LegacyToken,
    relying_party: &str,
    signer: Option<&signing::RequestSigner>,
) -> Result<XstsResponse, UserAuthError> {
    let outcome = crate::api::live::exchange_user_token(
        client,
        legacy,
        "USERNAME".to_string(),
        dev_token,
        None,
        Some("Silent".to_string()),
        "000000004424da1f",
        &[(
            "scope=service::user.auth.xboxlive.com::mbi_ssl&api-version=2.0&clientid=000000004424da1f&ssoappgroup=none".to_owned(),
            Some(soap::PolicyReference::token_broker()),
        )],
    )
    .await?;

    let user_token: Token = match outcome {
        ExchangeUserTokenOutcome::Fault(pp) => {
            return Err(UserAuthError::Fault {
                status: crate::api::live::fault_status(pp),
            });
        }
        ExchangeUserTokenOutcome::Issued(
            soap::BodyContent::RequestSecurityTokenResponseCollection(mut collection),
        ) => {
            if collection.security_tokens.is_empty() {
                return Err(UserAuthError::UnexpectedMsa("MSA returned no tokens"));
            }
            collection.security_tokens.remove(0).into()
        }
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponse(t)) => {
            (*t).into()
        }
        _ => return Err(UserAuthError::UnexpectedMsa("unexpected MSA response")),
    };
    let Token::Compact(user_token) = user_token else {
        return Err(UserAuthError::UnexpectedMsa("unsupported MSA token form"));
    };

    let resp = authenticate_xbox_user(client, user_token, signer)
        .await
        .map_err(UserAuthError::User)?;

    // This generic flow has no title metadata, so it can only attach the
    // user's own device claim. Title-specific callers authenticate separately.
    let device_token = match signer.filter(|_| claims_wanted()) {
        Some(s) => match authenticate_xbox_device(client, s).await {
            Ok(device) => Some(device.token),
            Err(e) => {
                tracing::warn!("Xbox device authentication failed: {e}");
                None
            }
        },
        None => None,
    };

    request_xsts_token(
        client,
        resp.token,
        device_token,
        None,
        relying_party,
        signer,
    )
    .await
    .map_err(|error| UserAuthError::Xsts {
        relying_party: relying_party.to_string(),
        error,
    })
}

pub async fn run_with_signer(
    client: &reqwest::Client,
    dev_token: LegacyToken,
    legacy: LegacyToken,
    relying_party: &str,
    signer: Option<&signing::RequestSigner>,
) -> XstsResponse {
    try_run_with_signer(client, dev_token, legacy, relying_party, signer)
        .await
        .expect("Failed to authenticate Xbox user")
}
