use std::collections::HashMap;

use base64::prelude::*;

use crate::api::live::utils;
use crate::models::soap;

const RST2_URL: &str = "https://login.live.com/RST2.srf";

pub struct RSTRequest<'a> {
    pub signed_xml: String,
    pub signature: Option<super::RSTSignature<'a>>,
}

impl<'a> RSTRequest<'a> {
    /// Makes a POST request with `reqwest::Client` and decrypts the envelope if applicable
    pub async fn request(
        self,
        client: &reqwest::Client,
    ) -> Result<soap::Envelope, super::RSTError> {
        self.request_at(client, RST2_URL).await
    }

    async fn request_at(
        self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<soap::Envelope, super::RSTError> {
        tracing::trace!("Making RST2.srf request");
        let response = client
        .post(url)
        .header("User-Agent", "MSAWindows/55 (OS 10.0.26100.0.0 ge_release; IDK 10.0.26100.5074 ge_release; Cfg 16.000.29325.00; Test 0)")
        .header("Content-Type", "application/soap+xml")
        .header("Host", "login.live.com")
        .body(self.signed_xml)
        .send()
        .await?;

        let status = response.status();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let response_text = response.text().await?;
        let envelope: soap::Envelope = match quick_xml::de::from_str(&response_text) {
            Ok(envelope) => envelope,
            // A SOAP fault may come with an error status too, and says more.
            Err(_) if !status.is_success() => {
                return Err(super::RSTError::Status {
                    status: status.as_u16(),
                    retry_after,
                });
            }
            Err(error) => return Err(error.into()),
        };

        verify_and_decrypt_envelope(self.signature, response_text, envelope)
    }
}

fn verify_and_decrypt_envelope<'a>(
    signature: Option<super::RSTSignature<'a>>,
    xml_text: String,
    mut envelope: soap::Envelope,
) -> Result<soap::Envelope, super::RSTError> {
    let Some(signature) = signature else {
        tracing::debug!("No signature, returning raw envelope");
        return Ok(envelope);
    };
    tracing::trace!("Decrypting soap::Envelope");
    let nonces: HashMap<String, String> = envelope
        .header
        .security
        .derived_key_tokens
        .iter()
        .map(|token| (token.id.clone(), token.nonce.clone()))
        .collect();

    if let Some(security_signature) = &envelope.header.security.signature
        && let Some(key_info) = &security_signature.key_info
    {
        let id = &key_info.security_token_reference.reference.uri;
        let nonce = nonces.get(&id[1..]).ok_or(super::RSTError::MissingNonce)?;
        let nonce = BASE64_STANDARD.decode(nonce)?;
        let key = signature.signing_key(&nonce)?;
        let mut kmgr = bergshamra::KeysManager::new();
        kmgr.add_key(bergshamra::Key::new(key, bergshamra::KeyUsage::Verify));
        let ctx = bergshamra::DsigContext::new(kmgr).with_strict_verification(false);
        let result = bergshamra::verify(&ctx, &xml_text)?;
        match result {
            bergshamra::VerifyResult::Invalid { reason } => {
                return Err(super::RSTError::InvalidResponseSignature(reason));
            }
            bergshamra::VerifyResult::Valid { .. } => tracing::debug!("Verification successful"),
        }
    }

    if envelope.header.pp.is_none()
        && let Some(enc_pp) = envelope.header.encrypted_pp.take()
    {
        tracing::trace!("Decrypting soap::PP");
        let pp = utils::decrypt_soap_encrypted_data(
            Box::new(enc_pp.encrypted_data),
            &signature,
            &nonces,
        )?;
        envelope.header.pp = pp;
    }

    if let soap::BodyContent::EncryptedData(enc_data) = envelope.body.body {
        tracing::trace!("Decrypting soap::Body");
        envelope.body.body = utils::decrypt_soap_encrypted_data(enc_data, &signature, &nonces)?;
    }

    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::live::RSTError;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What a request makes of this answer, from a local server.
    async fn answered(status: &str, headers: &str, body: &str) -> Result<soap::Envelope, RSTError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/RST2.srf", listener.local_addr().unwrap());
        let answer = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            let _ = socket.write_all(answer.as_bytes()).await;
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        RSTRequest {
            signed_xml: "<fixture/>".into(),
            signature: None,
        }
        .request_at(&client, &url)
        .await
    }

    #[tokio::test]
    async fn an_error_status_without_soap_keeps_its_status_and_retry_after() {
        let page = "<html><body>Service Unavailable</body></html>";
        for (line, headers, body, status, retry_after) in [
            (
                "429 Too Many Requests",
                "Retry-After: 40\r\n",
                "Too Many Requests",
                429,
                Some("40"),
            ),
            (
                "503 Service Unavailable",
                "Retry-After: 9\r\n",
                page,
                503,
                Some("9"),
            ),
            ("500 Internal Server Error", "", "", 500, None),
        ] {
            match answered(line, headers, body).await {
                Err(RSTError::Status {
                    status: got,
                    retry_after: after,
                }) => assert_eq!((got, after.as_deref()), (status, retry_after)),
                other => panic!("{line}: {other:?}"),
            }
        }
        // A good status with the wrong body is not an outage.
        assert!(matches!(
            answered("200 OK", "", page).await,
            Err(RSTError::Deserialization(_))
        ));
    }

    #[tokio::test]
    async fn a_soap_fault_with_an_error_status_is_still_read() {
        let fault = soap::Envelope::new(
            soap::Header::new(),
            soap::Body {
                body: soap::BodyContent::Fault(soap::base::Fault {}),
            },
        );
        let fault = quick_xml::se::to_string(&fault).unwrap();
        let envelope = answered("500 Internal Server Error", "", &fault)
            .await
            .unwrap();
        assert!(matches!(envelope.body.body, soap::BodyContent::Fault(_)));
    }
}
