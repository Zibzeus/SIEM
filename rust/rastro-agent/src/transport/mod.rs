use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
pub struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn send_agent_events(
    http: &ureq::Agent,
    server: &str,
    token: &str,
    agent_id: &str,
    sensor_id: &str,
    hostname: &str,
    ip: &str,
    events: Vec<Value>,
) {
    if events.is_empty() {
        return;
    }
    let _ = http
        .post(&format!("{}/rastro-api/agent/events", server))
        .set("X-Rastro-Agent-Token", token)
        .send_json(json!({
            "agent_id": agent_id,
            "sensor_id": sensor_id,
            "hostname": hostname,
            "ip": ip,
            "events": events,
        }));
}


pub fn send_exposure_report(http: &ureq::Agent, server: &str, token: &str, payload: &Value) -> Result<Value, String> {
    match http
        .post(&format!("{}/rastro-api/agent/exposure", server))
        .set("X-Rastro-Agent-Token", token)
        .send_json(payload.clone())
    {
        Ok(resp) => {
            let status = resp.status();
            let val = resp.into_json::<Value>().unwrap_or_else(|_| json!({"status": status}));
            Ok(val)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {}: {}", code, txt))
        }
        Err(e) => Err(format!("Transport error: {}", e)),
    }
}

#[allow(deprecated)]
pub fn build_http_agent(insecure: bool) -> ureq::Agent {
    let builder = ureq::AgentBuilder::new().timeout(Duration::from_secs(30));
    if insecure {
        let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
        builder.tls_config(Arc::new(cfg)).build()
    } else {
        builder.build()
    }
}
