use std::{
    error::Error,
    io,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use envoy_proxy_dynamic_modules_rust_sdk::{envoy_log_error, envoy_log_info, envoy_log_warn};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_RSA_SHA256, RsaKeySize,
};
use tokio::time::sleep;
use x509_parser::pem::parse_x509_pem;

use crate::{
    config::{Config, KeyAlgorithm},
    state::{Certificate, ChallengeResponse, SharedState},
    storage::DiskStorage,
};

type BoxError = Box<dyn Error + Send + Sync>;

pub async fn run(config: Arc<Config>, state: Arc<SharedState>, storage: DiskStorage) {
    if let Err(error) = load_persisted_certificate(&config, &state, &storage).await {
        envoy_log_error!("failed to load persisted certificate: {error}");
    }

    loop {
        let delay = match renewal_cycle(&config, &state, &storage).await {
            Ok(()) => config.check_interval(),
            Err(error) => {
                envoy_log_error!("ACME renewal cycle failed: {error}");
                config.check_interval().min(Duration::from_secs(60))
            }
        };
        sleep(delay).await;
    }
}

async fn load_persisted_certificate(
    config: &Config,
    state: &SharedState,
    storage: &DiskStorage,
) -> Result<(), BoxError> {
    if let Some(certificate) = storage.load_certificate().await? {
        needs_renewal(&certificate.chain_pem, Duration::ZERO)?;
        publish_certificate(config, state, storage, certificate).await?;
    }
    Ok(())
}

async fn renewal_cycle(
    config: &Config,
    state: &SharedState,
    storage: &DiskStorage,
) -> Result<(), BoxError> {
    if let Some(certificate) = state.certificate() {
        match needs_renewal(&certificate.chain_pem, config.renewal_window()) {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(error) => {
                envoy_log_warn!("persisted certificate is invalid and will be replaced: {error}");
            }
        }
    }

    let account = match storage
        .load_account(&config.acme_directory_url, &config.contact_email)
        .await
    {
        Some(credentials) => Account::builder()?.from_credentials(credentials).await?,
        None => {
            let contact = format!("mailto:{}", config.contact_email);
            let (account, credentials) = Account::builder()?
                .create(
                    &NewAccount {
                        contact: &[contact.as_str()],
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    config.acme_directory_url.clone(),
                    None,
                )
                .await?;
            storage
                .save_account(
                    &config.acme_directory_url,
                    &config.contact_email,
                    credentials,
                )
                .await?;
            account
        }
    };

    envoy_log_info!(
        "requesting ACME certificate for {}",
        config.domains.join(", ")
    );
    let certificate = issue_certificate(&account, config, state).await?;
    storage.save_certificate(&certificate).await?;
    publish_certificate(config, state, storage, certificate).await?;
    envoy_log_info!("published renewed certificate files");
    Ok(())
}

async fn publish_certificate(
    config: &Config,
    state: &SharedState,
    storage: &DiskStorage,
    certificate: Certificate,
) -> Result<(), BoxError> {
    storage
        .save_certificate_files(
            &certificate,
            &config.certificate_path(),
            &config.private_key_path(),
        )
        .await?;
    state.publish(certificate);
    Ok(())
}

async fn issue_certificate(
    account: &Account,
    config: &Config,
    state: &SharedState,
) -> Result<Certificate, BoxError> {
    let identifiers = config
        .domains
        .iter()
        .cloned()
        .map(Identifier::Dns)
        .collect::<Vec<_>>();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    let mut installed_tokens = Vec::new();

    let result = async {
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authorization = result?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => {
                    return Err(io::Error::other(format!(
                        "authorization for {} has unexpected status {status:?}",
                        authorization.identifier()
                    ))
                    .into());
                }
            }

            let authorization_domain = authorization.identifier().to_string();
            let mut challenge =
                authorization
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| {
                        io::Error::other(format!(
                            "ACME server offered no HTTP-01 challenge for {authorization_domain}"
                        ))
                    })?;
            let token = challenge.token.clone();
            let domain = challenge.identifier().to_string().to_ascii_lowercase();
            let body = challenge.key_authorization().as_str().to_owned();
            state
                .challenges
                .insert(token.clone(), ChallengeResponse { domain, body });
            installed_tokens.push(token);
            challenge.set_ready().await?;
        }

        let status = order.poll_ready(&RetryPolicy::default()).await?;
        if status != OrderStatus::Ready {
            return Err(io::Error::other(format!(
                "ACME order reached unexpected status {status:?}"
            ))
            .into());
        }
        let (csr_der, private_key_pem) = generate_csr(&config.domains, config.key_algorithm)?;
        order.finalize_csr(&csr_der).await?;
        let chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;
        Ok(Certificate::new(chain_pem, private_key_pem))
    }
    .await;

    for token in installed_tokens {
        state.challenges.remove(&token);
    }
    result
}

fn needs_renewal(chain_pem: &str, renewal_window: Duration) -> Result<bool, BoxError> {
    let (_, pem) = parse_x509_pem(chain_pem.as_bytes())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let certificate = pem
        .parse_x509()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let renew_at = certificate
        .validity()
        .not_after
        .timestamp()
        .saturating_sub(i64::try_from(renewal_window.as_secs()).unwrap_or(i64::MAX));
    Ok(i64::try_from(now).unwrap_or(i64::MAX) >= renew_at)
}

fn generate_csr(
    domains: &[String],
    key_algorithm: KeyAlgorithm,
) -> Result<(Vec<u8>, String), BoxError> {
    let mut params = CertificateParams::new(domains.to_vec())?;
    params.distinguished_name = DistinguishedName::new();
    let private_key = match key_algorithm {
        KeyAlgorithm::EcdsaP256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
        KeyAlgorithm::EcdsaP384 => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?,
        KeyAlgorithm::Rsa2048 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)?,
        KeyAlgorithm::Rsa3072 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_3072)?,
        KeyAlgorithm::Rsa4096 => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_4096)?,
    };
    let csr = params.serialize_request(&private_key)?;
    Ok((csr.der().to_vec(), private_key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use x509_parser::{
        certification_request::X509CertificationRequest,
        oid_registry::{
            OID_PKCS1_RSAENCRYPTION, OID_PKCS1_SHA256WITHRSA, OID_SIG_ECDSA_WITH_SHA256,
            OID_SIG_ECDSA_WITH_SHA384,
        },
        prelude::FromDer,
    };

    use super::{KeyAlgorithm, generate_csr};

    #[test]
    fn generates_ecdsa_p384_csr() {
        let domains = vec!["example.com".to_owned(), "www.example.com".to_owned()];
        let (csr_der, key_pem) =
            generate_csr(&domains, KeyAlgorithm::EcdsaP384).expect("CSR generation should succeed");

        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        let (_, csr) = X509CertificationRequest::from_der(&csr_der).expect("CSR DER should parse");
        assert_eq!(csr.signature_algorithm.algorithm, OID_SIG_ECDSA_WITH_SHA384);

        let spki = &csr.certification_request_info.subject_pki;
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .expect("EC key should have curve parameters")
            .as_oid()
            .expect("curve parameter should be an OID");
        // secp384r1 (NIST P-384)
        assert_eq!(curve_oid.to_id_string(), "1.3.132.0.34");
    }

    #[test]
    fn generates_ecdsa_p256_csr() {
        let domains = vec!["example.com".to_owned()];
        let (csr_der, key_pem) =
            generate_csr(&domains, KeyAlgorithm::EcdsaP256).expect("CSR generation should succeed");

        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        let (_, csr) = X509CertificationRequest::from_der(&csr_der).expect("CSR DER should parse");
        assert_eq!(csr.signature_algorithm.algorithm, OID_SIG_ECDSA_WITH_SHA256);

        let spki = &csr.certification_request_info.subject_pki;
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .expect("EC key should have curve parameters")
            .as_oid()
            .expect("curve parameter should be an OID");
        // prime256v1 (NIST P-256)
        assert_eq!(curve_oid.to_id_string(), "1.2.840.10045.3.1.7");
    }

    #[test]
    fn generates_rsa_csr() {
        let domains = vec!["example.com".to_owned()];
        let (csr_der, key_pem) =
            generate_csr(&domains, KeyAlgorithm::Rsa2048).expect("CSR generation should succeed");

        assert!(key_pem.contains("BEGIN PRIVATE KEY"));

        let (_, csr) = X509CertificationRequest::from_der(&csr_der).expect("CSR DER should parse");
        assert_eq!(csr.signature_algorithm.algorithm, OID_PKCS1_SHA256WITHRSA);
        assert_eq!(
            csr.certification_request_info
                .subject_pki
                .algorithm
                .algorithm,
            OID_PKCS1_RSAENCRYPTION
        );
    }
}
