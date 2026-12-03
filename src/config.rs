use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use serde_valid::{Validate, validation::Error as ValidationError};

const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
pub enum KeyAlgorithm {
    #[serde(rename = "ecdsa_p256")]
    EcdsaP256,
    #[default]
    #[serde(rename = "ecdsa_p384")]
    EcdsaP384,
    #[serde(rename = "rsa_2048")]
    Rsa2048,
    #[serde(rename = "rsa_3072")]
    Rsa3072,
    #[serde(rename = "rsa_4096")]
    Rsa4096,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Validate)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[validate(min_items = 1, message = "domains must contain at least one name")]
    #[validate(unique_items, message = "domains must not contain duplicates")]
    #[validate(custom = validate_domains)]
    pub domains: Vec<String>,
    #[validate(custom = validate_contact_email)]
    pub contact_email: String,
    #[validate(custom = validate_storage_path)]
    pub storage_path: PathBuf,
    #[serde(default)]
    #[validate(custom = validate_optional_path)]
    pub certificate_path: Option<PathBuf>,
    #[serde(default)]
    #[validate(custom = validate_optional_path)]
    pub private_key_path: Option<PathBuf>,
    #[serde(default = "default_directory_url")]
    #[validate(custom = validate_acme_directory_url)]
    pub acme_directory_url: String,
    #[serde(default = "default_renew_before_days")]
    #[validate(minimum = 1, message = "renew_before_days must be greater than zero")]
    pub renew_before_days: u64,
    #[serde(default = "default_check_interval_seconds")]
    #[validate(
        minimum = 1,
        message = "check_interval_seconds must be greater than zero"
    )]
    pub check_interval_seconds: u64,
    #[serde(default)]
    pub key_algorithm: KeyAlgorithm,
}

impl Config {
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        let mut config: Self = serde_json::from_slice(json)
            .map_err(|error| format!("invalid JSON configuration: {error}"))?;
        config
            .validate()
            .map_err(|error| format!("invalid configuration: {error}"))?;
        validate_certificate_paths(&config)?;
        config.domains.sort();
        Ok(config)
    }

    pub fn certificate_path(&self) -> PathBuf {
        self.certificate_path
            .clone()
            .unwrap_or_else(|| self.storage_path.join("certificate.pem"))
    }

    pub fn private_key_path(&self) -> PathBuf {
        self.private_key_path
            .clone()
            .unwrap_or_else(|| self.storage_path.join("private-key.pem"))
    }

    pub fn renewal_window(&self) -> Duration {
        Duration::from_secs(self.renew_before_days.saturating_mul(24 * 60 * 60))
    }

    pub fn check_interval(&self) -> Duration {
        Duration::from_secs(self.check_interval_seconds)
    }
}

fn validate_domains(domains: &[String]) -> Result<(), ValidationError> {
    for domain in domains {
        if domain.is_empty()
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains('*')
            || domain.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err(ValidationError::Custom(format!(
                "invalid HTTP-01 domain: {domain:?}"
            )));
        }
        if domain != &domain.to_ascii_lowercase() {
            return Err(ValidationError::Custom(format!(
                "domain must be lowercase: {domain:?}"
            )));
        }
    }
    Ok(())
}

fn validate_contact_email(contact_email: &str) -> Result<(), ValidationError> {
    if contact_email.trim().is_empty() || !contact_email.contains('@') {
        return Err(ValidationError::Custom(
            "contact_email must be an email address".into(),
        ));
    }
    Ok(())
}

fn validate_storage_path(storage_path: &Path) -> Result<(), ValidationError> {
    if !storage_path.is_absolute() {
        return Err(ValidationError::Custom(
            "storage_path must be absolute".into(),
        ));
    }
    Ok(())
}

fn validate_optional_path(path: &Option<PathBuf>) -> Result<(), ValidationError> {
    if let Some(path) = path
        && !path.is_absolute()
    {
        return Err(ValidationError::Custom(
            "certificate and private key paths must be absolute".into(),
        ));
    }
    Ok(())
}

fn validate_certificate_paths(config: &Config) -> Result<(), String> {
    if config.certificate_path() == config.private_key_path() {
        return Err("certificate_path and private_key_path must be different".into());
    }
    Ok(())
}

fn validate_acme_directory_url(acme_directory_url: &str) -> Result<(), ValidationError> {
    if !(acme_directory_url.starts_with("https://") || acme_directory_url.starts_with("http://")) {
        return Err(ValidationError::Custom(
            "acme_directory_url must be an HTTP(S) URL".into(),
        ));
    }
    Ok(())
}

fn default_directory_url() -> String {
    LETS_ENCRYPT_PRODUCTION.into()
}

const fn default_renew_before_days() -> u64 {
    30
}

const fn default_check_interval_seconds() -> u64 {
    12 * 60 * 60
}

#[cfg(test)]
mod tests {
    use super::{Config, KeyAlgorithm};

    #[test]
    fn parses_minimal_config_and_applies_defaults() {
        let config = Config::parse(
            br#"{
                "domains": ["www.example.com", "example.com"],
                "contact_email": "ops@example.com",
                "storage_path": "/var/lib/envoy-acme"
            }"#,
        )
        .unwrap();

        assert_eq!(config.domains, ["example.com", "www.example.com"]);
        assert_eq!(config.renew_before_days, 30);
        assert_eq!(config.check_interval_seconds, 43_200);
        assert_eq!(config.key_algorithm, KeyAlgorithm::EcdsaP384);
        assert_eq!(
            config.certificate_path(),
            std::path::Path::new("/var/lib/envoy-acme/certificate.pem")
        );
        assert_eq!(
            config.private_key_path(),
            std::path::Path::new("/var/lib/envoy-acme/private-key.pem")
        );
    }

    #[test]
    fn rejects_wildcards_because_http01_cannot_validate_them() {
        let error = Config::parse(
            br#"{
                "domains": ["*.example.com"],
                "contact_email": "ops@example.com",
                "storage_path": "/tmp/acme"
            }"#,
        )
        .unwrap_err();

        assert!(error.contains("invalid HTTP-01 domain"));
    }

    #[test]
    fn rejects_legacy_grpc_configuration() {
        let error = Config::parse(
            br#"{
            "domains": ["example.com"],
            "contact_email": "ops@example.com",
            "storage_path": "/tmp/acme",
            "certificate_delivery": "grpc"
        }"#,
        )
        .unwrap_err();
        assert!(error.contains("unknown field"));
    }

    #[test]
    fn parses_explicit_key_algorithm_and_rejects_unknown() {
        let config = Config::parse(
            br#"{
                "domains": ["example.com"],
                "contact_email": "ops@example.com",
                "storage_path": "/tmp/acme",
                "key_algorithm": "rsa_4096"
            }"#,
        )
        .unwrap();
        assert_eq!(config.key_algorithm, KeyAlgorithm::Rsa4096);

        let error = Config::parse(
            br#"{
                "domains": ["example.com"],
                "contact_email": "ops@example.com",
                "storage_path": "/tmp/acme",
                "key_algorithm": "ed25519"
            }"#,
        )
        .unwrap_err();
        assert!(error.contains("unknown variant"));
    }
}
