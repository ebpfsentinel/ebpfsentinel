//! `GeoIP` database configuration: provisioning mode and refresh settings.

use serde::{Deserialize, Serialize};

use super::common::ConfigError;

/// `GeoIP` database provisioning configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "mode", deny_unknown_fields)]
pub enum GeoIpSource {
    /// `MaxMind` account: auto-download via account ID + license key.
    #[serde(rename = "maxmind_account")]
    MaxMindAccount {
        account_id: String,
        license_key: String,
        /// Edition IDs to download (default: `["GeoLite2-City", "GeoLite2-ASN"]`).
        #[serde(default = "default_editions")]
        edition_ids: Vec<String>,
    },
    /// Direct download URL (e.g. self-hosted mirror).
    #[serde(rename = "url")]
    Url {
        /// URL for the City database (.mmdb or .tar.gz).
        city_url: String,
        /// URL for the ASN database (.mmdb or .tar.gz).
        asn_url: Option<String>,
    },
    /// Local file path to pre-downloaded .mmdb files.
    #[serde(rename = "file")]
    File {
        /// Path to City .mmdb file.
        city_path: String,
        /// Path to ASN .mmdb file.
        asn_path: Option<String>,
    },
}

fn default_editions() -> Vec<String> {
    vec!["GeoLite2-City".to_string(), "GeoLite2-ASN".to_string()]
}

fn default_refresh_hours() -> u64 {
    24
}

fn default_db_dir() -> String {
    "/var/lib/ebpfsentinel/geoip".to_string()
}

/// Top-level `GeoIP` configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeoIpConfig {
    #[serde(default)]
    pub enabled: bool,

    pub source: GeoIpSource,

    /// How often `maxmind_account` and `url` download the databases again,
    /// in hours (at least 1). The first download happens at start-up.
    #[serde(default = "default_refresh_hours")]
    pub refresh_interval_hours: u64,

    /// Directory the `maxmind_account` and `url` modes download into; what a
    /// previous run left there is served when a download fails.
    #[serde(default = "default_db_dir")]
    pub database_dir: String,
}

impl GeoIpConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !matches!(self.source, GeoIpSource::File { .. }) {
            if self.database_dir.is_empty() {
                return Err(ConfigError::Validation {
                    field: "geoip.database_dir".to_string(),
                    message: "a downloaded database needs a directory to be written to".to_string(),
                });
            }
            if self.refresh_interval_hours == 0 {
                return Err(ConfigError::Validation {
                    field: "geoip.refresh_interval_hours".to_string(),
                    message: "must be at least 1".to_string(),
                });
            }
        }
        match &self.source {
            GeoIpSource::MaxMindAccount {
                account_id,
                license_key,
                edition_ids,
            } => {
                if account_id.is_empty() {
                    return Err(ConfigError::Validation {
                        field: "geoip.source.account_id".to_string(),
                        message: "account_id must not be empty".to_string(),
                    });
                }
                if license_key.is_empty() {
                    return Err(ConfigError::Validation {
                        field: "geoip.source.license_key".to_string(),
                        message: "license_key must not be empty".to_string(),
                    });
                }
                if edition_ids.is_empty() {
                    return Err(ConfigError::Validation {
                        field: "geoip.source.edition_ids".to_string(),
                        message: "edition_ids must not be empty".to_string(),
                    });
                }
            }
            GeoIpSource::Url { city_url, .. } => {
                if city_url.is_empty() {
                    return Err(ConfigError::Validation {
                        field: "geoip.source.city_url".to_string(),
                        message: "city_url must not be empty".to_string(),
                    });
                }
            }
            GeoIpSource::File { city_path, .. } => {
                if city_path.is_empty() {
                    return Err(ConfigError::Validation {
                        field: "geoip.source.city_path".to_string(),
                        message: "city_path must not be empty".to_string(),
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_misspelt_key_in_a_source_is_refused() {
        for source in [
            "mode: file\n  city_path: /a.mmdb\n  asnpath: /b.mmdb",
            "mode: url\n  city_url: https://m/c.mmdb\n  asn: https://m/a.mmdb",
            "mode: maxmind_account\n  account_id: '1'\n  license_key: k\n  editions: []",
        ] {
            let yaml = format!("source:\n  {source}\n");
            assert!(
                serde_norway::from_str::<GeoIpConfig>(&yaml).is_err(),
                "accepted: {source}"
            );
        }
    }

    #[test]
    fn deserialize_file_mode() {
        let yaml = r"
enabled: true
source:
  mode: file
  city_path: /opt/geoip/GeoLite2-City.mmdb
  asn_path: /opt/geoip/GeoLite2-ASN.mmdb
refresh_interval_hours: 0
";
        let cfg: GeoIpConfig = serde_norway::from_str(yaml).unwrap();
        assert!(cfg.enabled);
        assert!(matches!(cfg.source, GeoIpSource::File { .. }));
        if let GeoIpSource::File {
            city_path,
            asn_path,
        } = &cfg.source
        {
            assert_eq!(city_path, "/opt/geoip/GeoLite2-City.mmdb");
            assert_eq!(asn_path.as_deref(), Some("/opt/geoip/GeoLite2-ASN.mmdb"));
        }
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn deserialize_url_mode() {
        let yaml = r#"
enabled: true
source:
  mode: url
  city_url: "https://mirror.example.com/GeoLite2-City.mmdb"
"#;
        let cfg: GeoIpConfig = serde_norway::from_str(yaml).unwrap();
        assert!(matches!(cfg.source, GeoIpSource::Url { .. }));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn deserialize_maxmind_account_mode() {
        let yaml = r#"
enabled: true
source:
  mode: maxmind_account
  account_id: "123456"
  license_key: "test-key"
"#;
        let cfg: GeoIpConfig = serde_norway::from_str(yaml).unwrap();
        assert!(matches!(cfg.source, GeoIpSource::MaxMindAccount { .. }));
        if let GeoIpSource::MaxMindAccount { edition_ids, .. } = &cfg.source {
            assert_eq!(edition_ids.len(), 2);
        }
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_empty_city_path() {
        let cfg = GeoIpConfig {
            enabled: true,
            source: GeoIpSource::File {
                city_path: String::new(),
                asn_path: None,
            },
            refresh_interval_hours: 0,
            database_dir: "/tmp".to_string(),
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_empty_account_id() {
        let cfg = GeoIpConfig {
            enabled: true,
            source: GeoIpSource::MaxMindAccount {
                account_id: String::new(),
                license_key: "key".to_string(),
                edition_ids: default_editions(),
            },
            refresh_interval_hours: 24,
            database_dir: "/tmp".to_string(),
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_empty_city_url() {
        let cfg = GeoIpConfig {
            enabled: true,
            source: GeoIpSource::Url {
                city_url: String::new(),
                asn_url: None,
            },
            refresh_interval_hours: 24,
            database_dir: "/tmp".to_string(),
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn default_values() {
        assert_eq!(default_refresh_hours(), 24);
        assert_eq!(default_db_dir(), "/var/lib/ebpfsentinel/geoip");
        assert_eq!(default_editions().len(), 2);
    }

    #[test]
    fn a_download_mode_needs_a_directory_and_a_period() {
        let source = GeoIpSource::Url {
            city_url: "https://mirror.example/city.mmdb".to_string(),
            asn_url: None,
        };
        let no_dir = GeoIpConfig {
            enabled: true,
            source: source.clone(),
            refresh_interval_hours: 24,
            database_dir: String::new(),
        };
        assert!(no_dir.validate().is_err());
        let no_period = GeoIpConfig {
            enabled: true,
            source,
            refresh_interval_hours: 0,
            database_dir: "/tmp".to_string(),
        };
        assert!(no_period.validate().is_err());
    }
}
