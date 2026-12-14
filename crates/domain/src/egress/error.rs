use thiserror::Error;

/// Why an address, a URL or an `egress.allow_private` entry is refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EgressRefusal {
    #[error("url must use http:// or https:// scheme")]
    Scheme,

    #[error("url has empty host")]
    EmptyHost,

    #[error("url uses a non-canonical numeric host encoding")]
    NumericEncoding,

    #[error(
        "url must not target a loopback or private address unless egress.allow_private lists it"
    )]
    PrivateAddress,

    #[error(
        "url must not target localhost or an .internal name unless egress.allow_private lists it"
    )]
    PrivateName,

    #[error(
        "url must not target a link-local, unspecified, multicast or broadcast address, or a cloud metadata endpoint"
    )]
    NeverOpened,

    #[error("egress.allow_private entry '{0}' is not an address, a CIDR, a host name or *.domain")]
    InvalidEntry(String),

    #[error(
        "egress.allow_private entry '{0}' covers link-local addresses or a cloud metadata endpoint, which are never opened"
    )]
    CoversMetadata(String),

    #[error(
        "egress.allow_private entry '{0}' is a loopback range: loopback opens only by naming the address or localhost exactly"
    )]
    LoopbackRange(String),

    #[error(
        "egress.allow_private entry '{0}' names an unspecified, multicast or broadcast address, which is never opened"
    )]
    NeverOpenedEntry(String),
}

impl EgressRefusal {
    /// The refusal without the entry it names, for a caller whose error type
    /// carries a static message.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Scheme => "url must use http:// or https:// scheme",
            Self::EmptyHost => "url has empty host",
            Self::NumericEncoding => "url uses a non-canonical numeric host encoding",
            Self::PrivateAddress => {
                "url must not target a loopback or private address unless egress.allow_private lists it"
            }
            Self::PrivateName => {
                "url must not target localhost or an .internal name unless egress.allow_private lists it"
            }
            Self::NeverOpened => {
                "url must not target a link-local, unspecified, multicast or broadcast address, or a cloud metadata endpoint"
            }
            Self::InvalidEntry(_) => {
                "egress.allow_private entry is not an address, a CIDR, a host name or *.domain"
            }
            Self::CoversMetadata(_) => {
                "egress.allow_private entry covers link-local addresses or a cloud metadata endpoint"
            }
            Self::LoopbackRange(_) => {
                "egress.allow_private entry is a loopback range: name the address or localhost exactly"
            }
            Self::NeverOpenedEntry(_) => {
                "egress.allow_private entry names an unspecified, multicast or broadcast address"
            }
        }
    }
}
