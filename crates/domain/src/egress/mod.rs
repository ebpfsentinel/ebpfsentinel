//! Where the agent may open an outbound connection on its own initiative.
//!
//! One rule, asked by every outbound path that fetches or posts to an address
//! the configuration names: threat intelligence feeds, DNS blocklists, the
//! `CrowdSec` local API and alert notifications. By default it refuses
//! loopback, private, link-local, unspecified, multicast and broadcast
//! addresses, `localhost` and `*.internal`. `egress.allow_private` opens the
//! ranges and names it lists and nothing else: link-local addresses and the
//! cloud metadata endpoints stay refused whatever is listed, and loopback
//! opens only through an entry naming a loopback address or `localhost`
//! exactly.
//!
//! The literal check a configuration is held to at load and the check a
//! guarded client makes on every resolved address ask the same
//! [`EgressPolicy`], so they cannot disagree.

pub mod entity;
pub mod error;

pub use entity::{EgressEntry, EgressPolicy, METADATA_HOSTS};
pub use error::EgressRefusal;
