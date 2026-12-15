pub mod alert_service;
pub mod interceptor;
pub mod server;

use std::collections::HashMap;

use domain::error_code::ErrorCode;
use tonic::Status;
use tonic_types::{ErrorDetails, StatusExt};

/// The `ErrorInfo` domain every refusal of the agent's gRPC API carries.
pub const ERROR_DOMAIN: &str = "docs.ebpfsentinel.io";

/// A refused call carrying its catalogue code in the status details, as a
/// `google.rpc.ErrorInfo` whose `reason` is the code and whose `doc`
/// metadata is the page that explains it.
pub fn coded_status(grpc: tonic::Code, code: ErrorCode, message: impl Into<String>) -> Status {
    let metadata = HashMap::from([("doc".to_string(), code.doc_url())]);
    Status::with_error_details(
        grpc,
        message,
        ErrorDetails::with_error_info(code.as_str(), ERROR_DOMAIN, metadata),
    )
}

/// Generated protobuf types and tonic service stubs.
#[allow(clippy::doc_markdown, clippy::default_trait_access)]
pub mod proto {
    tonic::include_proto!("ebpfsentinel.v1");

    /// File descriptor set for tonic-reflection service discovery.
    pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("ebpfsentinel.v1");
}
