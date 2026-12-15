//! The entries. A code is added at the end of its prefix, never renumbered,
//! never reused; one that stops being emitted is marked retired and stays.

use super::{ErrorCode, ErrorEntry};

// ── Kernel and host ──────────────────────────────────────────────────

/// The running kernel is below the agent's floor.
pub const KRN_KERNEL_BELOW_FLOOR: ErrorCode = ErrorCode::new("KRN-001");
/// The kernel release could not be read or parsed.
pub const KRN_KERNEL_VERSION_UNREADABLE: ErrorCode = ErrorCode::new("KRN-002");
/// No BPF token: the delegated bpffs is missing, so no eBPF loads.
pub const KRN_BPF_TOKEN_UNAVAILABLE: ErrorCode = ErrorCode::new("KRN-003");
/// A capability rests on the BPF LSM, which is not active.
pub const KRN_BPF_LSM_INACTIVE: ErrorCode = ErrorCode::new("KRN-004");
/// A capability the kernel was built without.
pub const KRN_CAPABILITY_NOT_BUILT: ErrorCode = ErrorCode::new("KRN-005");
/// A capability nothing on this host could ask about.
pub const KRN_CAPABILITY_NOT_PROBED: ErrorCode = ErrorCode::new("KRN-006");
/// A capability the kernel declares and refused.
pub const KRN_CAPABILITY_REFUSED: ErrorCode = ErrorCode::new("KRN-007");
/// Another agent holds the state directory.
pub const KRN_STATE_DIRECTORY_HELD: ErrorCode = ErrorCode::new("KRN-008");

// ── Configuration ────────────────────────────────────────────────────

/// The configuration file could not be read.
pub const CFG_FILE_UNREADABLE: ErrorCode = ErrorCode::new("CFG-001");
/// A file holding configuration or a key is readable by anyone.
pub const CFG_FILE_EXPOSED: ErrorCode = ErrorCode::new("CFG-002");
/// The text is not valid YAML.
pub const CFG_YAML_INVALID: ErrorCode = ErrorCode::new("CFG-003");
/// A key the configuration does not have.
pub const CFG_UNKNOWN_KEY: ErrorCode = ErrorCode::new("CFG-004");
/// A value of the wrong type for its key.
pub const CFG_TYPE_MISMATCH: ErrorCode = ErrorCode::new("CFG-005");
/// A value of the right type its key does not accept.
pub const CFG_VALUE_REFUSED: ErrorCode = ErrorCode::new("CFG-006");
/// A required key is absent.
pub const CFG_KEY_MISSING: ErrorCode = ErrorCode::new("CFG-007");
/// A hot reload was refused and the running configuration kept.
pub const CFG_RELOAD_REFUSED: ErrorCode = ErrorCode::new("CFG-008");
/// A section name the configuration does not have.
pub const CFG_SECTION_UNKNOWN: ErrorCode = ErrorCode::new("CFG-009");
/// The submitted document does not carry the section it was sent for.
pub const CFG_SECTION_MISSING: ErrorCode = ErrorCode::new("CFG-010");
/// A masked value with no value behind it in the file.
pub const CFG_MASK_UNRESOLVED: ErrorCode = ErrorCode::new("CFG-011");
/// Configuration writes are not enabled on this agent.
pub const CFG_WRITES_DISABLED: ErrorCode = ErrorCode::new("CFG-012");

// ── eBPF load ────────────────────────────────────────────────────────

/// A program's object file could not be read from the eBPF directory.
pub const EBPF_OBJECT_UNREADABLE: ErrorCode = ErrorCode::new("EBPF-001");
/// A program calls a helper this kernel does not offer for its type.
pub const EBPF_HELPER_MISSING: ErrorCode = ErrorCode::new("EBPF-002");
/// The verifier refused a program.
pub const EBPF_VERIFIER_REFUSED: ErrorCode = ErrorCode::new("EBPF-003");
/// The kernel refused to create a map.
pub const EBPF_MAP_REFUSED: ErrorCode = ErrorCode::new("EBPF-004");
/// A loaded program could not be attached to its hook.
pub const EBPF_ATTACH_REFUSED: ErrorCode = ErrorCode::new("EBPF-005");
/// A program calls kfuncs of a kernel module that is not loaded.
pub const EBPF_MODULE_NOT_LOADED: ErrorCode = ErrorCode::new("EBPF-006");
/// The warden's guard refused an unsigned program load.
pub const EBPF_LOAD_UNSIGNED: ErrorCode = ErrorCode::new("EBPF-007");
/// An object did not parse or relocate against this kernel.
pub const EBPF_OBJECT_MALFORMED: ErrorCode = ErrorCode::new("EBPF-008");
/// Any other failure while loading or wiring a program.
pub const EBPF_LOAD_FAILED: ErrorCode = ErrorCode::new("EBPF-009");

// ── API ──────────────────────────────────────────────────────────────

/// The call carries no valid credential.
pub const AUTHENTICATION_REQUIRED: ErrorCode = ErrorCode::new("API-001");
/// The caller's role does not allow this call.
pub const INSUFFICIENT_ROLE: ErrorCode = ErrorCode::new("API-002");
/// The call names a namespace outside the caller's scope.
pub const NAMESPACE_FORBIDDEN: ErrorCode = ErrorCode::new("API-003");
/// The call asks about traffic outside the caller's namespaces.
pub const NAMESPACE_TRAFFIC_FORBIDDEN: ErrorCode = ErrorCode::new("API-004");
/// The agent refused the operation to this caller.
pub const PERMISSION_DENIED: ErrorCode = ErrorCode::new("API-005");
/// The caller sent more requests than the API accepts.
pub const TOO_MANY_REQUESTS: ErrorCode = ErrorCode::new("API-006");
/// The agent failed serving the call; the detail is in its log.
pub const INTERNAL_ERROR: ErrorCode = ErrorCode::new("API-007");
/// The agent is not ready to serve the call.
pub const SERVICE_UNAVAILABLE: ErrorCode = ErrorCode::new("API-008");
/// The call needs a section this agent does not run.
pub const SERVICE_NOT_AVAILABLE: ErrorCode = ErrorCode::new("API-009");
/// A value of the request did not validate.
pub const VALIDATION_ERROR: ErrorCode = ErrorCode::new("API-010");
/// The request could not be read.
pub const INVALID_REQUEST: ErrorCode = ErrorCode::new("API-011");
/// The resource the call names does not exist.
pub const NOT_FOUND: ErrorCode = ErrorCode::new("API-012");
/// No rule has the identifier the call names.
pub const RULE_NOT_FOUND: ErrorCode = ErrorCode::new("API-013");
/// A rule with that identifier already exists.
pub const DUPLICATE_RULE: ErrorCode = ErrorCode::new("API-014");
/// The rule sent does not validate.
pub const INVALID_RULE: ErrorCode = ErrorCode::new("API-015");
/// No alert has the identifier the call names.
pub const ALERT_NOT_FOUND: ErrorCode = ErrorCode::new("API-016");
/// The triage sent for an alert does not validate.
pub const INVALID_TRIAGE: ErrorCode = ErrorCode::new("API-017");
/// The status filter or value is not one the API knows.
pub const INVALID_STATUS: ErrorCode = ErrorCode::new("API-018");
/// The severity is not one the API knows.
pub const INVALID_SEVERITY: ErrorCode = ErrorCode::new("API-019");
/// No learning session has the identifier the call names.
pub const LEARNING_NOT_FOUND: ErrorCode = ErrorCode::new("API-020");
/// A learning session is already running.
pub const LEARNING_ALREADY_RUNNING: ErrorCode = ErrorCode::new("API-021");
/// The learning session request does not validate.
pub const INVALID_LEARNING_REQUEST: ErrorCode = ErrorCode::new("API-022");
/// No zone has the name the call names.
pub const ZONE_NOT_FOUND: ErrorCode = ErrorCode::new("API-023");
/// No zone policy has the identifier the call names.
pub const ZONE_POLICY_NOT_FOUND: ErrorCode = ErrorCode::new("API-024");
/// The zone change conflicts with one already defined.
pub const ZONE_CONFLICT: ErrorCode = ErrorCode::new("API-025");
/// The zone or zone policy sent does not validate.
pub const ZONE_INVALID: ErrorCode = ErrorCode::new("API-026");
/// No gateway has the identifier the call names.
pub const GATEWAY_NOT_FOUND: ErrorCode = ErrorCode::new("API-027");
/// A gateway with that identifier already exists.
pub const GATEWAY_CONFLICT: ErrorCode = ErrorCode::new("API-028");
/// The gateway identifier is malformed.
pub const INVALID_GATEWAY_ID: ErrorCode = ErrorCode::new("API-029");
/// The routing policy sent does not validate.
pub const INVALID_ROUTE_POLICY: ErrorCode = ErrorCode::new("API-030");
/// No packet capture has the identifier the call names.
pub const CAPTURE_NOT_FOUND: ErrorCode = ErrorCode::new("API-031");
/// A capture is already running for that request.
pub const CAPTURE_CONFLICT: ErrorCode = ErrorCode::new("API-032");
/// No IPS rule has the identifier the call names.
pub const IPS_RULE_NOT_FOUND: ErrorCode = ErrorCode::new("API-033");
/// The address is not on the IPS blacklist.
pub const IPS_BLACKLIST_ENTRY_NOT_FOUND: ErrorCode = ErrorCode::new("API-034");
/// The IPS blacklist entry sent does not validate.
pub const IPS_BLACKLIST_ERROR: ErrorCode = ErrorCode::new("API-035");
/// The kernel table had no room for the blacklist entry.
pub const BLACKLIST_NOT_INSTALLED: ErrorCode = ErrorCode::new("API-036");
/// No pattern has the identifier the call names.
pub const PATTERN_NOT_FOUND: ErrorCode = ErrorCode::new("API-037");
/// The pattern sent does not compile or validate.
pub const INVALID_PATTERN: ErrorCode = ErrorCode::new("API-038");
/// No process has the identifier the call names.
pub const PROCESS_NOT_FOUND: ErrorCode = ErrorCode::new("API-039");
/// No response action has the identifier the call names.
pub const RESPONSE_NOT_FOUND: ErrorCode = ErrorCode::new("API-040");
/// No investigation root has the identifier the call names.
pub const ROOT_NOT_FOUND: ErrorCode = ErrorCode::new("API-041");
/// No overlay entry has the identifier the call names.
pub const OVERLAY_ENTRY_NOT_FOUND: ErrorCode = ErrorCode::new("API-042");
/// The overlay entry names no target.
pub const OVERLAY_TARGET_REQUIRED: ErrorCode = ErrorCode::new("API-043");
/// The address is malformed.
pub const INVALID_IP: ErrorCode = ErrorCode::new("API-044");
/// The network prefix is malformed.
pub const INVALID_PREFIX: ErrorCode = ErrorCode::new("API-045");
/// The scope is not one the API knows.
pub const INVALID_SCOPE: ErrorCode = ErrorCode::new("API-046");
/// The time window is malformed or out of range.
pub const INVALID_WINDOW: ErrorCode = ErrorCode::new("API-047");
/// The trace request does not validate.
pub const INVALID_TRACE: ErrorCode = ErrorCode::new("API-048");
/// The policy identifier is malformed.
pub const INVALID_POLICY_ID: ErrorCode = ErrorCode::new("API-049");
/// The attestation nonce is malformed.
pub const INVALID_NONCE: ErrorCode = ErrorCode::new("API-050");
/// The Kubernetes manifests sent could not be read.
pub const INVALID_MANIFESTS: ErrorCode = ErrorCode::new("API-051");
/// The credential sent could not be read or verified.
pub const INVALID_CREDENTIAL: ErrorCode = ErrorCode::new("API-052");
/// The response action could not be enforced.
pub const ENFORCEMENT_FAILED: ErrorCode = ErrorCode::new("API-053");
/// The external alias content was refused.
pub const SET_EXTERNAL_FAILED: ErrorCode = ErrorCode::new("API-054");
/// The format asked for is not one the API offers.
pub const UNKNOWN_FORMAT: ErrorCode = ErrorCode::new("API-055");
/// The call names no workload.
pub const WORKLOAD_NOT_NAMED: ErrorCode = ErrorCode::new("API-056");
/// A refresh is already running.
pub const REFRESH_IN_PROGRESS: ErrorCode = ErrorCode::new("API-057");
/// The agent runs without a configuration file to write to.
pub const NO_CONFIG_FILE: ErrorCode = ErrorCode::new("API-058");
/// A configuration document was refused; each reason is listed.
pub const INVALID_CONFIG: ErrorCode = ErrorCode::new("API-059");
/// `agent.api_writes: refuse` makes the file the one source of truth.
pub const API_WRITES_REFUSED: ErrorCode = ErrorCode::new("API-060");
/// The request conflicts with what the agent holds, and no more precise
/// code names the conflict.
pub const CONFLICT: ErrorCode = ErrorCode::new("API-061");
/// A well-formed request a check refused, and no more precise code names
/// the check.
pub const UNPROCESSABLE: ErrorCode = ErrorCode::new("API-062");
/// A gRPC alert stream subscriber fell behind and missed alerts.
pub const STREAM_SUBSCRIBER_BEHIND: ErrorCode = ErrorCode::new("API-063");

/// Every code the agent emits or once emitted.
pub const CATALOGUE: &[ErrorEntry] = &[
    ErrorEntry::new("KRN-001", "kernel", "Kernel below the agent's floor"),
    ErrorEntry::new("KRN-002", "kernel", "Kernel version unreadable"),
    ErrorEntry::new("KRN-003", "kernel", "BPF token unavailable"),
    ErrorEntry::new("KRN-004", "kernel", "BPF LSM not active"),
    ErrorEntry::new("KRN-005", "kernel", "Capability not built into the kernel"),
    ErrorEntry::new("KRN-006", "kernel", "Capability not probed on this host"),
    ErrorEntry::new("KRN-007", "kernel", "Capability refused by the kernel"),
    ErrorEntry::new("KRN-008", "kernel", "State directory held by another agent"),
    ErrorEntry::new("CFG-001", "configuration", "Configuration file unreadable"),
    ErrorEntry::new("CFG-002", "configuration", "File readable by anyone"),
    ErrorEntry::new("CFG-003", "configuration", "Invalid YAML"),
    ErrorEntry::new("CFG-004", "configuration", "Unknown configuration key"),
    ErrorEntry::new("CFG-005", "configuration", "Value of the wrong type"),
    ErrorEntry::new("CFG-006", "configuration", "Value refused by its key"),
    ErrorEntry::new("CFG-007", "configuration", "Required key missing"),
    ErrorEntry::new("CFG-008", "configuration", "Hot reload refused"),
    ErrorEntry::new("CFG-009", "configuration", "Unknown configuration section"),
    ErrorEntry::new(
        "CFG-010",
        "configuration",
        "Section missing from the document",
    ),
    ErrorEntry::new(
        "CFG-011",
        "configuration",
        "Masked value with nothing behind it",
    ),
    ErrorEntry::new("CFG-012", "configuration", "Configuration writes disabled"),
    ErrorEntry::new("EBPF-001", "ebpf", "eBPF object unreadable"),
    ErrorEntry::new("EBPF-002", "ebpf", "Helper missing on this kernel"),
    ErrorEntry::new("EBPF-003", "ebpf", "Program refused by the verifier"),
    ErrorEntry::new("EBPF-004", "ebpf", "Map creation refused"),
    ErrorEntry::new("EBPF-005", "ebpf", "Attach refused"),
    ErrorEntry::new("EBPF-006", "ebpf", "Kernel module not loaded"),
    ErrorEntry::new("EBPF-007", "ebpf", "Unsigned program load refused"),
    ErrorEntry::new("EBPF-008", "ebpf", "eBPF object malformed for this kernel"),
    ErrorEntry::new("EBPF-009", "ebpf", "eBPF load failed"),
    ErrorEntry::api("API-001", 401, "Authentication required"),
    ErrorEntry::api("API-002", 403, "Role does not allow this call"),
    ErrorEntry::api("API-003", 403, "Namespace outside the caller's scope"),
    ErrorEntry::api("API-004", 403, "Traffic outside the caller's namespaces"),
    ErrorEntry::api("API-005", 403, "Permission denied"),
    ErrorEntry::api("API-006", 429, "Too many requests"),
    ErrorEntry::api("API-007", 500, "Internal error"),
    ErrorEntry::api("API-008", 503, "Agent not ready"),
    ErrorEntry::api("API-009", 404, "Section not enabled on this agent"),
    ErrorEntry::api("API-010", 400, "Request refused by validation"),
    ErrorEntry::api("API-011", 400, "Malformed request"),
    ErrorEntry::api("API-012", 404, "Resource not found"),
    ErrorEntry::api("API-013", 404, "Rule not found"),
    ErrorEntry::api("API-014", 409, "Rule already exists"),
    ErrorEntry::api("API-015", 400, "Invalid rule"),
    ErrorEntry::api("API-016", 404, "Alert not found"),
    ErrorEntry::api("API-017", 400, "Invalid triage"),
    ErrorEntry::api("API-018", 400, "Invalid status"),
    ErrorEntry::api("API-019", 400, "Invalid severity"),
    ErrorEntry::api("API-020", 404, "Learning session not found"),
    ErrorEntry::api("API-021", 409, "Learning session already running"),
    ErrorEntry::api("API-022", 400, "Invalid learning request"),
    ErrorEntry::api("API-023", 404, "Zone not found"),
    ErrorEntry::api("API-024", 404, "Zone policy not found"),
    ErrorEntry::api("API-025", 409, "Zone conflict"),
    ErrorEntry::api("API-026", 400, "Invalid zone"),
    ErrorEntry::api("API-027", 404, "Gateway not found"),
    ErrorEntry::api("API-028", 409, "Gateway conflict"),
    ErrorEntry::api("API-029", 400, "Invalid gateway identifier"),
    ErrorEntry::api("API-030", 400, "Invalid routing policy"),
    ErrorEntry::api("API-031", 404, "Capture not found"),
    ErrorEntry::api("API-032", 409, "Capture conflict"),
    ErrorEntry::api("API-033", 404, "IPS rule not found"),
    ErrorEntry::api("API-034", 404, "Blacklist entry not found"),
    ErrorEntry::api("API-035", 400, "Blacklist entry refused"),
    ErrorEntry::api("API-036", 507, "Blacklist entry not installed"),
    ErrorEntry::api("API-037", 404, "Pattern not found"),
    ErrorEntry::api("API-038", 400, "Invalid pattern"),
    ErrorEntry::api("API-039", 404, "Process not found"),
    ErrorEntry::api("API-040", 404, "Response not found"),
    ErrorEntry::api("API-041", 404, "Root not found"),
    ErrorEntry::api("API-042", 404, "Overlay entry not found"),
    ErrorEntry::api("API-043", 400, "Overlay target required"),
    ErrorEntry::api("API-044", 400, "Invalid address"),
    ErrorEntry::api("API-045", 400, "Invalid prefix"),
    ErrorEntry::api("API-046", 400, "Invalid scope"),
    ErrorEntry::api("API-047", 400, "Invalid window"),
    ErrorEntry::api("API-048", 400, "Invalid trace request"),
    ErrorEntry::api("API-049", 400, "Invalid policy identifier"),
    ErrorEntry::api("API-050", 400, "Invalid nonce"),
    ErrorEntry::api("API-051", 400, "Invalid manifests"),
    ErrorEntry::api("API-052", 400, "Invalid credential"),
    ErrorEntry::api("API-053", 400, "Enforcement failed"),
    ErrorEntry::api("API-054", 400, "External alias update refused"),
    ErrorEntry::api("API-055", 400, "Unknown format"),
    ErrorEntry::api("API-056", 400, "Workload not named"),
    ErrorEntry::api("API-057", 409, "Refresh in progress"),
    ErrorEntry::api("API-058", 409, "No configuration file"),
    ErrorEntry::api("API-059", 422, "Configuration document refused"),
    ErrorEntry::api("API-060", 409, "API writes refused by the configuration"),
    ErrorEntry::api("API-061", 409, "Conflict with the current state"),
    ErrorEntry::api("API-062", 422, "Request refused by a check"),
    // gRPC `DATA_LOSS`, which the gRPC status mapping reads as 500.
    ErrorEntry::api("API-063", 500, "Alert stream subscriber fell behind"),
];
