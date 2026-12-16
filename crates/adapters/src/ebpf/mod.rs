pub mod attach_inspect;
pub mod bpf_guard;
pub mod bpf_token;
pub mod capabilities;
pub mod capability_report;
pub mod tamper_guard;
// NOTE: `netkit` uses raw BPF_LINK_CREATE syscall - the module itself
// has #[allow(unsafe_code)] at the top.
pub mod attribution_attach;
pub mod clusterip;
pub mod config_flags_manager;
pub mod connect_redirect;
pub mod connection_limits;
pub mod conntrack_map_manager;
pub mod crypto_attach;
pub mod datapath_trace;
pub mod degraded_kfuncs;
pub mod dlp_attach;
pub mod dlp_budget;
pub mod dlp_event_reader;
pub mod dlp_record;
pub mod dlp_scope;
pub mod dns_event_reader;
pub mod drop_reason;
pub mod ebpf_map_write_adapter;
pub mod event_reader;
pub mod exec_digest;
pub mod exec_network;
pub mod feature_gates;
pub mod file_kfunc_probe;
pub mod helper_probe;
pub mod host_refuse;
pub mod ids_map_manager;
pub mod ids_mirror_map_manager;
pub mod ids_workload_scope;
pub mod ipset_map_manager;
pub mod kernel_probe;
pub mod kfunc;
pub mod kfunc_attach;
pub mod kfunc_feature_probe;
pub mod kfunc_loader;
pub mod l7_denied_flows;
pub mod l7_edge_list;
pub mod l7_ports_manager;
pub mod lb_map_manager;
pub mod link_handover;
pub mod link_pin;
pub mod link_watcher;
pub mod load_failure;
pub mod load_measure;
pub mod loader;
pub mod lpm_coordinator;
pub mod lsm_probe;
pub mod map_batch;
pub mod map_fill;
pub mod map_freeze;
pub mod map_manager;
pub mod map_sizing;
pub mod map_store;
pub mod metrics_reader;
pub mod nat_map_manager;
pub mod nat_reverse_manager;
pub mod netkit;
pub mod netpol_map_manager;
pub mod pidns;
pub mod port_table;
pub mod preload;
pub mod process_attach;
pub mod process_event_reader;
pub mod prog_signing_probe;
pub mod prog_test_run;
pub mod program_name;
pub mod qos_cgroup_shaping;
pub mod qos_map_manager;
pub mod quarantine_map_manager;
pub mod ratelimit_lpm_manager;
pub mod ratelimit_map_manager;
pub mod ringbuf_observer;
pub mod self_binding_manager;
pub mod signal_attach;
pub mod signal_map_manager;
pub mod signal_task;
pub mod socket_identity_reader;
pub mod superblock;
pub mod tcp_health;
pub mod tcx_order;
pub mod tenant_cgroup_map_manager;
pub mod tenant_ifindex_map_manager;
pub mod tenant_subnet_map_manager;
pub mod tenant_vlan_map_manager;
pub mod threatintel_map_manager;
pub mod token_bootstrap;
pub mod vip_map_manager;
pub mod workload_dns_reader;
pub mod workload_event_reader;
pub mod workload_firewall_attach;
pub mod workload_policy_map_manager;
pub mod write_refusal;
pub mod xdp_pull_probe;
pub mod zone_map_manager;

pub use attach_inspect::{
    AttachBlock, NetlinkFqInstaller, NetlinkQdiscReader, XDP_ATTACH_MODES, XdpAttachMode,
    XdpAttachment, blocked_attaches, clear_all_blocks as clear_attach_blocks, xdp_attachment,
};
pub use attribution_attach::{ATTRIBUTION_JOIN_HOOK, AttributionAttacher, AttributionStatus};
pub use bpf_token::{
    BPF_F_TOKEN_FD, BpfTokenError, TokenCreateAttr, create_enterprise_token, create_token,
    global_token_fd, open_bpffs_dir, set_global_token_fd as set_bpf_token_fd,
};
pub use config_flags_manager::{
    AmpProtectConfigManager, ConfigFlagsManager, DdosConnTrackConfigManager, DdosSynConfigManager,
    IcmpConfigManager, InterfaceGroupsManager, ScrubConfigManager,
};
pub use conntrack_map_manager::ConnTrackMapManager;
pub use dlp_attach::{
    AttachedUprobe, DLP_ATTACH_POLL_INTERVAL, DlpUprobeAttacher, ReconcileOutcome, TargetScope,
    UPROBE_OWNER_EXTENDED_TLS, UPROBE_OWNER_SCAN, UprobeTarget, attached_uprobes,
    clear_uprobe_inventory, push_ktls_iter_offsets, push_sock_offsets,
};
pub use dlp_event_reader::DlpEventReader;
pub use dlp_scope::{
    DlpScopeMapManager, ResolvedScope, ScopedCgroup, push_dlp_scope, resolve_cgroup_scope,
};
pub use dns_event_reader::DnsEventReader;
pub use ebpf_map_write_adapter::EbpfMapWriteAdapter;
pub use event_reader::{CAPTURE_EVENTS_MAP, EventReader};
pub use feature_gates::Feature as FirewallFeature;
pub use helper_probe::{
    HelperReport, HelperSupport, MissingHelper, ProbeStatus, ProbeType,
    cached as cached_kernel_helpers, init_cached as init_kernel_helpers,
    run as probe_kernel_helpers,
};
pub use ids_map_manager::IdsMapManager;
pub use ids_mirror_map_manager::IdsMirrorMapManager;
pub use ids_workload_scope::{IdsWorkloadScopeMaps, cgroup_id_of};
pub use ipset_map_manager::IpSetMapManager;
pub use kernel_probe::{
    KernelFeatures, KernelProbeError, MIN_KERNEL_MAJOR, MIN_KERNEL_MINOR,
    probe as probe_kernel_features, probe_from as probe_kernel_features_from,
    upgrade_hint as kernel_upgrade_hint,
};
pub use kfunc::set_module_btf_fd;
pub use kfunc_loader::signed as signed_loader;
pub use l7_denied_flows::L7DeniedFlowsMap;
pub use l7_edge_list::L7EdgeList;
pub use l7_ports_manager::L7PortsManager;
pub use lb_map_manager::LbMapManager;
pub use loader::{DEFAULT_BPF_PIN_PATH, EbpfLoader, xdp_mode_to_flags};
pub use lpm_coordinator::LpmCoordinator;
pub use lsm_probe::BpfLsmStatus;
pub use map_fill::{
    MapFill, clear_all as clear_map_fills, measure as map_fills, register as register_map_fills,
};
pub use map_manager::FirewallMapManager;
pub use metrics_reader::MetricsReader;
pub use nat_map_manager::NatMapManager;
pub use nat_reverse_manager::NatReverseMapManager;
pub use netpol_map_manager::NetpolMapManager;
pub use process_attach::{ProcessTracingAttacher, ProcessTracingStatus};
pub use process_event_reader::ProcessEventReader;
pub use program_name::published_program_name;
pub use qos_cgroup_shaping::QosCgroupShapingMaps;
pub use qos_map_manager::{QosMapManager, write_dscp_untrusted};
pub use quarantine_map_manager::{QuarantineMapManager, QuarantineStatus};
pub use ratelimit_lpm_manager::RateLimitLpmManager;
pub use ratelimit_map_manager::RateLimitMapManager;
pub use ringbuf_observer::{RingBufObserver, datapath_idle_for, last_drain_pass_ns};
pub use self_binding_manager::SelfBindingManager;
pub use signal_attach::{SignalAttacher, SignalStatus};
pub use signal_map_manager::SignalMapManager;
pub use socket_identity_reader::EbpfSocketIdentityReader;
pub use tenant_cgroup_map_manager::TenantCgroupMapManager;
pub use tenant_ifindex_map_manager::TenantIfindexMapManager;
pub use tenant_subnet_map_manager::TenantSubnetMapManager;
pub use tenant_vlan_map_manager::TenantVlanMapManager;
pub use threatintel_map_manager::{SharedThreatIntelTables, ThreatIntelMapManager};
pub use token_bootstrap::{
    BootstrapError, BpfLoadingHandle, BpfTokenPolicy, bootstrap as bootstrap_bpf,
    bootstrap_with_kernel,
};
pub use vip_map_manager::VipMapManager;
pub use workload_dns_reader::WorkloadDnsReader;
pub use workload_event_reader::WorkloadEventReader;
pub use zone_map_manager::ZoneMapManager;
