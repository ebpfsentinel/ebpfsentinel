//! Adapters backed by the warden control plane. The rootless agent loads its own
//! eBPF but brokers the host-netns operations it cannot perform from its user
//! namespace - gratuitous ARP, the gateway ICMP probe, packet capture, and
//! cross-container uprobe attach - to the privileged warden over its typed
//! `AF_UNIX` protocol.

pub mod arp;
pub mod attribution;
pub mod file_watch;
pub mod hidden_ports;
pub mod hidden_processes;
pub mod icmp_probe;
pub mod network_programs;
pub mod package_inventory;
pub mod packet_sockets;
pub mod pcap;
pub mod pod_tc;
pub mod resolver_socket;
pub mod tpm_evidence;
pub mod tpm_measure;
pub mod uprobe;
