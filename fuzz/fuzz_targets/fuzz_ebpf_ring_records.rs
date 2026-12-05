#![no_main]

//! The records the cgroup, LSM and tracepoint programs push into their ring
//! buffers, decoded the way the readers in `adapters::ebpf` decode them: a
//! length check, an unaligned read of the `#[repr(C)]` record, then the
//! adapter's own `parse`. The first byte picks the record, the rest is the
//! record as the ring would hand it over.

use core::mem::size_of;

use adapters::ebpf::{
    exec_network, host_refuse, process_event_reader, tamper_guard, workload_dns_reader,
    workload_event_reader, write_refusal,
};
use ebpf_common::exec_network::ExecNetEvent;
use ebpf_common::host_refuse::HostRefuseEvent;
use ebpf_common::process::ProcessEvent;
use ebpf_common::signal::SignalEvent;
use ebpf_common::tamper_guard::TamperGuardEvent;
use ebpf_common::workload_policy::{WorkloadDenialEvent, WorkloadDnsEvent};
use ebpf_common::write_refusal::WriteRefusalEvent;
use libfuzzer_sys::fuzz_target;

/// Read one `T` off the front of `bytes`, or nothing for a short record, the
/// way every ring reader does.
fn record<T: Copy>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: the length is checked above, every type read here is
    // `#[repr(C)]` plain data valid for any bit pattern, and the read is
    // unaligned because a ring buffer guarantees no alignment.
    Some(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, bytes)) = data.split_first() else {
        return;
    };
    match selector % 8 {
        // tracepoint-process: exec, fork, exit.
        0 => {
            if let Some(raw) = record::<ProcessEvent>(bytes) {
                let _ = format!("{:?}", process_event_reader::parse(&raw));
            }
        }
        // lsm-exec-network: a refused or reported socket open.
        1 => {
            if let Some(raw) = record::<ExecNetEvent>(bytes) {
                let _ = format!("{:?}", exec_network::parse(&raw));
            }
        }
        // cgroup-workload-firewall: a denial at connect, sendmsg or bind.
        2 => {
            if let Some(raw) = record::<WorkloadDenialEvent>(bytes) {
                let _ = format!("{:?}", workload_event_reader::parse(&raw));
            }
        }
        // cgroup-workload-firewall: a DNS query or answer seen for a workload.
        3 => {
            if let Some(raw) = record::<WorkloadDnsEvent>(bytes) {
                let _ = format!("{:?}", workload_dns_reader::parse(&raw));
            }
        }
        // lsm-write-refusal: with and without a watched directory known.
        4 => {
            if let Some(raw) = record::<WriteRefusalEvent>(bytes) {
                let _ = format!("{:?}", write_refusal::parse(&raw, None));
                let dir = String::from_utf8_lossy(bytes).into_owned();
                let _ = format!("{:?}", write_refusal::parse(&raw, Some(dir)));
            }
        }
        // lsm-tamper-guard: a refused signal, trace, unlink, rename or cgroup
        // write, with and without the protected path known, and the alert
        // message it becomes.
        5 => {
            if let Some(raw) = record::<TamperGuardEvent>(bytes) {
                if let Some(refusal) = tamper_guard::parse(&raw, None) {
                    let _ = refusal.message();
                }
                let path = String::from_utf8_lossy(bytes).into_owned();
                if let Some(refusal) = tamper_guard::parse(&raw, Some(path)) {
                    let _ = refusal.message();
                }
            }
        }
        // tracepoint-signal: read whole and handed on as is.
        6 => {
            if let Some(raw) = record::<HostRefuseEvent>(bytes) {
                let _ = format!("{:?}", host_refuse::parse(&raw, &Default::default()));
                // The same record with its executables named, so the lookup
                // of a device and inode runs on what the bytes carry.
                let mut names = host_refuse::RefusalNames::new();
                names.insert((raw.subject_ino, raw.subject_dev), "/subject".to_string());
                names.insert((raw.object, raw.object_dev), "/object".to_string());
                let _ = format!("{:?}", host_refuse::parse(&raw, &names));
            }
        }
        _ => {
            if let Some(raw) = record::<SignalEvent>(bytes) {
                let _ = format!("{raw:?}");
            }
        }
    }
});
