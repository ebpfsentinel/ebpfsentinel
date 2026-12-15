//! Socket attribution: who opened the flow the datapath is looking at.
//!
//! The datapath sees packets. A packet carries addresses, and on the egress
//! hook a cgroup id, and that is the whole of what a tc or XDP program can
//! know about the workload behind it. The identity exists one layer up, in the
//! task that called `connect()` or `sendmsg()`, and it exists there before the
//! first packet does.
//!
//! The cgroup socket hooks run exactly at that moment. They record the calling
//! task against the socket's cookie - the one identifier the kernel gives both
//! to a socket hook and to a packet hook holding an `skb` - so the join from a
//! flow to a process is a lookup by key rather than a walk of `/proc` and a
//! guess about timing.
//!
//! Nothing here enforces anything, and nothing here invents anything: a flow
//! with no local socket, which is every flow a router or a NAT transits,
//! resolves to nothing and carries no workload.

/// Capacity of `SOCKET_IDENTITY` unless the configuration says otherwise.
///
/// An LRU map, so a node opening more sockets than this evicts the oldest
/// rather than refusing the insert: attribution degrades to absent on the
/// coldest sockets instead of failing on the newest. The bound is the point -
/// an unbounded table of every socket a busy node ever opened is a memory
/// incident, and the memory is locked whether the slots are used or not.
pub const ATTRIBUTION_MAX_SOCKETS: u32 = 65_536;

/// How long an identity stays usable after the hook recorded it.
///
/// A socket cookie is unique for the life of the socket and is not reused
/// while it lives, so the window is not what makes the join correct. It is
/// what stops an entry that outlived its socket, and was evicted from
/// everything but this map, from naming a process for a cookie the kernel has
/// since handed to another socket. Twelve hours covers a long-lived
/// connection; past it the flow carries no workload rather than a stale one.
pub const ATTRIBUTION_IDENTITY_TTL_NS: u64 = 12 * 60 * 60 * 1_000_000_000;

/// How old a recorded identity may grow before a hook naming the same task
/// writes it again.
///
/// The sendmsg hooks fire on every datagram an unconnected socket sends, and
/// a resolver or a metrics exporter sends thousands a second through one
/// socket. Rewriting an identical entry each time costs an LRU update per
/// datagram, and since the egress join copies the stamp into `SOCKET_FLOW`,
/// a second write there too. An entry naming the same task is left alone
/// until it is this old, so a busy socket costs one lookup per datagram and
/// one write a second, and a reader's notion of when the socket was last
/// used is never more than this behind.
pub const ATTRIBUTION_REFRESH_NS: u64 = 1_000_000_000;

/// Capacity of `SOCKET_FLOW`, the index from an established five-tuple back
/// to the socket cookie.
///
/// One entry per established TCP connection, which is why it is the same
/// order as the socket table rather than a fraction of it: every connection
/// the node holds open wants to stay nameable for as long as it is in the
/// kernel's own conntrack table.
pub const ATTRIBUTION_MAX_FLOWS: u32 = 65_536;

/// Which hook recorded an identity: `cgroup/connect4` or `cgroup/connect6`.
pub const ATTRIBUTION_HOOK_CONNECT: u8 = 1;
/// Which hook recorded an identity: `cgroup/post_bind4` or `post_bind6`.
pub const ATTRIBUTION_HOOK_POST_BIND: u8 = 2;
/// Which hook recorded an identity: `cgroup/sendmsg4` or `sendmsg6`, the
/// connectionless path a datagram socket takes instead of `connect()`.
pub const ATTRIBUTION_HOOK_SENDMSG: u8 = 3;
/// Which hook recorded an identity: `sockops`, on an established connection.
pub const ATTRIBUTION_HOOK_SOCK_OPS: u8 = 4;

/// Address family of a recorded identity: `AF_INET`, as the kernel numbers it.
pub const ATTRIBUTION_FAMILY_IPV4: u8 = 2;
/// Address family of a recorded identity: `AF_INET6`.
pub const ATTRIBUTION_FAMILY_IPV6: u8 = 10;

/// Metric index: identities written by the connect hooks.
pub const ATTRIBUTION_METRIC_CONNECT: u32 = 0;
/// Metric index: identities written by the post-bind hooks.
pub const ATTRIBUTION_METRIC_POST_BIND: u32 = 1;
/// Metric index: identities written by the sendmsg hooks. A datagram whose
/// socket already names the same task, recorded less than
/// `ATTRIBUTION_REFRESH_NS` ago, writes nothing and is not counted.
pub const ATTRIBUTION_METRIC_SENDMSG: u32 = 2;
/// Metric index: identities written or refreshed by the `sockops` hook.
pub const ATTRIBUTION_METRIC_SOCK_OPS: u32 = 3;
/// Metric index: hook invocations where the socket cookie came back zero, so
/// there was no key to record the task against.
pub const ATTRIBUTION_METRIC_NO_COOKIE: u32 = 4;
/// Metric index: inserts the map refused. An LRU evicts rather than refuses,
/// so a non-zero count here is the kernel saying something other than capacity
/// went wrong.
pub const ATTRIBUTION_METRIC_INSERT_FAILED: u32 = 5;
/// Metric index: established flows indexed by their five-tuple, which is what
/// lets a connection read out of the kernel's own conntrack table name a
/// process the agent never saw a packet for.
pub const ATTRIBUTION_METRIC_FLOW: u32 = 6;
/// Metric index: sockets recorded in `LISTENING_SOCKETS` by a bind or
/// promoted there by a `listen()`.
pub const ATTRIBUTION_METRIC_LISTENER: u32 = 7;
/// Metric index: listening sockets taken out of the table because the socket
/// was closed or turned into an outgoing connection.
pub const ATTRIBUTION_METRIC_LISTENER_GONE: u32 = 8;
/// Metric index: TCP connections this node accepted, counted against the
/// local address and port they arrived on.
pub const ATTRIBUTION_METRIC_ACCEPT: u32 = 9;
/// Total number of attribution metric slots (one past the last index).
pub const ATTRIBUTION_METRIC_COUNT: u32 = 10;

/// Ceiling of the listening-socket table. A node rarely holds more than a few
/// hundred listeners; the headroom is for UDP sockets, every one of which is
/// recorded by its bind, and for a client socket that binds before it
/// connects, which sits here until its connection comes up.
pub const ATTRIBUTION_MAX_LISTENERS: u32 = 16_384;

/// A socket that has taken a local address and has not called `listen()`.
/// For UDP this is the whole of listening; for TCP it is a socket that may
/// still become a server or a client.
pub const LISTENER_STATE_BOUND: u8 = 1;
/// A TCP socket that has called `listen()`.
pub const LISTENER_STATE_LISTEN: u8 = 2;

/// The task that owned a socket at the moment the kernel first saw it used.
///
/// Keyed by socket cookie in `SOCKET_IDENTITY`. The cookie is what a packet
/// hook can also obtain, which is the whole reason the join works without a
/// scan: the kernel produces the key on both sides.
///
/// Everything here is read from the calling task, never derived: `pid` and
/// `tgid` from `bpf_get_current_pid_tgid`, `uid` and `gid` from
/// `bpf_get_current_uid_gid`, `cgroup_id` from `bpf_get_current_cgroup_id`.
/// The name a pid stands for is resolved in userspace, because a path lives in
/// `linux_binprm` and not in a socket hook.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SocketIdentity {
    /// `bpf_ktime_get_boot_ns` when the hook recorded this socket.
    pub at_ns: u64,
    /// cgroup v2 id of the calling task, 0 where the kernel has none.
    pub cgroup_id: u64,
    /// Thread id (lower half of `bpf_get_current_pid_tgid`).
    pub pid: u32,
    /// Process id (upper half), which is what a userspace process table keys on.
    pub tgid: u32,
    /// Real user id of the calling task.
    pub uid: u32,
    /// Real group id of the calling task.
    pub gid: u32,
    /// `ATTRIBUTION_HOOK_*`: which hook wrote this entry.
    pub hook: u8,
    /// `ATTRIBUTION_FAMILY_*` where the hook knew it, 0 otherwise.
    pub family: u8,
    /// IP protocol as the kernel numbers it, 0 where the hook did not carry one.
    pub protocol: u8,
    pub _pad: [u8; 5],
}

impl SocketIdentity {
    /// Whether `fresh`, about to be written over this recorded entry, would
    /// say nothing it does not already say.
    ///
    /// True when every field but the stamp agrees and the recorded stamp is
    /// younger than `ATTRIBUTION_REFRESH_NS` at `fresh`'s. A different task,
    /// thread, credential, cgroup or hook is always written, so a socket
    /// handed to another process is renamed on its next datagram; a stamp
    /// that went backwards is written too, since only a rewrite can explain
    /// it away.
    #[inline(always)]
    #[must_use]
    pub const fn covers(&self, fresh: &Self) -> bool {
        self.cgroup_id == fresh.cgroup_id
            && self.pid == fresh.pid
            && self.tgid == fresh.tgid
            && self.uid == fresh.uid
            && self.gid == fresh.gid
            && self.hook == fresh.hook
            && self.family == fresh.family
            && self.protocol == fresh.protocol
            && fresh.at_ns >= self.at_ns
            && fresh.at_ns - self.at_ns < ATTRIBUTION_REFRESH_NS
    }
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for SocketIdentity {}

/// The five-tuple of an established connection, as `SOCKET_FLOW` keys it.
///
/// A packet hook has the socket cookie and needs nothing else. A connection
/// read out of the kernel's own conntrack table has no cookie at all: it is a
/// row of addresses and ports, and the join back to a task has to start from
/// those. This is that key, written by the `sockops` hook because it is the
/// only one that knows both ends of a connection at once.
///
/// `local` is this node's side, whichever direction opened the connection,
/// and addresses are the host-order value of the big-endian word, exactly as
/// the DLP socket records them, so one encoding serves both joins. A reader
/// starting from a conntrack row does not know which side is local and tries
/// the key both ways round.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct FlowIdentityKey {
    /// This node's address. IPv4 sits in the first word, the rest zero.
    pub local_addr: [u32; 4],
    /// The peer's address, in the same encoding.
    pub remote_addr: [u32; 4],
    /// This node's port, host order.
    pub local_port: u16,
    /// The peer's port, host order.
    pub remote_port: u16,
    /// IP protocol as the kernel numbers it.
    pub protocol: u8,
    /// `ATTRIBUTION_FAMILY_*`.
    pub family: u8,
    pub _pad: [u8; 2],
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for FlowIdentityKey {}

/// A socket holding a local address, keyed by its cookie in
/// `LISTENING_SOCKETS`.
///
/// Written by the post-bind hooks in the binding task's own context, so the
/// owner is read rather than guessed, promoted to `LISTENER_STATE_LISTEN` by
/// the `sockops` listen callback, and deleted when the socket is released.
/// The address is the one the task asked for: all zeroes is a socket bound on
/// every address of its namespace.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListeningSocket {
    /// The binding task, exactly as `SOCKET_IDENTITY` records it.
    pub identity: SocketIdentity,
    /// The bound address, in the encoding of `FlowIdentityKey`: IPv4 in the
    /// first word, the rest zero.
    pub local_addr: [u32; 4],
    /// The bound port, host order.
    pub port: u16,
    /// `LISTENER_STATE_*`.
    pub state: u8,
    pub _pad: [u8; 5],
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ListeningSocket {}

/// A local address and port that accepted connections, the key of
/// `LISTENER_ACCEPTS`.
///
/// The address is the one the peer reached, never the unspecified one a
/// socket may be bound on, which is why a reader matches it against the
/// listener rather than looking the listener up: a server bound on every
/// address has one entry here per address somebody connected to.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListenerAcceptKey {
    /// In the encoding of `FlowIdentityKey`: IPv4 in the first word.
    pub local_addr: [u32; 4],
    /// Host order.
    pub port: u16,
    /// `ATTRIBUTION_FAMILY_*`.
    pub family: u8,
    pub _pad: u8,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ListenerAcceptKey {}

/// What one CPU counted for a `ListenerAcceptKey`. The map is per-CPU, so
/// the count is incremented without an atomic and the reader sums the CPUs.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ListenerAccepts {
    /// Connections accepted on this CPU.
    pub count: u64,
    /// `bpf_ktime_get_boot_ns` of the last of them.
    pub last_ns: u64,
}

#[cfg(feature = "userspace")]
unsafe impl aya::Pod for ListenerAccepts {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn the_identity_is_forty_bytes_with_no_implicit_padding() {
        // The kernel and userspace sides of this map are compiled separately
        // and agree on nothing but this layout. An implicit hole would be
        // read as a field by one of the two.
        assert_eq!(mem::size_of::<SocketIdentity>(), 40);
        assert_eq!(mem::align_of::<SocketIdentity>(), 8);
        assert_eq!(mem::offset_of!(SocketIdentity, at_ns), 0);
        assert_eq!(mem::offset_of!(SocketIdentity, cgroup_id), 8);
        assert_eq!(mem::offset_of!(SocketIdentity, pid), 16);
        assert_eq!(mem::offset_of!(SocketIdentity, tgid), 20);
        assert_eq!(mem::offset_of!(SocketIdentity, uid), 24);
        assert_eq!(mem::offset_of!(SocketIdentity, gid), 28);
        assert_eq!(mem::offset_of!(SocketIdentity, hook), 32);
        assert_eq!(mem::offset_of!(SocketIdentity, family), 33);
        assert_eq!(mem::offset_of!(SocketIdentity, protocol), 34);
    }

    fn identity(at_ns: u64) -> SocketIdentity {
        SocketIdentity {
            at_ns,
            cgroup_id: 7,
            pid: 100,
            tgid: 100,
            uid: 1000,
            gid: 1000,
            hook: ATTRIBUTION_HOOK_SENDMSG,
            family: ATTRIBUTION_FAMILY_IPV4,
            protocol: 17,
            _pad: [0; 5],
        }
    }

    #[test]
    fn the_same_task_inside_the_refresh_interval_is_not_written_again() {
        let stored = identity(5_000);
        assert!(stored.covers(&identity(5_000)));
        assert!(stored.covers(&identity(5_000 + ATTRIBUTION_REFRESH_NS - 1)));
    }

    #[test]
    fn the_same_task_past_the_refresh_interval_is_written_again() {
        let stored = identity(5_000);
        assert!(!stored.covers(&identity(5_000 + ATTRIBUTION_REFRESH_NS)));
    }

    #[test]
    fn a_stamp_that_went_backwards_is_written_again() {
        assert!(!identity(5_000).covers(&identity(4_999)));
    }

    #[test]
    fn any_other_field_that_changed_is_written_at_once() {
        let stored = identity(5_000);
        let changes: [fn(&mut SocketIdentity); 8] = [
            |i| i.cgroup_id = 8,
            |i| i.pid = 101,
            |i| i.tgid = 101,
            |i| i.uid = 0,
            |i| i.gid = 0,
            |i| i.hook = ATTRIBUTION_HOOK_CONNECT,
            |i| i.family = ATTRIBUTION_FAMILY_IPV6,
            |i| i.protocol = 6,
        ];
        for change in changes {
            let mut fresh = identity(5_001);
            change(&mut fresh);
            assert!(!stored.covers(&fresh), "{fresh:?}");
        }
    }

    #[test]
    fn the_flow_key_is_forty_bytes_with_no_implicit_padding() {
        // Same reason as the identity: the two sides of this map are compiled
        // separately, and a hole one of them does not know about is a lookup
        // that never hits.
        assert_eq!(mem::size_of::<FlowIdentityKey>(), 40);
        assert_eq!(mem::offset_of!(FlowIdentityKey, local_addr), 0);
        assert_eq!(mem::offset_of!(FlowIdentityKey, remote_addr), 16);
        assert_eq!(mem::offset_of!(FlowIdentityKey, local_port), 32);
        assert_eq!(mem::offset_of!(FlowIdentityKey, remote_port), 34);
        assert_eq!(mem::offset_of!(FlowIdentityKey, protocol), 36);
        assert_eq!(mem::offset_of!(FlowIdentityKey, family), 37);
    }

    #[test]
    fn the_listening_socket_is_sixty_four_bytes_with_no_implicit_padding() {
        assert_eq!(mem::size_of::<ListeningSocket>(), 64);
        assert_eq!(mem::align_of::<ListeningSocket>(), 8);
        assert_eq!(mem::offset_of!(ListeningSocket, identity), 0);
        assert_eq!(mem::offset_of!(ListeningSocket, local_addr), 40);
        assert_eq!(mem::offset_of!(ListeningSocket, port), 56);
        assert_eq!(mem::offset_of!(ListeningSocket, state), 58);
        assert_ne!(LISTENER_STATE_BOUND, LISTENER_STATE_LISTEN);
        assert_ne!(LISTENER_STATE_BOUND, 0);
    }

    #[test]
    fn the_accept_key_and_count_carry_no_implicit_padding() {
        assert_eq!(mem::size_of::<ListenerAcceptKey>(), 20);
        assert_eq!(mem::offset_of!(ListenerAcceptKey, port), 16);
        assert_eq!(mem::offset_of!(ListenerAcceptKey, family), 18);
        assert_eq!(mem::size_of::<ListenerAccepts>(), 16);
        assert_eq!(mem::offset_of!(ListenerAccepts, last_ns), 8);
    }

    #[test]
    fn a_flow_key_is_the_same_key_whichever_side_built_it() {
        // Two readers building the key from the same connection must produce
        // the same bytes, padding included, or the lookup misses on one of
        // them and the flow silently carries no workload.
        let one = FlowIdentityKey {
            local_addr: [0x0a00_0007, 0, 0, 0],
            remote_addr: [0xcb00_7109, 0, 0, 0],
            local_port: 45_112,
            remote_port: 443,
            protocol: 6,
            family: ATTRIBUTION_FAMILY_IPV4,
            _pad: [0; 2],
        };
        let two = FlowIdentityKey {
            _pad: [0; 2],
            ..one
        };
        assert_eq!(one, two);
    }

    #[test]
    fn every_hook_has_its_own_number_and_none_of_them_is_zero() {
        // Zero is "no hook wrote this", which a zeroed value already says.
        let hooks = [
            ATTRIBUTION_HOOK_CONNECT,
            ATTRIBUTION_HOOK_POST_BIND,
            ATTRIBUTION_HOOK_SENDMSG,
            ATTRIBUTION_HOOK_SOCK_OPS,
        ];
        assert!(hooks.iter().all(|h| *h != 0));
        for (i, a) in hooks.iter().enumerate() {
            assert!(hooks[i + 1..].iter().all(|b| a != b));
        }
    }

    #[test]
    fn the_metric_count_is_one_past_the_last_slot() {
        assert_eq!(ATTRIBUTION_METRIC_COUNT, ATTRIBUTION_METRIC_ACCEPT + 1);
        const {
            assert!(ATTRIBUTION_METRIC_INSERT_FAILED < ATTRIBUTION_METRIC_FLOW);
            assert!(ATTRIBUTION_METRIC_FLOW < ATTRIBUTION_METRIC_LISTENER);
            assert!(ATTRIBUTION_METRIC_LISTENER < ATTRIBUTION_METRIC_LISTENER_GONE);
            assert!(ATTRIBUTION_METRIC_LISTENER_GONE < ATTRIBUTION_METRIC_ACCEPT);
        }
    }
}
