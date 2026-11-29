//! End-to-end test of `warden serve`: spawn the real binary, complete the
//! protocol handshake over the `AF_UNIX` socket, and assert the peer-credential
//! and protocol-version gates reject mismatched clients.

#![allow(clippy::panic)]

use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command as Proc, Stdio};
use std::thread::sleep;
use std::time::Duration;

use ebpfsentinel_warden::policy::WardenPolicy;
use ebpfsentinel_warden_proto::{
    Command, ConntrackSysctl, FIM_NO_WATCH, PROTOCOL_VERSION, Response, read_frame, write_frame,
};

/// Spawn `warden serve <sock> --uid <uid>` and return the child handle. The
/// warden is given a policy that opens the file watch, with one canary path,
/// written beside the socket.
fn spawn_warden(sock: &str, uid: u32) -> Child {
    let policy = format!("{sock}.policy.json");
    let allowed = WardenPolicy {
        file_watch: true,
        canaries: vec![CANARY.into()],
        ..WardenPolicy::default()
    };
    std::fs::write(
        &policy,
        serde_json::to_string(&allowed).expect("encode the policy"),
    )
    .expect("write the policy");
    Proc::new(env!("CARGO_BIN_EXE_warden"))
        .args([
            "serve",
            sock,
            "--uid",
            &uid.to_string(),
            "--policy",
            &policy,
        ])
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn warden")
}

/// The one path the policy lets a canary be planted at.
const CANARY: &str = "/srv/0000-archive.docx";

/// Connect to the warden socket, retrying until it is bound (or timing out).
fn connect(sock: &str) -> UnixStream {
    for _ in 0..200 {
        if let Ok(s) = UnixStream::connect(sock) {
            return s;
        }
        sleep(Duration::from_millis(10));
    }
    panic!("warden socket {sock} never came up");
}

fn sock_path(tag: &str) -> String {
    std::env::temp_dir()
        .join(format!("warden-it-{}-{tag}.sock", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

/// A child that is killed and whose socket is removed when the guard drops, so a
/// panicking assertion never leaks the warden process.
struct Guard {
    child: Child,
    sock: String,
}
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(format!("{}.policy.json", self.sock));
    }
}

fn current_uid() -> u32 {
    // SAFETY: getuid() is always safe; it only reads the caller's real uid.
    unsafe { libc::getuid() }
}

#[test]
fn handshake_then_conntrack() {
    let sock = sock_path("ok");
    let guard = Guard {
        child: spawn_warden(&sock, current_uid()),
        sock: sock.clone(),
    };
    let mut s = connect(&sock);

    write_frame(
        &mut s,
        &Command::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert_eq!(
        resp,
        Response::HelloOk {
            version: PROTOCOL_VERSION
        }
    );

    // ConntrackDump is wired: the table, or, on a kernel without the proc file,
    // the refusal of a dump a test user holds no `CAP_NET_ADMIN` for, named as
    // such rather than passed off as an empty table.
    write_frame(&mut s, &Command::ConntrackDump).unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert!(
        match &resp {
            Response::Conntrack { .. } => true,
            Response::Error { message } => message.contains("conntrack"),
            _ => false,
        },
        "got {resp:?}"
    );

    drop(guard);
}

#[test]
fn a_conntrack_setting_outside_its_range_is_refused_and_a_kernel_refusal_is_named() {
    let sock = sock_path("ctset");
    let guard = Guard {
        child: spawn_warden(&sock, current_uid()),
        sock: sock.clone(),
    };
    let mut s = connect(&sock);
    write_frame(
        &mut s,
        &Command::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    let _: Response = read_frame(&mut s).unwrap();

    // A switch set to 7 is refused before anything is written, and the
    // refusal names the setting.
    write_frame(
        &mut s,
        &Command::ConntrackSettings {
            settings: vec![
                (ConntrackSysctl::UdpTimeout, 30),
                (ConntrackSysctl::Acct, 7),
            ],
        },
    )
    .unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert_eq!(
        resp,
        Response::Error {
            message: "net.netfilter.nf_conntrack_acct does not take 7".into()
        }
    );

    // A value in range is written, or, for a test user who cannot write
    // root's sysctl files, the kernel's refusal comes back named.
    write_frame(
        &mut s,
        &Command::ConntrackSettings {
            settings: vec![(ConntrackSysctl::Acct, 1)],
        },
    )
    .unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert!(
        match &resp {
            Response::Ok => true,
            Response::Error { message } => message.contains("nf_conntrack_acct=1"),
            _ => false,
        },
        "got {resp:?}"
    );

    drop(guard);
}

#[test]
fn a_file_read_without_a_watch_is_refused_and_a_refused_mark_is_named() {
    let sock = sock_path("fim");
    let guard = Guard {
        child: spawn_warden(&sock, current_uid()),
        sock: sock.clone(),
    };
    let mut s = connect(&sock);
    write_frame(
        &mut s,
        &Command::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    let _: Response = read_frame(&mut s).unwrap();

    write_frame(&mut s, &Command::FimRead { max_wait_ms: 0 }).unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert_eq!(
        resp,
        Response::Error {
            message: FIM_NO_WATCH.into()
        }
    );

    // A canary needs the watch it is read through.
    write_frame(
        &mut s,
        &Command::FimCanaries {
            paths: vec![CANARY.into()],
        },
    )
    .unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert_eq!(
        resp,
        Response::Error {
            message: FIM_NO_WATCH.into()
        }
    );

    // A path that does not exist is answered with its reason, and the
    // connection stays usable.
    write_frame(
        &mut s,
        &Command::FimOpen {
            paths: vec!["/no/such/path/anywhere".into()],
        },
    )
    .unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    let Response::FimOpened { marks } = resp else {
        panic!("got {resp:?}");
    };
    assert_eq!(marks.len(), 1);
    assert!(marks[0].error.is_some());
    write_frame(&mut s, &Command::FimRead { max_wait_ms: 0 }).unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    assert!(matches!(resp, Response::Error { .. }), "got {resp:?}");

    drop(guard);
}

#[test]
fn version_mismatch_is_rejected() {
    let sock = sock_path("ver");
    let guard = Guard {
        child: spawn_warden(&sock, current_uid()),
        sock: sock.clone(),
    };
    let mut s = connect(&sock);

    write_frame(&mut s, &Command::Hello { version: 0xFFFF }).unwrap();
    let resp: Response = read_frame(&mut s).unwrap();
    match resp {
        Response::Error { message } => assert!(message.contains("version mismatch"), "{message}"),
        other => panic!("expected version-mismatch error, got {other:?}"),
    }
    drop(guard);
}

#[test]
fn wrong_peer_uid_is_rejected() {
    // Serve for an impossible peer uid so our connection's real uid never matches;
    // the warden must drop the connection without answering the handshake.
    let serve_uid = current_uid().wrapping_add(1);
    let sock = sock_path("uid");
    let guard = Guard {
        child: spawn_warden(&sock, serve_uid),
        sock: sock.clone(),
    };
    let mut s = connect(&sock);

    let _ = write_frame(
        &mut s,
        &Command::Hello {
            version: PROTOCOL_VERSION,
        },
    );
    // The warden closed the connection after the peer-cred check; the read sees
    // EOF (UnexpectedEof) rather than a framed response.
    let err = read_frame::<_, Response>(&mut s).expect_err("expected closed connection");
    assert!(
        matches!(
            err.kind(),
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
        ),
        "unexpected error kind: {err:?}"
    );
    drop(guard);
}
