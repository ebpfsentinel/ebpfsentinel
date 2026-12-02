//! The device a kernel program reads for a file: its superblock's `s_dev`.
//!
//! The programs keying a file by `(device, inode)` read the device from
//! `inode->i_sb->s_dev`. `stat(2)` does not always answer with that device:
//! btrfs reports the subvolume's own anonymous device, and an overlay whose
//! layers sit on different filesystems reports a per-layer device for a
//! regular file. A key built from `stat` there names a file the kernel never
//! sees, so an executable on the list is refused as unlisted.
//!
//! `/proc/self/mountinfo` prints `s_dev` itself for every mount. The file is
//! opened with `O_PATH` (search permission only, as for `stat`), its fdinfo
//! names the mount it was reached through, and that mount's line gives the
//! device. Where either proc file cannot be read the `stat` device is kept,
//! which is the right one on every filesystem but those two.

use std::fs::{File, Metadata, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The file at `path`, following symlinks, with the device its superblock
/// carries in the `stat(2)` encoding. Inode and type come from the same open
/// file, so a path replaced between two reads cannot pair one file's device
/// with another's inode.
///
/// # Errors
///
/// Returns the I/O error of the open or of the `fstat`.
pub fn identity(path: impl AsRef<Path>) -> std::io::Result<(Metadata, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path.as_ref())?;
    let meta = file.metadata()?;
    let dev = superblock_dev(&file).unwrap_or_else(|| meta.dev());
    Ok((meta, dev))
}

/// The `s_dev` of the superblock `file` lives on, `None` when the proc files
/// cannot be read or do not name the mount.
fn superblock_dev(file: &File) -> Option<u64> {
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    let mount = mount_id(&fdinfo)?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let (major, minor) = mount_device(&mountinfo, mount)?;
    Some(libc::makedev(major, minor))
}

/// The `mnt_id` line of an fdinfo file.
pub fn mount_id(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|value| value.trim().parse().ok())
}

/// The `major:minor` of the mount `id` in a mountinfo file: the first field is
/// the mount id, the third the device of its superblock.
pub fn mount_device(mountinfo: &str, id: u64) -> Option<(u32, u32)> {
    mountinfo.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let mount: u64 = fields.next()?.parse().ok()?;
        if mount != id {
            return None;
        }
        let (major, minor) = fields.nth(1)?.split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
1024 29 0:43 / /merged rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u/up,workdir=/u/wk
";

    #[test]
    fn the_fdinfo_names_the_mount_the_file_was_reached_through() {
        let fdinfo = "pos:\t0\nflags:\t012100000\nmnt_id:\t1024\nino:\t1979\n";
        assert_eq!(mount_id(fdinfo), Some(1024));
        assert_eq!(mount_id("pos:\t0\nflags:\t0\n"), None);
    }

    #[test]
    fn the_mount_line_gives_the_superblock_device_not_the_one_stat_reports() {
        // An overlay over layers on two filesystems: stat answers a regular
        // file with a per-layer device, the kernel reads the overlay's 0:43.
        assert_eq!(mount_device(MOUNTINFO, 1024), Some((0, 43)));
        assert_eq!(mount_device(MOUNTINFO, 29), Some((259, 2)));
        assert_eq!(mount_device(MOUNTINFO, 7), None);
    }

    #[test]
    fn the_device_read_is_one_mountinfo_lists_and_the_inode_is_the_files() {
        let (meta, dev) = identity("/proc/self/exe").expect("the test binary opens");
        assert_eq!(
            meta.ino(),
            std::fs::metadata("/proc/self/exe").expect("stat").ino()
        );
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let device = format!("{}:{}", libc::major(dev), libc::minor(dev));
        let listed = mountinfo
            .lines()
            .any(|line| line.split_whitespace().nth(2) == Some(device.as_str()));
        assert!(listed, "device {dev} is not the device of any mount");
    }

    #[test]
    fn a_missing_path_is_the_open_error() {
        let err = identity("/nonexistent/ebpfsentinel-superblock").expect_err("absent");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
