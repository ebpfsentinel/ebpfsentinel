# Licensing

The agent is licensed under the GNU Affero General Public License v3.0, see
[LICENSE](LICENSE). This page is for whoever reviews that licence before
adopting it.

## Contributions and the Enterprise edition

eBPFsentinel Enterprise is a proprietary product built on the crates of this
repository, used as libraries. A contribution merged here is therefore shipped
in Enterprise as well, under a commercial licence. Contributors keep their
copyright and grant the publisher that right through the
[Contributor Licence Agreement](CLA.md), accepted on every pull request; the
publisher commits that what is merged stays available under the AGPL-3.0 here.
Nothing flows the other way: this tree carries no enterprise code.

## What the agent reads without linking

Three mechanisms reach code under other licences, and none of them brings it
into this tree:

- **The uprobes on the cryptographic libraries.** To count encryption calls per
  process, the agent attaches a uprobe to `EVP_EncryptUpdate` in OpenSSL's
  `libcrypto`, `gcry_cipher_encrypt` in libgcrypt and two entry points of
  libsodium, in processes that have already loaded them. Attaching a uprobe is
  not linking: no header, no symbol table and no line of those projects' source
  enters this tree, the agent finds the symbol in the library file on the host,
  and it works the same against three libraries under three different licences.
  The DLP uprobes on TLS libraries work the same way.
- **The package databases.** The agent reads the dpkg status file, the apk
  installed database and the rpm database, which since rpm 4.16 is an SQLite
  file, to list installed packages. Reading a file format is not using an
  implementation: the SQLite file is walked by a reader written here, and no
  code, header or schema file of dpkg, apk, rpm or SQLite is copied or linked.
- **fanotify.** File changes and the write refusal's fallback reach the kernel
  through the `fanotify_init` and `fanotify_mark` system calls. That is the
  boundary the Linux kernel's syscall note places outside the kernel's licence,
  exactly as every other system call the agent makes.

What proves no licence entered the tree is that `cargo deny check` passes with
the allow-list in [deny.toml](deny.toml) unchanged, and the tree hygiene test in
`crates/xtask` fails if a lock file ever resolves a binding to any of these
libraries.

## What the console does beside the agent

The console (the dashboard) is a separate proprietary product. It runs
vulnerability scanners of its own against the software inventory the agents
report; neither the scanners' code nor their databases enter this tree or the
agent's image, and the agent reads no vulnerability database. The licences
and terms of what the console runs are recorded with the console.
