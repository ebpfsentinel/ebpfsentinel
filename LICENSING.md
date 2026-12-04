# Licensing

The agent is licensed under the GNU Affero General Public License v3.0, see
[LICENSE](LICENSE). This page is for whoever reviews that licence before
adopting it.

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

## What the console's vulnerability scanning reads

The console (the dashboard, a separate proprietary product) runs two
vulnerability scanners against the software inventory the agents report, and
keeps their databases on the console's own deployment. Neither the scanners'
code nor their databases enter this tree or the agent's image. This section
records, for each binary and each database, the licence and the terms of use
read at their source on 2026-12-03, and what follows for the console. A
database whose terms forbid that use is not offered; a term that does not
settle the question is written as an open question for the owner.

How the console uses them, which is what the terms were read against:

- the scanner binaries ship unmodified inside the paid console image;
- no database is shipped in any image or rehosted by us: online, the
  console of each customer downloads it from the publisher's own address;
  in an air gap, the customer's operator downloads it on a connected machine
  and uploads that same file to their own console;
- the console shows the scanner's findings (identifiers, severities, fixed
  versions) to the customer's own people.

### Scanner binaries

- **Trivy**: Apache License 2.0
  (<https://github.com/aquasecurity/trivy/blob/main/LICENSE>). Shipping the
  unmodified binary inside a commercial image is allowed; the image carries
  the licence text and the project's NOTICE, if any, beside the binary.
- **Grype**: Apache License 2.0
  (<https://github.com/anchore/grype/blob/main/LICENSE>), same obligations.
  Grype's logo is CC BY 4.0 and is not used.

### Databases

- **Trivy vulnerability database** (`ghcr.io/aquasecurity/trivy-db`, tag `2`).
  **Offered.** The tool that builds it is Apache-2.0
  (<https://github.com/aquasecurity/trivy-db/blob/main/LICENSE>). The
  database is an aggregate of upstream feeds (NVD, Red Hat, Debian, Ubuntu,
  Alpine, the GitHub Advisory Database, GitLab Advisories Community, the Go
  vulnerability database and others, listed at
  <https://trivy.dev/latest/docs/scanner/vulnerability/>), and Trivy's own
  documentation marks every language-ecosystem source "Commercial Use: yes"
  (<https://github.com/aquasecurity/trivy/blob/v0.35.0/docs/docs/vulnerability/detection/data-source.md>).
  The terms read at the sources:
  - GitHub Advisory Database: CC BY 4.0
    (<https://github.com/github/advisory-database/blob/main/LICENSE.md>);
  - Red Hat security data: CC BY 4.0, credit Red Hat and link the source
    when distributing (<https://access.redhat.com/security/data>);
  - NVD: public domain (Title 17 of the United States Code); a service using
    it must not imply NVD endorsement and is asked to display "This product
    uses the NVD API but is not endorsed or certified by the NVD"
    (<https://nvd.nist.gov/developers/terms-of-use>,
    <https://nvd.nist.gov/developers/start-here>);
  - Go vulnerability database: BSD 3-Clause
    (<https://github.com/golang/vulndb/blob/master/LICENSE>);
  - GitLab Advisories Community: the MIT-licensed, one-month-delayed clone
    GitLab offers third-party tools, not the GitLab Advisory Database whose
    terms forbid third-party scanners
    (<https://docs.gitlab.com/user/application_security/gitlab_advisory_database/>).
  No term read forbids a commercial product from letting its customer's
  deployment download the database and run Trivy against it. CC BY
  attribution applies when the data is distributed; the console does not
  distribute the database, and the screen showing findings credits the
  scanner and its sources.
- **Trivy Java database** (`ghcr.io/aquasecurity/trivy-java-db`).
  **Not offered**, for a reason other than its terms: it only maps JAR
  digests to Maven coordinates, and the console scans a software inventory
  that already names its packages. Its terms were not reviewed and must be
  before it is ever offered.
- **Grype vulnerability database** (`https://grype.anchore.io/databases/v6/latest.json`
  and the archive it names). **Offered.** The tool that builds it is
  Apache-2.0 (<https://github.com/anchore/grype-db/blob/main/LICENSE>), its
  feed collector too (<https://github.com/anchore/vunnel>); the providers it
  aggregates (NVD, GitHub Security Advisories, Red Hat, Debian, Ubuntu,
  Alpine, Amazon, Oracle, SLES, Wolfi, Chainguard, Azure Linux and others)
  are the same family of feeds, with the same terms as above where read. No
  term read forbids the use described.
- **CISA Known Exploited Vulnerabilities catalogue**
  (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).
  **Offered.** Published under CC0 1.0 Universal
  (<https://www.cisa.gov/sites/default/files/licenses/kev/license.txt>,
  linked from <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>):
  any use, commercial included, no attribution required. What follows for
  the console: each console downloads the JSON feed from CISA's own address,
  in an air gap the customer's operator uploads the same file to their own
  console, and we rehost it nowhere. The agent never reads the catalogue: the
  console hands it, with each scanner report, the identifiers of that
  report's findings the catalogue lists, and the agent ranks those first
  within their standing. CC0 asks nothing more; naming CISA as the source
  where the console shows the flag is a choice of ours, not a term.
- **FIRST EPSS scores** (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`).
  **Open question, not offered until answered.** FIRST states the scores
  are "published daily, free of charge, with no registration required" and
  that "attribution is requested when EPSS data is used in publications or
  products" (<https://www.first.org/epss/data>,
  <https://www.first.org/epss/faq>); its earlier usage agreement granted
  "the use of EPSS scores freely to the public" subject to conditions
  (mirrored at <https://scancode-licensedb.aboutcode.org/first-epss-usage.html>,
  pointing at <https://www.first.org/epss/#Usage-Agreement>). The current
  pages publish no licence for the data, the scores are now generated by
  Empirical Security, and the site footer reads "All Rights Reserved"
  without saying whether it covers the data. The bulk download is the
  mechanism FIRST names for keeping a local copy; the API is not.
  EPSS is not used, by the console or the agent, until the owner settles
  its terms (question 1 below): no score is read, stored or shown.

The attribution these terms ask is shown where the findings are: the
console's vulnerabilities screen names, for the report open, the scanner
that wrote it and the database it read (with its schema and the date it was
built), and a "Sources" note under the reports credits the GitHub Advisory
Database and Red Hat security data (CC BY 4.0, with links to the source and
the licence), the NVD notice, the CISA catalogue, and the Trivy and Grype
databases the deployment keeps. The NVD notice is shown in the form the NVD
gives for a product using data from its API, "This product uses data from
the NVD API but is not endorsed or certified by the NVD.", since the console
reads NVD data through the scanners' databases and never calls the API; it
stays in English in every language of the console. The list is one constant,
`VULNERABILITY_SOURCES` in the dashboard's
`web/src/app/contexts/traffic/domain/vulnerability-sources.domain.ts`, which
the documentation and the sales material copy rather than retype.

### Open questions for the owner

1. **EPSS**: confirm that the usage agreement still applies to the scores
   Empirical Security now generates, and that a paid product may read the
   daily file on its customers' deployments with attribution. Until then,
   the EPSS ordering is not built. Note that the Grype database v6 already
   carries KEV and EPSS tables built by Anchore (KEV added in Grype 0.88,
   EPSS in 0.90: <https://testdocs.anchore.com/_print/docs/releases/grype>),
   so offering Grype brings EPSS scores onto the deployment; the console
   reads nothing from that table until this question is answered.
2. **The aggregate databases**: neither Aqua nor Anchore states a licence
   for the database as a whole. The console relies on the terms of the
   sources it aggregates; does the owner accept that, or want written
   confirmation from either publisher?
3. **Commercial feeds inside the Trivy database**: Trivy lists feeds from
   Root.io, Seal Security and Echo among its sources; their terms were not
   found at a public address. Accept on the strength of Aqua publishing
   them in a free database, or ask?
4. **Ubuntu and Debian data**: no licence statement was found on the
   Ubuntu CVE tracker page (<https://ubuntu.com/security/cves>) or for the
   Debian security tracker; both are read by every open-source scanner, but
   the terms are unstated.
5. **Registry use**: Trivy's documentation says it "relies on public free
   infrastructure" and may be rate limited
   (<https://trivy.dev/latest/docs/advanced/air-gap/>). The console fetches
   once per refresh interval per deployment, never per scan; whether a
   commercial product should instead point at a mirror is the owner's call.
