# Architecture

This document describes how ubuntu-sbom is put together. It covers the
pipeline a scan goes through, the libraries it builds on, and the
Ubuntu-specific logic it adds on top of them. It also records the reasoning
behind decisions that are not obvious from the code. For what the tool does
and how to use it, see the [README](../README.md). For the report bundle's
format, see [report-format.md](report-format.md).

## Contents

- [Goals and scope](#goals-and-scope)
- [The pipeline](#the-pipeline)
- [Repository layout](#repository-layout)
- [Libraries and tools](#libraries-and-tools)
- [Custom logic](#custom-logic)
  - [Targets: turning input into something scannable](#targets-turning-input-into-something-scannable)
  - [Platform detection](#platform-detection)
  - [Scanning a running system](#scanning-a-running-system)
  - [Which Ubuntu release a package belongs to](#which-ubuntu-release-a-package-belongs-to)
  - [Source packages and ELF packaging notes](#source-packages-and-elf-packaging-notes)
  - [Kernels](#kernels)
  - [Vulnerability matching](#vulnerability-matching)
  - [Licenses](#licenses)
  - [The report bundle](#the-report-bundle)
  - [Web UI](#web-ui)
  - [Delivery: snap, binaries, GitHub Action](#delivery-snap-binaries-github-action)
- [Design decisions](#design-decisions)
- [Testing](#testing)
- [Known limitations](#known-limitations)

## Goals and scope

ubuntu-sbom produces software bills of materials (SBOMs), vulnerability
reports and license summaries for:

- **running Ubuntu systems:** Core, Desktop and Server, including WSL and
  containers;
- **build artifacts:** snaps, rocks, charms, debs and directories.

It serves three situations from the same pipeline:

1. an administrator looking at one machine, from the terminal or the local
   web page (`ubuntu-sbom serve`);
2. a CI job describing what it built (the GitHub Action);
3. a fleet of machines whose reports are collected centrally (the report
   bundle and `report.json`).

It does not implement package cataloging or vulnerability matching itself;
[Syft](https://github.com/anchore/syft) and
[Grype](https://github.com/anchore/grype) do. What ubuntu-sbom adds is
knowledge of Ubuntu that general-purpose scanners lack:

- how snaps relate to their contents;
- which Ubuntu release each package was built for;
- which source package each binary package comes from;
- what Ubuntu Core looks like;
- which findings are noise.

## The pipeline

Every mode (a one-off scan, a CI run, the background service's rescans)
runs the same pipeline, `run` in [`internal/cli/pipeline.go`](../internal/cli/pipeline.go):

```mermaid
flowchart LR
    A[input<br/>nothing · .snap · .rock · .charm · .deb · dir · image] --> B[target.Prepare<br/>classify, unpack, identify]
    B --> C[scan.Run<br/>Syft + Ubuntu logic]
    C --> D[vuln.Match<br/>Grype + Ubuntu logic]
    C --> E[licenses.Summarise<br/>normalise, Grant policy]
    D --> F[report.New / Write<br/>SBOMs, vulnerabilities.json, report.json]
    E --> F
    F --> G1[terminal summary<br/>and exit status]
    F --> G2[web UI]
    F --> G3[GitHub outputs,<br/>job summary, SARIF]
```

1. **Prepare** ([`internal/target`](../internal/target)) works out what the
   input is. It unpacks it if necessary and records the subject's identity:
   name, version, digests and store revision.
2. **Scan** ([`internal/scan`](../internal/scan)) runs Syft with a
   configuration chosen for the kind of input. It then corrects and enriches
   the result: attributing packages to snaps, assigning Ubuntu releases,
   attributing source packages, and folding duplicates.
3. **Match** ([`internal/vuln`](../internal/vuln)) runs Grype against the
   enriched SBOM. Each package is matched against the release it came from,
   and the findings are filtered and flattened for reporting.
4. **Licenses** ([`internal/licenses`](../internal/licenses)) normalises
   license names to SPDX and optionally evaluates a Grant policy.
5. **Report** ([`internal/report`](../internal/report)) writes the bundle and
   builds `report.json`, the summary that everything downstream reads.
6. **Present** ([`internal/cli`](../internal/cli),
   [`internal/web`](../internal/web)) prints a summary, sets the exit status
   for `--fail-on`, serves the web page, or publishes GitHub Actions outputs.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/ubuntu-sbom` | `main`: calls `cli.Execute` |
| `internal/cli` | Commands (`scan`, `serve`, `db`, `version`), the shared pipeline, terminal summary, CI gate, GitHub Actions integration |
| `internal/target` | Input classification and preparation (snap, charm and deb unpacking; digests; store assertions) |
| `internal/platform` | Host detection (variant, release, Pro, Core model, snaps), release helpers |
| `internal/scan` | Syft configuration, extra catalogers, system and artifact scans, release and source attribution, ELF note folding, kernel handling |
| `internal/vuln` | Vulnerability database handling, Grype matching, Go platform filtering, findings and grouping |
| `internal/licenses` | License normalisation to SPDX, categories, Grant policy evaluation |
| `internal/report` | The report bundle and `report.json` |
| `internal/web` | HTTP server and the embedded web UI (`ui/`), with its stylesheet source (`style/`) |
| `internal/version` | Version information, including the versions of the embedded engines |
| `internal/testutil` | Test helpers, e.g. building real `.deb` files |
| `third_party/grant` | A patched copy of Grant (see below) |
| `snap/` | Snap packaging: `snapcraft.yaml`, the background service wrapper, the configure hook |
| `action.yml` | The GitHub Action |
| `.goreleaser.yaml`, `scripts/install.sh` | Release binaries and their installer |
| `docs/` | This document and the report format |

## Libraries and tools

### Embedded as Go libraries

| Library | Used for | Notes |
|---|---|---|
| [Syft](https://github.com/anchore/syft) (Apache-2.0) | Cataloging packages from filesystems and images; SPDX, CycloneDX and Syft JSON encoders | Used as a library, configured per input kind. ubuntu-sbom adds two catalogers and post-processes the result |
| [Grype](https://github.com/anchore/grype) (Apache-2.0) | Vulnerability database (download, validation, querying) and matching; the JSON and SARIF presenters | Matching is called directly with per-package distro information |
| [Grant](https://github.com/anchore/grant) (Apache-2.0) | Evaluating license allow-list policies | Vendored and patched in `third_party/grant`: see below |
| [go-spdx](https://github.com/github/go-spdx) (MIT) | Validating SPDX license identifiers and expressions | Behind the license normaliser |
| [packageurl-go](https://github.com/anchore/packageurl-go) (MIT) | Parsing and building package URLs | purls carry the Ubuntu release and the source package |
| [cobra](https://github.com/spf13/cobra) (Apache-2.0) | Command line | |
| [klauspost/compress](https://github.com/klauspost/compress), [ulikunitz/xz](https://github.com/ulikunitz/xz) | zstd and xz decompression in `.deb` unpacking | `.deb` members can be gz, xz or zstd |
| [adrg/xdg](https://github.com/adrg/xdg) | Cache directories outside the snap | |
| [yaml.v3](https://gopkg.in/yaml.v3) | `snap.yaml`, snap manifests, license policies | |

#### Why Grant is a patched copy

Grant's library package imports `modernc.org/sqlite` for its side effect of
registering a `sqlite` database driver; it needs that to read RPM databases.
Grype registers a driver with the same name from a different package.
Linking both into one binary panics at start-up.
[`third_party/update-grant.sh`](../third_party/update-grant.sh) regenerates
the copy with that one import removed. `go.mod` points at the copy with a
`replace` directive. `ubuntu-sbom version` reports it as `v0.8.0+patched`.
The copy can go once Grant moves the import out of its library package.

### Used at runtime

- **`unsquashfs`** (squashfs-tools) extracts `.snap` files. The snap bundles
  it; elsewhere it is installed from the archive.

### Used at build time only

- **[Vanilla Framework](https://vanillaframework.io)** (LGPL-3.0) and
  **sass** compile the web UI's stylesheet. Only the Vanilla patterns the
  page uses are included. The compiled CSS is committed, so Go builds need
  neither npm nor sass. See [`internal/web/style`](../internal/web/style).
- **The Ubuntu font** (Ubuntu Font Licence) is bundled for the web UI. The
  page has to work offline and under a self-only content security policy.
- **GoReleaser** builds the release binaries; **snapcraft** builds the snap.

Licences for the bundled web assets are in `internal/web/ui/licenses/` and in
[`NOTICE`](../NOTICE).

## Custom logic

This section walks through what ubuntu-sbom adds to Syft and Grype, in
pipeline order. File references point to where each piece lives.

### Targets: turning input into something scannable

[`internal/target`](../internal/target)

`Classify` decides what an input is from its name and a `stat`. Each kind is
prepared differently:

- **System** (no argument, or a mounted root): nothing to unpack. Identity
  comes from platform detection.
- **Snap** files are extracted with `unsquashfs`. ubuntu-sbom computes
  SHA-256 and SHA3-384 digests; SHA3-384 is the digest the Snap Store uses to
  identify a revision. If `snap download` left a `.assert` file next to the
  snap, the snap ID and store revision are read from it, but only if the
  assertion's digest matches this exact file. Unpacked or primed snap
  directories are recognised by `meta/snap.yaml`.
- **Charms** are zip files, extracted with `os.Root` confinement so hostile
  paths cannot escape the work directory.
- **Debs** are unpacked by ubuntu-sbom's own parser
  ([`deb.go`](../internal/target/deb.go)):
  1. It reads the ar archive.
  2. It decompresses the `control.tar` and `data.tar` members, whichever of
     gz, xz or zstd they use.
  3. It extracts the data into a root. `os.Root` confines every write, so
     `../` paths and absolute symlinks in a hostile package cannot escape.
  4. It writes a **synthetic dpkg database** into that root: `status`, plus
     `info/<pkg>.list` and `info/<pkg>.md5sums`.

  The scan then sees the deb as installed and finds anything bundled inside
  it. Syft decides which files a package owns from `.md5sums`, not `.list`.
  Without that file, libraries inside the deb would be reported a second time
  from their ELF packaging notes.
- **Rocks and images** are handed to Syft's OCI and container-image sources.
- Names and versions fall back to the craft tools' file-name convention,
  `<name>_<version>_<arch>.<ext>`.

### Platform detection

[`internal/platform`](../internal/platform)

`Detect` produces a `Host`, everything ubuntu-sbom knows about the machine.

- **Variant:**
  - Core if `os-release` says `ubuntu-core` or the kernel command line
    carries snapd boot parameters;
  - WSL or container from their environment markers;
  - Desktop if a desktop metapackage such as `ubuntu-desktop-minimal` is
    installed;
  - Server otherwise.

  The signals behind the decision are recorded and shown as
  "Detected because".
- **Root:** inside the snap, the host's filesystem is read through
  `/var/lib/snapd/hostfs`, which needs the `system-backup` interface.
- **Release:** read from `os-release`. Ubuntu Core says only `24`, which is
  normalised to `24.04`.
- **Ubuntu Pro:** attachment and enabled services are read from the Pro
  client's status cache, falling back to enabled ESM apt sources. Enabled
  ESM changes which fixes count as available.
- **Ubuntu Core model and serial** come from the model assertion in the seed
  and the serial assertion in snapd's assertion database.
- **Installed snaps** are listed from `/snap/<name>/current` and their
  `meta/snap.yaml`. The snap ID and tracked channel come from snapd's state
  file when it is readable, which usually needs root.
- **Privacy:** the machine identifier in reports is an application-specific
  HMAC of `/etc/machine-id`, as machine-id(5) recommends. It is stable per
  machine but cannot be reversed, and differs from the value other software
  sees. CI provenance records build coordinates only, never user identities
  or secrets.

### Scanning a running system

[`internal/scan/scan.go`](../internal/scan/scan.go)

A system scan is a scan of the root filesystem plus one scan per installed
snap, merged into one SBOM.

- **Excluded from the root scan:**
  - virtual filesystems, caches, logs and temporary files;
  - home directories, unless `--include-home` is given;
  - `/snap`, which is scanned per snap instead;
  - container and VM storage such as Docker, LXD and libvirt. Those are
    systems of their own and should be scanned as such.
- **"Noise" paths** are skipped as well: headers, kernel modules,
  translations, icons, fonts and firmware. On a system, the debs that ship
  them are already known from the dpkg database, and skipping them removes a
  large share of the walk.
- **Cataloger selection:**
  - System scans use Syft's catalogers for installed software, not
    lockfiles: a checked-out source tree on a machine isn't what it runs.
  - Ecosystems that never occur on Ubuntu are removed.
  - Package-to-file relationships are turned off. They number in the
    hundreds of thousands on a desktop and point at files the SBOM doesn't
    list.
- **Two extra catalogers** ([`catalogers.go`](../internal/scan/catalogers.go)):
  - **Chisel manifest:** chiselled root filesystems, as in rocks and in
    Ubuntu Core 26's base, have no dpkg database. Chisel's jsonwall manifest
    lists the slices and packages.
  - **Deb documentation heuristic:** snaps and charms often stage debs
    without recording them. `/usr/share/doc/<pkg>/changelog.Debian.gz` names
    the package and version. These results are dropped wherever an
    authoritative source (dpkg, a snap manifest, a chisel manifest) reports
    the same package.
- **Snaps are scanned in parallel.** Each snap's packages are adopted into
  the system SBOM:
  - Their paths are relocated under `/snap/<name>/<rev>`, so identical files
    in different snaps remain distinct packages.
  - A `contains` relationship is added from the snap's own package entry.
  - Each package gets the snap's Ubuntu release.
- **On Ubuntu Core** the root filesystem *is* the boot base snap. Its
  packages are attributed to that snap rather than scanned twice. The model
  assertion's `base` says which snap that is.

### Which Ubuntu release a package belongs to

Vulnerability data is per release. A `libssl3` in a `core22` snap must be
checked against Ubuntu 22.04's data even on a 24.04 host. ubuntu-sbom keeps a
release for every package (`Result.Release`) and records it in the purl as
`distro=ubuntu-YY.MM`, so it survives in the exported SBOM.

- **Host packages:** the host's release.
- **Snap contents:** `platform.SnapRelease`.
  - Snaps with a base use the base's release (`core22` → 22.04).
  - Snaps without a base (kernels, most gadgets, snapd) use the build
    release snapcraft records in `snap/manifest.yaml`. For example,
    `pc-kernel` 24 was built on 24.04, while snapd still builds on 16.04.
  - Only if neither is known is the original `core` (16.04) assumed.
- **A single deb** ([`scan.go`](../internal/scan/scan.go) `runDeb`, helpers
  in [`release.go`](../internal/platform/release.go)) takes the first of:
  1. `--release`;
  2. its version string, if that names a release. Security and SRU uploads
     do (`1.2-3ubuntu0.22.04.1`), as do backports and PPAs (`~24.04`,
     `~jammy`). Only the Debian revision is searched, because the upstream
     part can contain anything, such as `2.0~20.10`;
  3. in CI, the release of the build machine;
  4. otherwise, unknown, with a note explaining why no vulnerabilities could
     be matched.
- **Purls:** Syft omits deb purls or uses a release-less `distro=ubuntu`
  qualifier in some cases, for example Ubuntu Core's `os-release`.
  `fixDebPURLs` and `withDistro` give every deb a purl naming its release.

### Source packages and ELF packaging notes

[`internal/scan/fold.go`](../internal/scan/fold.go)

Ubuntu's security data is organised by **source package**. A CVE in OpenSSL
is filed against `openssl`, not against `libssl3t64`. dpkg records each
binary package's source, so installed debs match correctly. But debs staged
into snaps are known from the snap's build manifest by binary name and
version only. Before this logic existed, such packages were matched only when
the binary and source names happened to coincide.

Ubuntu also embeds an ELF packaging note
([systemd package notes](https://systemd.io/ELF_PACKAGE_METADATA/)) in its
binaries, naming the source package and version they were built from. Syft
reports each note as a package of its own. On a host, Syft drops these
duplicates using dpkg's file ownership. Inside snaps there is no file
ownership, so they appeared as hundreds of extra packages.

`foldSourcePackages` uses this evidence to give each staged deb its source
package, strongest evidence first:

1. **The deb's changelog.** Its first line names the source and version.
2. **Library naming.** An ELF note on a file such as `libasound.so.2`
   matches the deb `libasound2` or `libasound2t64`. These are Debian's
   library-naming rules, including the `t64`, `v5`, `c2` and `b` suffixes.
3. **Name equality:** a deb named after the source.
4. **Version:** the other binaries at a version where only one source was
   noted (for example, the `-data` package next to a library).

A deb at the exact version wins over a same-named deb at another version.
Ubuntu 26.04 needed this: a transitional `coreutils` deb sits next to
`gnu-coreutils`, which is what the notes point to. Notes that can't be
attributed with confidence are kept as separate packages rather than guessed.
Attributed notes are folded into the deb: the note's files become supporting
evidence locations on it, and relationships are remapped.

The source package is recorded in the purl's `upstream` qualifier, as Syft
does for installed debs (`upstream=alsa-lib`). Grype only reads a source from
dpkg metadata, so the matcher reads it back from the purl (see below).

**Version mismatches:** sometimes a snap ships a library built from a
different revision than its manifest claims. For example, `gnome-core26`
shipped an older `alsa-lib` than its manifest listed. ubuntu-sbom then
records the version actually built
(`upstream=alsa-lib@1.2.15.3-1ubuntu1.1`), checks that version, and adds a
note to the report. Binaries that are versioned separately from their source
are not mismatches: `libtdb1 2:1.4.14+samba…` from `samba` is one example.

### Kernels

[`internal/scan/kernel.go`](../internal/scan/kernel.go), plus `kernelSource` in `fold.go`

- **Source package:** Ubuntu's kernel CVEs are filed against the source
  package `linux` and its variants. `kernelSource` derives it from the
  versioned binary package name:
  - `linux-modules-6.8.0-31-generic` → `linux`;
  - `-raspi` → `linux-raspi`;
  - `-oem` → `linux-oem-6.8`.

  Meta packages are left alone.
- **Core 26's kernel snap** stages the kernel with its own scripts, so its
  manifest lists every deb except the kernel. `addKernelPackage` records the
  kernel from the snap's `modules/<release>` directory and version, but only
  when the version is that kernel's (`7.0.0-44.44`).
- **Duplicates:** Syft reads a kernel snap's manifest and also the kernel
  changelogs. `mergeDuplicateDebs` keeps one entry per name and version. On a
  classic system, kernel entries that repeat an installed deb are dropped.
- **Inactive kernels:** findings in installed kernels that are not running
  are flagged and hidden by default. They go away with `apt autoremove`, not
  with an update.

### Vulnerability matching

[`internal/vuln`](../internal/vuln)

- **Database:** Grype's v6 database, cached per user, or in `$SNAP_COMMON`
  for root inside the snap. It is downloaded on first use and checked for
  updates unless `--offline` is set. Offline runs accept an older database,
  and the report records its build date.
- **Per-package distro:** each package is matched against the release
  recorded for it (see above), not one release for the whole scan.
- **Source packages from purls:** a Grype package enhancer fills in the
  upstream (source) package from the purl's `upstream` qualifier for debs
  that lack dpkg metadata.
- **Ubuntu Pro:** ESM fixes count as available if the host has ESM enabled,
  or if `--esm` is set.
- **Go: symbol-scoped matching.** Syft is configured to record the functions
  compiled into each Go binary. Grype's `gosymbols` qualifier then reports a
  Go advisory only if the binary contains one of the vulnerable functions,
  which is what `govulncheck` does for binaries. A binary without symbol
  information falls back to version matching. The symbol lists are removed
  before the SBOM is written (`scan.StripSymbols`), since they run to
  thousands of names per binary. On a 26.04 desktop this halved the Go
  findings; critical ones dropped from 304 to 86. Sampled removals were
  checked against the binaries' symbol tables.
- **Go: other operating systems.** Go's advisories record which operating
  systems they affect, for example Windows-only bugs in `path/filepath`.
  Grype's database drops that, so ubuntu-sbom keeps its own table
  ([`goplatforms.go`](../internal/vuln/goplatforms.go)):
  - It is built from `https://vuln.go.dev/vulndb.zip`, stored next to the
    database, and refreshed by `db update` or daily.
  - Findings whose advisory affects only other operating systems than the
    binary's `GOOS` are recorded as ignored matches, with the reason.
- **Findings** are flattened for reporting: severity, fix state and
  versions, KEV, EPSS, risk, and the containing snap. They are sorted by
  severity, then risk.
- **Issues** group findings the way fixes are published: one vulnerability
  in one source package and version. A kernel CVE that affects twenty binary
  packages built from `linux` is one issue.
- **Fixable-by** splits fixable vulnerabilities by who can act:
  - `os`: `apt upgrade`;
  - `snaps`: `snap refresh` or the snap's publisher;
  - `other`: software installed outside packages.
- **Gate:** `--fail-on <severity>` (optionally with `--only-fixed`) exits
  with status 2 if it trips. Status 1 means the tool itself failed.

### Licenses

[`internal/licenses`](../internal/licenses)

- **Normalisation** ([`normalize.go`](../internal/licenses/normalize.go))
  maps the names packages declare to SPDX identifiers. Sources include
  Debian copyright files (DEP-5) and free text in Python, Go and other
  metadata.
  - **Aliases:** `Expat` → `MIT`, `GPL-2+` → `GPL-2.0-or-later`,
    `BSD-3-clause` → `BSD-3-Clause`, unversioned GPL, LGPL and GFDL, and
    public-domain dedications.
  - **Compound expressions:** DEP-5's precedence rules for `and` and `or`.
  - **Vague BSD names** such as "BSD-like" or "BSD License" are not mapped
    to a specific BSD variant.

  The original text is kept in the SBOM; the SPDX expression is added
  alongside it.
- **Categories:** permissive, weak-copyleft, copyleft, network-copyleft,
  public-domain or unknown. They are a triage aid, not legal advice.
- **Unidentified text:** where Syft found license text it couldn't
  identify, it records a hash. Those packages are counted separately rather
  than listed as hundreds of "unrecognised" names.
- **Policy:** `--license-policy` evaluates Grant's allow-list format.
  Violations fail the run with status 2.

### The report bundle

[`internal/report`](../internal/report), format in [report-format.md](report-format.md)

A scan writes a directory containing:

- `sbom.spdx.json` and `sbom.cdx.json`, by default;
- optionally, a Syft JSON SBOM;
- `vulnerabilities.json`, Grype's full match document, including ignored
  matches;
- optionally, SARIF;
- `report.json`.

`report.json` carries:

- the subject's identity and the host facts;
- CI provenance, if any;
- a summary of counts: packages, installed versus in-snap debs,
  vulnerabilities by severity, fixable-by, licenses;
- the flattened packages, findings, issues and notes;
- the digests of the other files.

It is written last and is designed as the join key for aggregating many
machines and builds. SBOM format versions are pinned (SPDX 2.3, CycloneDX
1.6), so upgrading the engine never silently changes what consumers receive.

### Web UI

[`internal/web`](../internal/web)

`ubuntu-sbom serve` serves a single-page UI from files embedded in the
binary. It has no build step and no network dependencies. The UI is built
with Vanilla Framework and has five tabs:

- **Overview**
- **Vulnerabilities**
- **Packages:** opens on the packages installed with apt, the same list as
  `apt list --installed`.
- **Licenses**
- **Downloads**

The page describes the whole machine, so the server is defensive:

- It binds to `127.0.0.1` by default. Binding elsewhere prints a warning,
  because the page has no authentication.
- It rejects requests whose `Host` header is not a name it is bound to,
  which defends against DNS rebinding.
- It sends a self-only content security policy, `nosniff` and
  `no-referrer`.
- **Scan now** requires a custom request header, which another site cannot
  send without a CORS preflight that is never approved.

It keeps a history of reports, prunes old ones, and can rescan periodically.
The snap's background service uses this.

### Delivery: snap, binaries, GitHub Action

- **Snap** ([`snap/snapcraft.yaml`](../snap/snapcraft.yaml)): published
  as `sbom-scan`, because the store reserves names containing "ubuntu". It is
  strictly confined, so it installs on Ubuntu Core.
  - **Plugs:**
    - `system-backup`: read-only access to the host filesystem through
      hostfs. Must be connected manually.
    - `home` and `removable-media`: for artifacts and output directories.
    - `network`: for database updates.
    - `network-bind`: for `serve`.
  - **Background service:** `sbom-scan.server` is installed disabled. Once
    enabled, it rescans daily and serves on localhost.
  - **Configure hook:** validates `serve.listen` and `serve.rescan-every`,
    and restarts the service when they change.
  - **Confinement errors:** a permission error writing a report explains
    which interface to connect.
- **Binaries:** GoReleaser builds static Linux binaries for six
  architectures. `scripts/install.sh` installs one and verifies its
  checksum.
- **GitHub Action** ([`action.yml`](../action.yml)):
  - It installs a release binary, scans the target, and uploads the bundle.
  - It sets outputs (paths and counts) and writes a job summary.
  - It optionally fails on severity or license policy, and writes SARIF for
    code scanning.
  - In CI, provenance (repository, commit, run) is recorded in the report.

## Design decisions

**Heuristics only where nothing authoritative exists.** dpkg databases, snap
manifests and chisel manifests are trusted. Changelog-inferred debs, ELF note
attribution and kernel synthesis fill gaps. Each is discarded where an
authoritative source covers the same package. Ambiguous evidence is left
alone rather than guessed.

**Match each package against its own release.** A single host-wide release
is wrong for snaps, which carry their base's packages. Per-package releases
are recorded in purls, so other tools reading the SBOM see them too.

**Don't trust Ubuntu's "not-affected" to suppress Go findings.** It is
tempting to check Go standard-library findings against Ubuntu's data for the
`golang-1.X` package that built a binary. But Grype's database keeps
Ubuntu's verdict without its version or reason. Some of those verdicts are
version-specific bot triage: "the toolchain shipped today is fixed". Such a
verdict says nothing about a binary compiled with an older build of that
toolchain, so it can't safely suppress a finding. ubuntu-sbom uses evidence
that is about the binary itself instead: its symbols and its target OS.

**Remove findings only with positive evidence, and say so.** Each filter
records what it removed: ignored matches with reasons in
`vulnerabilities.json`, and notes in the report. If its data is unavailable,
the finding stays.

**Pin what consumers see.** SBOM format versions are pinned, and
`report.json` has its own schema version. The engines' versions are
reported.

**Work offline and confined.** Every feature works from cached data, on Ubuntu
Core, inside strict confinement. The web UI bundles its fonts and
stylesheet.

## Testing

- Unit tests sit next to each package. Fixtures are built in the tests
  rather than committed. For example, `testutil.Deb` writes real `.deb`
  files (gz or zstd) for the unpacking and release-inference tests, and the
  fold tests build SBOMs with snap debs and ELF notes.
- CI runs `go vet` and `go test` on every push and pull request.
- Behaviour on real systems was checked:
  - on an Ubuntu 26.04 desktop with about 50 snaps;
  - on Ubuntu Core 20, 24 and 26 in Multipass VMs.

  Each change that alters results was compared against the previous version
  on the same vulnerability database, and samples were checked by hand: the
  apt package list against `dpkg`, kernel matches against Ubuntu's data, and
  removed Go findings against symbol tables.

## Known limitations

- **Stripped Go binaries** without symbol information are matched by
  version only.
- **Ubuntu backports into Go toolchains** (`golang-1.18 1.18.1-1ubuntu1.1`)
  aren't visible in a binary's Go version. Findings that such a backport
  fixed are still reported.
- **The deb documentation heuristic** can only find debs whose changelog
  was shipped.
- **Snap manifests can be wrong.** When a library's packaging note disagrees
  with the manifest, the note wins. Debs without libraries can't be checked
  this way.
- **Kernel source names** for flavours other than generic, lowlatency and
  oem assume `linux-<flavour>`, which holds for Ubuntu's kernels but not
  necessarily for third-party ones.
