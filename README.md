# ubuntu-sbom

A software bill of materials (SBOM) for Ubuntu: what is installed on an Ubuntu
Core, Desktop or Server machine, or inside a snap, rock, charm or deb. It also
reports which known vulnerabilities and licenses come with it.

```console
$ sudo ubuntu-sbom

workstation — Ubuntu 24.04.1 LTS (desktop)
  Ubuntu Pro:       attached (esm-apps, esm-infra)
  Packages:         6100 (2900 deb, 1500 go-module, 600 python, …)
  Snaps:            30
  Vulnerabilities:  3 high, 41 medium, 120 low
  Licenses:         310 distinct, 1900 packages without license data

  Report written to /home/me/ubuntu-sbom/workstation-20261208-161011
```

It needs no configuration. It works out:

- **What kind of system it is on.** Ubuntu Core, Desktop, Server, a container
  or WSL, and why it thinks so. Each gets sensible defaults: home directories,
  caches, virtual filesystems and nested container storage are left out.
- **What's inside every installed snap.** Each snap is listed as a package, and
  the debs, libraries and language packages inside it are attributed to it.
  Debs staged into a snap are matched to their Ubuntu source package (from
  their changelogs and the packaging notes in their libraries), which is how
  Ubuntu security data is organised. Where a snap ships an older build of a
  library than its manifest says, the report notes it, and the library is
  checked at the version actually shipped.
  On Ubuntu Core, the root filesystem is attributed to the boot base snap
  instead of being counted twice. The kernel snap is checked as the Ubuntu
  kernel it was built from (`linux` 6.8.0-31.31, say), and snaps without a
  base as the release they were built on.
- **Which Ubuntu release each package came from.** Debs inside a `core22`
  snap are checked against Ubuntu 22.04 security data, even on a 24.04 host.
  Package URLs record this (`distro=ubuntu-22.04`), so it survives in the SBOM.
- **Whether Ubuntu Pro applies.** On machines with ESM enabled, fixes from
  `esm-infra`/`esm-apps` count as available.
- **Whether a Go binary contains the vulnerable code.** A Go advisory is
  reported only if the binary has the vulnerable functions compiled in, as
  `govulncheck` does for binaries, or if that cannot be told (no symbol
  information). Advisories for other operating systems (Windows-only bugs in
  the standard library, say) are left out, and listed as ignored in
  `vulnerabilities.json` with the reason. `ubuntu-sbom db update` fetches the
  platform data from vuln.go.dev along with the vulnerability database.
- **What a file is.** `ubuntu-sbom my-app_1.0_amd64.snap` unpacks and
  describes the snap; `.rock`, `.charm`, `.deb`, a primed snap directory, a
  mounted root filesystem and container image references work the same way.

There are three ways to use it.

| | For | Start with |
|---|---|---|
| [On a machine](#on-a-machine) | Administrators who want to know what they are running | `sudo snap install sbom-scan` |
| [In CI](#in-ci) | Projects that build snaps, rocks, charms or debs | `uses: beriberikix/ubuntu-sbom@v1` |
| [For estate reporting](#for-estate-reporting) | Services that collect SBOMs from many machines and builds | the report bundle format |

## On a machine

```sh
sudo snap install sbom-scan
sudo snap connect sbom-scan:system-backup   # read access to the host filesystem

sudo sbom-scan          # scan and print a summary
sudo sbom-scan serve    # scan and browse at http://localhost:8099
```

The snap is called `sbom-scan`, because the Snap Store reserves names
containing "ubuntu". Its command is `sbom-scan`. The release binaries and
the GitHub Action keep the name `ubuntu-sbom`. The examples below use
`ubuntu-sbom`: with the snap, type `sbom-scan` instead.

Running as root gives the most complete inventory, because some package data
and snap store metadata (snap IDs, tracked channels) are root-only.

`serve` shows the snaps, packages, vulnerabilities (filterable by severity,
fix availability and known exploitation) and licenses, and lets you download
the SBOMs. It keeps a history of scans, and **Scan now** rescans.

To keep an always-current view, enable the background service. It rescans
daily and listens on localhost only:

```sh
sudo snap start --enable sbom-scan.server
sudo snap set sbom-scan serve.rescan-every=12h   # optional
```

On a headless Ubuntu Core device, reach the page through an SSH tunnel
(`ssh -L 8099:localhost:8099 device`). If you really mean to expose it on the
network, set `serve.listen=0.0.0.0:8099`. The page has no authentication.

Ubuntu Core does not connect the `home` interface automatically. Reports go
to the snap's own directory unless you pass `-o`; to write them to your home
directory, `sudo snap connect sbom-scan:home`. Tested on Ubuntu Core 20, 24
and 26.

### Options

You shouldn't need any of these. They're listed so you know they exist:

| Option | Effect |
|---|---|
| `TARGET` | What to scan instead of this machine: a `.snap`, `.rock`, `.charm` or `.deb` file, a directory, or `registry:`/`docker:`/`oci-archive:` image |
| `-o, --output DIR` | Where to write the report bundle |
| `--format spdx,cyclonedx,syft` | SBOM formats to write (default: SPDX and CycloneDX) |
| `--no-vulns` | Skip vulnerability checking |
| `--offline` | Use the cached vulnerability database without checking for updates |
| `--esm` | Count Ubuntu Pro fixes even if this machine doesn't have them enabled |
| `--release 24.04` | For artifacts: the Ubuntu release they target, when it can't be worked out (see [debs](#in-ci)) |
| `--include-home` | Also scan `/home` and `/root` |
| `--exclude GLOB` | Skip more paths during system scans |
| `--fail-on SEVERITY`, `--only-fixed`, `--license-policy FILE`, `--sarif FILE` | Gating, mainly for CI ([below](#in-ci)) |

`ubuntu-sbom db update` refreshes the vulnerability database ahead of time,
for example before a machine goes offline.

## In CI

The binary is a single static executable for amd64, arm64, armhf, riscv64,
s390x and ppc64el. The GitHub Action installs it and verifies its checksum,
then describes what your build produced:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: canonical/action-build@v1
        id: snapcraft
      - uses: beriberikix/ubuntu-sbom@v1
        with:
          target: ${{ steps.snapcraft.outputs.snap }}
          fail-on: high
          only-fixed: true
```

That step:

- writes SPDX and CycloneDX SBOMs and a `report.json` (see below), and uploads
  them as a workflow artifact;
- adds a summary to the job page, with counts and the high/critical findings;
- records the repository, commit and run with the report, so that reports can
  be lined up into a build history;
- fails the job, after uploading, if the policy is violated. Here that means a
  high or critical vulnerability that already has a fix.

It works the same with rocks and charms from
[craft-actions](https://github.com/canonical/craft-actions):

```yaml
      - uses: canonical/craft-actions/rockcraft-pack@main
        id: rockcraft
      - uses: beriberikix/ubuntu-sbom@v1
        with:
          target: ${{ steps.rockcraft.outputs.rock }}
```

Chiselled rocks have no dpkg database. When the rock includes chisel's
manifest (`/var/lib/chisel/manifest.wall`), ubuntu-sbom reads that instead, so
the Ubuntu packages in it are still listed and checked.

Debs work too:

```yaml
      - run: dpkg-buildpackage -b -us -uc && mv ../*.deb .
      - uses: beriberikix/ubuntu-sbom@v1
        with:
          target: my-app_1.0-1_amd64.deb
```

The deb is unpacked and described as if installed: the package with its
license from `debian/copyright`, and anything bundled inside it, such as Go
binaries or Python packages. To check it against the right Ubuntu security
data, ubuntu-sbom needs to know which release it was built for. It reads that
from the version when the version says (`1.0-1~24.04.1`, `0ubuntu0.22.04.1`,
`~noble1`). Otherwise, in CI it assumes the release of the machine running
the build, and says so in the report. Set `release` when neither is right,
for example when building in a container for another release.

If `target` is left empty, the action uses the single `.snap`, `.rock`,
`.charm` or `.deb` in the workspace, or else scans the workspace directory.

### Action inputs and outputs

| Input | Default | |
|---|---|---|
| `target` | auto | File or directory to describe |
| `fail-on` | *(never)* | `negligible`, `low`, `medium`, `high` or `critical` |
| `only-fixed` | `false` | With `fail-on`, only count vulnerabilities that have a fix |
| `license-policy` | | License policy file; violations fail the step |
| `release` | auto | Ubuntu release the artifact targets (`24.04`, `noble`), when it can't be worked out |
| `formats` | `spdx,cyclonedx` | Also `syft` |
| `sarif` | `false` | Also write SARIF for code scanning |
| `output-dir` | `ubuntu-sbom` | |
| `upload-artifact` | `true` | |
| `version` | `latest` | A release tag, or `path` to use an `ubuntu-sbom` already on `PATH` |

Outputs: `report-dir`, `report`, `spdx`, `cyclonedx`, `sarif`, `critical`,
`high`.

To show vulnerabilities in the repository's Security tab:

```yaml
      - uses: beriberikix/ubuntu-sbom@v1
        id: sbom
        with:
          sarif: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.sbom.outputs.sarif }}
```

The SBOMs are standard SPDX 2.3 and CycloneDX. Any tool that reads those
formats can take them: GitHub's dependency submission, Dependency-Track, or
`grype sbom:…` if you prefer to run your vulnerability scanning separately.

Outside GitHub, run the binary directly. The exit status is `0` on success,
`2` when the vulnerability or license policy failed, and `1` on errors.

```sh
curl -fsSL https://github.com/beriberikix/ubuntu-sbom/raw/main/scripts/install.sh | sh -s -- latest ./bin
./bin/ubuntu-sbom scan my-app_1.0_amd64.snap --output sbom --fail-on critical
```

### License policy

A policy is an allow-list of licenses. Packages whose licenses fall outside it
fail the run:

```yaml
# license-policy.yaml
allow:
  - MIT
  - Apache-2.0
  - BSD-*
  - GPL-2.0-or-later
  - LGPL-*
ignore-packages:
  - "github.com/my-org/*"   # our own code
require-license: false       # true: packages with no license data also fail
```

See [`examples/license-policy.yaml`](examples/license-policy.yaml).

## For estate reporting

Every run, on a machine or in CI, writes the same **report bundle**:

```
sbom.spdx.json         SPDX 2.3
sbom.cdx.json          CycloneDX 1.6
vulnerabilities.json   vulnerability matches, with the database version used
report.json            what was described, where, by which build, and a summary
```

`report.json` is the envelope a collection service ingests. It carries the
identifiers needed to aggregate across an estate and across build history:

- **Machines:** a stable per-machine ID derived from (never equal to)
  `/etc/machine-id`, the variant and release, Ubuntu Pro state, and on Ubuntu
  Core the brand, model and serial.
- **Snaps:** name, revision, snap ID and channel where available, and for
  `.snap` files the **sha3-384 digest the Snap Store uses to identify a
  revision**.
- **Rocks, charms and debs:** name, version, architecture and sha256 (OCI
  manifest digest for images).
- **Builds:** CI system, repository, ref, commit and run URL.
- **Integrity:** sha256 of each file in the bundle.

The format is versioned (`"schema": "ubuntu-sbom.report/v1"`) and documented in
[docs/report-format.md](docs/report-format.md). Building the collection service
is out of scope for this project. The bundle is designed so that one can be
built without changing the tool.

## Building from source

For how ubuntu-sbom is put together (the pipeline, the libraries it embeds,
and the Ubuntu-specific logic it adds), see
[docs/architecture.md](docs/architecture.md).

```sh
go build ./cmd/ubuntu-sbom          # binary
snapcraft pack                      # snap
go test ./...
internal/web/style/build.sh         # web view CSS (needs Node; output is committed)
```

The web view uses [Vanilla Framework](https://vanillaframework.io). Its
stylesheet is compiled from `internal/web/style` and committed, so building
the binary or snap does not need Node.

## Acknowledgements

ubuntu-sbom is built on three open source projects by [Anchore](https://anchore.com):

- [**Syft**](https://github.com/anchore/syft) catalogs packages and writes the SPDX and CycloneDX documents
- [**Grype**](https://github.com/anchore/grype) matches packages against vulnerability data
- [**Grant**](https://github.com/anchore/grant) evaluates license policies

They're used as libraries and compiled into the single `ubuntu-sbom` binary.
`ubuntu-sbom version` prints the version of each. ubuntu-sbom adds what's
specific to Ubuntu: system detection, snap inventory and attribution,
per-base release matching, Ubuntu Pro awareness, chisel manifest support,
craft artifact handling, the report format and the local web view. The
vulnerability data comes from Grype's database, which draws on the Ubuntu CVE
Tracker among other sources.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
