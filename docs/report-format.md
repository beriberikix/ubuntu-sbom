# Report bundle format (v1)

Every `ubuntu-sbom` run writes a directory:

| File | Content |
|---|---|
| `sbom.spdx.json` | SPDX 2.3 JSON (written unless `--format` excludes it) |
| `sbom.cdx.json` | CycloneDX 1.6 JSON (written unless `--format` excludes it) |
| `sbom.syft.json` | Syft's native JSON, the most detailed form (only with `--format syft`) |
| `vulnerabilities.json` | Full vulnerability match document, including the database build date (unless `--no-vulns`) |
| `report.json` | The envelope described here |

The SBOMs are standard documents and need no ubuntu-sbom-specific knowledge to
consume. `report.json` adds what an aggregation service needs and the SBOM
formats do not carry well: who and what the SBOM is about, how it was produced,
and a precomputed summary.

## Stability

`schema` is `ubuntu-sbom.report/v1`. Within v1, fields are only added, never
renamed or removed, and their meaning does not change. Consumers should ignore
unknown fields. A breaking change will use `ubuntu-sbom.report/v2`.

The SBOM format versions are pinned and change only with a new major version of
ubuntu-sbom.

## Top-level fields

| Field | Type | Description |
|---|---|---|
| `schema` | string | `ubuntu-sbom.report/v1` |
| `id` | string | Random UUID for this report |
| `generatedAt` | RFC 3339 time | When the scan finished (UTC) |
| `tool` | object | `name`, `version`, and `engines` (versions of the cataloguing, matching and licensing engines) |
| `subject` | object | What the report describes. See below |
| `host` | object, optional | Present for system scans. See below |
| `provenance` | object, optional | Present when run in CI. See below |
| `summary` | object | `packages`, `packagesByType`, `installedDebs` (debs in the system's or image's own dpkg database: the same list as `apt list --installed`), `snapDebs` (debs staged inside snaps), `snaps`, `vulnerabilities` (distinct vulnerabilities per severity; absent if not checked), `vulnerabilityFindings` (vulnerability/package pairs), `fixable` (distinct vulnerabilities with a fix available), `fixableBy` (that number split by who can act: `os` for Ubuntu packages, `snaps` for software inside snaps, `other`), `inactiveKernelFindings` (findings only in installed kernels that are not running), `distinctLicenses` (recognised SPDX licenses) |
| `snaps` | array, optional | Every snap in the subject, with `packages` and distinct `vulnerabilities` counts attributed to it |
| `vulnerabilities` | object, optional | `db` (`built`, `schemaVersion`), `esmConsidered`, `otherOSIgnored` (Go findings left out because the advisory affects only other operating systems), and `findings` |
| `licenses` | object | `licenses` (inventory, see below), `packagesWithoutLicense`, `unrecognisedLicenses`, `packagesWithUnidentifiedText` (license text found but not identified), `packagesByCategory`, and with a policy `policy` and `violations` |
| `packages` | array | A compact package index. See below |
| `files` | array | `path`, `format` and `sha256` of every other file in the bundle |
| `notes` | array of strings | Anything a reader should know, such as a snap that could not be read or vulnerability checking being skipped |

### `subject`

| Field | Description |
|---|---|
| `kind` | `system`, `snap`, `rock`, `charm`, `deb`, `directory` or `image` |
| `name`, `version` | For systems: hostname and OS name |
| `revision`, `snapId` | Snap Store revision and snap ID, when known (for `.snap` files, read from the `.assert` file `snap download` writes alongside, if its digest matches) |
| `base` | Snap base, e.g. `core24` |
| `architectures` | Debian architecture names |
| `digests` | Map of algorithm to hex. Snap files carry `sha256`, `sha3-384` (hex), and `snap-sha3-384`: the same digest in the Snap Store's encoding (unpadded base64url), as it appears in snap-revision assertions. Other files carry `sha256`. Images carry `oci-manifest-sha256` |
| `release`, `releaseFrom` | For artifacts: the Ubuntu release the artifact targets (e.g. `24.04`), and how that was decided: `option` (`--release`), `version` (a deb's version string, e.g. `1.2-1~24.04.1` or `0ubuntu0.22.04.1`), `base` (a snap's base), `contents` (the artifact's own `os-release`) or `build-environment` (the release of the CI machine, used only for debs whose version names none). Absent when unknown; Ubuntu security data is then not used for the artifact's debs |
| `input` | The argument as given |

**Recommended identity keys.** For artifacts, use `subject.digests`. For
installed snaps, use `snaps[].snapId` plus `snaps[].revision` (or name plus
revision when the snap ID was not readable). For machines, use
`host.machineId`.

### `host`

| Field | Description |
|---|---|
| `variant` | `core`, `desktop`, `server`, `container`, `wsl` or `unknown` |
| `signals` | Human-readable reasons for `variant` |
| `os` | `id`, `versionId`, `versionCodename`, `prettyName` from os-release |
| `ubuntuRelease` | `YY.MM`, also for Ubuntu Core (`24` becomes `24.04`) |
| `kernel`, `architecture`, `hostname` | |
| `machineId` | 32 hex characters, an application-specific HMAC of `/etc/machine-id` (see machine-id(5)). Stable per machine, not reversible, and not the same value other software sees |
| `confined` | Whether the scan ran inside the strictly confined snap |
| `pro` | `attached`, `services` (enabled Ubuntu Pro services) |
| `model` | Ubuntu Core only: `brandId`, `model`, `grade`, `base`, `serial` |
| `snaps` | Installed snaps: `name`, `version`, `revision`, `type`, `base`, `grade`, `confinement`, `license`, `summary`, `architectures`, `snapId`, `channel` (store fields need root) |

### `provenance`

`ci` (`github-actions`, `gitlab-ci`, `launchpad` or `unknown`), and where
available `server`, `repository`, `ref`, `commit`, `workflow`, `runId`,
`runAttempt`, `runUrl`. User identities and secrets are never recorded.

### `vulnerabilities.findings[]`

| Field | Description |
|---|---|
| `id` | Advisory ID (CVE, GHSA, …). `related` lists aliases |
| `severity` | `critical`, `high`, `medium`, `low`, `negligible` or `unknown` |
| `package`, `version`, `type`, `purl`, `packageId` | The affected package. `packageId` joins with `packages[].id` |
| `source` | Source package for debs. Group by `id` + `source` + `version` to get one entry per published fix |
| `inactiveKernel` | The package belongs to an installed kernel that is not the running one |
| `snap` | The snap containing the package, if any |
| `fixState`, `fixVersions` | `fixed`, `not-fixed`, `wont-fix` or `unknown` |
| `knownExploited`, `epss`, `risk` | Exploitation signals: CISA KEV, EPSS probability, combined risk score |
| `namespace`, `url` | Which data source matched, and a link to it |

Findings are relative to `vulnerabilities.db.built`. Re-matching a stored SBOM
against newer data is expected to give different results.

### `licenses.licenses[]`

One entry per license: `license` (an SPDX identifier, or the text as found
when not recognised), `spdx`, `category` (`permissive`, `weak-copyleft`,
`copyleft`, `network-copyleft`, `public-domain` or `unknown`; a triage aid,
not legal advice), `packages`, `aliases` (other spellings grouped under it,
e.g. `Expat` under `MIT`), and `examples`.

Debian (DEP-5) and common free-text names are mapped to SPDX identifiers
before the SBOMs are written. In the SBOMs, each package license keeps its
original text and gains the SPDX expression. Public domain dedications
become `LicenseRef-public-domain`.

### Debs inside snaps

A snap's build manifest lists the debs staged into it by binary package
name and version only. ubuntu-sbom adds each one's source package as the
purl's `upstream` qualifier (`upstream=alsa-lib`, or
`upstream=alsa-lib@1.2.15.3-1ubuntu1.1` when the library was built from a
different version than the deb lists), as syft does for installed debs. The
evidence is the deb's changelog, or the ELF packaging note
([systemd package-notes](https://systemd.io/ELF_PACKAGE_METADATA/)) in its
libraries. Notes that are attributed this way are folded into the deb, and
their files become supporting evidence locations on it; notes that cannot be
attributed with confidence remain separate packages.

### `packages[]`

`id`, `name`, `version`, `type`, `purl`, `licenses`, `snap` (containing snap),
`source` (debs: the source package, the name Ubuntu security notices use),
`ubuntuRelease` (the release the package was matched against), `foundBy`.
The debs `apt list --installed` shows are those with `type` `deb`, no
`snap`, and `foundBy` `dpkg-db-cataloger`.

Deb purls carry `distro=ubuntu-YY.MM`. Snaps use
`pkg:generic/snap/<name>@<version>` with `arch`, `base`, `channel`, `revision`,
`snap-id` and `type` qualifiers.

## Relationships in the SBOMs

Each snap is a package in the SBOMs, with a `CONTAINS` relationship to every
package found inside it. On Ubuntu Core, the boot base snap contains the
packages of the root filesystem.
