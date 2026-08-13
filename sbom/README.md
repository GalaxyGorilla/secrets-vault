# SBOM Walkthrough: secrets-vault

This document walks through generating a CycloneDX SBOM for a C/C++ project
built with Conan + CMake, using three different tools and approaches.

## Prerequisites

```bash
# Conan 2.x — package manager for C/C++
pip install conan

# cdxgen — universal CycloneDX generator (Node.js)
npm install -g @cyclonedx/cdxgen

# syft — filesystem/artifact scanner
curl -sSf https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh

# grype — vulnerability scanner
curl -sSf https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh

# cyclonedx-cli — merge, query, validate BOMs
# Download from: https://github.com/CycloneDX/cyclonedx-cli/releases
```

## Why Three Approaches?

No single tool gives you the complete picture. Each has a different vantage
point:

| Approach | Tool | What it sees | Input |
|---|---|---|---|
| Lockfile | cdxgen `-t conan` | Full declared dependency graph + system packages | `conan.lock` |
| Build-system | cdxgen (auto) | Conan deps + source file modules | `conanfile.py`, `CMakeLists.txt` |
| Artifact | syft `dir:.` | What's actually on disk (picks up `conan.lock`) | Project directory |

## Step-by-Step

### 0. Build the project first

```bash
conan profile detect          # first time only
conan install . --build=missing
cmake --preset conan-release
cmake --build build/Release -j$(nproc)
cmake --install build/Release --prefix ./_install
```

This produces:
- `conan.lock` — the lockfile with the full resolved dependency graph
- `build/Release/secrets-vault` — the compiled binary
- `_install/` — installed binary + headers

### 1. Generate the lockfile-based BOM (cdxgen)

```bash
cdxgen -t conan -o sbom/bom-conan.json .
```

**What happens:** cdxgen parses `conan.lock` and extracts every package
Conan resolved — direct and transitive. It also picks up system packages
detected on the build machine.

**Result:** 45 components — the broadest view, includes:
- All 17 Conan packages (direct + transitive)
- System packages (libc6-dev, libgcc-13-dev, libclang, etc.)
- Source file modules detected by cdxgen (cli, crypto, storage, etc.)

### 2. Generate the build-system BOM (cdxgen auto-detect)

```bash
cdxgen -o sbom/bom-cdxgen.json .
```

**What happens:** cdxgen auto-detects the project type (Conan + CMake),
parses `conanfile.py` and `CMakeLists.txt`, and extracts dependencies plus
source modules.

**Result:** 24 components — includes:
- All 17 Conan packages
- Source file modules (main, cli, crypto, config, utils, sync, storage)
- Does NOT include system packages

### 3. Generate the artifact BOM (syft)

```bash
syft dir:. -o cyclonedx-json=sbom/bom-syft.json
```

**What happens:** syft scans the project directory recursively, looking for
known package manifests and lockfiles. It finds `conan.lock` and parses it.

**Result:** 18 components — the cleanest view:
- 17 Conan packages (matches the lockfile exactly)
- 1 entry for `conan.lock` itself
- Does NOT include system packages or source modules

> **Note:** If the binary were dynamically linked, scanning `_install/`
> with `syft dir:_install` would find `.so` files. Since everything is
> statically linked here, syft finds nothing in `_install/` — the
> dependencies are embedded in the binary. This is itself an important
> SBOM lesson: **static linking hides dependencies from artifact scanners**.

### 4. Merge all three BOMs

```bash
cyclonedx merge \
    --input-files sbom/bom-conan.json sbom/bom-cdxgen.json sbom/bom-syft.json \
    --output-file sbom/merged-bom.json
```

**Result:** 65 components (deduplicated) in CycloneDX 1.7 format.

The merged BOM is the union of all three sources. Having multiple tools
contribute means:
- cdxgen's lockfile scan contributes system packages + Conan packages
- cdxgen's auto-detect contributes source modules
- syft independently validates the Conan dependency list

### 5. Validate the merged BOM

```bash
cyclonedx validate --input-file sbom/merged-bom.json
```

Confirms the BOM conforms to the CycloneDX JSON schema.

### 6. Query the BOM

```bash
# Find a specific component
cyclonedx query --input-file sbom/merged-bom.json --component-name zlib

# List all components with a specific version
cyclonedx query --input-file sbom/merged-bom.json --component-version 1.3.2
```

### 7. Vulnerability scan

```bash
grype sbom:sbom/merged-bom.json
```

**Result:** Scans all 65 components against the grype vulnerability database.

Example output from this project:
```
Vulnerabilities found: 1
  libcap@2.69 -> CVE-2026-4878 (severity=High)
```

This demonstrates the **security value of an SBOM**: you can immediately
identify which dependencies have known CVEs and take action (upgrade
libcap, or use a Conan recipe version that patches it).

## Understanding the CycloneDX BOM Structure

The merged BOM (`sbom/merged-bom.json`) has this structure:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "metadata": {
    "tools": [...],          // Which tools generated this BOM
    "component": {           // The main application
      "name": "secrets-vault",
      "version": "0.1.0",
      "type": "application"
    }
  },
  "components": [            // All dependencies
    {
      "name": "libsodium",
      "version": "1.0.20",
      "type": "library",
      "purl": "pkg:conan/libsodium@1.0.20",  // Package URL
      "licenses": [...]
    },
    ...
  ],
  "dependencies": [          // Dependency graph (who depends on what)
    {
      "ref": "pkg:conan/libgcrypt@1.10.3",
      "dependsOn": ["pkg:conan/libgpg-error@1.36", ...]
    },
    ...
  ]
}
```

### Key fields:

| Field | Meaning | Why it matters |
|---|---|---|
| `bomFormat` | Always "CycloneDX" | Distinguishes from SPDX |
| `specVersion` | Schema version (1.7) | Determines available features |
| `metadata.tools` | Tools that generated the BOM | Provenance and traceability |
| `metadata.component` | The application itself | What this BOM describes |
| `components[]` | All dependencies | The actual "bill of materials" |
| `components[].purl` | Package URL (purl) | Universal identifier for any package |
| `components[].licenses` | License info | License compliance |
| `dependencies[]` | Directed graph | Impact analysis (what breaks if X changes) |

## Comparison Summary

| Metric | bom-conan | bom-cdxgen | bom-syft | merged |
|---|---|---|---|---|
| Components | 45 | 24 | 18 | 65 |
| Conan packages | 17 | 17 | 17 | 17 |
| System packages | 14 | 0 | 0 | 14 |
| Source modules | 11 | 6 | 0 | 11 |
| Other | 3 | 1 | 1 | 23 |
| Tool | cdxgen | cdxgen | syft | all three |

## Key Takeaways

1. **Use a lockfile.** Conan's `conan.lock` captures the full transitive
   dependency graph with exact versions. This is the most reliable input
   for SBOM generation in the C/C++ ecosystem.

2. **Use multiple tools.** Each tool sees something different. cdxgen
   finds system packages and source modules; syft independently validates
   the lockfile. Merging gives you the most complete picture.

3. **Static linking hides dependencies.** If you scan only the installed
   binary with syft, you'll find nothing because the libraries are embedded.
   The lockfile and build-system approaches are essential.

4. **SBOMs enable vulnerability scanning.** Once you have a CycloneDX BOM,
   feeding it to grype instantly identifies known CVEs — like the
   libcap 2.69 vulnerability found in this demo.

5. **CycloneDX is the standard for this ecosystem.** All tools here output
   CycloneDX format, which can be merged, queried, validated, and consumed
   by vulnerability scanners.
