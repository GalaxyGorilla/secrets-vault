# secrets-vault

Offline CLI-based secrets vault for SBOM demonstration.

## Overview

This is a **dummy application** written in C, built with CMake and Conan 2.x.
Its purpose is to demonstrate CycloneDX SBOM generation for a C/C++ project
with multiple direct and transitive dependencies.

The vault itself is functional — it encrypts secrets with XChaCha20-Poly1305
via libsodium, derives keys with Argon2id, signs vault data with RSA via
libgcrypt, and stores everything in an encrypted SQLite database.

## Dependencies

### Direct (declared in `conanfile.py`)

| Package | Version | Purpose |
|---|---|---|
| libsodium | 1.0.20 | AEAD encryption, Argon2id KDF |
| libgcrypt | 1.10.3 | RSA signing, hash verification |
| sqlite3 | 3.43.2 | Encrypted local database |
| cjson | 1.7.18 | JSON config parsing |
| argtable3 | 3.2.2 | CLI argument parsing |
| glib | 2.78.3 | Data structures, logging, string utilities |

### Transitive (resolved by Conan)

| Package | Version | Required by |
|---|---|---|
| libgpg-error | 1.36 | libgcrypt |
| libcap | 2.69 | libgcrypt |
| libffi | 3.4.8 | glib |
| pcre2 | 10.42 | glib |
| zlib | 1.3.2 | glib, elfutils |
| bzip2 | 1.0.8 | glib, elfutils |
| elfutils | 0.190 | glib |
| xz_utils | 5.8.3 | elfutils |
| zstd | 1.5.7 | elfutils |
| libmount | 2.39.2 | glib |
| libselinux | 3.6 | libmount |

## Build

```bash
# 1. Detect Conan profile (first time only)
conan profile detect

# 2. Install dependencies (resolves transitive graph)
conan install . --build=missing

# 3. Configure and build
cmake --preset conan-release
cmake --build build/Release -j$(nproc)

# 4. Run tests
cd build/Release && ctest && cd ..

# 5. Install to local prefix (for artifact scanning)
cmake --install build/Release --prefix ./_install
```

### Clean

```bash
# Clean build artifacts (keep CMake configuration)
cmake --build build/Release --target clean

# Full clean — removes everything, requires re-running conan install + cmake configure
rm -rf build/ _install/ CMakeUserPresets.json
```

## Usage

```bash
# Initialize a new vault
./build/Release/secrets-vault init

# Add a secret (prompts for master password + value)
./build/Release/secrets-vault add api_key

# Retrieve a secret
./build/Release/secrets-vault get api_key

# List all secrets
./build/Release/secrets-vault list

# Delete a secret
./build/Release/secrets-vault delete api_key

# Check sync status (always offline)
./build/Release/secrets-vault sync-status
```

## SBOM Generation

See [sbom/README.md](sbom/README.md) for the full walkthrough.

```bash
# Generate all SBOMs + merge + vulnerability scan
./sbom/generate_sbom.sh

# Compare what each tool found
./sbom/compare_sboms.sh
```

## Project Structure

```
secrets-vault/
├── CMakeLists.txt          # CMake build with Conan deps
├── conanfile.py            # Conan recipe (declares dependencies)
├── conan.lock              # Generated lockfile (full transitive graph)
├── include/
│   └── vault.h             # Public API
├── src/
│   ├── main.c              # Entry point
│   ├── cli.c    cli.h      # CLI argument parsing (argtable3)
│   ├── crypto.c crypto.h   # Encryption/signing (libsodium, libgcrypt)
│   ├── storage.c storage.h # SQLite database layer
│   ├── config.c config.h   # JSON config (cjson)
│   ├── utils.c  utils.h    # Logging, string ops (glib)
│   └── sync.c   sync.h     # Sync stub (always offline)
├── tests/
│   ├── test_crypto.c       # Crypto unit tests
│   └── test_storage.c      # Storage unit tests
├── sbom/
│   ├── generate_sbom.sh    # One script: all SBOM generators
│   ├── compare_sboms.sh    # Compare outputs from different tools
│   ├── bom-conan.json      # Lockfile-based BOM
│   ├── bom-cdxgen.json     # Build-system BOM
│   ├── bom-syft.json       # Artifact BOM
│   ├── merged-bom.json     # Merged CycloneDX BOM
│   ├── vuln-report.json    # Grype vulnerability report
│   └── README.md           # Full SBOM walkthrough
└── _install/               # Installed binary + headers (for syft)
```

## License

MIT
