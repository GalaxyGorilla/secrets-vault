#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# generate_sbom.sh — Generate SBOMs from three different vantage points
# ============================================================================
#
# This script demonstrates three approaches to SBOM generation for a C/C++
# project built with Conan + CMake:
#
#   1. Lockfile-based   (cdxgen -t conan)   → bom-conan.json
#   2. Build-system     (cdxgen auto)       → bom-cdxgen.json
#   3. Artifact/project (syft dir)          → bom-syft.json
#
# It then merges all three into a unified BOM and runs a vulnerability scan.
#
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SBOM_DIR="${SCRIPT_DIR}"

# --- Tool resolution --------------------------------------------------------
CDXGEN="${CDXGEN:-cdxgen}"
SYFT="${SYFT:-syft}"
CYCLONEDX="${CYCLONEDX:-cyclonedx}"
GRYPE="${GRYPE:-grype}"

# --- Helper ------------------------------------------------------------------
check_tool() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "ERROR: $1 not found. Please install it."
        echo "  $2"
        exit 1
    fi
}

echo "=== SBOM Generation for secrets-vault ==="
echo ""

check_tool "$CDXGEN" "npm install -g @cyclonedx/cdxgen"
check_tool "$SYFT" "curl -sSf https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh"
check_tool "$CYCLONEDX" "Download from https://github.com/CycloneDX/cyclonedx-cli/releases"
check_tool "$GRYPE" "curl -sSf https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh"

cd "$PROJECT_DIR"

# ============================================================================
# Approach 1: Lockfile-based (declared dependency graph)
# ============================================================================
echo "--- [1/5] Lockfile-based SBOM (cdxgen -t conan) ---"
"$CDXGEN" -t conan -o "${SBOM_DIR}/bom-conan.json" .
echo ""

# ============================================================================
# Approach 2: Build-system-based (cdxgen auto-detect)
# ============================================================================
echo "--- [2/5] Build-system SBOM (cdxgen auto-detect) ---"
"$CDXGEN" -o "${SBOM_DIR}/bom-cdxgen.json" .
echo ""

# ============================================================================
# Approach 3: Artifact/project-based (syft directory scan)
# ============================================================================
echo "--- [3/5] Artifact SBOM (syft dir) ---"
"$SYFT" dir:"$PROJECT_DIR" -o cyclonedx-json="${SBOM_DIR}/bom-syft.json"
echo ""

# ============================================================================
# Merge all three BOMs
# ============================================================================
echo "--- [4/5] Merging BOMs (cyclonedx-cli) ---"
"$CYCLONEDX" merge \
    --input-files "${SBOM_DIR}/bom-conan.json" "${SBOM_DIR}/bom-cdxgen.json" "${SBOM_DIR}/bom-syft.json" \
    --output-file "${SBOM_DIR}/merged-bom.json"
echo ""

# ============================================================================
# Vulnerability scan
# ============================================================================
echo "--- [5/5] Vulnerability scan (grype) ---"
"$GRYPE" sbom:"${SBOM_DIR}/merged-bom.json" -o json > "${SBOM_DIR}/vuln-report.json" 2>/dev/null || true
echo ""

# ============================================================================
# Summary
# ============================================================================
echo "=== Summary ==="
echo ""
echo "Generated BOMs:"
for f in bom-conan.json bom-cdxgen.json bom-syft.json merged-bom.json; do
    count=$(python3 -c "import json; d=json.load(open('${SBOM_DIR}/${f}')); print(len(d.get('components',[])))" 2>/dev/null || echo "?")
    echo "  ${SBOM_DIR}/${f} — ${count} components"
done
echo ""
echo "Vulnerability report: ${SBOM_DIR}/vuln-report.json"
echo ""
echo "Done."
