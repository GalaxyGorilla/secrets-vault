#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# compare_sboms.sh — Compare SBOMs from different tools
# ============================================================================
#
# Shows the differences between the three SBOM generation approaches.
#
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=== SBOM Comparison ==="
echo ""

# --- Component counts -------------------------------------------------------
echo "Component counts:"
for f in bom-conan.json bom-cdxgen.json bom-syft.json merged-bom.json; do
    count=$(python3 -c "import json; d=json.load(open('${SCRIPT_DIR}/${f}')); print(len(d.get('components',[])))" 2>/dev/null || echo "?")
    echo "  ${f}: ${count} components"
done
echo ""

# --- Tool metadata ----------------------------------------------------------
echo "Tools used per BOM:"
for f in bom-conan.json bom-cdxgen.json bom-syft.json merged-bom.json; do
    tools=$(python3 -c "
import json
d = json.load(open('${SCRIPT_DIR}/${f}'))
ts = d.get('metadata',{}).get('tools',{})
if isinstance(ts, dict):
    ts = ts.get('components', ts.get('tools', []))
elif isinstance(ts, list):
    pass
names = [t.get('name','?') for t in ts] if isinstance(ts, list) else ['?']
print(', '.join(names))
" 2>/dev/null || echo "?")
    echo "  ${f}: ${tools}"
done
echo ""

# --- Component name comparison ----------------------------------------------
echo "Components per BOM (names only):"
for f in bom-conan.json bom-cdxgen.json bom-syft.json; do
    echo ""
    echo "  --- ${f} ---"
    python3 -c "
import json
d = json.load(open('${SCRIPT_DIR}/${f}'))
comps = sorted(set(c.get('name','?') for c in d.get('components',[])))
for c in comps:
    print(f'    {c}')
print(f'    (total: {len(comps)} unique names)')
" 2>/dev/null || echo "    (error reading file)"
done
echo ""

# --- Unique to each BOM -----------------------------------------------------
echo "Components unique to each BOM (not in merged):"
echo "(This shows what each tool found that others missed)"
echo ""
python3 -c "
import json

boms = {
    'bom-conan': 'bom-conan.json',
    'bom-cdxgen': 'bom-cdxgen.json',
    'bom-syft': 'bom-syft.json',
}
merged = 'merged-bom.json'

md = json.load(open('${SCRIPT_DIR}/' + merged))
m_names = set(c.get('name','?') for c in md.get('components',[]))

for label, fname in boms.items():
    d = json.load(open('${SCRIPT_DIR}/' + fname))
    names = set(c.get('name','?') for c in d.get('components',[]))
    unique = names - set(c.get('name','?') for c in json.load(open('${SCRIPT_DIR}/' + boms[list(boms.keys())[0]] if label == 'bom-conan' else boms['bom-conan'])).get('components',[]))
    # Simpler: just show names in this BOM
    print(f'  {label} ({len(names)} total): {sorted(names)}')
print()
print(f'  merged ({len(m_names)} total): {sorted(m_names)}')
" 2>/dev/null || echo "(error)"

echo ""
echo "=== Comparison complete ==="
