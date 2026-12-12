#!/usr/bin/env bash
# Download the Pagila sample database at a pinned commit and verify sha256.
set -euo pipefail
cd "$(dirname "$0")"

# Pinned to the last commit before pagila master adopted uuidv7(), which
# requires PostgreSQL 18; this project runs postgres:17.
COMMIT="e0e35a666f31a786b9d3c06cb83799fc46db25d4"
SCHEMA_SHA256="8ce358e4c8014087b85296694a0893887bd7a4190e3ce407f2721b86b98e5707"
DATA_SHA256="880580fb2cd4daaa99f290ced264988cdd657b3158be63cd281466f796f6dbf2"
BASE="https://raw.githubusercontent.com/devrimgunduz/pagila/${COMMIT}"

fetch() {
  local file="$1" want="$2"
  if [[ -f "$file" ]] && [[ "$(sha256sum "$file" | cut -d' ' -f1)" == "$want" ]]; then
    echo "$file already present and verified"
    return 0
  fi
  echo "downloading $file"
  curl -sfL --max-time 300 -o "$file" "${BASE}/${file}" || {
    echo "ERROR: failed to download $file from ${BASE}" >&2
    exit 1
  }
  got="$(sha256sum "$file" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    echo "ERROR: sha256 mismatch for $file: got $got want $want" >&2
    rm -f "$file"
    exit 1
  fi
}

fetch pagila-schema.sql "$SCHEMA_SHA256"
fetch pagila-data.sql "$DATA_SHA256"
echo "pagila files verified"
