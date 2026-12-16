#!/usr/bin/env bash
set -euo pipefail
# Build an AWS Lambda Extension Layer ZIP containing RastroSOC Serverless CWPP Extension
SERVER_URL="${RASTRO_SERVER_URL:-https://10.100.31.111}"
OUT_ZIP="${1:-rastro-serverless-ext-layer.zip}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
mkdir -p "$TMP_DIR/extensions"

curl -fsSLk "${SERVER_URL}/rastro-assets/rastro-serverless-ext-linux-amd64" -o "$TMP_DIR/extensions/rastro-serverless-ext"
chmod +x "$TMP_DIR/extensions/rastro-serverless-ext"

(cd "$TMP_DIR" && zip -qr - extensions/) > "$OUT_ZIP"
echo "[OK] Built AWS Lambda Layer archive: $OUT_ZIP"
echo "Upload via: aws lambda publish-layer-version --layer-name rastro-cwpp-ext --zip-file fileb://$OUT_ZIP --compatible-architectures x86_64"
