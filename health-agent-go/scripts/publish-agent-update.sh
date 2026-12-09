#!/bin/sh
# Builds a Linux agent, signs it with the k8shealth release key and publishes it to a manager, so that manager can
# update its agents in place (Agents list -> Update). The build is the same one the Dockerfile makes.
#
#   publish-agent-update.sh <version> <arch> <manager-url> [curl auth args...]
#   e.g. publish-agent-update.sh 1.0.370-qa.1 amd64 https://manager.example.com -b "$COOKIE_JAR"
#
# The private key is read from $AGENT_UPDATE_KEY (default ~/.k8shealth/agent-update-signing.key); it never lives in
# the repository. The version must be the one the build reports, so it is baked in here.
set -eu
VERSION="$1"; ARCH="$2"; URL="$3"; shift 3
KEY="${AGENT_UPDATE_KEY:-$HOME/.k8shealth/agent-update-signing.key}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

cd "$HERE"
cp ../health-agent/agent.sh server/agentscript/agent.sh
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build \
  -ldflags "-s -w -X github.com/fx/health-agent-go/config.Version=${VERSION}" -o "$OUT/agent" .
SIG="$(go run ./tools/agentsign sign "$KEY" "$OUT/agent" "$VERSION" "$ARCH")"
SUM="$(printf '%s' "$SIG" | sed 's/.*"sha256":"\([0-9a-f]*\)".*/\1/')"
SIGB64="$(printf '%s' "$SIG" | sed 's/.*"signature":"\([^"]*\)".*/\1/')"
echo "built $VERSION/$ARCH sha256=$SUM"
SIGQ="$(printf '%s' "$SIGB64" | sed 's/+/%2B/g; s|/|%2F|g; s/=/%3D/g')"
curl -sS --fail-with-body "$@" -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$OUT/agent"   "$URL/api/agent-update/binaries?version=$VERSION&arch=$ARCH&sha256=$SUM&signature=$SIGQ"
echo
