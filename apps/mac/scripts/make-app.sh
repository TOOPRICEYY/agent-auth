#!/bin/bash
# Build "agent-auth approver.app" from the Swift package.
#
#   scripts/make-app.sh                      ad-hoc signed, for trying it out
#   SIGN_IDENTITY="Developer ID Application: …" scripts/make-app.sh
#                                            signed for real use (hardened runtime, sandbox)
#
# With a real identity the keychain ties the key handles to this app's
# signature, so a rebuilt or modified copy cannot use them. An ad-hoc build
# still needs Touch ID for every approval, but lacks that second fence.
set -euo pipefail
cd "$(dirname "$0")/.."

swift build -c release
BIN="$(swift build -c release --show-bin-path)/AgentAuthApprover"
APP="build/agent-auth approver.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$BIN" "$APP/Contents/MacOS/AgentAuthApprover"
cp Resources/Info.plist "$APP/Contents/Info.plist"

if [ -n "${SIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp \
    --entitlements Resources/Approver.entitlements \
    --sign "$SIGN_IDENTITY" "$APP"
  echo "Signed with: $SIGN_IDENTITY. Notarize before giving it to another Mac:"
  echo "  ditto -c -k --keepParent \"$APP\" build/approver.zip && xcrun notarytool submit build/approver.zip --wait --keychain-profile <profile>"
else
  codesign --force --sign - "$APP"
  echo "Ad-hoc signed (no developer identity). Fine for testing on this Mac."
fi
codesign --verify --strict "$APP"
echo "Built: $APP"
