#!/bin/bash
# select-xcode.sh: both CI jobs run this first.
#
# Picks the newest Xcode 26+ and exports it for every later step, the way the Fernlet
# repository's s3-wall.yml does. Deliberately a floor and never a pin: the exact minor version
# does not matter, being able to read Swift tools 6.2 and build against the 26 SDKs does.
# A missing toolchain is a hard failure, never a silent fallback.

set -euo pipefail
shopt -s nullglob
best_version=""; best_dir=""
for app in /Applications/Xcode*.app; do
  version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' \
    "$app/Contents/Info.plist" 2>/dev/null)" || continue
  [ -n "$version" ] || continue
  major="${version%%.*}"
  case "$major" in ''|*[!0-9]*) continue ;; esac
  [ "$major" -ge 26 ] || continue
  if [ -z "$best_version" ] || \
     [ "$(printf '%s\n%s\n' "$best_version" "$version" | sort -V | tail -1)" = "$version" ]; then
    best_version="$version"; best_dir="$app/Contents/Developer"
  fi
done
if [ -z "$best_dir" ]; then
  echo "::error::No Xcode 26 or newer on this runner. ProximityKit needs Swift tools 6.2 and the iOS 26 and macOS 26 SDKs."
  ls -d /Applications/Xcode*.app || true
  exit 1
fi
echo "Selected Xcode $best_version ($best_dir)"
echo "DEVELOPER_DIR=$best_dir" >> "$GITHUB_ENV"
DEVELOPER_DIR="$best_dir" xcodebuild -version

# Package.swift says swift-tools-version 6.2 and uses .defaultIsolation(MainActor.self), so
# an older toolchain cannot even load the manifest. Xcode 26 ships Swift 6.2, but read the
# toolchain's own answer instead of trusting that pairing, and fail here, naming the floor.
required_swift="6.2"
swift_out="$(DEVELOPER_DIR="$best_dir" swift --version 2>&1)"
printf '%s\n' "$swift_out"
if [[ "$swift_out" =~ Swift\ version\ ([0-9]+)\.([0-9]+) ]]; then
  swift_version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
else
  echo "::error::Could not read a Swift version from 'swift --version'. ProximityKit needs Swift $required_swift or newer."
  exit 1
fi
echo "Swift: $swift_version (require >= $required_swift)"
if [ "$(printf '%s\n%s\n' "$required_swift" "$swift_version" | sort -V | head -1)" != "$required_swift" ]; then
  echo "::error::Swift $swift_version is older than $required_swift, the package's tools version. Use a runner image with Xcode 26 or newer, or a self-hosted runner."
  exit 1
fi

# The package declares iOS 26 and macOS 26, and Xcode 26 installs the iOS platform as a
# separate component. Check both SDKs now, so a broken image fails in seconds naming the
# missing SDK instead of minutes into a build. Raise required_sdk if the code ever needs
# API from a later SDK.
required_sdk="26.0"
for sdk_name in iphonesimulator macosx; do
  sdk="$(DEVELOPER_DIR="$best_dir" xcodebuild -version -sdk "$sdk_name" SDKVersion 2>/dev/null)" || sdk=""
  echo "$sdk_name SDK: ${sdk:-missing} (require >= $required_sdk)"
  if [ -z "$sdk" ] || \
     [ "$(printf '%s\n%s\n' "$required_sdk" "$sdk" | sort -V | head -1)" != "$required_sdk" ]; then
    echo "::error::The $sdk_name SDK is missing or older than $required_sdk. Use a runner image with Xcode 26 or newer and its iOS platform installed, or a self-hosted runner."
    exit 1
  fi
done
