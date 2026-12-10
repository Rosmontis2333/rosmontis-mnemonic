#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=${ROSMONTIS_IOS_BUILD_DIR:-"$root/build-ios"}
sdk=$(xcrun --sdk iphoneos --show-sdk-path)

cmake -S "$root" -B "$build" -G Xcode \
  -DCMAKE_SYSTEM_NAME=iOS \
  "-DCMAKE_OSX_SYSROOT=$sdk" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=16.0 \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY
open "$build/rosmontis_mnemonic.xcodeproj"
