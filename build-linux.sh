#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sh "$repo_root/packaging/build-deb.sh"
sh "$repo_root/packaging/build-appimage.sh"
