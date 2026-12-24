#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

version=$(node -p "JSON.parse(require('node:fs').readFileSync('frontend/package.json', 'utf8')).version")
case "$version" in
    *[!0-9A-Za-z.+~-]*|'')
        printf 'Versão inválida para gerar os serviços: %s\n' "$version" >&2
        exit 1
        ;;
esac

for command_name in node npm mksquashfs; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        printf 'Dependência ausente para compilar o AppImage: %s\n' "$command_name" >&2
        exit 1
    fi
done

stage=$(mktemp -d)
appdir="$stage/SentinelaAI.AppDir"
output_dir="$repo_root/dist"
output_file="$output_dir/SentinelaAI-$version-x86_64.AppImage"

cleanup() {
    rm -rf -- "$stage"
}
trap cleanup EXIT HUP INT TERM

npm --prefix frontend run build

install -d \
    "$appdir/usr/lib/sentinela-ai-appimage/backend" \
    "$appdir/usr/lib/sentinela-ai-appimage/frontend/dist" \
    "$appdir/usr/share/applications" \
    "$appdir/usr/share/icons/hicolor/scalable/apps" \
    "$appdir/usr/share/sentinela-ai-appimage/systemd"
install -m 0644 \
    backend/server.js \
    backend/firewall-operations.js \
    backend/ip-intelligence.js \
    backend/web-server.js \
    backend/firewall_api.py \
    backend/firewall_manager.py \
    backend/package.json \
    "$appdir/usr/lib/sentinela-ai-appimage/backend/"
cp -a frontend/dist/. "$appdir/usr/lib/sentinela-ai-appimage/frontend/dist/"
install -m 0644 packaging/appimage/systemd/* "$appdir/usr/share/sentinela-ai-appimage/systemd/"
install -m 0644 packaging/appimage/sentinela-ai-appimage.desktop \
    "$appdir/sentinela-ai-appimage.desktop"
install -m 0644 packaging/appimage/sentinela-ai-appimage.desktop \
    "$appdir/usr/share/applications/sentinela-ai-appimage.desktop"
install -m 0644 packaging/appimage/sentinela-ai-appimage.svg \
    "$appdir/sentinela-ai-appimage.svg"
install -m 0644 packaging/appimage/sentinela-ai-appimage.svg \
    "$appdir/usr/share/icons/hicolor/scalable/apps/sentinela-ai-appimage.svg"
ln -s usr/share/icons/hicolor/scalable/apps/sentinela-ai-appimage.svg "$appdir/.DirIcon"
printf '%s\n' "$version" > "$appdir/usr/share/sentinela-ai-appimage/VERSION"
install -m 0755 packaging/appimage/AppRun "$appdir/AppRun"

appimagetool=${APPIMAGETOOL:-}
downloaded_tool=
if [ -z "$appimagetool" ]; then
    appimagetool=$(command -v appimagetool || true)
fi
if [ -z "$appimagetool" ]; then
    if ! command -v curl >/dev/null 2>&1; then
        printf 'curl é necessário para baixar o appimagetool oficial.\n' >&2
        exit 1
    fi
    appimagetool="$stage/appimagetool-x86_64.AppImage"
    printf 'Baixando appimagetool oficial do AppImageKit...\n'
    curl --fail --location --retry 2 \
        https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-x86_64.AppImage \
        --output "$appimagetool"
    chmod 0755 "$appimagetool"
    downloaded_tool=1
fi

mkdir -p "$output_dir"
rm -f -- "$output_file"
if [ -n "$downloaded_tool" ]; then
    ARCH=x86_64 "$appimagetool" --appimage-extract-and-run "$appdir" "$output_file"
else
    ARCH=x86_64 "$appimagetool" "$appdir" "$output_file"
fi
chmod 0755 "$output_file"
printf 'AppImage criado: %s\n' "$output_file"
