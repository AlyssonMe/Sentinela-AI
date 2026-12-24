#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

version=$(node -p "JSON.parse(require('node:fs').readFileSync('frontend/package.json', 'utf8')).version")
stage=$(mktemp -d)
output_dir="$repo_root/dist"
output_file="$output_dir/sentinela-ai_${version}_all.deb"

cleanup() {
    rm -rf -- "$stage"
}
trap cleanup EXIT HUP INT TERM

for command_name in node npm dpkg-deb; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        printf 'Dependência ausente para gerar o pacote: %s\n' "$command_name" >&2
        exit 1
    fi
done

npm --prefix frontend run build

install -d \
    "$stage/DEBIAN" \
    "$stage/usr/bin" \
    "$stage/usr/lib/sentinela-ai/backend" \
    "$stage/usr/lib/sentinela-ai/frontend/dist" \
    "$stage/usr/lib/systemd/user" \
    "$stage/usr/local/libexec/sentinela-ai" \
    "$stage/usr/share/applications" \
    "$stage/usr/share/doc/sentinela-ai" \
    "$stage/usr/share/icons/hicolor/scalable/apps" \
    "$stage/usr/share/polkit-1/actions"

install -m 0644 \
    backend/server.js \
    backend/firewall-operations.js \
    backend/ip-intelligence.js \
    backend/web-server.js \
    backend/firewall_api.py \
    backend/firewall_manager.py \
    backend/package.json \
    "$stage/usr/lib/sentinela-ai/backend/"
cp -a frontend/dist/. "$stage/usr/lib/sentinela-ai/frontend/dist/"
install -m 0644 backend/firewall_manager.py "$stage/usr/local/libexec/sentinela-ai/"
install -m 0755 backend/iptables_helper.py "$stage/usr/local/libexec/sentinela-ai/"
install -m 0755 packaging/sentinela-ai "$stage/usr/bin/sentinela-ai"
install -m 0644 packaging/systemd/user/* "$stage/usr/lib/systemd/user/"
install -m 0644 packaging/applications/sentinela-ai.desktop "$stage/usr/share/applications/"
install -m 0644 packaging/applications/sentinela-ai.svg "$stage/usr/share/icons/hicolor/scalable/apps/"
install -m 0644 backend/com.sentinelaai.firewall.policy "$stage/usr/share/polkit-1/actions/"
install -m 0644 backend/README.md "$stage/usr/share/doc/sentinela-ai/README.md"

cat > "$stage/DEBIAN/control" <<EOF
Package: sentinela-ai
Version: $version
Section: admin
Priority: optional
Architecture: all
Depends: nodejs (>= 22.12.0), python3 (>= 3.8), python3-fastapi (>= 0.110), python3-uvicorn (>= 0.29), iptables, iproute2, clamav, clamav-freshclam, whois, curl, systemd, pkexec, xdg-utils
Recommends: iptables-persistent
Maintainer: Alysson Oliveira
Description: Local security monitoring and firewall management
 Sentinela AI installs a local web interface, Node.js and FastAPI services,
 and a restricted Polkit helper for managing firewall rules.
EOF

mkdir -p "$output_dir"
rm -f -- "$output_file"
dpkg-deb --build --root-owner-group "$stage" "$output_file"
printf 'Pacote criado: %s\n' "$output_file"
