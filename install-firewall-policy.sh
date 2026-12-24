#!/bin/sh
set -eu

backend_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
helper_dir=/usr/local/libexec/sentinela-ai

command -v sudo >/dev/null
command -v pkexec >/dev/null
test -x /usr/bin/python3
command -v iptables >/dev/null
command -v ip6tables >/dev/null

sudo -A install -d -o root -g root -m 0755 "$helper_dir"
sudo -A install -o root -g root -m 0644 "$backend_dir/firewall_manager.py" "$helper_dir/firewall_manager.py"
sudo -A install -o root -g root -m 0755 "$backend_dir/iptables_helper.py" "$helper_dir/iptables_helper.py"
sudo -A rm -f -- "$helper_dir/iptables_read_helper.py"
sudo -A install -o root -g root -m 0644 "$backend_dir/com.sentinelaai.firewall.policy" /usr/share/polkit-1/actions/com.sentinelaai.firewall.policy
