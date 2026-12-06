#!/usr/bin/env bash
# One-time setup of a fresh Ubuntu 24.04 server (Oracle Cloud Always Free or any VPS) for Post-Quantum Checkup.
# Run on the server as the default sudo user (e.g. "ubuntu"). Safe to run again.
#   ssh ubuntu@<ip> 'bash -s' < deploy/vm/server-setup.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
sudo apt-get update -q
sudo apt-get -y -q -o Dpkg::Options::=--force-confold upgrade
echo "iptables-persistent iptables-persistent/autosave_v4 boolean false" | sudo debconf-set-selections
echo "iptables-persistent iptables-persistent/autosave_v6 boolean false" | sudo debconf-set-selections
sudo apt-get install -y -q unattended-upgrades iptables-persistent ca-certificates curl

echo "== firewall"
# Oracle's Ubuntu images reject everything except SSH in iptables (on top of the cloud security
# list). Open 80/tcp, 443/tcp and 443/udp (HTTP/3) just before that REJECT rule. This is done
# and saved before Docker is installed so the saved rules never contain Docker's own chains.
open_port() {
    if sudo iptables -C INPUT -p "$1" --dport "$2" -m state --state NEW -j ACCEPT 2>/dev/null; then
        return
    fi
    local pos
    pos=$(sudo iptables -L INPUT --line-numbers -n | awk '$2 == "REJECT" {print $1; exit}')
    if [ -n "$pos" ]; then
        sudo iptables -I INPUT "$pos" -p "$1" --dport "$2" -m state --state NEW -j ACCEPT
    fi
}
open_port tcp 80
open_port tcp 443
open_port udp 443
if ! command -v docker >/dev/null; then
    sudo netfilter-persistent save
fi

echo "== docker"
sudo apt-get install -y -q docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"

echo "== automatic security updates (reboot at 04:00 UTC when needed)"
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF
sudo tee /etc/apt/apt.conf.d/52pqcheckup-reboot >/dev/null <<'CONF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
CONF

echo "== swap (only on small machines)"
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
if [ "$mem_mb" -lt 2048 ] && ! sudo swapon --show | grep -q /swapfile; then
    sudo fallocate -l 2G /swapfile
    sudo chmod 600 /swapfile
    sudo mkswap /swapfile
    sudo swapon /swapfile
    echo "/swapfile none swap sw 0 0" | sudo tee -a /etc/fstab >/dev/null
fi

echo "== app folder"
sudo mkdir -p /srv/pqcheckup
sudo chown "$USER:$USER" /srv/pqcheckup
chmod 750 /srv/pqcheckup

echo "Done. Next: put the settings in /srv/pqcheckup/pqcheckup.env, then run deploy/vm/deploy.sh."
