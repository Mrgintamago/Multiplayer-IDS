#!/usr/bin/env bash
# setup_ubuntu.sh — Ubuntu 20.04 / 22.04 VM environment setup
# Run once on the Ubuntu VM before deploying the IDS engine.
# Usage: bash setup_ubuntu.sh

set -e

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$REPO_DIR/.venv"

echo "[*] Updating system packages..."
sudo apt-get update -qq
sudo apt-get install -y \
    python3-pip python3-venv python3-dev \
    libpcap-dev libssl-dev \
    git curl wget gnupg lsb-release \
    net-tools tcpdump

# ── Zeek ──────────────────────────────────────────────────────────────────────
if ! command -v zeek &>/dev/null; then
    echo "[*] Installing Zeek..."

    # Pick the correct repo based on Ubuntu version
    UBUNTU_CODENAME=$(lsb_release -cs)
    case "$UBUNTU_CODENAME" in
        focal) ZEEK_DISTRO="xUbuntu_20.04" ;;
        jammy) ZEEK_DISTRO="xUbuntu_22.04" ;;
        *)     ZEEK_DISTRO="xUbuntu_22.04" ;;
    esac

    # libssl1.1 was removed from Ubuntu 22.04 repos but Zeek still depends on it.
    # Temporarily add focal-security just to satisfy this one dependency, then remove it.
    if ! dpkg -s libssl1.1 &>/dev/null 2>&1; then
        echo "[*] Installing libssl1.1 via focal-security (Zeek dependency)..."
        echo "deb http://security.ubuntu.com/ubuntu focal-security main" \
            | sudo tee /etc/apt/sources.list.d/focal-security.list
        sudo apt-get update -qq
        sudo apt-get install -y libssl1.1
        sudo rm -f /etc/apt/sources.list.d/focal-security.list
        sudo apt-get update -qq
        echo "[✓] libssl1.1 installed"
    fi

    echo "deb http://download.opensuse.org/repositories/security:/zeek/${ZEEK_DISTRO}/ /" \
        | sudo tee /etc/apt/sources.list.d/security:zeek.list
    curl -fsSL \
        "https://download.opensuse.org/repositories/security:/zeek/${ZEEK_DISTRO}/Release.key" \
        | gpg --dearmor \
        | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
    sudo apt-get update -qq
    sudo apt-get install -y zeek
    echo 'export PATH=$PATH:/opt/zeek/bin' >> ~/.bashrc
    export PATH=$PATH:/opt/zeek/bin
    echo "[✓] Zeek installed: $(zeek --version 2>&1 | head -1)"
else
    echo "[✓] Zeek already installed: $(zeek --version 2>&1 | head -1)"
fi

# ── Suricata ──────────────────────────────────────────────────────────────────
if ! command -v suricata &>/dev/null; then
    echo "[*] Installing Suricata..."
    sudo add-apt-repository -y ppa:oisf/suricata-stable
    sudo apt-get update -qq
    sudo apt-get install -y suricata
    sudo suricata-update
    echo "[✓] Suricata installed: $(suricata --version 2>&1 | head -1)"
else
    echo "[✓] Suricata already installed: $(suricata --version 2>&1 | head -1)"
fi

# ── Python venv ───────────────────────────────────────────────────────────────
echo "[*] Creating Python virtual environment at $VENV_DIR..."
python3 -m venv "$VENV_DIR"
source "$VENV_DIR/bin/activate"
pip install --upgrade pip -q
pip install -r "$REPO_DIR/requirements.txt"
echo "[✓] Python environment ready."

# ── Kaggle credentials ────────────────────────────────────────────────────────
if [ -f "$REPO_DIR/kaggle.json" ]; then
    mkdir -p ~/.kaggle
    cp "$REPO_DIR/kaggle.json" ~/.kaggle/kaggle.json
    chmod 600 ~/.kaggle/kaggle.json
    echo "[✓] Kaggle credentials installed → ~/.kaggle/kaggle.json"
fi

# ── Alert log directory ───────────────────────────────────────────────────────
# Underscore — must match the path used in src/inference/ensemble.py
sudo mkdir -p /var/log/multilayer_ids
sudo chown "$USER":"$USER" /var/log/multilayer_ids
echo "[✓] Alert log dir: /var/log/multilayer_ids"

# ── Wazuh (single-node) ───────────────────────────────────────────────────────
if ! systemctl is-active --quiet wazuh-manager 2>/dev/null; then
    echo "[*] Installing Wazuh (this takes a few minutes)..."
    curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
    sudo bash wazuh-install.sh -a
    rm -f wazuh-install.sh
    echo "[✓] Wazuh installed"
else
    echo "[✓] Wazuh already running"
fi

echo ""
echo "══════════════════════════════════════════════"
echo " Setup complete. Next steps:"
echo "  1. source $VENV_DIR/bin/activate"
echo "  2. Configure Zeek interface:"
echo "     sudo nano /opt/zeek/etc/node.cfg"
echo "     (set interface= to your VM NIC, e.g. ens33)"
echo "  3. sudo /opt/zeek/bin/zeekctl deploy"
echo "  4. sudo python run_phase3.py --iface ens33"
echo "══════════════════════════════════════════════"
