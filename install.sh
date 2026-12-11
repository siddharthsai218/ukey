#!/usr/bin/env bash
# ==============================================================================
# uKey User Installer (Linux)
# Fedora 43 is the tested path. Other distro branches are best-effort.
# Installs udev permissions, validation tools, Python venv, and a user service.
# Safe defaults: loopback signer bridge, auto-lock disabled.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

# A CLI-only install is sufficient on a laptop that already runs the daemon.
install_commands() {
    local bin_dir="${UKEY_BIN_DIR:-$HOME/.local/bin}" name target
    mkdir -p "$bin_dir"
    # Validate both destinations before changing either command.
    for name in ukey ukeyctl; do
        target="$bin_dir/$name"
        if [[ -e "$target" || -L "$target" ]]; then
            local old
            old="$(readlink -f -- "$target" || true)"
            if [[ ! -L "$target" || "$old" != */scripts/ukeyctl || ! -f "${old%/scripts/ukeyctl}/daemon/ukey_daemon.py" ]]; then
                echo "Existing command at $target. Move it aside before installing uKey." >&2
                return 1
            fi
        fi
    done
    for name in ukey ukeyctl; do
        ln -sfnT -- "$SCRIPT_DIR/scripts/$name" "$bin_dir/$name"
    done
    echo "Installed ukey and ukeyctl in $bin_dir"
    case ":$PATH:" in
        *":$bin_dir:"*) ;;
        *) printf 'For this shell run: export PATH=%q:"$PATH"\n' "$bin_dir"
           echo "Add the same export to your shell profile for future terminals." ;;
    esac
}

case "${1:-}" in
    --cli-only) install_commands; exit ;;
    -h|--help) echo "Usage: ./install.sh [--cli-only]"; exit ;;
    "") ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
esac

CONFIG_PATH="${UKEY_CONFIG:-$HOME/.config/ukey/config.json}"
export UKEY_CONFIG="$CONFIG_PATH"

echo -e "${CYAN}========================================================================${NC}"
echo -e "${BOLD}${CYAN}   uKey User Installer (Fedora-tested)${NC}"
echo -e "${CYAN}   udev permissions + virtual FIDO2 daemon + systemd user service${NC}"
echo -e "${CYAN}========================================================================${NC}\n"

# Detect distribution
DISTRO="unknown"
if [[ -f /etc/os-release ]]; then
    # shellcheck source=/dev/null
    . /etc/os-release
    DISTRO="${ID:-unknown}"
    DISTRO_LIKE="${ID_LIKE:-}"
fi

echo -e "Detected distribution: ${BOLD}${PRETTY_NAME:-$DISTRO}${NC}"

# Install prerequisites before setup_udev.sh uses setfacl.
install_distro_packages() {
    case "$DISTRO" in
        fedora|rhel|centos|almalinux|rocky)
            if ! command -v fido2-token &>/dev/null || ! command -v setfacl &>/dev/null || ! command -v avahi-publish-service &>/dev/null; then
                echo -e "${YELLOW}Installing Fedora device tools...${NC}"
                sudo dnf install -y fido2-tools python3-pip acl avahi-tools avahi
            fi
            ;;
        ubuntu|debian|pop|linuxmint|elementary)
            if ! command -v fido2-token &>/dev/null || ! command -v avahi-publish-service &>/dev/null || ! dpkg -s python3-venv &>/dev/null; then
                echo -e "${YELLOW}Installing fido2-tools and python3-venv via apt-get...${NC}"
                sudo apt-get update -qq
                sudo apt-get install -y fido2-tools python3-venv python3-pip avahi-utils
            fi
            ;;
        arch|manjaro|endeavouros)
            if ! command -v fido2-token &>/dev/null; then
                echo -e "${YELLOW}Installing libfido2 via pacman...${NC}"
                sudo pacman -S --noconfirm --needed libfido2 python python-pip
            fi
            ;;
        opensuse*|sles)
            if ! command -v fido2-token &>/dev/null; then
                echo -e "${YELLOW}Installing fido2-tools via zypper...${NC}"
                sudo zypper install -y fido2-tools python3 python3-pip
            fi
            ;;
        *)
            if [[ "${DISTRO_LIKE:-}" == *"debian"* || "${DISTRO_LIKE:-}" == *"ubuntu"* ]]; then
                sudo apt-get update -qq && sudo apt-get install -y fido2-tools python3-venv python3-pip avahi-utils
            elif [[ "${DISTRO_LIKE:-}" == *"arch"* ]]; then
                sudo pacman -S --noconfirm --needed libfido2 python python-pip
            elif [[ "${DISTRO_LIKE:-}" == *"fedora"* || "${DISTRO_LIKE:-}" == *"rhel"* ]]; then
                sudo dnf install -y fido2-tools python3-pip acl avahi-tools avahi
            else
                echo -e "${YELLOW}Unrecognized distro family. Ensure python3-venv and fido2-tools are installed.${NC}"
            fi
            ;;
    esac
}

install_distro_packages
echo -e "${GREEN}✓ System prerequisites checked.${NC}"
sudo "$SCRIPT_DIR/setup_udev.sh"

# Step 3: Verify Python virtual environment
echo -e "\n${CYAN}[3/5] Verifying Python virtual environment...${NC}"
if [[ ! -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
    echo -e "${YELLOW}Creating virtual environment...${NC}"
    python3 -m venv "$SCRIPT_DIR/.venv"
fi
"$SCRIPT_DIR/.venv/bin/python" -m pip install -r "$SCRIPT_DIR/requirements.txt"
install_commands
"$SCRIPT_DIR/.venv/bin/python" "$SCRIPT_DIR/scripts/install_desktop_entry.py"
echo -e "${GREEN}✓ Python virtual environment ready.${NC}"

# Step 4: Install the user service and safe default configuration
echo -e "\n${CYAN}[4/5] Installing systemd user service...${NC}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$SYSTEMD_USER_DIR"

# Validate existing settings before replacing the unit or restarting the service.
PYTHONPATH="$SCRIPT_DIR/daemon" "$SCRIPT_DIR/.venv/bin/python" -c 'import ukey_config; ukey_config.load_config(create=True)'
"$SCRIPT_DIR/.venv/bin/python" "$SCRIPT_DIR/scripts/install_user_unit.py" "$SYSTEMD_USER_DIR" "$CONFIG_PATH"

systemctl --user daemon-reload
systemctl --user enable ukey.service
systemctl --user restart ukey.service

# The service can be active before udev finishes creating its hidraw node.
for attempt in {1..12}; do
    if "$SCRIPT_DIR/scripts/ukey" doctor >/dev/null; then
        break
    fi
    if [[ "$attempt" == 12 ]] || systemctl --user is-failed --quiet ukey.service; then
        "$SCRIPT_DIR/scripts/ukey" doctor || true
        echo "Installation incomplete. Inspect ukey logs and systemctl --user status ukey.service." >&2
        exit 1
    fi
    sleep 1
done

echo -e "\n${GREEN}========================================================================${NC}"
echo -e "${BOLD}${GREEN}Installation complete!${NC}"
echo -e "${GREEN}========================================================================${NC}"
echo "Open uKey Hub in your applications menu, or run ukey hub."
echo "For terminal controls run ukey, or ukey --help to list commands."
echo "For diagnostics run ukey doctor."
