#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# ww-game-panel v3.6 Fast Auto-Installer (Master Web Panel & Exit Node Agent)
# Replace REPO_SLUG below with your GitHub "username/repo" after uploading!
# Optional Iran mirror: GH_PROXY="https://mirror.example.com/" bash install.sh
# ==============================================================================
REPO_SLUG="${REPO_SLUG:-YOUR_GITHUB_USER/ww-game-panel}"
GH_PROXY="${GH_PROXY:-}"
PANEL_BIN="/usr/local/bin/ww-game-panel"
DATA_DIR="/etc/ww-game-panel"
WW_DIR="/opt/waterwall"
WW_VERSION="${WW_VERSION:-v1.6.1}"
SKIP_CHECKSUM="${SKIP_CHECKSUM:-0}"

# Normalize GH_PROXY trailing slash so both "https://mirror.com" and "https://mirror.com/" work
if [[ -n "$GH_PROXY" && "$GH_PROXY" != */ ]]; then
    GH_PROXY="${GH_PROXY}/"
fi

C_RESET='\033[0m'
C_GREEN='\033[0;32m'
C_CYAN='\033[0;36m'
C_YELLOW='\033[1;33m'
C_RED='\033[0;31m'

TMP_CLEANUP=()
cleanup_on_exit() {
    rm -f "${DATA_DIR}/.init_pass" "${PANEL_BIN}.new" "${PANEL_BIN}.tmp" 2>/dev/null || true
    local d
    if (( ${#TMP_CLEANUP[@]} > 0 )); then
        for d in "${TMP_CLEANUP[@]}"; do
            if [[ -n "$d" && -e "$d" ]]; then rm -rf "$d" 2>/dev/null || true; fi
        done
    fi
}
trap cleanup_on_exit EXIT INT TERM

info() { echo -e "${C_CYAN}[INFO]${C_RESET} $*"; }
ok()   { echo -e "${C_GREEN}[OK]${C_RESET} $*"; }
warn() { echo -e "${C_YELLOW}[WARN]${C_RESET} $*"; }
err()  { echo -e "${C_RED}[ERROR]${C_RESET} $*" >&2; }

[[ "${EUID:-$(id -u)}" -eq 0 ]] || { err "Please run as root (sudo)."; exit 1; }

prompt_read() {
    local msg="$1"
    local var_name="$2"
    local val=""
    if [[ -t 0 ]]; then
        IFS= read -rp "$msg" val || true
    elif [[ -r /dev/tty ]]; then
        IFS= read -rp "$msg" val </dev/tty || true
    else
        val=""
    fi
    printf -v "$var_name" '%s' "$val"
}

validate_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    local o1 o2 o3 o4 o
    read -r o1 o2 o3 o4 <<< "$ip"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        [[ "$o" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
        (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
    done
    return 0
}

is_private_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.) ]]
}

validate_port() {
    local p="$1"
    [[ "$p" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 ))
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) err "Unsupported CPU architecture: $(uname -m)"; exit 1 ;;
    esac
}

detect_ip() {
    local ip=""
    local u
    if command -v curl >/dev/null 2>&1; then
        for u in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com"; do
            ip=$(curl -4 -fsS --max-time 4 "$u" 2>/dev/null | tr -d '[:space:]' || true)
            if validate_ipv4 "$ip" && ! is_private_ipv4 "$ip"; then
                echo "$ip"
                return 0
            fi
        done
    fi
    ip=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)
    if validate_ipv4 "$ip" && ! is_private_ipv4 "$ip"; then
        echo "$ip"
        return 0
    fi
    return 1
}

check_port_free_or_self() {
    local port="$1"
    local out
    out=$(ss -tlnp "sport = :${port}" 2>/dev/null | tail -n +2 || true)
    if [[ -n "$out" ]] && ! grep -q "ww-game-panel" <<< "$out"; then
        err "TCP port ${port} is already in use by another process:"
        echo "$out" >&2
        exit 1
    fi
}

check_role_conflict() {
    local target_role="$1"
    if [[ -f "${DATA_DIR}/state.json" ]]; then
        local cur_role=""
        cur_role=$(grep -oE '"mode":[[:space:]]*"[^"]+"' "${DATA_DIR}/state.json" | head -n 1 | cut -d'"' -f4 || true)
        if [[ -n "$cur_role" && "$cur_role" != "$target_role" ]]; then
            warn "This server currently has existing state for mode '${cur_role}'!"
            local cont=""
            prompt_read "Switching role to '${target_role}' will stop active services and reset ${DATA_DIR}/state.json. Continue? [y/N]: " cont
            [[ "${cont,,}" == "y" ]] || exit 0
            systemctl stop ww-game-panel.service waterwall.service wg-quick@wgtun0 awg-quick@awg0 2>/dev/null || true
            rm -f "${DATA_DIR}/state.json" "${DATA_DIR}/state.json.bak" "${DATA_DIR}/node.crt" "${DATA_DIR}/node.key" "${DATA_DIR}/master.crt" "${DATA_DIR}/master.key"
        fi
    fi
}

preflight_checks() {
    if ! command -v apt-get >/dev/null 2>&1; then
        err "This installer currently supports Debian/Ubuntu (apt-get not found)."
        exit 1
    fi
    if [[ ! -d /run/systemd/system ]]; then
        err "systemd is required but not active on this host."
        exit 1
    fi
    if [[ ! -c /dev/net/tun ]]; then
        err "/dev/net/tun is missing! Enable TUN/TAP in your VPS panel or use a KVM VPS."
        exit 1
    fi
    local free_mb
    free_mb=$(df -Pm / | awk 'NR==2 {print $4}' || echo "999")
    if (( 10#$free_mb < 150 )); then
        err "Insufficient free disk space on / (${free_mb}MB available, at least 150MB required)."
        exit 1
    fi
    if [[ "$REPO_SLUG" == "YOUR_GITHUB_USER/ww-game-panel" && -z "${PANEL_BINARY_URL:-}" ]]; then
        if ! ([[ -f "./go.mod" && -f "./main.go" ]] && command -v go >/dev/null 2>&1); then
            err "Please replace REPO_SLUG='YOUR_GITHUB_USER/ww-game-panel' in install.sh with your actual GitHub username/repo first!"
            exit 1
        fi
    fi
    local yr
    yr=$(date +%Y)
    if (( 10#$yr < 2026 )); then
        warn "System clock appears wrong (year=${yr}). Enabling systemd-timesyncd..."
        systemctl enable --now systemd-timesyncd 2>/dev/null || true
    fi
}

install_dependencies() {
    info "Installing system dependencies..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o DPkg::Lock::Timeout=60 update -qq || warn "apt-get update had warnings; continuing..."
    apt-get -o DPkg::Lock::Timeout=60 install -y -qq curl unzip iproute2 iptables ipset conntrack wireguard-tools qrencode iputils-ping openssl ca-certificates logrotate

    if [[ ! -d /sys/module/wireguard ]] && ! modprobe wireguard 2>/dev/null; then
        warn "Kernel module 'wireguard' could not be loaded (old kernel or restricted LXC container)."
        warn "WireGuard tunnels require a KVM VPS with Linux 5.6+ kernel."
    fi

    local install_awg=""
    prompt_read "Also install AmneziaWG kernel module (optional fallback engine on Ubuntu)? [y/N]: " install_awg
    if [[ "${install_awg,,}" == "y" ]]; then
        local os_id=""
        if [[ -r /etc/os-release ]]; then
            os_id=$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release)
        fi
        if [[ "$os_id" != "ubuntu" ]]; then
            warn "Detected OS '${os_id:-unknown}'. Official ppa:amnezia/ppa only supports Ubuntu; skipping AmneziaWG PPA."
            warn "WaterWall encrypted tunnel works natively on all Linux distros."
        else
            info "Installing AmneziaWG kernel module (ppa:amnezia/ppa)..."
            apt-get -o DPkg::Lock::Timeout=60 install -y -qq software-properties-common dkms build-essential "linux-headers-$(uname -r)" || true
            add-apt-repository -y ppa:amnezia/ppa >/dev/null 2>&1 || true
            apt-get -o DPkg::Lock::Timeout=60 update -qq || true
            apt-get -o DPkg::Lock::Timeout=60 install -y -qq amneziawg || warn "AmneziaWG install skipped; WaterWall engine still works."
        fi
    fi
}

install_logrotate() {
    cat << EOF > /etc/logrotate.d/ww-game-panel
${WW_DIR}/log/*.log {
    daily
    rotate 5
    maxsize 20M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
    chmod 644 /etc/logrotate.d/ww-game-panel
}

install_waterwall_binary() {
    mkdir -p "${WW_DIR}/configs" "${WW_DIR}/log"
    chmod 700 "${WW_DIR}/configs" "${WW_DIR}/log"
    install_logrotate
    if [[ -x "${WW_DIR}/Waterwall" ]]; then
        ok "WaterWall binary already present at ${WW_DIR}/Waterwall."
        return 0
    fi

    local arch ww_url
    arch=$(detect_arch)
    if [[ -n "${WW_RELEASE_URL:-}" ]]; then
        ww_url="$WW_RELEASE_URL"
    elif [[ "$arch" == "amd64" ]]; then
        ww_url="${GH_PROXY}https://github.com/radkesvat/WaterWall/releases/download/${WW_VERSION}/Waterwall-linux-gcc-x64.zip"
    else
        ww_url="${GH_PROXY}https://github.com/radkesvat/WaterWall/releases/download/${WW_VERSION}/Waterwall-linux-gcc-arm64.zip"
    fi

    info "Downloading WaterWall (${WW_VERSION}, ${arch})..."
    local tmp
    tmp=$(mktemp -d /tmp/ww_dl.XXXXXX)
    TMP_CLEANUP+=("$tmp")
    if curl -fL --retry 3 --connect-timeout 15 --max-time 120 --speed-time 20 --speed-limit 1024 -o "${tmp}/ww.zip" "$ww_url"; then
        if ! unzip -o "${tmp}/ww.zip" -d "$tmp" >/dev/null 2>&1; then
            warn "Downloaded WaterWall archive is invalid/corrupted (possible mirror HTML error page)."
            return 0
        fi
        local found=""
        local f
        while IFS= read -r f; do
            if [[ "$(basename "$f")" == "Waterwall" ]] || LC_ALL=C head -c 4 "$f" 2>/dev/null | LC_ALL=C grep -qa "ELF"; then
                found="$f"
                break
            fi
        done < <(find "$tmp" -maxdepth 2 -type f -iname "waterwall*" ! -name "*.zip" ! -name "*.json" ! -name "*.md")
        if [[ -n "$found" ]]; then
            mv -f "$found" "${WW_DIR}/Waterwall"
            chmod +x "${WW_DIR}/Waterwall"
            ok "WaterWall installed at ${WW_DIR}/Waterwall."
        else
            warn "WaterWall ELF binary not found inside archive."
        fi
    else
        warn "Could not download WaterWall from ${ww_url}."
        warn "Set GH_PROXY or WW_RELEASE_URL, or copy the ${arch} Waterwall binary manually to ${WW_DIR}/Waterwall."
    fi
}

install_panel_binary() {
    local arch
    arch=$(detect_arch)

    if [[ -f "./go.mod" && -f "./main.go" ]] && command -v go >/dev/null 2>&1; then
        info "Building ww-game-panel locally with Go..."
        CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "${PANEL_BIN}.tmp" .
        mv -f "${PANEL_BIN}.tmp" "$PANEL_BIN"
        chmod +x "$PANEL_BIN"
        ok "Built local binary at ${PANEL_BIN}."
        return 0
    fi

    local bin_name="ww-game-panel-linux-${arch}"
    local base_dl="${GH_PROXY}https://github.com/${REPO_SLUG}/releases/latest/download"
    local dl_url="${PANEL_BINARY_URL:-${base_dl}/${bin_name}}"
    local sum_url="${base_dl}/checksums.txt"

    local tmp
    tmp=$(mktemp -d /tmp/wwg_bin.XXXXXX)
    TMP_CLEANUP+=("$tmp")
    info "Downloading ${bin_name} from ${dl_url}..."
    if ! curl -fL --retry 3 --connect-timeout 15 --max-time 120 --speed-time 20 --speed-limit 1024 -o "${tmp}/${bin_name}" "$dl_url"; then
        err "Failed to download panel binary from ${dl_url}."
        err "Verify REPO_SLUG='${REPO_SLUG}' has a published GitHub Release (e.g. v3.6.0) or set GH_PROXY."
        exit 1
    fi

    if [[ -z "${PANEL_BINARY_URL:-}" && "$SKIP_CHECKSUM" != "1" ]]; then
        info "Verifying SHA-256 checksum..."
        if ! curl -fsSL --connect-timeout 10 --max-time 30 -o "${tmp}/checksums.txt" "$sum_url"; then
            err "Failed to download checksums.txt! Re-run with SKIP_CHECKSUM=1 only if you trust the network."
            exit 1
        fi
        if (cd "$tmp" && grep -E " ${bin_name}$" checksums.txt | sha256sum -c - >/dev/null 2>&1); then
            ok "SHA-256 checksum verified."
        else
            err "SHA-256 checksum verification FAILED! Aborting installation."
            exit 1
        fi
    else
        warn "Checksum verification skipped (custom URL or SKIP_CHECKSUM=1)."
    fi

    # Stage on same filesystem as target before mv -f to avoid ETXTBSY when /tmp is tmpfs
    install -m 0755 "${tmp}/${bin_name}" "${PANEL_BIN}.new"
    mv -f "${PANEL_BIN}.new" "$PANEL_BIN"
    ok "Panel binary installed at ${PANEL_BIN}."
}

setup_systemd_service() {
    local exec_line="$1"
    local unit="/etc/systemd/system/ww-game-panel.service"
    cat << EOF > "$unit"
[Unit]
Description=ww-game-panel v3.6 (Gaming Tunnel Web Panel / Node Agent)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=${exec_line}
Restart=always
RestartSec=3
TimeoutStopSec=25
OOMScoreAdjust=-500
LimitNOFILE=65535
SyslogIdentifier=ww-game-panel

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$unit"
    systemctl daemon-reload
    systemctl enable ww-game-panel.service >/dev/null
    systemctl restart ww-game-panel.service
}

# Kernel-filtered ss query avoids pipefail SIGPIPE completely!
verify_listening_port() {
    local port="$1"
    local out
    for _ in $(seq 1 15); do
        if systemctl is-active --quiet ww-game-panel.service; then
            out=$(ss -tlnp "sport = :${port}" 2>/dev/null || true)
            if grep -q "ww-game-panel" <<< "$out"; then
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

maybe_open_ufw_port() {
    local port="$1"
    if command -v ufw >/dev/null 2>&1; then
        local ufw_out=""
        ufw_out=$(ufw status 2>/dev/null || true)
        if grep -qi "Status: active" <<< "$ufw_out"; then
            local open_ufw=""
            prompt_read "UFW is active. Allow TCP port ${port} in UFW now? [Y/n]: " open_ufw
            if [[ "${open_ufw,,}" != "n" ]]; then
                ufw allow "${port}/tcp" comment "ww-game-panel" >/dev/null && ok "Opened TCP ${port} in UFW."
            fi
        fi
    fi
}

setup_node() {
    preflight_checks
    check_role_conflict "node"
    install_dependencies
    install_waterwall_binary
    install_panel_binary

    local pub_ip in_ip node_port
    pub_ip=$(detect_ip || echo "")
    prompt_read "Public IPv4 of this Exit Node [${pub_ip}]: " in_ip
    pub_ip="${in_ip:-$pub_ip}"
    validate_ipv4 "$pub_ip" || { err "Invalid IPv4 address: '${pub_ip}'"; exit 1; }

    prompt_read "Node HTTPS Agent Port [8443]: " node_port
    node_port="${node_port:-8443}"
    validate_port "$node_port" || { err "Invalid port: '${node_port}'"; exit 1; }
    check_port_free_or_self "$node_port"

    mkdir -p "$DATA_DIR" && chmod 700 "$DATA_DIR"
    local pre_sig="none"
    if [[ -f "${DATA_DIR}/state.json" ]]; then
        pre_sig=$(stat -c '%i:%Y' "${DATA_DIR}/state.json" 2>/dev/null || echo "none")
    fi
    setup_systemd_service "${PANEL_BIN} --mode node --node-port ${node_port} --public-ip ${pub_ip} --data-dir ${DATA_DIR} --ww-dir ${WW_DIR}"

    info "Verifying Node Agent service and HTTPS port ${node_port}..."
    if ! verify_listening_port "$node_port"; then
        err "Node Agent failed to listen on TCP ${node_port}! Check: journalctl -u ww-game-panel -n 30 --no-pager"
        exit 1
    fi

    # Wait for a fresh atomic replacement (new inode/mtime) of state.json with updated port & exact IP
    local token="" cur_sig="none"
    for _ in $(seq 1 15); do
        if [[ -f "${DATA_DIR}/state.json" ]]; then
            cur_sig=$(stat -c '%i:%Y' "${DATA_DIR}/state.json" 2>/dev/null || echo "none")
            if [[ "$cur_sig" != "$pre_sig" ]] && \
               grep -qE "\"node_port\":[[:space:]]*${node_port}\b" "${DATA_DIR}/state.json" 2>/dev/null && \
               grep -qF "\"${pub_ip}\"" "${DATA_DIR}/state.json" 2>/dev/null; then
                if token=$("$PANEL_BIN" --mode node --data-dir "$DATA_DIR" --print-token 2>/dev/null) && [[ -n "$token" ]]; then
                    break
                fi
            fi
        fi
        sleep 1
    done
    if [[ -z "$token" ]]; then
        err "Node Agent did not publish updated pairing token. Check: journalctl -u ww-game-panel -n 30 --no-pager"
        exit 1
    fi

    maybe_open_ufw_port "$node_port"

    echo -e "\n${C_GREEN}==================================================================${C_RESET}"
    echo -e "${C_GREEN}  NODE AGENT v3.6 IS RUNNING! (Ensure Cloud Firewall allows TCP ${node_port} & ICMP)${C_RESET}"
    echo -e "  Paste this Pairing Token in your Iran Master Web Panel:\n"
    echo -e "${C_YELLOW}${token}${C_RESET}\n"
    echo -e "${C_GREEN}==================================================================${C_RESET}"
}

setup_master() {
    preflight_checks
    check_role_conflict "master"
    install_dependencies
    install_waterwall_binary
    install_panel_binary

    local pub_ip in_ip panel_port secret_path admin_user admin_pass rand_path rand_pass
    pub_ip=$(detect_ip || echo "")
    prompt_read "Public IPv4 of this Iran Server [${pub_ip}]: " in_ip
    pub_ip="${in_ip:-$pub_ip}"
    validate_ipv4 "$pub_ip" || { err "Invalid IPv4 address: '${pub_ip}'"; exit 1; }

    prompt_read "Web Panel HTTPS Port [2096]: " panel_port
    panel_port="${panel_port:-2096}"
    validate_port "$panel_port" || { err "Invalid port: '${panel_port}'"; exit 1; }
    check_port_free_or_self "$panel_port"

    rand_path="/p-$(openssl rand -hex 4)"
    prompt_read "Secret URL Path [${rand_path}]: " secret_path
    secret_path="${secret_path:-$rand_path}"
    [[ "$secret_path" == /* ]] || secret_path="/${secret_path}"
    while [[ "$secret_path" == *"//"* ]]; do
        secret_path="${secret_path//\/\//\/}"
    done
    while [[ "$secret_path" != "/" && "$secret_path" == */ ]]; do
        secret_path="${secret_path%/}"
    done
    [[ "$secret_path" =~ ^/[a-zA-Z0-9/_-]*$ ]] || { err "Invalid secret path characters."; exit 1; }

    prompt_read "Admin Username [admin]: " admin_user
    admin_user="${admin_user:-admin}"
    [[ "$admin_user" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$ ]] || { err "Invalid username (2-32 chars, start with letter/number)."; exit 1; }

    rand_pass=$(openssl rand -hex 8)
    prompt_read "Admin Password (min 8 chars) [${rand_pass}]: " admin_pass
    admin_pass="${admin_pass:-$rand_pass}"
    if (( ${#admin_pass} < 8 )); then
        err "Admin password must be at least 8 characters long."
        exit 1
    fi

    mkdir -p "$DATA_DIR" && chmod 700 "$DATA_DIR"

    local pass_file="${DATA_DIR}/.init_pass"
    ( umask 077; printf '%s\n' "$admin_pass" > "$pass_file"; chmod 600 "$pass_file" )

    # Stop any running panel instance FIRST so its SIGTERM shutdown flush cannot overwrite the new password hash!
    systemctl stop ww-game-panel.service 2>/dev/null || true

    # Commit admin credentials cleanly in one-shot CLI mode BEFORE writing the final systemd unit (zero crash-loop risk!)
    info "Hashing & committing Master admin credentials..."
    if ! "$PANEL_BIN" --init-master --data-dir "$DATA_DIR" --public-ip "$pub_ip" --admin-user "$admin_user" --init-pass-file "$pass_file"; then
        rm -f "$pass_file"
        err "Master panel failed to initialize credentials!"
        exit 1
    fi
    rm -f "$pass_file"

    setup_systemd_service "${PANEL_BIN} --mode master --listen 0.0.0.0:${panel_port} --base-path ${secret_path} --tls=true --public-ip ${pub_ip} --data-dir ${DATA_DIR} --ww-dir ${WW_DIR}"

    info "Verifying Master Web Panel is listening on TCP ${panel_port}..."
    if ! verify_listening_port "$panel_port"; then
        err "Master panel failed to listen on TCP ${panel_port}!"
        err "Check logs: journalctl -u ww-game-panel -n 30 --no-pager"
        exit 1
    fi

    maybe_open_ufw_port "$panel_port"

    local display_path="${secret_path}"
    [[ "$display_path" == "/" ]] && display_path=""

    echo -e "\n${C_GREEN}==================================================================${C_RESET}"
    echo -e "${C_GREEN}  MASTER WEB PANEL v3.6 IS READY!${C_RESET}"
    echo -e "  URL      : ${C_CYAN}https://${pub_ip}:${panel_port}${display_path}/${C_RESET}"
    echo -e "  Username : ${C_YELLOW}${admin_user}${C_RESET}"
    echo -e "  Password : ${C_YELLOW}${admin_pass}${C_RESET}"
    echo -e "  (Browser will warn about self-signed HTTPS cert -> click Advanced -> Proceed)"
    echo -e "${C_GREEN}==================================================================${C_RESET}"
}

upgrade_panel() {
    local unit="/etc/systemd/system/ww-game-panel.service"
    if [[ ! -f "$unit" ]]; then
        err "ww-game-panel is not installed yet."
        exit 1
    fi
    preflight_checks
    install_logrotate

    local cur_exec="" listen_port=""
    cur_exec=$(awk -F= '/^ExecStart=/{sub(/^ExecStart=/,""); print; exit}' "$unit")
    if [[ "$cur_exec" =~ --listen[[:space:]]+[^[:space:]]+:([0-9]+) ]]; then
        listen_port="${BASH_REMATCH[1]}"
    elif [[ "$cur_exec" =~ --node-port[[:space:]]+([0-9]+) ]]; then
        listen_port="${BASH_REMATCH[1]}"
    fi
    if [[ -x "$PANEL_BIN" ]]; then
        cp -f "$PANEL_BIN" "${PANEL_BIN}.bak"
    fi
    install_panel_binary
    systemctl daemon-reload
    systemctl restart ww-game-panel.service

    local port_ok=1
    if [[ -n "$listen_port" ]]; then
        if ! verify_listening_port "$listen_port"; then
            port_ok=0
        fi
    else
        sleep 4
    fi
    sleep 2
    local nrestarts="0"
    nrestarts=$(systemctl show -p NRestarts --value ww-game-panel.service 2>/dev/null || echo "0")
    if (( port_ok == 0 )) || ! systemctl is-active --quiet ww-game-panel.service || (( 10#${nrestarts:-0} > 0 )); then
        err "New binary failed health stability check (port_ok=${port_ok}, NRestarts=${nrestarts})! Rolling back..."
        if [[ -x "${PANEL_BIN}.bak" ]]; then
            mv -f "${PANEL_BIN}.bak" "$PANEL_BIN"
            systemctl restart ww-game-panel.service || true
            warn "Rollback completed. Check: journalctl -u ww-game-panel -n 30 --no-pager"
        fi
        exit 1
    fi
    rm -f "${PANEL_BIN}.bak"
    ok "Upgraded ww-game-panel cleanly with zero config loss! Version: $("$PANEL_BIN" --version)"
}

ipt_del_commented() {
    local table="$1" chain="$2"
    local -a nums=()
    mapfile -t nums < <(iptables -w 5 -t "$table" -L "$chain" --line-numbers -n 2>/dev/null | grep -E "ww-game-panel|ww_game_ips" | awk '{print $1}' | sort -rn || true)
    local num
    if (( ${#nums[@]} > 0 )); then
        for num in "${nums[@]}"; do
            if [[ -n "$num" ]]; then iptables -w 5 -t "$table" -D "$chain" "$num" 2>/dev/null || true; fi
        done
    fi
}

uninstall_panel() {
    local yn=""
    prompt_read "Stop and remove ww-game-panel, tunnels, tagged firewall rules, and state? [y/N]: " yn
    [[ "${yn,,}" == "y" ]] || exit 0

    local wg_dev="wg0" awg_dev="awg0" inner_dev="wgtun0" f
    for f in "${DATA_DIR}/state.json" "${DATA_DIR}/state.json.bak"; do
        if [[ -f "$f" ]]; then
            local v=""
            v=$(grep -oE '"wg_dev":[[:space:]]*"[^"]+"' "$f" | head -n 1 | cut -d'"' -f4 || true)
            if [[ "$v" =~ ^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$ ]]; then wg_dev="$v"; fi
            v=$(grep -oE '"tun_dev":[[:space:]]*"[^"]+"' "$f" | head -n 1 | cut -d'"' -f4 || true)
            if [[ "$v" =~ ^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$ && "$v" != "ww0" ]]; then awg_dev="$v"; fi
            v=$(grep -oE '"dev":[[:space:]]*"[^"]+"' "$f" | head -n 1 | cut -d'"' -f4 || true)
            if [[ "$v" =~ ^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$ ]]; then inner_dev="$v"; fi
            break
        fi
    done

    systemctl disable --now ww-game-panel.service 2>/dev/null || true
    systemctl disable --now waterwall.service 2>/dev/null || true
    systemctl disable --now "wg-quick@${inner_dev}" wg-quick@wgtun0 2>/dev/null || true
    systemctl disable --now "awg-quick@${awg_dev}" awg-quick@awg0 2>/dev/null || true

    local rm_wg=""
    prompt_read "Also stop & disable WireGuard players interface (${wg_dev})? [y/N]: " rm_wg
    if [[ "${rm_wg,,}" == "y" ]]; then
        systemctl disable --now "wg-quick@${wg_dev}" 2>/dev/null || true
    fi

    ipt_del_commented raw PREROUTING
    ipt_del_commented raw OUTPUT
    ipt_del_commented filter INPUT
    ipt_del_commented filter FORWARD
    ipt_del_commented mangle FORWARD
    ipt_del_commented nat POSTROUTING
    while ip6tables -w 5 -D FORWARD -i "$wg_dev" -j DROP 2>/dev/null; do :; done
    if [[ "$wg_dev" != "wg0" ]]; then
        while ip6tables -w 5 -D FORWARD -i wg0 -j DROP 2>/dev/null; do :; done
    fi

    # Clean up UFW rules tagged with ww-game-panel comment
    if command -v ufw >/dev/null 2>&1; then
        local -a ufw_nums=()
        mapfile -t ufw_nums < <(ufw status numbered 2>/dev/null | grep "ww-game-panel" | sed -E 's/^\[[[:space:]]*([0-9]+)\].*/\1/' | sort -rn || true)
        local un
        if (( ${#ufw_nums[@]} > 0 )); then
            for un in "${ufw_nums[@]}"; do
                if [[ -n "$un" ]]; then ufw --force delete "$un" >/dev/null 2>&1 || true; fi
            done
        fi
    fi

    local wg_sub="" f
    for f in "${DATA_DIR}/state.json" "${DATA_DIR}/state.json.bak"; do
        if [[ -z "$wg_sub" && -f "$f" ]]; then
            wg_sub=$(grep -oE '"wg_subnet":[[:space:]]*"[^"]+"' "$f" | head -n 1 | cut -d'"' -f4 || true)
        fi
    done
    while ip rule del lookup 200 2>/dev/null; do :; done
    local sub
    for sub in "${wg_sub:-10.100.0.0/22}" "10.100.0.0/22"; do
        while ip rule del to "$sub" lookup main 2>/dev/null; do :; done
        while ip rule del from "$sub" unreachable 2>/dev/null; do :; done
    done
    ip route flush table 200 2>/dev/null || true

    # Destroy main and any orphan temporary ipsets
    local -a sets=()
    mapfile -t sets < <(ipset list -n 2>/dev/null | grep -E '^ww_game_ips' || true)
    local s
    if (( ${#sets[@]} > 0 )); then
        for s in "${sets[@]}"; do
            if [[ -n "$s" ]]; then ipset destroy "$s" 2>/dev/null || true; fi
        done
    fi

    rm -f /etc/systemd/system/ww-game-panel.service /etc/systemd/system/waterwall.service
    rm -rf "/etc/systemd/system/wg-quick@${inner_dev}.service.d" /etc/systemd/system/wg-quick@wgtun0.service.d /run/ww-game-panel
    rm -f "/etc/wireguard/${inner_dev}.conf" /etc/wireguard/wgtun0.conf "/etc/amnezia/amneziawg/${awg_dev}.conf" /etc/amnezia/amneziawg/awg0.conf
    rm -f /etc/sysctl.d/99-ww-game-panel.conf /etc/modules-load.d/ww-game-panel.conf /etc/logrotate.d/ww-game-panel
    rm -f "$PANEL_BIN" "${PANEL_BIN}.bak" /run/ww-game-panel.deploy.lock /run/ww-game-panel.net.lock
    rm -rf "$DATA_DIR" "$WW_DIR"
    systemctl daemon-reload
    sysctl --system >/dev/null 2>&1 || true
    ok "Uninstalled cleanly. (/etc/wireguard/wg0* configs were preserved unless manually deleted.)"
}

echo -e "\n${C_CYAN}========== ww-game-panel v3.6 Fast Auto-Installer ==========${C_RESET}"
echo "  1) Install as MASTER Web Panel (Iran Entry Server)"
echo "  2) Install as EXIT NODE Agent  (Turkey / Foreign Server)"
echo "  3) Upgrade Panel Binary Only   (With Auto-Rollback)"
echo "  4) Print Saved Node Pairing Token"
echo "  5) Rotate Node Agent Secret    (Generates New Token)"
echo "  6) Complete Uninstall"
echo "  0) Exit"
echo -e "${C_CYAN}============================================================${C_RESET}"
opt=""
prompt_read "Select option [0-6]: " opt

case "$opt" in
    1) setup_master ;;
    2) setup_node ;;
    3) upgrade_panel ;;
    4)
        [[ -x "$PANEL_BIN" ]] || { err "ww-game-panel is not installed yet."; exit 1; }
        "$PANEL_BIN" --mode node --data-dir "$DATA_DIR" --print-token
        ;;
    5)
        [[ -x "$PANEL_BIN" ]] || { err "ww-game-panel is not installed yet."; exit 1; }
        systemctl stop ww-game-panel.service 2>/dev/null || true
        if ! new_tok=$("$PANEL_BIN" --mode node --data-dir "$DATA_DIR" --rotate-node-secret); then
            systemctl start ww-game-panel.service 2>/dev/null || true
            exit 1
        fi
        systemctl start ww-game-panel.service
        echo -e "\n${C_GREEN}Node secret rotated! Paste this new token in your Master panel:${C_RESET}\n${C_YELLOW}${new_tok}${C_RESET}\n"
        ;;
    6) uninstall_panel ;;
    0) exit 0 ;;
    *) err "Invalid choice."; exit 1 ;;
esac
