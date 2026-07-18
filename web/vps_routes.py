import json
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from flask import Blueprint, render_template, request, session, jsonify

import io
import posixpath
import stat as _stat

from flask import send_file
from auth_routes import login_required
from credentials import load_credentials, get_credential_by_name
from ssh_utils import ssh_run, make_ssh_client

bp = Blueprint("vps", __name__)

_SAFE_USER_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')
_SAFE_DIR_RE = re.compile(r'^(/[a-zA-Z0-9_.@-]+)+$')


@bp.route("/")
@login_required
def index():
    statuses = []
    creds = load_credentials()
    for cred in creds:
        if not cred.get("host"):
            continue
        res = ssh_run(cred, "echo online", timeout=3)
        statuses.append({
            "name": cred["name"],
            "host": cred.get("host", ""),
            "auth_type": cred.get("auth_type", "password"),
            "status": {"online": res.get("ok", False), "error": res.get("error")},
        })
    return render_template("index.html", statuses=statuses)


@bp.route("/vps/<name>")
@login_required
def vps_detail(name):
    cred = get_credential_by_name(name)
    if not cred:
        return "VPS not found", 404
    return render_template(
        "vps_detail.html",
        name=name,
        host=cred.get("host", ""),
        auth_type=cred.get("auth_type", "password"),
    )


@bp.route("/vps/<name>/system")
@login_required
def vps_system(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    cmds = {
        "cpu":    "top -bn1 2>/dev/null | grep -E '^(%Cpu|Cpu)' | head -1",
        "mem":    "free -m",
        "disk":   "df -hP | grep -v tmpfs | grep -v udev | grep -v devtmpfs",
        "load":   "cat /proc/loadavg",
        "uptime": "uptime",
        "procs":  "ps aux --sort=-%cpu | head -21",
        "docker": (
            "docker ps -a --format '{{.ID}}\\t{{.Names}}\\t{{.Status}}\\t{{.Image}}\\t{{.Ports}}'"
            " 2>/dev/null || echo '__NA__'"
        ),
    }

    def _run(item):
        key, cmd = item
        return key, ssh_run(cred, cmd, timeout=12)

    with ThreadPoolExecutor(max_workers=len(cmds)) as ex:
        raw = dict(ex.map(_run, cmds.items()))

    return jsonify(_parse_system(raw))


def _safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def _parse_docker_networks(raw):
    networks = []
    containers_by_id = {}

    for line in (raw.get("ps") or {}).get("out", "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except Exception:
            continue
        containers_by_id[data.get("ID", "")[:12]] = {
            "id": data.get("ID", "")[:12],
            "name": data.get("Names", ""),
            "image": data.get("Image", ""),
            "status": data.get("Status", ""),
            "ports": data.get("Ports", ""),
            "running": "Up" in data.get("Status", ""),
        }

    for line in (raw.get("net_ls") or {}).get("out", "").splitlines():
        parts = line.strip().split("\t")
        if len(parts) < 4:
            continue
        net_id, name, driver, scope = parts[0], parts[1], parts[2], parts[3]
        networks.append({
            "id": net_id,
            "name": name,
            "driver": driver,
            "scope": scope,
            "subnets": [],
            "containers": [],
        })

    for network in networks:
        inspect_out = (raw.get(f"inspect_{network['id']}") or {}).get("out", "")
        try:
            details = json.loads(inspect_out)
            if isinstance(details, list) and details:
                details = details[0]
        except Exception:
            continue

        ipam = details.get("IPAM", {}).get("Config", []) or []
        for cfg in ipam:
            cidr = cfg.get("Subnet")
            gateway = cfg.get("Gateway")
            if cidr or gateway:
                network["subnets"].append({"subnet": cidr, "gateway": gateway})

        for cid, endpoint in (details.get("Containers") or {}).items():
            if not endpoint:
                continue
            container = {
                "id": cid[:12],
                "endpoint_id": endpoint.get("EndpointID", ""),
                "name": endpoint.get("Name", ""),
                "ipv4": endpoint.get("IPv4Address", ""),
                "ipv6": endpoint.get("IPv6Address", ""),
                "mac": endpoint.get("MacAddress", ""),
            }
            if container["id"] in containers_by_id:
                container.update(containers_by_id[container["id"]])
            network["containers"].append(container)

    return {"networks": networks, "containers": list(containers_by_id.values())}


def _parse_network_status(raw):
    result = {
        "interfaces": [],
        "totals": {"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0},
        "active_connections": 0,
    }

    netdev_out = (raw.get("netdev") or {}).get("out", "")
    for line in netdev_out.splitlines():
        if ":" not in line or line.strip().startswith("Inter-"):
            continue
        iface, rest = line.split(":", 1)
        iface = iface.strip()
        parts = rest.split()
        if len(parts) < 16:
            continue
        rx_bytes = _safe_int(parts[0])
        rx_packets = _safe_int(parts[1])
        tx_bytes = _safe_int(parts[8])
        tx_packets = _safe_int(parts[9])
        result["totals"]["rx_bytes"] += rx_bytes
        result["totals"]["tx_bytes"] += tx_bytes
        result["totals"]["rx_packets"] += rx_packets
        result["totals"]["tx_packets"] += tx_packets
        result["interfaces"].append({
            "name": iface,
            "rx_bytes": rx_bytes,
            "rx_packets": rx_packets,
            "tx_bytes": tx_bytes,
            "tx_packets": tx_packets,
            "rx_errors": _safe_int(parts[2]),
            "rx_drop": _safe_int(parts[3]),
            "tx_errors": _safe_int(parts[10]),
            "tx_drop": _safe_int(parts[11]),
            "ip_addresses": [],
        })

    addr_out = (raw.get("addr") or {}).get("out", "")
    for line in addr_out.splitlines():
        m = re.match(r"\d+:\s+([^\s]+).*?inet\s+([0-9\.]+)/(\d+)", line)
        if m:
            iface, ip, _ = m.group(1), m.group(2), m.group(3)
            for iface_obj in result["interfaces"]:
                if iface_obj["name"] == iface:
                    iface_obj["ip_addresses"].append(ip)
                    break

    conn_out = (raw.get("connections") or {}).get("out", "")
    conn_lines = [l for l in conn_out.splitlines() if l.strip() and not l.lower().startswith("netid") and not l.lower().startswith("proto")]
    result["active_connections"] = len(conn_lines)
    return result


def _pct_color(pct):
    if pct is None:
        return "blue"
    if pct >= 90:
        return "red"
    if pct >= 70:
        return "yellow"
    return "green"


def _parse_system(raw):
    result = {}

    # ── CPU ──────────────────────────────────────
    cpu_out = (raw.get("cpu") or {}).get("out", "")
    cpu_pct = None
    m = re.search(r'(\d+\.?\d*)\s*%?\s*id', cpu_out)
    if m:
        cpu_pct = round(100 - float(m.group(1)), 1)
    result["cpu"] = {"percent": cpu_pct, "color": _pct_color(cpu_pct), "raw": cpu_out.strip()}

    # ── Memory ───────────────────────────────────
    mem_out = (raw.get("mem") or {}).get("out", "")
    mem = {"total_mb": 0, "used_mb": 0, "available_mb": 0, "percent": 0, "color": "green"}
    for line in mem_out.splitlines():
        if line.lower().startswith("mem:"):
            parts = line.split()
            try:
                total, used = int(parts[1]), int(parts[2])
                avail = int(parts[6]) if len(parts) > 6 else int(parts[3])
                pct = round(used / total * 100, 1) if total else 0
                mem = {"total_mb": total, "used_mb": used, "available_mb": avail,
                       "percent": pct, "color": _pct_color(pct)}
            except (IndexError, ValueError):
                pass
            break
    result["memory"] = mem

    # ── Disk ─────────────────────────────────────
    disk_out = (raw.get("disk") or {}).get("out", "")
    disks = []
    for line in disk_out.strip().splitlines():
        parts = line.split()
        # POSIX df -P: Filesystem Size Used Avail Use% Mounted-on
        if len(parts) == 6 and parts[5].startswith("/"):
            pct_str = parts[4].replace("%", "")
            pct = int(pct_str) if pct_str.isdigit() else 0
            disks.append({
                "mount": parts[5], "size": parts[1],
                "used": parts[2], "avail": parts[3],
                "percent": pct, "color": _pct_color(pct),
            })
    result["disk"] = disks

    # ── Load ─────────────────────────────────────
    load_out = (raw.get("load") or {}).get("out", "").strip().split()
    result["load"] = {
        "1m":  load_out[0] if load_out else "?",
        "5m":  load_out[1] if len(load_out) > 1 else "?",
        "15m": load_out[2] if len(load_out) > 2 else "?",
    }

    # ── Uptime ───────────────────────────────────
    uptime_out = (raw.get("uptime") or {}).get("out", "").strip()
    # extract "up X days, Y:Z" portion
    m = re.search(r'up\s+(.+?),\s+\d+\s+user', uptime_out)
    result["uptime"] = m.group(1) if m else uptime_out

    # ── Processes ────────────────────────────────
    proc_out = (raw.get("procs") or {}).get("out", "")
    procs = []
    for line in proc_out.strip().splitlines()[1:20]:
        p = line.split(None, 10)
        if len(p) >= 11:
            procs.append({
                "user": p[0], "pid": p[1],
                "cpu": p[2], "mem": p[3],
                "vsz": p[4], "rss": p[5],
                "cmd": p[10].strip()[:90],
            })
    result["processes"] = procs

    # ── Docker ───────────────────────────────────
    docker_out = (raw.get("docker") or {}).get("out", "")
    if "__NA__" in docker_out or not docker_out.strip():
        result["docker"] = None
    else:
        containers = []
        for line in docker_out.strip().splitlines():
            if "\t" in line:
                p = line.split("\t")
                running = "up" in (p[2] if len(p) > 2 else "").lower()
                containers.append({
                    "id":     p[0][:12] if p else "",
                    "name":   p[1] if len(p) > 1 else "",
                    "status": p[2] if len(p) > 2 else "",
                    "image":  p[3] if len(p) > 3 else "",
                    "ports":  p[4] if len(p) > 4 else "",
                    "running": running,
                })
        result["docker"] = containers

    return result


@bp.route("/vps/<name>/docker-network")
@login_required
def vps_docker_network(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    cmds = {
        "ps": "docker ps -a --format '{{json .}}' 2>/dev/null || echo '{}'",
        "net_ls": "docker network ls --format '{{.ID}}\t{{.Name}}\t{{.Driver}}\t{{.Scope}}' 2>/dev/null || true",
    }

    raw = {}
    for k, cmd in cmds.items():
        raw[k] = ssh_run(cred, cmd, timeout=20)

    networks = []
    if raw["net_ls"].get("ok", False):
        for line in (raw["net_ls"]["out"] or "").splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            net_id = parts[0].strip()
            raw[f"inspect_{net_id}"] = ssh_run(cred, f"docker network inspect {net_id} --format '{{{{json .}}}}' 2>/dev/null", timeout=20)

    payload = _parse_docker_networks(raw)
    payload["ok"] = True
    payload["docker_raw"] = {k: raw[k].get("out", "") for k in raw}
    return jsonify(payload)


@bp.route("/vps/<name>/network-status")
@login_required
def vps_network_status(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    cmds = {
        "netdev": "cat /proc/net/dev",
        "addr": "ip -4 addr show",
        "connections": "ss -tun | tail -n +2 2>/dev/null || netstat -tun 2>/dev/null | tail -n +2 || true",
    }
    raw = {k: ssh_run(cred, c, timeout=10) for k, c in cmds.items()}
    payload = _parse_network_status(raw)
    payload["ok"] = True
    return jsonify(payload)


@bp.route("/vps/<name>/docker/<container_id>/logs")
@login_required
def docker_container_logs(name, container_id):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    cmd = f"docker logs --tail 200 {shlex.quote(container_id)} 2>/dev/null || echo 'container logs unavailable'"
    return jsonify(ssh_run(cred, cmd, timeout=30))


@bp.route("/vps/<name>/docker/<container_id>/exec", methods=["POST"])
@login_required
def docker_container_exec(name, container_id):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    data = request.get_json() or {}
    cmd = data.get("cmd", "").strip()
    if not cmd:
        return jsonify({"error": "cmd required"}), 400
    quoted = shlex.quote(cmd)
    full = f"docker exec {shlex.quote(container_id)} sh -lc {quoted}"
    return jsonify(ssh_run(cred, full, timeout=60))


@bp.route("/vps/<name>/docker/<container_id>/files")
@login_required
def docker_container_files(name, container_id):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    path = request.args.get("path", "/")
    path = "/" + request.args.get("path", "/").lstrip("/")
    normalized = posixpath.normpath(path)
    cmd = (
        f"docker exec {shlex.quote(container_id)} sh -lc 'cd {shlex.quote(normalized)} && "
        f"find . -maxdepth 1 -mindepth 1 -printf "%P\t%y\t%s\t%TY-%Tm-%Td %TH:%TM:%TS\t%M\n" 2>/dev/null || true'"
    )
    raw = ssh_run(cred, cmd, timeout=30)
    if not raw.get("ok") and not raw.get("out"):
        return jsonify({"ok": False, "error": raw.get("error") or "Unable to list container path"})

    items = []
    for line in (raw.get("out") or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        name, kind, size, mtime, mode = parts[0], parts[1], parts[2], parts[3], parts[4]
        items.append({
            "name": name,
            "type": "dir" if kind == "d" else "link" if kind == "l" else "file",
            "size": _safe_int(size),
            "mode": mode,
            "mtime": mtime,
        })
    return jsonify({"ok": True, "path": normalized, "items": items})


@bp.route("/vps/<name>/docker/<container_id>/files/view")
@login_required
def docker_container_file_view(name, container_id):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    path = request.args.get("path", "")
    if not path:
        return jsonify({"error": "path required"}), 400
    path = "/" + path.lstrip("/")
    normalized = posixpath.normpath(path)
    cmd = f"docker exec {shlex.quote(container_id)} sh -lc 'cat {shlex.quote(normalized)} 2>/dev/null || echo \"cannot read file\"'"
    raw = ssh_run(cred, cmd, timeout=30)
    return jsonify({
        "ok": raw.get("ok", False),
        "out": raw.get("out", ""),
        "err": raw.get("err", ""),
        "error": raw.get("error"),
        "path": normalized,
    })


@bp.route("/vps/<name>/metrics")
@login_required
def ssh_metrics(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    cmds = {
        "uptime": "uptime",
        "load": "cat /proc/loadavg",
        "mem": "free -m",
        "df": "df -h / | tail -n1",
        "cpu": "top -bn1 | grep 'Cpu(s)' 2>/dev/null || mpstat 1 1 2>/dev/null | tail -1 || true",
    }
    return jsonify({k: ssh_run(cred, c) for k, c in cmds.items()})


@bp.route("/vps/<name>/logs")
@login_required
def ssh_logs(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    lines = min(int(request.args.get("lines", 50)), 500)
    cmd = (
        f"tail -n {lines} /var/log/syslog 2>/dev/null"
        f" || tail -n {lines} /var/log/messages 2>/dev/null"
        f" || journalctl -n {lines} --no-pager 2>/dev/null"
        f" || echo 'no logs available'"
    )
    return jsonify(ssh_run(cred, cmd))


@bp.route("/vps/<name>/exec", methods=["POST"])
@login_required
def ssh_exec(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404
    data = request.get_json() or {}
    cmd = data.get("cmd", "").strip()
    if not cmd:
        return jsonify({"error": "cmd required"}), 400
    if data.get("passphrase"):
        cred = dict(cred)
        cred["passphrase"] = data["passphrase"]
        if data.get("remember"):
            pmap = session.get("passphrases", {})
            pmap[name] = {"v": data["passphrase"], "ts": time.time()}
            session["passphrases"] = pmap
    return jsonify(ssh_run(cred, cmd))


@bp.route("/vps/<name>/install", methods=["POST"])
@login_required
def install_manager(name):
    body = request.get_json() or {}
    new_user = (body.get("new_user") or "mvmuser").strip()
    install_dir = (body.get("install_dir") or "/opt/mvm").strip()
    give_sudo = bool(body.get("give_sudo"))
    new_password = body.get("new_password") or ""
    sudo_password = body.get("sudo_password") or ""
    remember_pass = bool(body.get("remember_pass"))

    if not _SAFE_USER_RE.match(new_user):
        return jsonify({"error": "Invalid username — use lowercase letters, digits, _ or -"}), 400
    if not _SAFE_DIR_RE.match(install_dir):
        return jsonify({"error": "Invalid install directory"}), 400

    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "Credential not found"}), 404

    if body.get("passphrase"):
        cred = dict(cred)
        cred["passphrase"] = body["passphrase"]
        if remember_pass:
            pmap = session.get("passphrases", {})
            pmap[name] = {"v": body["passphrase"], "ts": time.time()}
            session["passphrases"] = pmap

    q_user = shlex.quote(new_user)
    q_dir = shlex.quote(install_dir)
    q_new_password = shlex.quote(new_password) if new_password else ""
    q_sudo_password = shlex.quote(sudo_password) if sudo_password else ""
    give_sudo_flag = "1" if give_sudo else "0"

    script = f"""#!/bin/bash
set -euo pipefail
NEW_USER={q_user}
INSTALL_DIR={q_dir}
GIVE_SUDO={give_sudo_flag}
SUDO_PASSWORD={q_sudo_password}

# Build a sudo wrapper that feeds the password via stdin when needed
_sudo() {{
    if [ "$(id -u)" = "0" ]; then
        "$@"
    elif [ -n "$SUDO_PASSWORD" ]; then
        echo "$SUDO_PASSWORD" | sudo -S "$@" 2>/dev/null
    else
        sudo -n "$@"  # fails immediately if password is required — add a sudo password above
    fi
}}

# Detect package manager
PM=''
command -v apt-get >/dev/null 2>&1 && PM=apt-get
command -v yum    >/dev/null 2>&1 && [ -z "$PM" ] && PM=yum
command -v dnf    >/dev/null 2>&1 && [ -z "$PM" ] && PM=dnf
echo "[1/5] Package manager: ${{PM:-none}}"

# Ensure python3
if ! command -v python3 >/dev/null 2>&1; then
    case "$PM" in
        apt-get) _sudo apt-get update -q && _sudo apt-get install -y python3 python3-venv ;;
        yum|dnf) _sudo $PM install -y python3 ;;
        *) echo "ERROR: Cannot install python3 — unknown package manager"; exit 1 ;;
    esac
fi
echo "[2/5] python3 $(python3 --version)"

# Create OS user
echo "[3/5] Creating user $NEW_USER"
if id -u "$NEW_USER" >/dev/null 2>&1; then
    echo "  User $NEW_USER already exists"
else
    _sudo useradd -m -s /bin/bash "$NEW_USER" 2>/dev/null || \
    _sudo adduser --disabled-password --gecos '' "$NEW_USER"
    echo "  Created user $NEW_USER"
fi

[ "$GIVE_SUDO" = "1" ] && _sudo usermod -aG sudo "$NEW_USER" || true
"""

    if new_password:
        script += f'printf \'%s:%s\\n\' "$NEW_USER" {q_new_password} | _sudo chpasswd\n'

    script += f"""
echo "[4/5] Creating directory structure"
_sudo mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/config" "$INSTALL_DIR/logs"
_sudo chown -R "$NEW_USER:$NEW_USER" "$INSTALL_DIR"

cat > /tmp/mvm_agent.py << 'PYEOF'
#!/usr/bin/env python3
print('MVM agent placeholder')
PYEOF
_sudo mv /tmp/mvm_agent.py "$INSTALL_DIR/bin/agent.py"
_sudo chown "$NEW_USER:$NEW_USER" "$INSTALL_DIR/bin/agent.py"
_sudo chmod +x "$INSTALL_DIR/bin/agent.py"

echo "[5/5] Installing systemd service"
_sudo tee /etc/systemd/system/mvm-agent.service > /dev/null << SVCEOF
[Unit]
Description=Multiple VPS Manager Agent
After=network.target

[Service]
Type=simple
User=$NEW_USER
ExecStart=$INSTALL_DIR/bin/agent.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
SVCEOF

_sudo systemctl daemon-reload  || true
_sudo systemctl enable mvm-agent.service || true
echo "Done — agent installed at $INSTALL_DIR"
"""

    return jsonify(ssh_run(cred, script, timeout=120))


# ══════════════════════════════════════════════════
#  SFTP FILE BROWSER
# ══════════════════════════════════════════════════

def _human_size(n):
    n = n or 0
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


@bp.route("/vps/<name>/files")
@login_required
def vps_files(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    path = posixpath.normpath("/" + request.args.get("path", "/").lstrip("/"))
    client = None
    try:
        client = make_ssh_client(cred)
        sftp = client.open_sftp()
        try:
            entries = sftp.listdir_attr(path)
            items = []
            for e in sorted(entries, key=lambda x: (not _stat.S_ISDIR(x.st_mode or 0), (x.filename or "").lower())):
                is_dir = _stat.S_ISDIR(e.st_mode or 0)
                size = e.st_size or 0
                try:
                    mode_str = _stat.filemode(e.st_mode)
                except Exception:
                    mode_str = "?"
                items.append({
                    "name": e.filename,
                    "type": "dir" if is_dir else "file",
                    "size": size,
                    "size_human": _human_size(size),
                    "mtime": e.st_mtime,
                    "mode": mode_str,
                })
            return jsonify({"ok": True, "path": path, "items": items})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc), "path": path})
        finally:
            try:
                sftp.close()
            except Exception:
                pass
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc), "sftp_unavailable": True})
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass


@bp.route("/vps/<name>/files/download")
@login_required
def vps_files_download(name):
    cred = get_credential_by_name(name)
    if not cred:
        return "Not found", 404

    path = request.args.get("path", "")
    if not path:
        return "path required", 400
    path = posixpath.normpath("/" + path.lstrip("/"))

    MAX_BYTES = 100 * 1024 * 1024
    client = None
    try:
        client = make_ssh_client(cred)
        sftp = client.open_sftp()
        try:
            info = sftp.stat(path)
            if _stat.S_ISDIR(info.st_mode or 0):
                return "Cannot download a directory", 400
            if (info.st_size or 0) > MAX_BYTES:
                return f"File too large (>{MAX_BYTES // 1024 // 1024} MB)", 400
            buf = io.BytesIO()
            sftp.getfo(path, buf)
            buf.seek(0)
            filename = path.rsplit("/", 1)[-1] or "download"
            return send_file(buf, as_attachment=True, download_name=filename)
        finally:
            try:
                sftp.close()
            except Exception:
                pass
    except Exception as exc:
        return str(exc), 500
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass


# ══════════════════════════════════════════════════
#  SECURITY AUDIT
# ══════════════════════════════════════════════════

@bp.route("/vps/<name>/audit", methods=["POST"])
@login_required
def vps_audit(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    script = r"""#!/bin/bash
echo "=== SSH_CONFIG ==="
sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|port |maxauthtries|logingracetime|allowtcpforwarding|x11forwarding)' || echo "sshd_config_unavailable"

echo "=== FAILED_COUNT ==="
{ grep -c 'Failed password\|Invalid user' /var/log/auth.log 2>/dev/null || \
  journalctl -u ssh -u sshd --since "24 hours ago" --no-pager 2>/dev/null | grep -c 'Failed\|Invalid user'; } 2>/dev/null || echo "0"

echo "=== FAILED_TOP_IPS ==="
{ grep 'Failed password\|Invalid user' /var/log/auth.log 2>/dev/null || \
  journalctl -u ssh -u sshd --since "24 hours ago" --no-pager 2>/dev/null | grep 'Failed\|Invalid user'; } | \
  grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -10 2>/dev/null || echo "no_data"

echo "=== OPEN_PORTS ==="
ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null

echo "=== UFW ==="
ufw status verbose 2>/dev/null || echo "ufw_not_installed"

echo "=== IPTABLES ==="
iptables -L INPUT -n 2>/dev/null | head -20 || echo "iptables_unavailable"

echo "=== FAIL2BAN ==="
fail2ban-client status 2>/dev/null || echo "fail2ban_not_installed"

echo "=== SHELL_USERS ==="
awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)/ && $3 >= 1000 {print $1":"$3}' /etc/passwd 2>/dev/null

echo "=== ROOT_ACCOUNTS ==="
awk -F: '$3 == 0 {print $1}' /etc/passwd 2>/dev/null

echo "=== SUID_STANDARD ==="
find /bin /sbin /usr/bin /usr/sbin -perm -4000 -type f 2>/dev/null | sort

echo "=== SUID_UNUSUAL ==="
find / -xdev -perm -4000 -type f 2>/dev/null | grep -vE '^/(bin|sbin|usr/(bin|sbin|lib|libexec))' | head -10

echo "=== WORLD_WRITABLE_ETC ==="
find /etc -perm -002 -type f 2>/dev/null | head -10

echo "=== UNATTENDED_UPGRADES ==="
dpkg -l unattended-upgrades 2>/dev/null | grep '^ii' || systemctl is-active apt-daily 2>/dev/null || echo "not_installed"

echo "=== ACTIVE_SESSIONS ==="
who 2>/dev/null

echo "=== SENSITIVE_PORTS ==="
ss -tlnp 2>/dev/null | grep -E ':3306|:5432|:6379|:27017|:9200|:5601|:2375|:4444' | head -10

echo "=== TMP_STICKY ==="
stat -c '%a' /tmp 2>/dev/null

echo "=== SSH_PORT ==="
ss -tlnp 2>/dev/null | grep sshd | head -1

echo "=== LAST_LOGINS ==="
last -15 2>/dev/null | head -15
"""
    res = ssh_run(cred, script, timeout=90)
    if not res.get("ok"):
        return jsonify({"ok": False, "error": res.get("error", "Audit failed"),
                        "out": res.get("out", ""), "err": res.get("err", "")}), 502
    findings = _analyze_audit(res.get("out", ""))
    return jsonify({"ok": True, "findings": findings})


def _sec(sections, name):
    return "\n".join(sections.get(name, []))


def _analyze_audit(raw):
    sections = {}
    current = None
    for line in raw.splitlines():
        if line.startswith("=== ") and line.endswith(" ==="):
            current = line[4:-4]
            sections[current] = []
        elif current is not None:
            sections[current].append(line)

    findings = []

    def add(severity, category, title, detail="", fix=""):
        findings.append({"severity": severity, "category": category,
                         "title": title, "detail": detail, "fix": fix})

    ssh_cfg = _sec(sections, "SSH_CONFIG").lower()

    # 1 — PermitRootLogin
    if "permitrootlogin yes" in ssh_cfg:
        add("critical", "SSH", "Root login via SSH is ENABLED",
            "PermitRootLogin is set to 'yes'. This allows attackers to brute-force the root account directly.",
            "Edit /etc/ssh/sshd_config → set 'PermitRootLogin no' → run: systemctl restart sshd")
    elif "permitrootlogin without-password" in ssh_cfg or "permitrootlogin prohibit-password" in ssh_cfg:
        add("medium", "SSH", "Root SSH login allowed with key auth",
            "Root can log in via SSH using a private key (no password required).",
            "Set 'PermitRootLogin no' in /etc/ssh/sshd_config for best security.")
    elif "permitrootlogin no" in ssh_cfg:
        add("ok", "SSH", "Root SSH login is disabled")
    else:
        add("low", "SSH", "PermitRootLogin not explicitly set",
            "Defaulting to OS behavior — may allow root login on some distributions.",
            "Explicitly set 'PermitRootLogin no' in /etc/ssh/sshd_config.")

    # 2 — PasswordAuthentication
    if "passwordauthentication no" in ssh_cfg:
        add("ok", "SSH", "Password authentication disabled (key-only)")
    elif "passwordauthentication yes" in ssh_cfg:
        add("high", "SSH", "SSH password authentication is ENABLED",
            "Password auth allows brute-force attacks against all user accounts.",
            "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config. Use SSH keys only.")

    # 3 — X11Forwarding
    if "x11forwarding yes" in ssh_cfg:
        add("low", "SSH", "X11 forwarding is enabled",
            "Rarely needed; increases attack surface.",
            "Set 'X11Forwarding no' in /etc/ssh/sshd_config unless you specifically need it.")

    # 4 — MaxAuthTries
    m = re.search(r'maxauthtries (\d+)', ssh_cfg)
    if m and int(m.group(1)) > 4:
        add("low", "SSH", f"MaxAuthTries is {m.group(1)} (recommend ≤ 3)",
            detail="", fix="Set 'MaxAuthTries 3' in /etc/ssh/sshd_config.")

    # 5 — Failed logins
    failed_raw = _sec(sections, "FAILED_COUNT").strip()
    try:
        fc = int(failed_raw)
        if fc > 1000:
            add("high", "Brute Force", f"{fc:,} failed SSH login attempts (last 24 h)",
                "Actively targeted by automated brute-force tools.",
                "Install fail2ban, move SSH to non-standard port, or restrict access by IP using firewall rules.")
        elif fc > 100:
            add("medium", "Brute Force", f"{fc:,} failed SSH login attempts (last 24 h)",
                detail="", fix="Consider enabling fail2ban.")
        elif fc > 0:
            add("low", "Brute Force", f"{fc} failed SSH login attempt(s)")
        else:
            add("ok", "Brute Force", "No failed SSH login attempts in the last 24 h")
    except ValueError:
        pass

    # 6 — Top attacking IPs
    top_raw = _sec(sections, "FAILED_TOP_IPS").strip()
    top_ips = []
    for line in top_raw.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            try:
                top_ips.append({"count": int(parts[0]), "ip": parts[1]})
            except ValueError:
                pass
    if top_ips:
        table_txt = "\n".join(f"  {r['ip']:20s} {r['count']} attempts" for r in top_ips[:5])
        add("info", "Brute Force", f"Top {len(top_ips)} attacking IP address(es)",
            table_txt, "Block persistent offenders in your firewall or fail2ban.",
            )

    # 7 — Firewall
    ufw = _sec(sections, "UFW").strip()
    if "ufw_not_installed" in ufw:
        ipt = _sec(sections, "IPTABLES").strip()
        if "iptables_unavailable" in ipt:
            add("high", "Firewall", "No firewall detected (ufw & iptables unavailable)",
                "All ports may be publicly reachable.",
                "Run: apt install ufw && ufw allow ssh && ufw enable")
        else:
            add("medium", "Firewall", "iptables rules present but ufw not installed",
                detail="", fix="Consider switching to ufw for easier management.")
    elif "Status: active" in ufw:
        add("ok", "Firewall", "UFW firewall is active and enabled")
    elif "Status: inactive" in ufw:
        add("high", "Firewall", "UFW is installed but INACTIVE",
            detail="", fix="Run: ufw enable")

    # 8 — Fail2ban
    f2b = _sec(sections, "FAIL2BAN").strip()
    if "fail2ban_not_installed" in f2b:
        add("medium", "Fail2ban", "fail2ban is not installed",
            "fail2ban automatically bans IPs that exceed a failed-login threshold.",
            "Run: apt install fail2ban && systemctl enable --now fail2ban")
    else:
        add("ok", "Fail2ban", "fail2ban is installed and running")

    # 9 — Shell users
    shell_users = [u for u in _sec(sections, "SHELL_USERS").strip().splitlines() if u.strip()]
    if len(shell_users) > 5:
        add("low", "Accounts", f"{len(shell_users)} human accounts with shell access",
            "Accounts: " + ", ".join(u.split(":")[0] for u in shell_users),
            "Remove shell access for unused accounts: usermod -s /usr/sbin/nologin <user>")
    elif shell_users:
        add("ok", "Accounts", f"{len(shell_users)} shell account(s): " + ", ".join(u.split(":")[0] for u in shell_users))

    # 10 — Extra root accounts
    root_accs = [u for u in _sec(sections, "ROOT_ACCOUNTS").strip().splitlines()
                 if u.strip() and u.strip() != "root"]
    if root_accs:
        add("critical", "Accounts", f"Non-root accounts with UID 0: {', '.join(root_accs)}",
            "These accounts have full root privileges.",
            "Investigate immediately: userdel -r <user> or change UID.")

    # 11 — Unusual SUID files
    unusual = [f for f in _sec(sections, "SUID_UNUSUAL").strip().splitlines() if f.strip()]
    if unusual:
        add("high", "SUID", f"{len(unusual)} unusual SUID file(s) outside /bin /usr",
            "\n".join(unusual[:5]),
            "Remove SUID bit unless required: chmod u-s <file>")

    # 12 — World-writable /etc
    ww = [f for f in _sec(sections, "WORLD_WRITABLE_ETC").strip().splitlines() if f.strip()]
    if ww:
        add("critical", "Permissions", f"{len(ww)} world-writable file(s) in /etc",
            "\n".join(ww[:5]),
            "Fix: chmod o-w <file>  for each listed file.")

    # 13 — Automatic updates
    uu = _sec(sections, "UNATTENDED_UPGRADES").strip()
    if "not_installed" in uu:
        add("medium", "Updates", "Automatic security updates not configured",
            detail="", fix="apt install unattended-upgrades && dpkg-reconfigure unattended-upgrades")
    else:
        add("ok", "Updates", "Automatic security updates are configured")

    # 14 — Sensitive ports exposed
    sens = [l for l in _sec(sections, "SENSITIVE_PORTS").strip().splitlines() if l.strip()]
    if sens:
        ports = re.findall(r':(\d+)', " ".join(sens))
        add("high", "Network", f"Database/cache port(s) exposed: {', '.join(set(ports))}",
            "Services listening on 0.0.0.0 are reachable from the public internet.",
            "Bind to 127.0.0.1 in service config and use SSH tunnels or VPN for remote access.")

    # 15 — /tmp sticky bit
    tmp_perm = _sec(sections, "TMP_STICKY").strip()
    if tmp_perm and not tmp_perm.startswith("1"):
        add("medium", "Permissions", "/tmp is missing the sticky bit",
            f"Current permissions: {tmp_perm}",
            "Run: chmod +t /tmp")

    # Sort: critical → high → medium → low → info → ok
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "ok": 5}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    return findings


# ══════════════════════════════════════════════════
#  CLEAR CACHE
# ══════════════════════════════════════════════════

@bp.route("/vps/<name>/clear_cache", methods=["POST"])
@login_required
def vps_clear_cache(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    body = request.get_json() or {}
    q_pass = shlex.quote(body.get("sudo_password", "") or "")

    script = f"""#!/bin/bash
SUDO_PASSWORD={q_pass}
_sudo() {{
    if [ "$(id -u)" = "0" ]; then "$@"
    elif [ -n "$SUDO_PASSWORD" ]; then echo "$SUDO_PASSWORD" | sudo -S "$@" 2>/dev/null
    else sudo -n "$@"; fi
}}
echo "=== Before ==="
free -h
echo ""
echo "Dropping page/dentry/inode cache..."
sync && _sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches' && echo "  Page cache cleared" || echo "  Skipped (no root)"
echo ""
echo "Clearing APT cache..."
_sudo apt-get clean 2>/dev/null && echo "  APT cache cleared" || echo "  Not applicable"
echo ""
echo "Clearing pip cache..."
pip3 cache purge 2>/dev/null && echo "  pip3 cache cleared" || echo "  pip3 cache not found"
echo ""
echo "Vacuuming systemd journal (keeping last 7 days)..."
_sudo journalctl --vacuum-time=7d 2>/dev/null && echo "  Journal vacuumed" || echo "  journalctl not available"
echo ""
echo "Cleaning /tmp (files older than 3 days)..."
_sudo find /tmp -maxdepth 2 -atime +3 -delete 2>/dev/null && echo "  /tmp cleaned" || true
echo ""
echo "=== After ==="
free -h
echo ""
echo "Done."
"""
    res = ssh_run(cred, script, timeout=60)
    if not res.get("ok"):
        return jsonify({"ok": False, "error": res.get("error", "Clear cache failed"),
                        "out": res.get("out", ""), "err": res.get("err", "")}), 502
    return jsonify(res)


# ══════════════════════════════════════════════════
#  RESTART
# ══════════════════════════════════════════════════

@bp.route("/vps/<name>/restart", methods=["POST"])
@login_required
def vps_restart(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    body = request.get_json() or {}
    q_pass = shlex.quote(body.get("sudo_password", "") or "")

    script = f"""#!/bin/bash
SUDO_PASSWORD={q_pass}
_sudo() {{
    if [ "$(id -u)" = "0" ]; then "$@"
    elif [ -n "$SUDO_PASSWORD" ]; then echo "$SUDO_PASSWORD" | sudo -S "$@" 2>/dev/null
    else sudo -n "$@"; fi
}}
echo "Sending restart signal..."
_sudo shutdown -r +0 "Restart from VPS Manager" &
sleep 1
echo "Restart command sent. The server will reboot momentarily."
"""
    res = ssh_run(cred, script, timeout=15)
    if not res.get("ok"):
        return jsonify({"ok": False, "error": res.get("error", "Restart command failed"),
                        "out": res.get("out", ""), "err": res.get("err", "")}), 502
    return jsonify(res)


# ══════════════════════════════════════════════════
#  WAF CONTROLLER
# ══════════════════════════════════════════════════

@bp.route("/vps/<name>/waf")
@login_required
def vps_waf(name):
    cred = get_credential_by_name(name)
    if not cred:
        return jsonify({"error": "not found"}), 404

    script = r"""#!/bin/bash
echo "=== WEBSERVER ==="
for svc in nginx apache2 httpd caddy; do systemctl is-active $svc 2>/dev/null | grep -q active && echo "$svc" && break; done || echo "none"

echo "=== FAIL2BAN_STATUS ==="
fail2ban-client status 2>/dev/null || echo "UNAVAILABLE"

echo "=== FAIL2BAN_DETAIL ==="
fail2ban-client status 2>/dev/null | grep -oP '\t.*' | tr ',' '\n' | tr -d '\t ' | grep -v '^$' | while read j; do
    count=$(fail2ban-client status "$j" 2>/dev/null | grep 'Currently banned' | grep -oP '\d+')
    echo "$j|${count:-0}"
done

echo "=== BLOCKED_IPS ==="
{ iptables -L -n 2>/dev/null | grep -E 'DROP|REJECT' | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]+)?' | sort -u | head -30; } || echo "none"

echo "=== ACTIVE_CONNS ==="
ss -an 2>/dev/null | grep -c ESTABLISHED || echo "0"

echo "=== TOP_IPS ==="
{ cat /var/log/nginx/access.log 2>/dev/null || cat /var/log/apache2/access.log 2>/dev/null; } | \
  awk '{print $1}' | sort | uniq -c | sort -rn | head -15 || echo "no_log"

echo "=== ERROR_CODES ==="
{ cat /var/log/nginx/access.log 2>/dev/null || cat /var/log/apache2/access.log 2>/dev/null; } | \
  awk '$9 ~ /^[45]/ {print $9}' | sort | uniq -c | sort -rn | head -10 || echo "no_log"

echo "=== SUSPICIOUS ==="
{ cat /var/log/nginx/access.log 2>/dev/null || cat /var/log/apache2/access.log 2>/dev/null; } | \
  grep -iE 'union.{0,20}select|<script|\.\.\/\.\.\/|/etc/passwd|cmd=|exec\(|base64_decode|/\.env|wp-config\.php|xmlrpc\.php|\.git/|/admin/config' | \
  tail -20 || echo "none"

echo "=== SSH_FAILS ==="
{ grep 'Failed password\|Invalid user' /var/log/auth.log 2>/dev/null | tail -15; } || \
{ journalctl -u sshd -u ssh --no-pager -n 15 2>/dev/null | grep 'Failed\|Invalid user'; } || echo "no_data"

echo "=== UFW_BLOCKS ==="
grep 'UFW BLOCK' /var/log/ufw.log 2>/dev/null | tail -15 || echo "no_ufw_log"

echo "=== MODSEC ==="
{ cat /var/log/modsec_audit.log 2>/dev/null | tail -10; } || \
{ cat /var/log/nginx/modsec_audit.log 2>/dev/null | tail -10; } || echo "not_installed"

echo "=== NGINX_ERRORS ==="
tail -20 /var/log/nginx/error.log 2>/dev/null || echo "no_nginx_errors"

echo "=== RECENT_404 ==="
{ cat /var/log/nginx/access.log 2>/dev/null || cat /var/log/apache2/access.log 2>/dev/null; } | \
  grep ' 404 ' | tail -10 || echo "none"
"""
    res = ssh_run(cred, script, timeout=45)
    if not res.get("ok"):
        return jsonify({"ok": False, "error": res.get("error", "WAF check failed"),
                        "out": res.get("out", ""), "err": res.get("err", "")}), 502
    return jsonify({"ok": True, "data": _parse_waf(res.get("out", ""))})



def _parse_waf(raw):
    sections = {}
    current = None
    for line in raw.splitlines():
        if line.startswith("=== ") and line.endswith(" ==="):
            current = line[4:-4]
            sections[current] = []
        elif current is not None:
            sections[current].append(line)

    def sec(name):
        return [l for l in sections.get(name, []) if l.strip()]

    def parse_ip_counts(lines):
        result = []
        for line in lines:
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                try:
                    result.append({"count": int(parts[0]), "ip": parts[1].strip()})
                except ValueError:
                    pass
        return result

    f2b_raw = "\n".join(sec("FAIL2BAN_STATUS"))
    f2b_available = "UNAVAILABLE" not in f2b_raw

    jails = []
    for line in sec("FAIL2BAN_DETAIL"):
        if "|" in line:
            parts = line.split("|")
            jails.append({"name": parts[0].strip(), "banned": int(parts[1].strip()) if len(parts) > 1 and parts[1].strip().isdigit() else 0})

    top_ips = parse_ip_counts(sec("TOP_IPS"))
    blocked = [l for l in sec("BLOCKED_IPS") if l.strip() and l.strip() != "none"]

    active_conns = 0
    for l in sec("ACTIVE_CONNS"):
        try:
            active_conns = int(l.strip())
            break
        except ValueError:
            pass

    error_counts = {}
    for line in sec("ERROR_CODES"):
        parts = line.strip().split()
        if len(parts) == 2:
            try:
                error_counts[parts[1]] = int(parts[0])
            except ValueError:
                pass

    suspicious = [l for l in sec("SUSPICIOUS") if l and "none" not in l.lower()[:6]]
    ssh_fails  = [l for l in sec("SSH_FAILS")  if l and "no_data" not in l]
    ufw_blocks = [l for l in sec("UFW_BLOCKS") if l and "no_ufw_log" not in l]
    modsec     = [l for l in sec("MODSEC")     if l and "not_installed" not in l]
    nginx_err  = [l for l in sec("NGINX_ERRORS") if l and "no_nginx_errors" not in l]
    recent_404 = [l for l in sec("RECENT_404") if l and l != "none"]

    return {
        "webserver":       "\n".join(sec("WEBSERVER")),
        "fail2ban_available": f2b_available,
        "fail2ban_status": f2b_raw[:600],
        "jails":           jails,
        "blocked_ips":     blocked[:30],
        "active_connections": active_conns,
        "top_ips":         top_ips[:15],
        "error_counts":    error_counts,
        "suspicious":      suspicious[:20],
        "ssh_fails":       ssh_fails[:15],
        "ufw_blocks":      ufw_blocks[:15],
        "modsec_available": bool(modsec),
        "modsec_entries":  modsec[:10],
        "nginx_errors":    nginx_err[:15],
        "recent_404":      recent_404[:10],
    }
