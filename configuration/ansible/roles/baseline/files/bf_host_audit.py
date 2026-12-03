#!/usr/bin/env python3
"""Read-only audit of the BlueForge Linux baseline.

Runs on the target (Amazon Linux 2023, Python 3.9+, standard library only)
and prints one JSON document. It changes nothing.

Every check declares its scope:
  file    - configuration on disk; verifiable in the lab container and on EC2
  runtime - needs a full host (systemd, kernel, auditd, host networking);
            reported NOT_APPLICABLE in the container, never PASS
  cloud   - needs the EC2 instance identity; NOT_APPLICABLE in the container

The CIS field names the CIS Amazon Linux 2023 Benchmark recommendation the
check relates to, by title. It is a mapping aid, not a compliance claim.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import urllib.error
import urllib.request

RESULTS = []


def run(argv, timeout=60):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def check(cid, title, cis, scope):
    def deco(fn):
        fn.meta = {"id": cid, "title": title, "cis": cis, "scope": scope}
        CHECKS.append(fn)
        return fn

    return deco


CHECKS = []


def mode_owner(path):
    st = os.stat(path)
    return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def kv_file(path, sep=r"\s*=\s*|\s+"):
    out = {}
    for line in read(path).splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        parts = re.split(sep, line, maxsplit=1)
        if len(parts) == 2:
            out[parts[0].strip()] = parts[1].strip()
    return out


# ----------------------------------------------------------------- file scope


@check("LNX-PERM-01", "passwd and group files are 0644 root:root", "Ensure permissions on /etc/passwd and /etc/group are configured", "file")
def perm_passwd():
    bad = {}
    for p in ("/etc/passwd", "/etc/group"):
        m, u, g = mode_owner(p)
        if m & 0o133 or u != 0 or g != 0:
            bad[p] = f"{oct(m)} {u}:{g}"
    return not bad, bad or "0644 root:root"


@check("LNX-PERM-02", "shadow files grant no access to anyone but root", "Ensure permissions on /etc/shadow and /etc/gshadow are configured", "file")
def perm_shadow():
    bad = {}
    for p in ("/etc/shadow", "/etc/gshadow"):
        if not os.path.exists(p):
            continue
        m, u, g = mode_owner(p)
        if m != 0 or u != 0 or g != 0:
            bad[p] = f"{oct(m)} {u}:{g}"
    return not bad, bad or "0000 root:root"


@check("LNX-ACC-01", "root is the only UID 0 account", "Ensure root is the only UID 0 account", "file")
def uid0():
    users = [line.split(":")[0] for line in read("/etc/passwd").splitlines() if line.count(":") >= 3 and line.split(":")[2] == "0"]
    return users == ["root"], users


@check("LNX-ACC-02", "no account has an empty password field", "Ensure accounts in /etc/shadow use shadowed passwords / no empty password fields", "file")
def empty_pw():
    empty = [line.split(":")[0] for line in read("/etc/shadow").splitlines() if line.count(":") >= 1 and line.split(":")[1] == ""]
    return not empty, empty or "none"


@check("LNX-ACC-03", "default umask 027 for login shells and login.defs", "Ensure default user umask is configured", "file")
def umask():
    prof = os.path.exists("/etc/profile.d/60-blueforge-umask.sh") and "umask 027" in read("/etc/profile.d/60-blueforge-umask.sh")
    defs = kv_file("/etc/login.defs").get("UMASK")
    return prof and defs == "027", {"profile.d": prof, "login.defs UMASK": defs}


@check("LNX-ACC-04", "password ageing defaults for future password accounts", "Ensure password expiration is configured", "file")
def ageing():
    d = kv_file("/etc/login.defs")
    try:
        ok = int(d.get("PASS_MAX_DAYS", "99999")) <= 365 and int(d.get("PASS_MIN_DAYS", "0")) >= 1
    except ValueError:
        ok = False
    return ok, {k: d.get(k) for k in ("PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE")}


@check("LNX-ACC-05", "core dumps are restricted", "Ensure core dumps are restricted", "file")
def core():
    p = "/etc/security/limits.d/60-blueforge-core.conf"
    ok = os.path.exists(p) and re.search(r"^\*\s+hard\s+core\s+0\s*$", read(p), re.M) is not None
    return ok, "hard core 0" if ok else "missing"


@check("LNX-ADM-01", "sudo uses a pty and logs to its own file", "Ensure sudo commands use pty / Ensure sudo log file exists", "file")
def sudo():
    p = "/etc/sudoers.d/60-blueforge"
    if not os.path.exists(p):
        return False, "missing"
    text = read(p)
    m, u, g = mode_owner(p)
    ok = "Defaults use_pty" in text and 'logfile="/var/log/sudo.log"' in text and m == 0o440 and u == 0
    return ok, {"mode": oct(m), "use_pty": "use_pty" in text, "logfile": "logfile=" in text}


@check("LNX-ADM-02", "sshd hardening drop-in (root login and passwords disabled)", "Ensure sshd PermitRootLogin is disabled / Ensure sshd PasswordAuthentication is disabled", "file")
def sshd_conf():
    if not os.path.exists("/usr/sbin/sshd"):
        return None, "no SSH server installed"
    p = "/etc/ssh/sshd_config.d/10-blueforge.conf"
    if not os.path.exists(p):
        return False, "drop-in missing"
    d = kv_file(p)
    want = {"PermitRootLogin": "no", "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no", "X11Forwarding": "no"}
    diff = {k: d.get(k) for k, v in want.items() if d.get(k) != v}
    return not diff, diff or want


@check("LNX-PKG-01", "legacy network clients and servers are not installed", "Ensure telnet / rsh / tftp clients and servers are not installed", "file")
def legacy_pkgs():
    names = ["telnet", "telnet-server", "rsh", "rsh-server", "tftp", "tftp-server", "ypbind", "talk", "xinetd"]
    rc, out, _ = run(["rpm", "-q", "--qf", "%{NAME}\n", *names])
    installed = [line for line in out.splitlines() if line in names]
    return not installed, installed or "none installed"


@check("LNX-PKG-02", "no security updates pending", "Ensure updates, patches, and additional security software are installed", "file")
def security_updates():
    rc, out, err = run(["dnf", "-q", "updateinfo", "list", "--security", "--available"], timeout=300)
    if rc != 0:
        return False, f"dnf updateinfo failed: {err.strip()[:200]}"
    pending = [line.split()[-1] for line in out.splitlines() if line.strip()]
    return not pending, pending[:20] or "none"


SYSCTL_WANT = {
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.all.log_martians": "1",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv6.conf.all.accept_ra": "0",
    "kernel.randomize_va_space": "2",
    "kernel.dmesg_restrict": "1",
    "kernel.kptr_restrict": "2",
    "kernel.yama.ptrace_scope": "1",
    "fs.suid_dumpable": "0",
}


@check("LNX-KRN-01", "kernel parameter file declares the hardened values", "Network and kernel parameter recommendations (redirects, source routing, rp_filter, ASLR, ptrace)", "file")
def sysctl_file():
    p = "/etc/sysctl.d/60-blueforge.conf"
    if not os.path.exists(p):
        return False, "missing"
    d = kv_file(p)
    diff = {k: d.get(k) for k, v in SYSCTL_WANT.items() if d.get(k) != v}
    return not diff, diff or f"{len(SYSCTL_WANT)} parameters declared"


@check("LNX-KRN-03", "rarely used filesystems and protocols cannot be loaded", "Ensure cramfs/udf/... kernel modules are not available; Ensure dccp/sctp/rds/tipc are not available", "file")
def modprobe():
    p = "/etc/modprobe.d/60-blueforge.conf"
    if not os.path.exists(p):
        return False, "missing"
    text = read(p)
    missing = [m for m in ("cramfs", "udf", "dccp", "sctp", "rds", "tipc") if f"install {m} /bin/false" not in text]
    return not missing, missing or "disabled"


@check("LNX-LOG-01", "journald is persistent with bounded size and retention", "Ensure journald is configured to write logfiles to persistent disk / log retention", "file")
def journald():
    p = "/etc/systemd/journald.conf.d/60-blueforge.conf"
    if not os.path.exists(p):
        return False, "missing"
    d = kv_file(p, sep=r"\s*=\s*")
    ok = d.get("Storage") == "persistent" and "SystemMaxUse" in d and "MaxRetentionSec" in d
    return ok, {k: d.get(k) for k in ("Storage", "SystemMaxUse", "MaxRetentionSec")}


@check("LNX-LOG-02", "audit rules cover identity, privilege, time and Docker changes", "Ensure events that modify user/group information, sudoers, date and time are collected", "file")
def audit_rules_file():
    p = "/etc/audit/rules.d/60-blueforge.rules"
    if not os.path.exists(p):
        return False, "missing"
    keys = set(re.findall(r"-k\s+(\S+)", read(p)))
    want = {"identity", "privilege", "time", "docker", "sshd", "sysctl"}
    return want <= keys, sorted(keys)


@check("LNX-CTR-01", "Docker daemon defaults: no-new-privileges, icc off, live-restore, log rotation", "Docker host configuration (CIS Docker Benchmark: daemon configuration)", "file")
def docker_daemon_file():
    p = "/etc/docker/daemon.json"
    if not os.path.exists(p):
        return False, "missing"
    d = json.loads(read(p))
    ok = (
        d.get("no-new-privileges") is True
        and d.get("icc") is False
        and d.get("live-restore") is True
        and d.get("userland-proxy") is False
        and "max-size" in (d.get("log-opts") or {})
    )
    return ok, d


@check("LNX-CTR-02", "no user is a member of the docker group", "Docker group membership is root-equivalent (CIS Docker Benchmark: restrict docker group)", "file")
def docker_group():
    for line in read("/etc/group").splitlines():
        parts = line.split(":")
        if parts[0] == "docker":
            members = [m for m in parts[3].split(",") if m] if len(parts) > 3 else []
            return not members, members or "no members"
    return True, "no docker group"


@check("LNX-FW-01", "host firewall ruleset declares a default-drop input chain", "Ensure nftables default deny firewall policy", "file")
def nft_file():
    p = "/etc/nftables/blueforge.nft"
    if not os.path.exists(p):
        return False, "missing"
    text = read(p)
    included = 'include "/etc/nftables/blueforge.nft"' in (read("/etc/sysconfig/nftables.conf") if os.path.exists("/etc/sysconfig/nftables.conf") else "")
    ok = "hook input" in text and "policy drop" in text and included
    return ok, {"policy_drop": "policy drop" in text, "loaded_at_boot": included}


# -------------------------------------------------------------- runtime scope


@check("LNX-KRN-02", "running kernel uses the hardened parameter values", "Network and kernel parameter recommendations (runtime values)", "runtime")
def sysctl_runtime():
    diff = {}
    for k, v in SYSCTL_WANT.items():
        path = "/proc/sys/" + k.replace(".", "/")
        try:
            cur = read(path).strip()
        except OSError:
            cur = None
        if cur != v:
            diff[k] = cur
    return not diff, diff or "all match"


@check("LNX-LOG-03", "auditd is running with the BlueForge rules loaded", "Ensure auditd service is enabled and active", "runtime")
def auditd_runtime():
    rc, out, _ = run(["systemctl", "is-active", "auditd"])
    rc2, rules, _ = run(["auditctl", "-l"])
    loaded = len([r for r in rules.splitlines() if "key=" in r or "-k " in r])
    return out.strip() == "active" and loaded >= 10, {"auditd": out.strip(), "rules_loaded": loaded}


@check("LNX-TIME-01", "chrony is synchronized", "Ensure time synchronization is in use / chrony is configured", "runtime")
def chrony():
    rc, out, _ = run(["chronyc", "-n", "tracking"])
    d = kv_file_text(out)
    return rc == 0 and d.get("Leap status") == "Normal", {k: d.get(k) for k in ("Reference ID", "Stratum", "Leap status")}


def kv_file_text(text):
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


@check("LNX-CTR-03", "Docker daemon runs with the configured defaults", "Docker host configuration (runtime)", "runtime")
def docker_runtime():
    rc, out, err = run(["docker", "info", "--format", "{{json .}}"])
    if rc != 0:
        return False, f"docker info failed: {err.strip()[:200]}"
    info = json.loads(out)
    opts = " ".join(info.get("SecurityOptions") or [])
    ok = info.get("LiveRestoreEnabled") is True and "seccomp" in opts and info.get("LoggingDriver") == "local"
    return ok, {"live_restore": info.get("LiveRestoreEnabled"), "security_options": info.get("SecurityOptions"), "log_driver": info.get("LoggingDriver")}


@check("LNX-FW-02", "host firewall is loaded with a default-drop input policy", "Ensure nftables service is enabled and default deny policy is active", "runtime")
def nft_runtime():
    rc, out, _ = run(["nft", "list", "chain", "inet", "blueforge_host", "input"])
    return rc == 0 and "policy drop" in out, "loaded, policy drop" if rc == 0 and "policy drop" in out else "not loaded"


@check("LNX-SVC-01", "sshd is stopped and masked", "Ensure SSH access is limited (here: SSH disabled; SSM is the only admin path)", "runtime")
def sshd_runtime():
    if not shutil.which("systemctl"):
        return False, "systemctl missing"
    _, active, _ = run(["systemctl", "is-active", "sshd"])
    _, enabled, _ = run(["systemctl", "is-enabled", "sshd"])
    return active.strip() != "active" and enabled.strip() == "masked", {"active": active.strip(), "enabled": enabled.strip()}


@check("LNX-SVC-02", "no TCP service listens on a non-loopback address", "Ensure only approved services are listening on a network interface", "runtime")
def listeners():
    rc, out, err = run(["ss", "-H", "-tlnp"])
    if rc != 0:
        return False, err.strip()[:200]
    exposed = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        addr = local.rsplit(":", 1)[0].strip("[]")
        if addr.startswith("127.") or addr in ("::1",) or addr.startswith("%lo"):
            continue
        proc = re.search(r'users:\(\("([^"]+)"', line)
        exposed.append(f"{local} {proc.group(1) if proc else '?'}")
    return not exposed, exposed or "none"


# ---------------------------------------------------------------- cloud scope


@check("LNX-ID-01", "instance metadata requires IMDSv2 session tokens", "AWS: require IMDSv2 (CIS AWS Foundations, EC2 section)", "cloud")
def imdsv2():
    try:
        urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=3)  # noqa: S310
        return False, "IMDSv1 request was answered"
    except urllib.error.HTTPError as e:
        return e.code == 401, f"HTTP {e.code} without token"
    except OSError as e:
        return False, f"metadata service unreachable: {e}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host-kind", choices=["container", "ec2"], required=True)
    kind = ap.parse_args().host_kind
    applies = {"container": {"file"}, "ec2": {"file", "runtime", "cloud"}}[kind]
    for fn in CHECKS:
        meta = dict(fn.meta)
        if meta["scope"] not in applies:
            meta.update(status="NOT_APPLICABLE", observed=f"{meta['scope']} check: needs a full EC2 host, not a container")
        else:
            try:
                ok, observed = fn()
                meta.update(status="NOT_APPLICABLE" if ok is None else ("PASS" if ok else "FAIL"), observed=observed)
            except Exception as e:  # noqa: BLE001
                meta.update(status="ERROR", observed=f"{type(e).__name__}: {e}")
        RESULTS.append(meta)
    os_release = kv_file("/etc/os-release", sep=r"=")
    print(
        json.dumps(
            {
                "host_kind": kind,
                "os": os_release.get("PRETTY_NAME", "").strip('"'),
                "kernel": os.uname().release,
                "machine": os.uname().machine,
                "checks": RESULTS,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
