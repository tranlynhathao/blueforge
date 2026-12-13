# Linux host baseline

`configuration/ansible/roles/baseline` hardens the Amazon Linux 2023 x86-64
host that runs the BlueForge containers on EC2. It is applied through Ansible
(over SSM on EC2; through the Docker connection in the lab container) and
checked by three controls and one drill:

| Control / drill | What it does | Changes the target? |
|---|---|---|
| `LNX-001` | `ansible-playbook baseline.yml --check`: no task would change anything, nothing fails | No |
| `LNX-002` (linux-lab) / `LNX-102` (aws) | Runs `files/bf_host_audit.py`, a read-only audit, and turns each item into an observation | No |
| `blueforge drill --scenario baseline` | Applies the playbook twice; the second run must report `changed=0`; then audits | Yes |

## Where each item can be verified

A container is **not** an EC2 host. It has no systemd, shares the kernel of
the machine running it (here OrbStack's), and has no instance identity. The
audit script therefore assigns each item a scope and refuses to report a
result it cannot observe:

| Scope | Verified in the lab container | Verified on EC2 |
|---|---|---|
| `file`: configuration files, ownership, packages | yes | yes |
| `runtime`: kernel values, services, firewall, listeners | no: reported `NOT_APPLICABLE` | yes (`LNX-102`) |
| `cloud`: instance metadata (IMDSv2) | no: reported `NOT_APPLICABLE` | yes (`LNX-102`) |

`NOT_APPLICABLE` is never counted as a pass; `LNX-002` requires at least 15
verified items and `LNX-102` at least 25.

## Items and CIS mapping

The CIS column names the related recommendation of the CIS Amazon Linux 2023
Benchmark **by title**. Section numbers are not given because the benchmark
document was not available to check them against. This is a mapping aid
for reviewers; **it is not a compliance claim**, and many benchmark
recommendations are not implemented (see "Not covered").

| ID | Scope | Item | Related CIS recommendation (title) |
|---|---|---|---|
| LNX-PERM-01 | file | `/etc/passwd`, `/etc/group` 0644 root:root | Ensure permissions on /etc/passwd, /etc/group are configured |
| LNX-PERM-02 | file | `/etc/shadow`, `/etc/gshadow` 0000 root:root | Ensure permissions on /etc/shadow, /etc/gshadow are configured |
| LNX-ACC-01 | file | root is the only UID 0 account | Ensure root is the only UID 0 account |
| LNX-ACC-02 | file | no empty password fields | Ensure /etc/shadow password fields are not empty |
| LNX-ACC-03 | file | umask 027 (profile.d and login.defs) | Ensure default user umask is configured |
| LNX-ACC-04 | file | password ageing defaults (365/1/7) | Ensure password expiration is configured |
| LNX-ACC-05 | file | `* hard core 0` | Ensure core dumps are restricted |
| LNX-ADM-01 | file | sudo `use_pty`, dedicated log, 0440 | Ensure sudo commands use pty; Ensure sudo log file exists |
| LNX-ADM-02 | file | sshd drop-in: no root login, no passwords, no X11/TCP forwarding | Ensure sshd PermitRootLogin / PasswordAuthentication / X11Forwarding are disabled |
| LNX-PKG-01 | file | telnet, rsh, tftp, ypbind, talk, xinetd absent | Ensure ... client/server is not installed |
| LNX-PKG-02 | file | no security updates pending (`dnf updateinfo --security`) | Ensure updates, patches and additional security software are installed |
| LNX-KRN-01 | file | sysctl file declares 12 hardened values | Network parameter and ASLR / ptrace recommendations |
| LNX-KRN-02 | runtime | running kernel uses those values | same, runtime |
| LNX-KRN-03 | file | cramfs, udf, dccp, sctp, rds, tipc cannot be loaded | Ensure ... kernel module is not available |
| LNX-LOG-01 | file | journald persistent, 500M, 14 days | Ensure journald is configured to write logfiles to persistent disk |
| LNX-LOG-02 | file | audit rules: identity, sudoers, sshd, Docker, sysctl, time, setuid exec | Ensure events that modify user/group information, sudoers, date and time are collected |
| LNX-LOG-03 | runtime | auditd active, ≥ 10 rules loaded | Ensure auditd service is enabled and active |
| LNX-TIME-01 | runtime | chrony synchronized (Amazon Time Sync) | Ensure chrony is configured |
| LNX-CTR-01 | file | Docker daemon: no-new-privileges, icc off, live-restore, no userland proxy, log rotation | CIS Docker Benchmark, daemon configuration |
| LNX-CTR-02 | file | docker group has no members | CIS Docker Benchmark: restrict docker group membership |
| LNX-CTR-03 | runtime | `docker info` shows the daemon running with those settings | same, runtime |
| LNX-FW-01 | file | nftables table with default-drop input chain, loaded at boot | Ensure nftables default deny firewall policy |
| LNX-FW-02 | runtime | the chain is loaded with policy drop | same, runtime |
| LNX-SVC-01 | runtime | sshd stopped and masked | (deviation: SSH removed entirely; SSM is the admin path) |
| LNX-SVC-02 | runtime | no TCP listener on a non-loopback address | Ensure only approved services are listening on a network interface |
| LNX-ID-01 | cloud | IMDS answers `401` without a session token | CIS AWS Foundations: EC2 instances should use IMDSv2 |

## Deliberate deviations

| Setting | Benchmark direction | BlueForge | Why |
|---|---|---|---|
| `net.ipv4.ip_forward` | 0 | left at 1 | Docker forwards published ports to containers |
| SSH | harden sshd | sshd stopped **and masked**; drop-in still written | No key pair, no port 22 rule; SSM Session Manager is the only admin path |
| Host firewall | default deny | default deny on **input only**, in its own nftables table | Container traffic is DNATed and traverses FORWARD, which Docker manages; the security group is the Internet boundary |
| Docker group | — | the playbook asserts it is empty | Group membership is root-equivalent; operators use sudo through SSM |

## Not covered

Bootloader password, partitioning (`/tmp`, `/var/log` mount options), SELinux
enforcement, AIDE file integrity, PAM password quality, remote syslog
forwarding (CloudWatch Logs covers the workload logs), and banner text. They
are outside the scope of a short-lived lab host; a long-lived host would need
them.

## Evidence

| Run | Environment | Result |
|---|---|---|
| `20261203T022758Z-verify-linux-lab-0af377` | fresh AL2023 container (unhardened) | LNX-001 FAIL (check mode: 3 would change, 1 fails), LNX-002 FAIL (10 of 17 items) — the negative control |
| `20261203T023053Z-drill-baseline-4a69f5` | same container | first apply changed 16 tasks, second changed 0, audit clean |
| `20261203T023512Z-verify-linux-lab-807d0f` | same container | LNX-001 PASS, LNX-002 PASS (17 verified, 9 not applicable) |
| `20261213T072256Z-verify-linux-lab-9eb01a` | final regression on `3d9d0c4`, fresh container (unhardened) | LNX-001 FAIL (check mode reports changes and failed tasks), LNX-002 FAIL (10 of 17 items) |
| `20261213T072503Z-drill-baseline-be87ea` | same container | first apply changed 16 tasks, second changed 0 |
| `20261213T072912Z-verify-linux-lab-d82a4b` | same container | LNX-001 PASS, LNX-002 PASS (17 verified, 9 not applicable) |

Runtime and cloud items have **not** been verified: they need the EC2 host
(`LNX-102`), and the AWS lab was not deployed.
