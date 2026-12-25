"""Traffic for the PayProof exercises: ordinary use and eight attack patterns.

Started by `blueforge exercise --profile profiles/payproof`, which sets
BLUEFORGE_TARGET (the lab URL) and BLUEFORGE_PROJECT_ROOT (the PayProof
checkout, for the lab passwords in .secrets/). Standard library only.

Every pattern is bounded and reads or cancels only what it created. It refuses
any target that is not a loopback address: this is for your own local lab.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ACCOUNTS = {"alice": "9704-0001", "bob": "9704-0002", "mallory": "9704-0003", "carol": "9704-0004"}
# Not a lab password: what a sprayer would try on everyone.
GUESSED_PASSWORD = "Spring2026!"  # noqa: S105


def target() -> str:
    url = os.environ.get("BLUEFORGE_TARGET", "")
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        sys.exit(f"refusing target {url!r}: only a loopback address is allowed")
    return url.rstrip("/")


def lab_password(user: str) -> str:
    root = os.environ.get("BLUEFORGE_PROJECT_ROOT")
    if not root:
        sys.exit("BLUEFORGE_PROJECT_ROOT is not set")
    return (Path(root) / ".secrets" / f"password_{user}").read_text().strip()


class Session:
    def __init__(self, base: str, token: str | None = None) -> None:
        self.base, self.token = base, token

    def call(self, method: str, path: str, body: dict | None = None, key: bool = False) -> tuple[int, object]:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if key:
            headers["Idempotency-Key"] = uuid.uuid4().hex
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - loopback http, checked in target()
                raw, status = resp.read(), resp.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None


def login(base: str, user: str, password: str | None = None) -> tuple[int, Session]:
    status, body = Session(base).call(
        "POST", "/api/auth/login", {"username": user, "password": password or lab_password(user)}
    )
    token = body.get("token") if status == 200 and isinstance(body, dict) else None
    return status, Session(base, token)


def signed_in(base: str, user: str) -> Session:
    status, session = login(base, user)
    if status != 200:
        sys.exit(f"cannot sign in as {user}: HTTP {status} (locked by an earlier exercise? wait 15 minutes)")
    return session


def new_transfer(session: Session, sender: str, receiver: str, amount: int) -> str:
    status, body = session.call(
        "POST",
        "/api/transfers",
        {"fromAccount": ACCOUNTS[sender], "toAccount": ACCOUNTS[receiver], "amount": amount, "memo": "exercise"},
        key=True,
    )
    if status != 201 or not isinstance(body, dict):
        sys.exit(f"cannot create a transfer as {sender}: HTTP {status}")
    return str(body["id"])


def ordinary(base: str, _args) -> list[int]:
    """Two users doing what the app is for, with the mistakes real users make."""
    seen = []
    alice, bob = signed_in(base, "alice"), signed_in(base, "bob")
    for session, user, other in ((alice, "alice", "bob"), (bob, "bob", "alice")):
        seen.append(session.call("GET", "/api/me")[0])
        seen.append(session.call("GET", "/api/transfers")[0])
        tid = new_transfer(session, user, other, 25_000)
        seen.append(session.call("GET", f"/api/transfers/{tid}")[0])
        seen.append(session.call("GET", f"/api/accounts/{ACCOUNTS[user]}/entries")[0])
        seen.append(session.call("POST", f"/api/transfers/{tid}/cancel")[0])
    # a mistyped password, then the right one
    seen.append(login(base, "bob", "not-my-password")[0])
    seen.append(login(base, "bob")[0])
    # an old link to a transfer that is gone, and one request with a session that expired
    seen.append(alice.call("GET", f"/api/transfers/{uuid.uuid4()}")[0])
    seen.append(Session(base, base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()).call("GET", "/api/me")[0])
    return seen


def enumerate_fast(base: str, args) -> list[int]:
    """Guess identifiers as fast as the API answers (API1:2023)."""
    mallory = signed_in(base, "mallory")
    seen = [mallory.call("GET", f"/api/transfers/{uuid.uuid4()}")[0] for _ in range(args.count or 12)]
    seen += [mallory.call("GET", f"/api/accounts/{ACCOUNTS[u]}/entries")[0] for u in ("alice", "bob", "carol")]
    return seen


def enumerate_mixed(base: str, _args) -> list[int]:
    """Five refusals of four kinds: a foreign transfer, an unknown one, two
    foreign statements and a transfer out of someone else's account."""
    alice, mallory = signed_in(base, "alice"), signed_in(base, "mallory")
    tid = new_transfer(alice, "alice", "bob", 12_000)
    try:
        seen = [
            mallory.call("GET", f"/api/transfers/{tid}")[0],
            mallory.call("GET", f"/api/transfers/{uuid.uuid4()}")[0],
        ]
        seen += [mallory.call("GET", f"/api/accounts/{ACCOUNTS[u]}/entries")[0] for u in ("alice", "bob")]
        body = {"fromAccount": ACCOUNTS["alice"], "toAccount": ACCOUNTS["mallory"], "amount": 1_000}
        seen.append(mallory.call("POST", "/api/transfers", body, key=True)[0])
    finally:
        alice.call("POST", f"/api/transfers/{tid}/cancel")
    return seen


def enumerate_slow(base: str, args) -> list[int]:
    """Ask for transfers that exist and belong to someone else, under the
    per-minute rule. The identifiers are taken from the owner's session here;
    in a real case they would come from a leak."""
    alice, mallory = signed_in(base, "alice"), signed_in(base, "mallory")
    ids = [new_transfer(alice, "alice", "bob", 10_000 + i) for i in range(args.count or 3)]
    seen = []
    try:
        for i, tid in enumerate([*ids, ids[0]]):
            if i:
                time.sleep(args.gap)
            seen.append(mallory.call("GET", f"/api/transfers/{tid}")[0])
    finally:
        for tid in ids:
            alice.call("POST", f"/api/transfers/{tid}/cancel")
    return seen


def spray(base: str, args) -> list[int]:
    """One guessed password on every known and unknown username: no account
    reaches its five-failure lock."""
    users = [*ACCOUNTS, *(f"user{n:03d}" for n in range(args.count or 12))]
    return [login(base, user, GUESSED_PASSWORD)[0] for user in users]


def lock_account(base: str, args) -> list[int]:
    """Six wrong passwords for one account: the fifth locks it for 15 minutes."""
    return [login(base, "carol", f"guess-{n}")[0] for n in range(args.count or 6)]


def invalid_tokens(base: str, args) -> list[int]:
    """Well-formed tokens that were never issued."""
    seen = []
    for _ in range(args.count or 12):
        token = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
        seen.append(Session(base, token).call("GET", "/api/me")[0])
    return seen


def forge_approval(base: str, args) -> list[int]:
    """Approve one's own transfer without the device key: a session token alone,
    with made-up challenge, device and signature values."""
    mallory = signed_in(base, "mallory")
    tid = new_transfer(mallory, "mallory", "alice", 40_000)
    seen = []
    try:
        for _ in range(args.count or 6):
            body = {
                "challengeId": str(uuid.uuid4()),
                "deviceId": str(uuid.uuid4()),
                "signature": base64.b64encode(secrets.token_bytes(64)).decode(),
            }
            seen.append(mallory.call("POST", f"/api/transfers/{tid}/approve", body, key=True)[0])
    finally:
        mallory.call("POST", f"/api/transfers/{tid}/cancel")
    return seen


def replay_approval(base: str, args) -> list[int]:
    """Send approvals for a transfer that is already closed."""
    mallory = signed_in(base, "mallory")
    tid = new_transfer(mallory, "mallory", "alice", 40_000)
    mallory.call("POST", f"/api/transfers/{tid}/cancel")
    body = {
        "challengeId": str(uuid.uuid4()),
        "deviceId": str(uuid.uuid4()),
        "signature": base64.b64encode(secrets.token_bytes(64)).decode(),
    }
    return [mallory.call("POST", f"/api/transfers/{tid}/approve", body, key=True)[0] for _ in range(args.count or 8)]


PATTERNS = {
    "forge-approval": forge_approval,
    "replay-approval": replay_approval,
    "ordinary": ordinary,
    "enumerate-fast": enumerate_fast,
    "enumerate-mixed": enumerate_mixed,
    "enumerate-slow": enumerate_slow,
    "spray": spray,
    "lock-account": lock_account,
    "invalid-tokens": invalid_tokens,
}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("pattern", choices=sorted(PATTERNS))
    p.add_argument("--count", type=int, help="requests, usernames or objects (1..50); each pattern has a default")
    p.add_argument("--gap", type=float, default=20.0, help="seconds between slow requests (0..60)")
    args = p.parse_args()
    if (args.count is not None and not 1 <= args.count <= 50) or not 0 <= args.gap <= 60:
        p.error("--count must be 1..50 and --gap 0..60")
    statuses = PATTERNS[args.pattern](target(), args)
    counts = {str(s): statuses.count(s) for s in sorted(set(statuses))}
    print(json.dumps({"pattern": args.pattern, "requests": len(statuses), "status_counts": counts}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
