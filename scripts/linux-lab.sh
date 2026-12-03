#!/usr/bin/env bash
# Start or stop the isolated Amazon Linux 2023 (x86-64) container used to
# develop and test the Ansible baseline. No ports, no mounts, no privileges.
set -euo pipefail
IMAGE="amazonlinux:2023@sha256:edd3297df7d444ab9a7896b763d5305d4bab57d2fb3943e831c1713b97d32d9d"
NAME=bf-linux-lab
case "${1:-}" in
  up)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker run -d --name "$NAME" --platform linux/amd64 --hostname bf-linux-lab \
      --label org.blueforge.role=linux-lab "$IMAGE" sleep infinity >/dev/null
    docker exec "$NAME" bash -c 'command -v python3 >/dev/null'
    echo "$NAME running"
    ;;
  down)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    ;;
  *)
    echo "usage: $0 up|down" >&2
    exit 2
    ;;
esac
