#!/usr/bin/env bash
# Build the x86-64 edge and API images for the AWS host from a clean commit,
# save them as tarballs under .artifacts/<commit>/ (git-ignored) and record
# their image IDs. deploy.yml refuses images whose IDs differ.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "refusing: working tree has uncommitted changes" >&2; exit 1
fi
REL=$(git rev-parse --short=12 HEAD)
OUT=.artifacts/$REL
mkdir -p "$OUT"
docker buildx build --platform linux/amd64 --load -t "blueforge/edge:$REL" edge
docker buildx build --platform linux/amd64 --load --build-arg VERSION="$REL" -t "blueforge/sample-api:$REL" workloads/sample-api
for img in edge sample-api; do
  docker image inspect "blueforge/$img:$REL" --format '{{.Architecture}}' | grep -qx amd64
  docker save "blueforge/$img:$REL" | gzip -1 > "$OUT/$img.tar.gz"
done
python3 - "$REL" "$OUT" <<'PY'
import json, subprocess, sys, hashlib, pathlib
rel, out = sys.argv[1], pathlib.Path(sys.argv[2])
def iid(ref): return subprocess.check_output(["docker", "image", "inspect", ref, "--format", "{{.Id}}"], text=True).strip()
doc = {"release": rel, "platform": "linux/amd64",
       "images": {n: {"ref": f"blueforge/{n}:{rel}", "id": iid(f"blueforge/{n}:{rel}"),
                      "tarball_sha256": hashlib.sha256((out / f"{n}.tar.gz").read_bytes()).hexdigest()}
                  for n in ("edge", "sample-api")}}
(out / "images.json").write_text(json.dumps(doc, indent=2) + "\n")
print(json.dumps(doc, indent=2))
PY
