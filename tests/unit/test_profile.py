"""Profiles: auditing a Compose project that is not this repository."""

import http.server
import threading
from pathlib import Path

import pytest
import yaml

from blueforge.checks import REGISTRY
from blueforge.cli import main
from blueforge.context import EnvironmentError_, RunContext, load_profile
from blueforge.httpclient import EdgeClient
from blueforge.model import CheckPrerequisiteMissing
from blueforge.redact import Redactor
from blueforge.runner import load_all, spec_digest
from blueforge.scaffold import ScaffoldError, build, from_inspect, unscanned_dirs, write_profile
from blueforge.spec import load_controls


def container(service, image, networks, exposed=(), bindings=None, project="shop"):
    return {
        "Config": {
            "Image": image,
            "ExposedPorts": {f"{p}/tcp": {} for p in exposed},
            "Labels": {
                "com.docker.compose.project": project,
                "com.docker.compose.service": service,
                "com.docker.compose.project.working_dir": "/srv/shop",
                "com.docker.compose.project.config_files": "/srv/shop/compose.yaml",
            },
        },
        "HostConfig": {"PortBindings": bindings or {}},
        "NetworkSettings": {"Networks": {f"{project}_{n}": {} for n in networks}},
    }


CONTAINERS = [
    container("web", "shop/web:1", ["front"], [8080], {"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]}),
    container("api", "shop/api:1", ["front", "back"], [9000]),
    container("db", "postgres:18-alpine", ["back"], [5432], {"5432/tcp": [{"HostIp": "", "HostPort": "5432"}]}),
    container("other", "x", ["front"], project="unrelated"),
]
NETWORKS = [
    {"Name": "shop_front", "Internal": False},
    {"Name": "shop_back", "Internal": False},
    {"Name": "bridge", "Internal": False},
]


def discovered():
    return from_inspect("shop", CONTAINERS, NETWORKS)


def built(**kw):
    args = dict(name="shop", project_root="../shop", compose_files=["compose.yaml"])
    return build(discovered(), **{**args, **kw})


def by_id(controls):
    return {c["id"]: c for c in controls}


def test_discovery_reads_only_the_named_project():
    d = discovered()
    assert [s.name for s in d.services] == ["api", "db", "web"]
    assert d.working_dir == "/srv/shop" and d.compose_files == ["/srv/shop/compose.yaml"]
    assert d.internal == {"front": False, "back": False}
    db = next(s for s in d.services if s.name == "db")
    assert (db.networks, db.exposed, db.published) == (["back"], [5432], [5432])


def test_discovery_skips_a_service_name_controls_cannot_carry():
    d = from_inspect("shop", [*CONTAINERS, container("Bad.Name", "x:1", ["front"])], NETWORKS)
    assert "Bad.Name" not in [s.name for s in d.services]
    assert any("Bad.Name" in s for s in d.skipped)


def test_discovery_without_services_is_an_error():
    with pytest.raises(ScaffoldError):
        from_inspect("absent", CONTAINERS, NETWORKS)


def test_generated_controls_pass_the_same_validation_as_the_repository_ones(tmp_path):
    env, controls, notes = built(url="https://shop.example:8443/health")
    write_profile(tmp_path / "p", env, controls, notes, None)
    loaded = load_controls([tmp_path / "p/controls/10-baseline.yaml"], REGISTRY)
    assert [c.id for c in loaded] == [c["id"] for c in controls]
    assert {"NET-001", "NET-002", "CTR-001", "DRF-001", "SVC-001", "TLS-001", "VUL-001", "SEC-001", "SEC-002"} == {
        c.id for c in loaded
    }


def test_published_ports_are_copied_but_the_bind_address_is_the_baseline():
    net = by_id(built()[1])["NET-001"]["check"]["params"]
    assert net["allowed"] == {"db": [5432], "web": [8080]}
    assert net["bind_addresses"] == ["127.0.0.1"]
    assert "observed state" in by_id(built()[1])["NET-001"]["rationale"]


def test_a_data_store_network_is_probed_for_egress_even_when_not_declared_internal():
    probes = by_id(built()[1])["NET-002"]["check"]["params"]["probes"]
    assert {"network": "back", "target": "db", "port": 5432, "expect": "reachable"} in probes
    assert {"network": "back", "target": "internet", "expect": "unreachable"} in probes
    # front has no data store and is not internal: Internet access there is expected
    assert not [p for p in probes if p["network"] == "front"]


def test_an_internal_network_without_a_data_store_is_probed_too():
    nets = [{"Name": "shop_front", "Internal": True}, {"Name": "shop_back", "Internal": False}]
    d = from_inspect("shop", CONTAINERS, nets)
    controls = build(d, name="shop", project_root="..", compose_files=[])[1]
    probes = by_id(controls)["NET-002"]["check"]["params"]["probes"]
    assert {"network": "front", "target": "internet", "expect": "unreachable"} in probes


def test_what_is_left_out_is_said():
    env, controls, notes = built(compose_files=[], is_git=False)
    ids = set(by_id(controls))
    assert not ids & {"DRF-001", "SEC-001", "SEC-002", "SVC-001", "TLS-001"}
    assert len([n for n in notes if "not generated" in n]) == 3
    assert "edge" not in env


def test_plain_http_url_adds_no_tls_control_and_says_why():
    env, controls, notes = built(url="http://127.0.0.1:8080/")
    host = "127.0.0.1"
    assert env["edge"] == {"scheme": "http", "server_name": host, "connect_address": host, "http_port": 8080}
    assert "SVC-001" in by_id(controls) and "TLS-001" not in by_id(controls)
    entry = by_id(controls)["SVC-001"]["check"]["params"]["requests"][0]
    assert entry["headers"] == {"Accept": "*/*"}
    assert any("plain HTTP" in n for n in notes)


@pytest.mark.parametrize("url", ["ftp://x/", "http:///", "http://h/a?b=1", "http://h/a b"])
def test_url_outside_what_a_control_accepts_is_refused(url):
    with pytest.raises(ScaffoldError):
        built(url=url)


def test_write_refuses_a_directory_that_has_content(tmp_path):
    (tmp_path / "keep").write_text("x")
    env, controls, notes = built()
    with pytest.raises(ScaffoldError):
        write_profile(tmp_path, env, controls, notes, None)
    assert [p.name for p in tmp_path.iterdir()] == ["keep"]


def make_profile(tmp_path: Path, **env) -> Path:
    project = tmp_path / "shop"
    (project / ".secrets").mkdir(parents=True)
    (project / ".secrets/db_admin_password").write_text("admin-password-123\n")
    (project / ".secrets/password_alice").write_text("alice-password-456\n")
    profile = tmp_path / "profiles/shop"
    e, controls, notes = built(project_root="../../shop", secrets_dir=".secrets")
    write_profile(profile, {**e, **env}, controls, notes, ".secrets")
    return profile


def test_profile_runs_against_the_other_project_not_this_repository(tmp_path):
    profile = make_profile(tmp_path)
    ctx = load_profile(profile)
    assert ctx.repo_root == (tmp_path / "shop").resolve()
    assert ctx.spec_root == profile.resolve() and ctx.env_name == "shop" and ctx.kind == "local"
    assert [c.id for c in load_all(ctx.spec_root)][:2] == ["NET-001", "NET-002"]
    assert spec_digest(ctx.spec_root) != spec_digest(Path(__file__).resolve().parents[2])


def test_profile_redacts_every_secret_file_of_the_project(tmp_path):
    ctx = load_profile(make_profile(tmp_path))
    text = ctx.redactor.redact("a=admin-password-123 b=alice-password-456")
    assert "admin-password-123" not in text and "alice-password-456" not in text
    # only token_/db_ files are usable as credentials by checks
    assert set(ctx.secrets) == {"db_admin_password"}


@pytest.mark.parametrize(
    "change, message",
    [
        ({"kind": "aws"}, "must be local"),
        ({"project_root": "../../absent"}, "not a directory"),
        ({"project_root": None}, "project_root"),
        ({"name": "Bad Name"}, "must match"),
    ],
)
def test_profile_with_a_wrong_environment_is_refused(tmp_path, change, message):
    profile = make_profile(tmp_path, **change)
    with pytest.raises(EnvironmentError_, match=message):
        load_profile(profile)


def test_directory_without_environment_is_not_a_profile(tmp_path):
    with pytest.raises(EnvironmentError_, match="not a profile"):
        load_profile(tmp_path)


def test_cli_lists_and_validates_a_profile(tmp_path, capsys):
    profile = make_profile(tmp_path)
    assert main(["validate", "--profile", str(profile)]) == 0
    assert "profile shop: 7 controls" in capsys.readouterr().out
    assert main(["list", "--profile", str(profile)]) == 0
    out = capsys.readouterr().out
    assert "CTR-001" in out and "WAF-001" not in out


def test_gitleaks_config_comes_from_the_profile_then_the_project_then_defaults(tmp_path):
    profile = make_profile(tmp_path)
    ctx = load_profile(profile)
    pick = REGISTRY["gitleaks_scan"]._config
    assert pick(ctx, None) == profile.resolve() / "gitleaks.toml"
    (profile / "gitleaks.toml").unlink()
    assert pick(ctx, None) is None
    (ctx.repo_root / ".gitleaks.toml").write_text("")
    assert pick(ctx, None) == ctx.repo_root / ".gitleaks.toml"
    with pytest.raises(RuntimeError, match="not found"):
        pick(ctx, "missing.toml")


class _Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.headers["Host"].encode()
        self.send_response(200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def edge_ctx(tmp_path, **edge) -> RunContext:
    return RunContext(env_name="t", env={"kind": "local", "edge": edge}, repo_root=tmp_path, redactor=Redactor())


def test_plain_http_target_is_reached_at_the_pinned_address(tmp_path):
    server = http.server.HTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        client = EdgeClient(
            edge_ctx(tmp_path, scheme="http", server_name="shop.test", connect_address="127.0.0.1", http_port=port)
        )
        resp = client.request("GET", "/")
    finally:
        server.shutdown()
    assert resp.status == 200 and resp.body == f"shop.test:{port}"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert client.base_url == f"http://shop.test:{port}"


def test_plain_http_needs_an_explicit_port_and_a_known_scheme(tmp_path):
    with pytest.raises(CheckPrerequisiteMissing, match="http_port"):
        EdgeClient(edge_ctx(tmp_path, scheme="http", server_name="shop.test"))
    with pytest.raises(CheckPrerequisiteMissing, match="scheme"):
        EdgeClient(edge_ctx(tmp_path, scheme="gopher", server_name="shop.test"))


def test_generated_files_are_plain_yaml_with_the_review_note(tmp_path):
    env, controls, notes = built()
    write_profile(tmp_path / "p", env, controls, notes, ".secrets")
    text = (tmp_path / "p/controls/10-baseline.yaml").read_text()
    assert "Not covered, and why" in text
    assert "&id" not in text and "*id" not in text
    assert yaml.safe_load(text)["controls"][0]["id"] == "NET-001"
    assert yaml.safe_load((tmp_path / "p/environment.yaml").read_text())["project_root"] == "../shop"
    assert r"(^|/)\.secrets/" in (tmp_path / "p/gitleaks.toml").read_text()
    assert (tmp_path / "p/.gitignore").read_text() == "runs/\n"


def test_every_directory_the_secret_scan_skips_is_forbidden_in_git(tmp_path):
    env, controls, notes = built(secrets_dir=".secrets")
    write_profile(tmp_path / "p", env, controls, notes, ".secrets")
    config = (tmp_path / "p/gitleaks.toml").read_text()
    skipped = [line.strip().strip(",").strip("'") for line in config.splitlines() if line.strip().startswith("'''")]
    forbidden = by_id(controls)["SEC-002"]["check"]["params"]["forbidden_patterns"]
    assert len(skipped) == 6 and set(skipped) <= set(forbidden)
    assert unscanned_dirs(None) == skipped[1:]
