"""Offline contract tests through the executable, in isolated scratch repositories."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import zipfile

from scripts import keycloakctl_cli
from scripts import keycloakctl_local_gates
from scripts import keycloakctl_source
from scripts import issue74_restricted_artifacts


ROOT = Path(__file__).resolve().parents[1]


def write_baseline_to_xdg_store(root: Path, raw: bytes) -> Path:
  store = root / "xdg-data/keycloakctl/baselines"
  store.mkdir(parents=True, exist_ok=True)
  store.chmod(0o700)
  path = store / f"{sha256(raw).hexdigest()}.json"
  path.write_bytes(raw)
  path.chmod(0o600)
  return path


class SourceManifestCaptureTest(unittest.TestCase):
  def test_ignored_build_input_is_captured_but_explicit_generated_paths_are_excluded(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-source-exclusions-") as temporary:
      root = Path(temporary)
      subprocess.run(["git", "init", "-q", str(root)], check=True)
      (root / ".gitignore").write_text(
          "ignored-build-input.bin\ntarget/\n.keycloakctl/\nscripts/__pycache__/\n"
          "container/__pycache__/\n.pytest_cache/\ncontainer/.cache/resolver-downloads/\n"
          "container/identity-src/\ncontainer/registry-src/\ncontainer/sources/\n",
          encoding="utf-8")
      (root / "tracked.txt").write_text("tracked\n", encoding="utf-8")
      subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked.txt"], check=True)
      subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                      "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
      ignored = root / "ignored-build-input.bin"
      ignored.write_bytes(b"captured even though git ignores me")
      ignored.chmod(0o640)
      for relative in ("target/image.tar", ".keycloakctl/state.json", "scripts/__pycache__/module.pyc",
                       "container/__pycache__/module.pyc", ".pytest_cache/cache",
                       "container/.cache/resolver-downloads/pkg", "container/identity-src/source",
                       "container/registry-src/source", "container/sources/source"):
        generated = root / relative
        generated.parent.mkdir(parents=True, exist_ok=True)
        generated.write_bytes(b"generated")

      manifest = json.loads(keycloakctl_cli.capture_source_manifest(root))
      entries = {entry["path"]: entry for entry in manifest["files"]}
      self.assertEqual({"path": "ignored-build-input.bin", "mode": "0640",
                        "sha256": sha256(b"captured even though git ignores me").hexdigest()},
                       entries["ignored-build-input.bin"])
      for relative in ("target/image.tar", ".keycloakctl/state.json", "scripts/__pycache__/module.pyc",
                       "container/__pycache__/module.pyc", ".pytest_cache/cache",
                       "container/.cache/resolver-downloads/pkg", "container/identity-src/source",
                       "container/registry-src/source", "container/sources/source"):
        self.assertNotIn(relative, entries)

  def test_internal_symlink_and_target_are_bound_and_mutations_change_manifest(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-source-symlink-") as temporary:
      root = Path(temporary)
      target = root / "source.txt"
      target.write_text("first target bytes\n", encoding="utf-8")
      link = root / "alias.txt"
      link.symlink_to("source.txt")
      subprocess.run(["git", "init", "-q", str(root)], check=True)
      subprocess.run(["git", "-C", str(root), "add", "source.txt", "alias.txt"], check=True)

      first = json.loads(keycloakctl_cli.capture_source_manifest(root))
      entries = {entry["path"]: entry for entry in first["files"]}
      self.assertEqual({"alias.txt", "source.txt"}, set(entries))
      self.assertEqual("symlink", entries["alias.txt"]["type"])
      self.assertEqual(format(link.lstat().st_mode & 0o7777, "04o"), entries["alias.txt"]["mode"])
      self.assertEqual("source.txt", entries["alias.txt"]["target"])
      self.assertEqual(sha256(b"source.txt").hexdigest(), entries["alias.txt"]["sha256"])
      self.assertEqual(sha256(b"first target bytes\n").hexdigest(), entries["source.txt"]["sha256"])

      target.write_text("changed target bytes\n", encoding="utf-8")
      self.assertNotEqual(first, json.loads(keycloakctl_cli.capture_source_manifest(root)))
      target.write_text("first target bytes\n", encoding="utf-8")
      link.unlink()
      link.symlink_to("./source.txt")
      self.assertNotEqual(first, json.loads(keycloakctl_cli.capture_source_manifest(root)))

  def test_escaping_and_special_symlink_targets_are_rejected(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-source-symlink-reject-") as temporary:
      root = Path(temporary)
      outside = Path(temporary).parent / (Path(temporary).name + "-outside")
      outside.write_text("outside", encoding="utf-8")
      self.addCleanup(outside.unlink, missing_ok=True)
      subprocess.run(["git", "init", "-q", str(root)], check=True)
      link = root / "escape.txt"
      link.symlink_to(outside)
      subprocess.run(["git", "-C", str(root), "add", "escape.txt"], check=True)
      with self.assertRaises(keycloakctl_cli.Rejected):
        keycloakctl_cli.capture_source_manifest(root)
      link.unlink()
      fifo = root / "fifo"
      os.mkfifo(fifo)
      link.symlink_to("fifo")
      subprocess.run(["git", "-C", str(root), "add", "-f", "fifo", "escape.txt"], check=False)
      with self.assertRaises(keycloakctl_cli.Rejected):
        keycloakctl_cli.capture_source_manifest(root)

  def test_self_loop_and_symlink_chain_targets_are_rejected(self):
    cases = {
        "self-loop": {"loop": "loop"},
        # Lexical traversal processes a-link before z-link, so the latter's
        # symlink target has already been handled when the chain is discovered.
        "chain": {"a-link": "target.txt", "z-link": "a-link"},
    }
    for name, links in cases.items():
      with self.subTest(name=name), tempfile.TemporaryDirectory(
          prefix="keycloakctl-source-symlink-chain-") as temporary:
        root = Path(temporary)
        (root / "target.txt").write_text("regular target\n", encoding="utf-8")
        for link, target in links.items():
          (root / link).symlink_to(target)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        with self.assertRaises(keycloakctl_cli.Rejected):
          keycloakctl_cli.capture_source_manifest(root)

  def test_leaf_open_is_nonblocking_during_source_capture(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-source-open-") as temporary:
      root = Path(temporary)
      (root / "source.txt").write_text("source bytes\n", encoding="utf-8")
      subprocess.run(["git", "init", "-q", str(root)], check=True)
      subprocess.run(["git", "-C", str(root), "add", "source.txt"], check=True)
      real_open = os.open
      leaf_open_flags = []

      def recording_open(path, flags, mode=0o777, *, dir_fd=None):
        if path == "source.txt" and dir_fd is not None:
          leaf_open_flags.append(flags)
        if dir_fd is None:
          return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

      with patch.object(keycloakctl_cli.os, "open", side_effect=recording_open):
        manifest = keycloakctl_cli.capture_source_manifest(root)

      self.assertIn(b'"path":"source.txt"', manifest)
      self.assertEqual(1, len(leaf_open_flags))
      self.assertTrue(leaf_open_flags[0] & os.O_NONBLOCK)


class FullLocalOnlyTest(unittest.TestCase):
  def _full_artifact_fixture(self, root, config_raw=None, profile="dev"):
    schema_dir = root / "config/keycloakctl"
    schema_dir.mkdir(parents=True, exist_ok=True)
    for name in ("issue74-artifact.schema.json", "issue66-case-projection.json",
                 "issue74-run-intent.schema.json", "issue74-local-run-plan.schema.json",
                 "issue74-deploy-plan.schema.json", "config.schema.json"):
      source = ROOT / "config/keycloakctl" / name
      if source.exists():
        shutil.copy2(source, schema_dir / name)
    fixture = ArtifactValidationCliTest()
    fixture.setUp()
    self.addCleanup(fixture.doCleanups)
    config = {"version": 3 if profile in ("readiness", "qualification") else 1,
              "profile": profile, "engine": "podman"}
    if profile in ("readiness", "qualification"):
      config["remote"] = {"target_dns_name": "keycloak.example.net", "target_user": "operator",
          "proxy_topology": "same-host", "public_origin": "https://keycloak.example.net:8443",
          "rp_public_origin": "https://keycloak.example.net:8443",
          "assetlinks_origin": "https://keycloak.example.net", "assetlinks_sha256": "d" * 64}
    config_raw = ((json.dumps(config, indent=2) + "\n").encode("ascii")
                  if config_raw is None else config_raw)
    fixture.config_raw = config_raw
    fixture.config_path.write_bytes(config_raw)
    fixture.baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    fixture.baseline["case_inventory"]["sha256"] = sha256(fixture.projection_bytes()).hexdigest()
    fixture.write_artifacts()
    case_ids = list(fixture.CASE_IDS) if profile == "qualification" else []
    operations = ["local-preflight", "local-build", "local-test"]
    run_plan = {"document_type": "keycloakctl-local-run-plan", "schema_version": 1,
                "profile": profile, "scope": "local-only", "operations": operations,
                "case_ids": case_ids,
                "assigned_operators": {"principals": ["run-operator@example.invalid"],
                                        "scope_ref": "opaque-run-scope-01"},
                "window": {"starts_at": "2026-12-01T00:00:00Z",
                           "ends_at": "2026-12-01T01:00:00Z",
                           "cleanup_grace": {"starts_at": "2026-12-01T01:00:00Z",
                                             "ends_at": "2026-12-01T01:15:00Z"}}}
    plan_path = root / "target/keycloakctl-local-run-plan.json"
    plan_path.parent.mkdir(parents=True, exist_ok=True)
    plan_path.write_bytes(keycloakctl_cli.canonical_json(run_plan))
    (root / "scripts").mkdir(exist_ok=True)
    for relative in ("keycloakctl", "scripts/keycloakctl_cli.py", "scripts/keycloakctl_source.py"):
      path = root / relative
      if not path.exists():
        path.write_text(f"fixture:{relative}\\n", encoding="utf-8")
    return config, config_raw, fixture.baseline_path, fixture.projection_path

  def _store_baseline(self, root, raw):
    data_home = Path(os.environ["XDG_DATA_HOME"])
    return write_baseline_to_xdg_store(data_home.parent, raw)

  def _run_full_with_artifacts(self, state, config_path, baseline_path, projection_path):
    args = ["full", "--profile", state["profile"], "--run-id", state["run_id"],
            "--config", str(config_path), "--baseline", str(baseline_path),
            "--projection", str(projection_path), "--run-plan",
            str(Path(config_path).parent / "target/keycloakctl-local-run-plan.json")]
    return keycloakctl_cli.main(args)

  def test_teardown_reads_back_exact_pretty_config_bytes_from_full_run(self):
    with tempfile.TemporaryDirectory(prefix="teardown-config-bytes-") as temporary:
      root = Path(temporary)
      schema_dir = root / "config/keycloakctl"
      schema_dir.mkdir(parents=True)
      shutil.copy2(ROOT / "config/keycloakctl/config.schema.json", schema_dir)
      config = {"version": 1, "profile": "dev", "engine": "podman"}
      config_raw = (json.dumps(config, indent=2) + "\n").encode("utf-8")
      config_path = root / "runtime.json"
      config_path.write_bytes(config_raw)

      with patch.object(keycloakctl_cli, "ROOT", root):
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        loaded, _ = keycloakctl_cli.checked_run(SimpleNamespace(
            run_id=state["run_id"], config=str(config_path), command="teardown"))

      self.assertEqual(state["config_sha256"], loaded["config_sha256"])
      self.assertEqual(sha256(config_raw).hexdigest(), loaded["config_sha256"])

  @unittest.skip("superseded by scripts.test_issue74_readiness.ReadinessDispatchTest")
  def test_public_readiness_verify_retries_transient_errors_without_tailnet_mutation(self):
    with tempfile.TemporaryDirectory(prefix="readiness-discovery-") as temporary:
      root = Path(temporary)
      origin = "https://keycloak.example.net:8443"
      config = {"version": 1, "profile": "readiness", "engine": "podman",
          "remote": {"target_dns_name": "keycloak.example.net", "target_user": "operator",
                     "public_origin": origin}}
      config_raw = keycloakctl_cli.canonical_json(config)
      schema_dir = root / "config/keycloakctl"
      schema_dir.mkdir(parents=True)
      shutil.copy2(ROOT / "config/keycloakctl/config.schema.json", schema_dir / "config.schema.json")
      config_path = root / "runtime.json"
      config_path.write_bytes(config_raw)
      run_id = None
      with patch.object(keycloakctl_cli, "ROOT", root):
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        run_id = state["run_id"]
        intent = {"schema_version": 4, "baseline_sha256": "a" * 64,
            "projection_sha256": "b" * 64, "run_plan_sha256": "c" * 64,
            "baseline_pointer": {"baseline_id": "baseline-1", "revision": 1, "sha256": "a" * 64},
            "target": {"tailscale_node_id": "node-17", "dns_name": "keycloak.example.net",
                       "os_account": "operator"},
            "operations": ["local-preflight", "local-build", "local-test"],
            "case_ids": [], "assigned_operators": {"principals": ["operator@example.net"],
                                                       "scope_ref": "scope-1"},
            "remote_operations": list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"]),
            "cleanup_operations": ["teardown"], "run_id": run_id,
            "status": "verified", "scope": "local-only", "profile": "readiness"}
        intent_raw = keycloakctl_cli.canonical_json(intent)
        source_raw = keycloakctl_cli.canonical_json({"version": 1, "files": []})
        with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_id)) as directory:
          keycloakctl_cli.write_exclusive(directory, "run-intent.json", intent_raw)
          keycloakctl_cli.write_exclusive(directory, "source-manifest.json", source_raw)
        marker = keycloakctl_cli.canonical_json({"version": 1, "run_id": run_id,
            "intent_sha256": sha256(intent_raw).hexdigest(),
            "source_manifest_sha256": sha256(source_raw).hexdigest()})
        with keycloakctl_cli.open_directory((".keycloakctl", "run-ids")) as reservations:
          keycloakctl_cli.write_exclusive(reservations, f"{run_id}.full-sealed", marker)

      issuer = origin + "/keycloak/realms/master"
      keycloak_url = issuer + "/.well-known/openid-configuration"

      class FakeDiscoveryAdapter:
        def __init__(self, status=200, document=None, outcomes=None):
          self.status = status
          self.document = document
          self.outcomes = list(outcomes or [])
          self.calls = []

        def fetch(self, url):
          self.calls.append(url)
          if self.outcomes:
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, BaseException):
              raise outcome
            return outcome
          return self.status, keycloakctl_cli.canonical_json(self.document or {"issuer": issuer})

      successful_adapter = FakeDiscoveryAdapter(outcomes=[
          OSError("not ready"), (200, keycloakctl_cli.canonical_json({"issuer": issuer}))])
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "validate_persisted_full_intent"),
            patch.object(keycloakctl_cli, "ReadinessDiscoveryAdapter",
                         return_value=successful_adapter, create=True),
            patch.object(keycloakctl_cli.time, "sleep") as sleep,
            patch.object(keycloakctl_cli.subprocess, "run") as external_run,
            patch.object(keycloakctl_cli, "perform_preflight",
                         side_effect=AssertionError("readiness verify must not run preflight")) as preflight,
            patch.object(keycloakctl_cli, "perform_publish",
                         side_effect=AssertionError("readiness verify must not publish")) as publish,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors):
        result = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path), "--allow-live"])
      self.assertEqual(0, result, errors.getvalue())
      self.assertEqual([keycloak_url, keycloak_url], successful_adapter.calls)
      sleep.assert_called_once()
      self.assertIn("OIDC discovery", output.getvalue())
      preflight.assert_not_called()
      publish.assert_not_called()
      external_run.assert_not_called()
      with patch.object(keycloakctl_cli, "ROOT", root):
        self.assertEqual(state, keycloakctl_cli.read_run(run_id))

      refused_adapter = FakeDiscoveryAdapter(document={"issuer": issuer + "/wrong"})
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "validate_persisted_full_intent"),
            patch.object(keycloakctl_cli, "ReadinessDiscoveryAdapter",
                         return_value=refused_adapter, create=True),
            redirect_stdout(io.StringIO()) as refused_output,
            redirect_stderr(io.StringIO()) as refused_errors):
        refused = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path), "--allow-live"])
      self.assertEqual(2, refused)
      self.assertEqual([keycloak_url], refused_adapter.calls)
      self.assertIn("issuer", refused_errors.getvalue())
      self.assertEqual("", refused_output.getvalue())
      with patch.object(keycloakctl_cli, "ROOT", root):
        self.assertEqual(state, keycloakctl_cli.read_run(run_id))

      redirected_adapter = FakeDiscoveryAdapter(outcomes=[(302, b"")])
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "validate_persisted_full_intent"),
            patch.object(keycloakctl_cli, "ReadinessDiscoveryAdapter",
                         return_value=redirected_adapter, create=True),
            patch.object(keycloakctl_cli.time, "sleep") as redirect_sleep,
            patch.object(keycloakctl_cli.subprocess, "run") as external_run,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as redirect_errors):
        redirected = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path), "--allow-live"])
      self.assertEqual(2, redirected)
      self.assertEqual([keycloak_url], redirected_adapter.calls)
      self.assertIn("redirect rejected", redirect_errors.getvalue())
      redirect_sleep.assert_not_called()
      external_run.assert_not_called()

      unauthorized_adapter = FakeDiscoveryAdapter()
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "ReadinessDiscoveryAdapter",
                         return_value=unauthorized_adapter, create=True),
            patch.object(keycloakctl_cli.subprocess, "run") as external_run,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as unauthorized_errors):
        unauthorized = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
            "--config", str(config_path)])
      self.assertEqual(2, unauthorized)
      self.assertIn("--allow-live", unauthorized_errors.getvalue())
      self.assertEqual([], unauthorized_adapter.calls)
      external_run.assert_not_called()
      with patch.object(keycloakctl_cli, "ROOT", root):
        self.assertEqual(state, keycloakctl_cli.read_run(run_id))

  def test_readiness_discovery_retries_only_to_fixed_bound(self):
    class FailingAdapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 503, b""

    adapter = FailingAdapter()
    with (patch.object(keycloakctl_cli, "READINESS_DISCOVERY_ATTEMPTS", 2),
          patch.object(keycloakctl_cli, "READINESS_DISCOVERY_INTERVAL_SECONDS", 0),
          patch.object(keycloakctl_cli.time, "sleep") as sleep):
      with self.assertRaisesRegex(keycloakctl_cli.Rejected, "HTTP failure"):
        keycloakctl_cli.verify_readiness_discovery("https://keycloak.example.net", adapter,
                                                  args=SimpleNamespace(allow_live=True))

    self.assertEqual(2, len(adapter.calls))
    sleep.assert_called_once_with(0)

  def test_readiness_discovery_retries_malformed_json(self):
    issuer = "https://keycloak.example.net/keycloak/realms/master"
    class Adapter:
      def __init__(self):
        self.results = [(200, b"{"),
                        (200, keycloakctl_cli.canonical_json({"issuer": issuer}))]
        self.calls = 0

      def fetch(self, _url):
        self.calls += 1
        return self.results.pop(0)

    adapter = Adapter()
    with (patch.object(keycloakctl_cli, "READINESS_DISCOVERY_ATTEMPTS", 2),
          patch.object(keycloakctl_cli, "READINESS_DISCOVERY_INTERVAL_SECONDS", 0),
          patch.object(keycloakctl_cli.time, "sleep") as sleep):
      keycloakctl_cli.verify_readiness_discovery("https://keycloak.example.net", adapter,
                                                  args=SimpleNamespace(allow_live=True))

    self.assertEqual(2, adapter.calls)
    sleep.assert_called_once_with(0)

  def test_readiness_discovery_refuses_redirect_without_retry(self):
    class RedirectAdapter:
      def __init__(self):
        self.calls = []

      def fetch(self, url):
        self.calls.append(url)
        return 302, b""

    adapter = RedirectAdapter()
    with patch.object(keycloakctl_cli.time, "sleep") as sleep:
      with self.assertRaisesRegex(keycloakctl_cli.Rejected, "redirect rejected"):
        keycloakctl_cli.verify_readiness_discovery("https://keycloak.example.net", adapter,
                                                  args=SimpleNamespace(allow_live=True))

    self.assertEqual(1, len(adapter.calls))
    sleep.assert_not_called()

  def test_full_rejects_contradictory_bound_origins_before_source_capture_or_reservation(self):
    for profile in ("readiness", "qualification"):
      with self.subTest(profile=profile), tempfile.TemporaryDirectory(prefix="full-origin-") as temporary:
        root = Path(temporary)
        origin = "https://other.example.net:8443"
        config = {"version": 1, "profile": profile, "engine": "podman",
                  "remote": {"public_origin": origin, "rp_public_origin": origin}}
        config_raw = (json.dumps(config, indent=2) + "\n").encode()
        _, _, baseline, projection = self._full_artifact_fixture(root, config_raw=config_raw, profile=profile)
        baseline_value = json.loads(baseline.read_bytes())
        self.assertEqual(sha256(config_raw).hexdigest(), baseline_value["runtime_config"]["sha256"])
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        plan = root / "target/keycloakctl-local-run-plan.json"
        for baseline_rp in ("https://rp.example.net", "https://keycloak.example.net:8443"):
          with self.subTest(baseline_rp=baseline_rp):
            baseline_value["route"]["rp_public_origin"] = baseline_rp
            baseline_raw = json.dumps(baseline_value).encode()
            baseline = self._store_baseline(root, baseline_raw)
            paths = (baseline, projection, config_path, plan)
            before = [path.read_bytes() for path in paths]
            with (patch.object(keycloakctl_cli, "ROOT", root),
                  patch.object(keycloakctl_cli, "full_source_snapshot", side_effect=keycloakctl_cli.Rejected(
                      "unexpected source capture")) as capture,
                  redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors):
              result = keycloakctl_cli.main(["full", "--profile", profile, "--new-run", "--config", str(config_path),
                  "--baseline", str(baseline), "--projection", str(projection), "--run-plan", str(plan)])
            self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                             (result, output.getvalue(), errors.getvalue()))
            capture.assert_not_called()
            self.assertFalse((root / ".keycloakctl").exists())
            self.assertFalse((root / "target/keycloakctl/runs").exists())
            self.assertEqual(before, [path.read_bytes() for path in paths])

  def test_full_readiness_and_qualification_seal_real_local_intent(self):
    for profile in ("readiness", "qualification"):
      with self.subTest(profile=profile), tempfile.TemporaryDirectory(prefix="full-profile-local-") as temporary:
        root = Path(temporary)
        with patch.object(keycloakctl_cli, "ROOT", root):
          config, config_raw, baseline, projection = self._full_artifact_fixture(root, profile=profile)
          baseline_document = json.loads(baseline.read_bytes())
          config["remote"] = {**config["remote"],
                               "target_dns_name": baseline_document["target"]["dns_name"],
                               "target_user": baseline_document["target"]["os_account"],
                               "public_origin": baseline_document["route"]["public_origin"].rstrip("/"),
                               "rp_public_origin": baseline_document["route"]["rp_public_origin"]}
          config_raw = keycloakctl_cli.canonical_json(config)
          baseline_path = baseline
          projection_path = projection
          config_path = root / "runtime.json"
          config_path.write_bytes(config_raw)
          baseline_value = json.loads(baseline_path.read_bytes())
          baseline_value["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
          baseline_path = self._store_baseline(
              root, (json.dumps(baseline_value, sort_keys=True) + "\n").encode())
          plan_path = root / "target/keycloakctl-local-run-plan.json"
          plan = json.loads(plan_path.read_bytes())
          plan["schema_version"] = 4
          plan.pop("window")
          expected_remote_operations = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE[profile])
          plan["remote_operations"] = expected_remote_operations
          plan["cleanup_operations"] = ["teardown"]
          cleanup_only_full_plan = dict(plan, remote_operations=[])
          cleanup_only_full_plan_raw = keycloakctl_cli.canonical_json(cleanup_only_full_plan)
          self.assertEqual([], keycloakctl_cli.validate_run_plan_bytes(
              cleanup_only_full_plan_raw, profile, baseline_path.read_bytes(),
              projection_path.read_bytes(), config_raw)["remote_operations"])
          plan_path.write_bytes(keycloakctl_cli.canonical_json(plan))
          run_plan_raw = plan_path.read_bytes()
          (root / ".gitignore").write_text("target/\\n", encoding="utf-8")
          state = keycloakctl_cli.create_run(config, config_raw=config_raw)
          run_id = state["run_id"]
          run_dir = root / "target/keycloakctl/runs" / run_id
          subprocess.run(["git", "init", "-q", str(root)], check=True)
          subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
          subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
          source = root / "tracked-source.txt"
          source.write_text("local source\\n", encoding="utf-8")
          subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked-source.txt"], check=True)
          subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
          events = []
          def fake_build(state, _config):
            events.append("build")
            run_id = state["run_id"]
            records = {name: {"version": 1, "run_id": run_id, "status": "verified",
                "image_id": "sha256:" + ("1" if name == "provider" else "2") * 64,
                "source_sha256": "c" * 64, "config_sha256": state["config_sha256"]}
                for name in ("provider", "rp-fixture")}
            receipt = {"version": 1, "run_id": run_id, "status": "complete", "images": records}
            with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_id)) as directory:
              for name, record in records.items():
                keycloakctl_cli.write_exclusive(directory, f"{name}.json", keycloakctl_cli.canonical_json(record))
              keycloakctl_cli.write_exclusive(directory, "build.json", keycloakctl_cli.canonical_json(receipt))
          def fake_test(state, _config):
            events.append("test")
            with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as directory:
              bundle = keycloakctl_cli.read_build_bundle(state)
              receipt = {"version": 2, "run_id": state["run_id"], "status": "complete",
                  "build_sha256": bundle["digest"], "test_source_sha256": "a" * 64,
                  "config_sha256": state["config_sha256"],
                  "provider_image_id": bundle["records"]["provider"]["image_id"],
                  "steps": [{"name": name, "status": "pass"} for name in keycloakctl_cli.TEST_STEPS]}
              keycloakctl_cli.write_exclusive(directory, "test.json", keycloakctl_cli.canonical_json(receipt))
          with (patch.object(issue74_restricted_artifacts, "_open_store",
                             side_effect=AssertionError("opened separate realm/client artifact store")),
                patch.object(keycloakctl_cli, "perform_local_preflight", side_effect=lambda *_: events.append("local-preflight")),
                patch.object(keycloakctl_cli, "perform_build", side_effect=fake_build),
                patch.object(keycloakctl_cli, "perform_test", side_effect=fake_test),
                patch.object(keycloakctl_cli, "perform_preflight", side_effect=AssertionError("remote preflight reached")) as remote_preflight,
                patch.object(keycloakctl_cli, "perform_publish", side_effect=AssertionError("publish dispatch reached")) as publish,
                patch.object(keycloakctl_cli, "execute_deploy_plan", side_effect=AssertionError("deploy dispatch reached")) as deploy,
                patch.object(keycloakctl_cli, "attempt_phase", side_effect=AssertionError("remote phase dispatch reached")) as remote_phase,
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors):
            result = keycloakctl_cli.main(["full", "--profile", profile, "--new-run", "--config", str(config_path),
                "--baseline", str(baseline_path), "--projection", str(projection_path), "--run-plan",
                str(root / "target/keycloakctl-local-run-plan.json")])
          self.assertEqual(0, result, errors.getvalue())
          self.assertEqual(["local-preflight", "build", "test"], events)
          remote_preflight.assert_not_called()
          publish.assert_not_called()
          deploy.assert_not_called()
          remote_phase.assert_not_called()
          self.assertEqual("full verified; local run-intent sealed; no remote operations performed", output.getvalue().splitlines()[-1])
          run_id = output.getvalue().splitlines()[0]
          state = keycloakctl_cli.read_run(run_id)
          run_dir = root / "target/keycloakctl/runs" / run_id
          intent_raw = (run_dir / "run-intent.json").read_bytes()
          intent = json.loads(intent_raw)
          baseline_document = json.loads(baseline_path.read_bytes())
          run_plan_raw = (root / "target/keycloakctl-local-run-plan.json").read_bytes()
          plan = json.loads(run_plan_raw)
          source_raw = (run_dir / "source-manifest.json").read_bytes()
          self.assertEqual({"document_type", "schema_version", "run_id", "profile",
                            "config_sha256", "baseline_sha256", "projection_sha256",
                            "run_plan_sha256", "baseline_pointer", "target", "operations",
                            "case_ids", "assigned_operators", "remote_operations", "cleanup_operations", "build_sha256",
                            "test_source_sha256", "source_manifest_sha256",
                            "source_manifest_count", "cli_helper_sha256", "provider_image_id",
                            "rp_fixture_image_id", "build_receipt_sha256", "test_receipt_sha256",
                            "status", "scope"}, set(intent))
          self.assertEqual("local-only", intent["scope"])
          self.assertEqual("verified", intent["status"])
          self.assertEqual("keycloakctl-local-run-intent", intent["document_type"])
          self.assertEqual(4, intent["schema_version"])
          self.assertEqual({"baseline_id": baseline_document["baseline_id"],
                            "revision": baseline_document["revision"],
                            "sha256": sha256(baseline_path.read_bytes()).hexdigest()},
                           intent["baseline_pointer"])
          self.assertEqual(baseline_document["target"], intent["target"])
          self.assertEqual(plan["assigned_operators"], intent["assigned_operators"])
          self.assertNotEqual(baseline_document["access_policy"]["caller_principals"],
                              intent["assigned_operators"]["principals"])
          self.assertNotEqual(baseline_document["access_policy"]["operator_scope_ref"],
                              intent["assigned_operators"]["scope_ref"])
          self.assertEqual(plan["operations"], intent["operations"])
          self.assertEqual(plan["case_ids"], intent["case_ids"])
          self.assertEqual(expected_remote_operations, intent["remote_operations"])
          self.assertEqual(plan["remote_operations"], intent["remote_operations"])
          self.assertEqual(["teardown"], intent["cleanup_operations"])
          self.assertNotIn("window", intent)
          expected_case_ids = list(ArtifactValidationCliTest.CASE_IDS) if profile == "qualification" else []
          self.assertEqual(expected_case_ids, intent["case_ids"])
          self.assertEqual(sha256(run_plan_raw).hexdigest(), intent["run_plan_sha256"])
          for field, raw in (("baseline_sha256", baseline_path.read_bytes()),
                             ("projection_sha256", projection.read_bytes()),
                             ("run_plan_sha256", run_plan_raw)):
            self.assertEqual(sha256(raw).hexdigest(), intent[field])
          self.assertEqual(sha256(source_raw).hexdigest(), intent["source_manifest_sha256"])
          secret_marker = "runplan-secret-marker-91d6b4f3-{{synthetic}}"
          sensitive_baseline = json.loads(baseline_path.read_bytes())
          sensitive_baseline["access_policy"]["caller_principals"] = [secret_marker]
          sensitive_baseline["access_policy"]["operator_scope_ref"] = "restricted/" + secret_marker
          sensitive_baseline_raw = (json.dumps(sensitive_baseline, sort_keys=True) + "\n").encode()
          sensitive_baseline_path = root / "target/sensitive-baseline.json"
          sensitive_baseline_path.write_bytes(sensitive_baseline_raw)
          sensitive_plan_path = root / "target/sensitive-plan.json"
          sensitive_plan = json.loads(run_plan_raw)
          sensitive_plan_raw = keycloakctl_cli.canonical_json(sensitive_plan)
          sensitive_plan_path.write_bytes(sensitive_plan_raw)
          self.assertNotIn(secret_marker.encode(), intent_raw)
          self.assertNotIn(secret_marker.encode(), sensitive_plan_raw)
          self.assertIn(secret_marker.encode(), sensitive_baseline_raw)
          self.assertNotIn(run_plan_raw, intent_raw)
          self.assertNotIn(config_raw, intent_raw)
          self.assertNotIn(baseline_path.read_bytes(), intent_raw)
          self.assertNotIn(projection.read_bytes(), intent_raw)
          state_config_hash = sha256(config_raw).hexdigest()
          verified_build = keycloakctl_cli.read_build_bundle({"run_id": run_id, "config_sha256": state_config_hash})
          verified_test = keycloakctl_cli.read_test_receipt({"run_id": run_id, "config_sha256": state_config_hash}, verified_build)
          self.assertIsNotNone(verified_build)
          self.assertIsNotNone(verified_test)
          self.assertEqual(sha256(keycloakctl_cli.canonical_json(verified_build)).hexdigest(), intent["build_sha256"])
          self.assertEqual(sha256(keycloakctl_cli.canonical_json(verified_test)).hexdigest(), intent["test_receipt_sha256"])
          keycloakctl_cli.validate_persisted_full_intent(
              keycloakctl_cli.checked_run(type("Args", (), {"run_id": run_id, "config": str(config_path), "command": "full"})())[0],
              {"baseline_sha256": intent["baseline_sha256"], "projection_sha256": intent["projection_sha256"],
               "run_plan_sha256": intent["run_plan_sha256"],
               "baseline_pointer": intent["baseline_pointer"], "target": intent["target"],
               "operations": intent["operations"], "case_ids": intent["case_ids"],
               "assigned_operators": intent["assigned_operators"],
               "remote_operations": intent["remote_operations"],
               "cleanup_operations": intent["cleanup_operations"]},
              source_includes=tuple(keycloakctl_cli.selected_path_snapshot(type("Args", (), {
                  "baseline": str(baseline_path), "projection": str(projection_path),
                  "run_plan": str(root / "target/keycloakctl-local-run-plan.json"),
                  "config": str(config_path)})()).keys())
          )
          self.assertEqual(0o600, (run_dir / "run-intent.json").stat().st_mode & 0o777)
          self.assertEqual(0o600, (run_dir / "source-manifest.json").stat().st_mode & 0o777)
          sealed_marker = root / ".keycloakctl/run-ids" / f"{run_id}.full-sealed"
          self.assertTrue(sealed_marker.is_file())
          self.assertEqual(0o600, sealed_marker.stat().st_mode & 0o777)

          if profile == "readiness":
            changed_source = root / "scripts/keycloakctl_cli.py"
            original_source = changed_source.read_bytes()
            changed_source.write_text("source changed after sealing\\n", encoding="utf-8")
            with self.assertRaisesRegex(keycloakctl_cli.Rejected,
                                        "run-intent readback conflict"):
              keycloakctl_cli.publish_target_and_intent(
                  state, config, operation="deploy")
            teardown_intent, teardown_target, teardown_digest = (
                keycloakctl_cli.publish_target_and_intent(
                    state, config, operation="teardown"))
            changed_source.write_bytes(original_source)
            self.assertEqual(run_id, teardown_intent["run_id"])
            self.assertEqual(teardown_intent["target"]["os_account"] + "@" +
                             teardown_intent["target"]["dns_name"], teardown_target)
            self.assertEqual(64, len(teardown_digest))

          if profile == "readiness":
            with (patch.object(keycloakctl_cli, "issue74_target_adapter") as adapter_factory,
                  patch.object(keycloakctl_cli.subprocess, "run") as external_run,
                  redirect_stdout(io.StringIO()) as discovery_output,
                  redirect_stderr(io.StringIO()) as discovery_errors):
              discovery_result = keycloakctl_cli.main(["verify", "readiness", "--run-id", run_id,
                  "--config", str(config_path), "--allow-live"])
            self.assertEqual(2, discovery_result)
            self.assertIn("requires a schema-v6 run-intent", discovery_errors.getvalue())
            self.assertEqual("", discovery_output.getvalue())
            adapter_factory.assert_called_once()
            external_run.assert_not_called()
            self.assertEqual(state, keycloakctl_cli.read_run(run_id))

          with (patch.object(keycloakctl_cli, "attempt_phase") as preflight_dispatch,
                redirect_stdout(io.StringIO()) as preflight_output,
                redirect_stderr(io.StringIO()) as preflight_errors):
            preflight_result = keycloakctl_cli.main([
                "preflight", "--run-id", run_id, "--config", str(config_path),
                "--baseline", str(baseline_path), "--projection", str(projection_path),
                "--allow-live", "--approval-ref", "opaque-audit-reference",
                "--approval-sha256", "a" * 64])
          self.assertEqual(0, preflight_result, preflight_errors.getvalue())
          self.assertEqual("", preflight_output.getvalue())
          preflight_dispatch.assert_called_once()
          self.assertEqual("preflight", preflight_dispatch.call_args.args[0])

          with (patch.object(keycloakctl_cli, "perform_publish",
                             side_effect=AssertionError("publish transport dispatched by local deploy")) as publish,
                patch.object(keycloakctl_cli, "perform_preflight",
                             side_effect=AssertionError("remote preflight dispatched by local deploy")) as preflight,
                redirect_stdout(io.StringIO()) as deploy_output,
                redirect_stderr(io.StringIO()) as deploy_errors):
            deploy_result = keycloakctl_cli.main([
                "deploy", "--run-id", run_id, "--config", str(config_path), "--allow-live",
                "--approval-ref", "offline-audit-reference", "--approval-sha256", "a" * 64])
          self.assertEqual(2, deploy_result)
          self.assertIn("deploy requires a schema-v6 run-intent", deploy_errors.getvalue())
          self.assertEqual("", deploy_output.getvalue())
          publish.assert_not_called()
          preflight.assert_not_called()
          deploy_plan_path = run_dir / "deploy-plan.json"
          self.assertFalse(deploy_plan_path.exists())

          unsupported_args = (["integration-test", "--run-id", run_id, "--allow-live",
                               "--approval-ref", "offline-audit-reference",
                               "--approval-sha256", "a" * 64] if profile == "readiness" else
                              ["verify", "readiness", "--run-id", run_id, "--config", str(config_path), "--allow-live",
                               "--approval-ref", "offline-audit-reference",
                               "--approval-sha256", "a" * 64])
          self.assertFalse(deploy_plan_path.exists())
          with (patch.object(keycloakctl_cli, "attempt_phase",
                             side_effect=AssertionError("unsupported operation dispatched")) as dispatch,
                redirect_stdout(io.StringIO()) as unsupported_output,
                redirect_stderr(io.StringIO()) as unsupported_errors):
            unsupported_result = keycloakctl_cli.main(unsupported_args)
          self.assertEqual(2, unsupported_result)
          self.assertIn("run-intent readback conflict", unsupported_errors.getvalue())
          self.assertEqual("", unsupported_output.getvalue())
          dispatch.assert_not_called()
          self.assertFalse(deploy_plan_path.exists())

          tampered_intent = dict(intent, remote_operations=expected_remote_operations[:-1])
          tampered_raw = keycloakctl_cli.canonical_json(tampered_intent)
          intent_path = run_dir / "run-intent.json"
          intent_path.write_bytes(tampered_raw)
          intent_path.chmod(0o600)
          tampered_marker = keycloakctl_cli.canonical_json({
              "version": 1, "run_id": run_id,
              "intent_sha256": sha256(tampered_raw).hexdigest(),
              "source_manifest_sha256": sha256(source_raw).hexdigest()})
          (run_dir / "full-seal-marker.json").write_bytes(tampered_marker)
          (root / ".keycloakctl/run-ids" / f"{run_id}.full-sealed").write_bytes(tampered_marker)
          with (patch.object(keycloakctl_cli, "perform_local_preflight",
                             side_effect=AssertionError("preflight reached before v4 resume rejection")) as preflight,
                patch.object(keycloakctl_cli, "perform_build",
                             side_effect=AssertionError("build reached before v4 resume rejection")) as build_phase,
                patch.object(keycloakctl_cli, "perform_test",
                             side_effect=AssertionError("test reached before v4 resume rejection")) as test_phase,
                redirect_stdout(io.StringIO()) as resume_output,
                redirect_stderr(io.StringIO()) as resume_errors):
            resumed = self._run_full_with_artifacts(
                keycloakctl_cli.read_run(run_id), config_path, baseline_path, projection_path)
          self.assertEqual(2, resumed)
          self.assertEqual("", resume_output.getvalue())
          self.assertIn("run-intent readback conflict", resume_errors.getvalue())
          preflight.assert_not_called()
          build_phase.assert_not_called()
          test_phase.assert_not_called()
          self.assertEqual(tampered_raw, intent_path.read_bytes())

  def test_full_keeps_live_read_only_preflight_outside_local_seal_workflow(self):
    with tempfile.TemporaryDirectory(prefix="full-live-gates-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        config, config_raw, baseline, projection = self._full_artifact_fixture(root, profile="readiness")
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        run_id = keycloakctl_cli.create_run(config, config_raw=config_raw)["run_id"]
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build", side_effect=AssertionError("build not expected")),
              patch.object(keycloakctl_cli, "perform_test", side_effect=AssertionError("test not expected")),
              patch.object(keycloakctl_cli, "perform_preflight", side_effect=AssertionError("remote preflight reached")) as remote_preflight,
              patch.object(keycloakctl_cli, "perform_publish", side_effect=AssertionError("publish reached")) as publish,
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "readiness", "--run-id", run_id,
              "--config", str(config_path), "--baseline", str(baseline),
              "--projection", str(projection), "--run-plan", str(root / "target/keycloakctl-local-run-plan.json")])
        self.assertEqual(2, result)
        remote_preflight.assert_not_called()
        publish.assert_not_called()
        self.assertEqual("", output.getvalue())
        self.assertTrue(errors.getvalue())

  def test_remote_preflight_rejects_sealed_intent_without_preflight_scope(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-preflight-scope-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        config, config_raw, baseline, projection = self._full_artifact_fixture(
            root, profile="readiness")
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        plan["schema_version"] = 4
        plan.pop("window")
        plan["remote_operations"] = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
        plan["cleanup_operations"] = ["teardown"]
        plan_path.write_bytes(keycloakctl_cli.canonical_json(plan))
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        manifest = keycloakctl_cli.canonical_json({"version": 1, "files": []})
        intent = {"document_type": "keycloakctl-local-run-intent", "schema_version": 4,
                  "run_id": state["run_id"], "profile": "readiness",
                  "config_sha256": state["config_sha256"],
                  "baseline_sha256": sha256(baseline.read_bytes()).hexdigest(),
                  "projection_sha256": sha256(projection.read_bytes()).hexdigest(),
                  "run_plan_sha256": sha256(plan_path.read_bytes()).hexdigest(),
                  "baseline_pointer": {"baseline_id": "base-1", "revision": 1,
                                       "sha256": sha256(baseline.read_bytes()).hexdigest()},
                  "target": {"tailscale_node_id": "node-17", "dns_name": "keycloak.example.net",
                             "os_account": "operator"},
                  "operations": ["local-preflight", "local-build", "local-test"],
                  "case_ids": [], "assigned_operators": plan["assigned_operators"],
                  "remote_operations": [operation for operation in plan["remote_operations"]
                                        if operation != "preflight"],
                  "cleanup_operations": ["teardown"],
                  "build_sha256": "d" * 64, "test_source_sha256": "e" * 64,
                  "source_manifest_sha256": sha256(manifest).hexdigest(), "source_manifest_count": 0,
                  "cli_helper_sha256": "f" * 64, "provider_image_id": "sha256:" + "1" * 64,
                  "rp_fixture_image_id": "sha256:" + "2" * 64,
                  "build_receipt_sha256": "1" * 64, "test_receipt_sha256": "2" * 64,
                  "status": "verified", "scope": "local-only"}
        intent_raw = keycloakctl_cli.canonical_json(intent)
        with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as directory:
          keycloakctl_cli.write_exclusive(directory, "source-manifest.json", manifest)
          keycloakctl_cli.write_exclusive(directory, "run-intent.json", intent_raw)
        marker = keycloakctl_cli.canonical_json({"version": 1, "run_id": state["run_id"],
            "intent_sha256": sha256(intent_raw).hexdigest(),
            "source_manifest_sha256": sha256(manifest).hexdigest()})
        with keycloakctl_cli.open_directory(keycloakctl_cli.RESERVATIONS) as reservations:
          keycloakctl_cli.write_exclusive(reservations, f"{state['run_id']}.full-sealed", marker)
        with patch.object(keycloakctl_cli, "perform_preflight",
                          side_effect=AssertionError("probe reached after scope refusal")) as probe:
          result = keycloakctl_cli.main(["preflight", "--run-id", state["run_id"],
              "--config", str(config_path), "--baseline", str(baseline),
              "--projection", str(projection), "--allow-live", "--approval-ref", "fixture-ref",
              "--approval-sha256", "a" * 64])
        self.assertEqual(2, result)
        probe.assert_not_called()
        self.assertFalse((root / "tailscale.jsonl").exists())
        self.assertFalse((root / "tool.jsonl").exists())
        self.assertEqual(intent_raw, (root / "target/keycloakctl/runs" / state["run_id"] / "run-intent.json").read_bytes())

        downgraded = dict(intent, schema_version=99)
        downgraded_raw = keycloakctl_cli.canonical_json(downgraded)
        intent_path = root / "target/keycloakctl/runs" / state["run_id"] / "run-intent.json"
        intent_path.write_bytes(downgraded_raw)
        intent_path.chmod(0o600)
        with (redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors,
              patch.object(keycloakctl_cli, "perform_preflight",
                           side_effect=AssertionError("probe reached after intent downgrade")) as downgraded_probe):
          downgraded_result = keycloakctl_cli.main([
              "preflight", "--run-id", state["run_id"], "--config", str(config_path),
              "--baseline", str(baseline), "--projection", str(projection),
              "--allow-live", "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64])
        self.assertEqual(2, downgraded_result)
        self.assertEqual("", output.getvalue())
        self.assertIn("run-intent readback conflict", errors.getvalue())
        downgraded_probe.assert_not_called()
        self.assertEqual(downgraded_raw, intent_path.read_bytes())

  def test_v4_resume_rejects_tampered_operation_allowlist_before_local_helpers(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-v4-resume-tamper-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        _config, config_raw, baseline, projection = self._full_artifact_fixture(
            root, profile="readiness")
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        plan["schema_version"] = 4
        plan.pop("window")
        plan["remote_operations"] = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
        plan["cleanup_operations"] = ["teardown"]
        plan_path.write_bytes(keycloakctl_cli.canonical_json(plan))
        state = keycloakctl_cli.create_run(_config, config_raw=config_raw)
        manifest = keycloakctl_cli.canonical_json({"version": 1, "files": []})
        with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as directory:
          keycloakctl_cli.write_exclusive(directory, "source-manifest.json", manifest)
          intent = {"document_type": "keycloakctl-local-run-intent", "schema_version": 4,
                    "run_id": state["run_id"], "profile": "readiness",
                    "config_sha256": state["config_sha256"],
                    "baseline_sha256": sha256(baseline.read_bytes()).hexdigest(),
                    "projection_sha256": sha256(projection.read_bytes()).hexdigest(),
                    "run_plan_sha256": sha256(plan_path.read_bytes()).hexdigest(),
                    "baseline_pointer": {"baseline_id": "base-1", "revision": 1,
                                         "sha256": sha256(baseline.read_bytes()).hexdigest()},
                    "target": {"tailscale_node_id": "node-17", "dns_name": "keycloak.example.net",
                               "os_account": "operator"},
                    "operations": ["local-preflight", "local-build", "local-test"],
                    "case_ids": [], "assigned_operators": plan["assigned_operators"],
                    "remote_operations": list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"]),
                    "cleanup_operations": ["teardown"],
                    "build_sha256": "d" * 64, "test_source_sha256": "e" * 64,
                    "source_manifest_sha256": sha256(manifest).hexdigest(), "source_manifest_count": 0,
                    "cli_helper_sha256": "f" * 64, "provider_image_id": "sha256:" + "1" * 64,
                    "rp_fixture_image_id": "sha256:" + "2" * 64,
                    "build_receipt_sha256": "1" * 64, "test_receipt_sha256": "2" * 64,
                    "status": "verified", "scope": "local-only"}
          keycloakctl_cli.write_exclusive(directory, "run-intent.json", keycloakctl_cli.canonical_json(intent))
          keycloakctl_cli.write_exclusive(directory, "full-seal-marker.json", keycloakctl_cli.canonical_json({
              "version": 1, "run_id": state["run_id"],
              "intent_sha256": sha256(keycloakctl_cli.canonical_json(intent)).hexdigest(),
              "source_manifest_sha256": sha256(manifest).hexdigest()}))
        with keycloakctl_cli.open_directory(keycloakctl_cli.RESERVATIONS) as reservations:
          keycloakctl_cli.write_exclusive(reservations, f"{state['run_id']}.full-sealed",
              keycloakctl_cli.canonical_json({"version": 1, "run_id": state["run_id"],
                  "intent_sha256": sha256(keycloakctl_cli.canonical_json(intent)).hexdigest(),
                  "source_manifest_sha256": sha256(manifest).hexdigest()}))
        intent_path = root / "target/keycloakctl/runs" / state["run_id"] / "run-intent.json"
        original = intent_path.read_bytes()
        tampered = dict(intent, remote_operations=[
            operation for operation in intent["remote_operations"] if operation != "preflight"])
        tampered_raw = keycloakctl_cli.canonical_json(tampered)
        intent_path.write_bytes(tampered_raw)
        intent_path.chmod(0o600)
        tampered_marker = keycloakctl_cli.canonical_json({
            "version": 1, "run_id": state["run_id"],
            "intent_sha256": sha256(tampered_raw).hexdigest(),
            "source_manifest_sha256": sha256(manifest).hexdigest()})
        (root / "target/keycloakctl/runs" / state["run_id"] / "full-seal-marker.json").write_bytes(tampered_marker)
        (root / ".keycloakctl/run-ids" / f"{state['run_id']}.full-sealed").write_bytes(tampered_marker)
        with (patch.object(keycloakctl_cli, "perform_preflight",
                           side_effect=AssertionError("probe reached after scope refusal")) as remote_probe,
              redirect_stdout(io.StringIO()) as preflight_output,
              redirect_stderr(io.StringIO()) as preflight_errors):
          preflight_result = keycloakctl_cli.main([
              "preflight", "--run-id", state["run_id"], "--config", str(config_path),
              "--baseline", str(baseline), "--projection", str(projection),
              "--allow-live", "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64])
        self.assertEqual(2, preflight_result)
        self.assertEqual("", preflight_output.getvalue())
        self.assertIn("run-intent readback conflict", preflight_errors.getvalue())
        remote_probe.assert_not_called()
        self.assertEqual(tampered_raw, intent_path.read_bytes())
        self.assertEqual(tampered_marker, (root / ".keycloakctl/run-ids" / f"{state['run_id']}.full-sealed").read_bytes())
        with (patch.object(keycloakctl_cli, "perform_local_preflight", side_effect=AssertionError("preflight reached")) as preflight,
              patch.object(keycloakctl_cli, "perform_build", side_effect=AssertionError("build reached")) as build_phase,
              patch.object(keycloakctl_cli, "perform_test", side_effect=AssertionError("test reached")) as test_phase,
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = self._run_full_with_artifacts(state, config_path, baseline, projection)
        self.assertEqual(2, result)
        self.assertEqual("", output.getvalue())
        self.assertIn("run-intent readback conflict", errors.getvalue())
        preflight.assert_not_called()
        build_phase.assert_not_called()
        test_phase.assert_not_called()
        self.assertEqual(tampered_raw, intent_path.read_bytes())
        self.assertNotEqual(original, tampered_raw)

  def test_v3_run_plan_can_bind_deploy_without_widening_v2(self):
    with tempfile.TemporaryDirectory(prefix="full-deploy-plan-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        _config, config_raw, baseline, projection = self._full_artifact_fixture(
            root, profile="readiness")
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        plan["schema_version"] = 3
        plan.pop("window", None)
        plan["planned_remote_operations"] = ["publish", "deploy"]
        plan_raw = keycloakctl_cli.canonical_json(plan)
        plan_path.write_bytes(plan_raw)
        resolved = keycloakctl_cli.validate_run_plan_bytes(
            plan_raw, "readiness", baseline.read_bytes(), projection.read_bytes(), config_raw)
        self.assertEqual(["publish", "deploy"], resolved["planned_remote_operations"])

        plan["schema_version"] = 2
        plan["planned_remote_operations"] = ["publish", "deploy"]
        with self.assertRaises(keycloakctl_cli.Rejected):
          keycloakctl_cli.validate_run_plan_bytes(
              keycloakctl_cli.canonical_json(plan), "readiness", baseline.read_bytes(),
              projection.read_bytes(), config_raw)

  def test_v4_run_plan_requires_exact_ordered_profile_operation_allowlist(self):
    allowed = {
        "readiness": list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"]),
        "qualification": list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"]),
    }
    for profile, operations in allowed.items():
      with self.subTest(profile=profile), tempfile.TemporaryDirectory(prefix="full-v4-plan-") as temporary:
        root = Path(temporary)
        with patch.object(keycloakctl_cli, "ROOT", root):
          _config, config_raw, baseline, projection = self._full_artifact_fixture(
              root, profile=profile)
          plan_path = root / "target/keycloakctl-local-run-plan.json"
          plan = json.loads(plan_path.read_bytes())
          plan["schema_version"] = 4
          plan.pop("window")
          plan["remote_operations"] = operations
          plan["cleanup_operations"] = ["teardown"]
          raw = keycloakctl_cli.canonical_json(plan)
          resolved = keycloakctl_cli.validate_run_plan_bytes(
              raw, profile, baseline.read_bytes(), projection.read_bytes(), config_raw)
          self.assertEqual(operations, resolved["remote_operations"])
          self.assertEqual(["teardown"], resolved["cleanup_operations"])
          cleanup_only_plan = dict(plan, remote_operations=[])
          cleanup_only_raw = keycloakctl_cli.canonical_json(cleanup_only_plan)
          cleanup_only_resolved = keycloakctl_cli.validate_run_plan_bytes(
              cleanup_only_raw, profile, baseline.read_bytes(), projection.read_bytes(), config_raw)
          self.assertEqual([], cleanup_only_resolved["remote_operations"])
          self.assertEqual(["teardown"], cleanup_only_resolved["cleanup_operations"])
          for bad_operations in (operations[:-1], list(reversed(operations)),
                                 operations + ["teardown"], ["publish", "deploy"]):
            candidate = dict(plan, remote_operations=bad_operations)
            with self.subTest(bad_operations=bad_operations):
              with self.assertRaisesRegex(keycloakctl_cli.Rejected, "invalid local run plan"):
                keycloakctl_cli.validate_run_plan_bytes(
                    keycloakctl_cli.canonical_json(candidate), profile,
                    baseline.read_bytes(), projection.read_bytes(), config_raw)
          other_profile = "qualification" if profile == "readiness" else "readiness"
          mismatched = dict(plan, profile=other_profile)
          with self.assertRaisesRegex(keycloakctl_cli.Rejected, "invalid local run plan"):
            keycloakctl_cli.validate_run_plan_bytes(
                keycloakctl_cli.canonical_json(mismatched), profile,
                baseline.read_bytes(), projection.read_bytes(), config_raw)

  def test_public_full_new_run_requires_artifacts_before_creating_run_state(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-required-artifacts-") as temporary:
      root = Path(temporary)
      config_path = root / "runtime.json"
      config_path.write_text(json.dumps({"version": 1, "profile": "dev", "engine": "podman"}) + "\n",
                            encoding="utf-8")
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
                "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                               "engine": {"enum": ["podman", "docker"]}}}),
            redirect_stderr(io.StringIO()) as errors):
        with self.assertRaises(SystemExit) as rejected:
          keycloakctl_cli.main(["full", "--profile", "dev", "--new-run", "--config", str(config_path)])
      self.assertEqual(2, rejected.exception.code)
      self.assertIn("invalid arguments", errors.getvalue())
      self.assertFalse((root / "target/keycloakctl/runs").exists())
      self.assertFalse((root / "target/keycloakctl/reservations").exists())
      with redirect_stdout(io.StringIO()) as help_output:
        with self.assertRaises(SystemExit):
          keycloakctl_cli.make_parser().parse_args(["full", "--help"])
      self.assertIn("--baseline FILE", help_output.getvalue())
      self.assertIn("--projection FILE", help_output.getvalue())
      self.assertIn("--run-plan FILE", help_output.getvalue())

  def test_public_full_rejects_config_profile_mismatch_before_allocating_run(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-profile-mismatch-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        _, _, baseline, projection = self._full_artifact_fixture(root, profile="ci")
        config_path = root / "runtime.json"
        config_raw = keycloakctl_cli.canonical_json({"version": 1, "profile": "ci", "engine": "docker"})
        config_path.write_bytes(config_raw)
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--new-run",
              "--config", str(config_path), "--baseline", str(baseline),
              "--projection", str(projection), "--run-plan",
              str(root / "target/keycloakctl-local-run-plan.json")])
        self.assertEqual(2, result)
        self.assertEqual("", output.getvalue())
        self.assertIn("configuration profile does not match", errors.getvalue())
        self.assertFalse((root / "target/keycloakctl/runs").exists())
        self.assertFalse((root / "target/keycloakctl/reservations").exists())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()

  def test_public_full_new_run_rejects_bad_artifacts_before_reservation_or_local_phases(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-new-run-invalid-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        def change_projection_without_updating_baseline():
          projection = json.loads(projection_path.read_text(encoding="utf-8"))
          projection["cases"]["LOGIN-01"]["expected_observations"] = ["different valid projection"]
          projection_path.write_text(json.dumps(projection, sort_keys=True, separators=(",", ":")),
                                     encoding="utf-8")
        cases = {
            "malformed": lambda: projection_path.write_bytes(b"{ malformed"),
            "cross-mismatched": change_projection_without_updating_baseline,
        }
        for name, mutate in cases.items():
          with self.subTest(name=name):
            # Each attempt gets an independent, empty state root.
            for child in ("target",):
              shutil.rmtree(root / child, ignore_errors=True)
            _, _, baseline_path, projection_path = self._full_artifact_fixture(root, config_raw)
            mutate()
            with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
                  patch.object(keycloakctl_cli, "perform_build") as build,
                  patch.object(keycloakctl_cli, "perform_test") as test,
                  redirect_stdout(io.StringIO()) as output,
                  redirect_stderr(io.StringIO()) as errors):
              result = keycloakctl_cli.main(["full", "--profile", "dev", "--new-run",
                  "--config", str(config_path), "--baseline", str(baseline_path),
                  "--projection", str(projection_path), "--run-plan",
                  str(root / "target/keycloakctl-local-run-plan.json")])
            self.assertEqual(2, result)
            self.assertEqual("", output.getvalue())
            self.assertEqual("error: invalid artifacts or bindings\n", errors.getvalue())
            self.assertFalse((root / "target/keycloakctl/runs").exists())
            self.assertFalse((root / "target/keycloakctl/reservations").exists())
            preflight.assert_not_called()
            build.assert_not_called()
            test.assert_not_called()

  def test_public_full_resumes_after_source_manifest_write_before_run_intent(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-partial-seal-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        (root / ".gitignore").write_text("target/\\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                        "-c", "user.name=Test", "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                        "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
        write_exclusive = keycloakctl_cli.write_exclusive

        def interrupt_before_seal(directory, name, data):
          if name == "run-intent.json":
            raise OSError("simulated interruption before run-intent write")
          write_exclusive(directory, name, data)

        (root / "scripts").mkdir(exist_ok=True)
        for relative in ("keycloakctl", "scripts/keycloakctl_cli.py", "scripts/keycloakctl_source.py"):
          (root / relative).write_text(f"fixture:{relative}\\n", encoding="utf-8")
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        build = {"version": 1, "run_id": state["run_id"], "status": "complete",
                 "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test = {"version": 1, "run_id": state["run_id"], "status": "complete",
                "test_source_sha256": "a" * 64}

        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test"),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              patch.object(keycloakctl_cli, "write_exclusive", side_effect=interrupt_before_seal),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as first_errors):
          first = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(2, first)
        self.assertIn("run-intent storage unavailable", first_errors.getvalue())
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        manifest_path, intent_path = run_dir / "source-manifest.json", run_dir / "run-intent.json"
        manifest_before = manifest_path.read_bytes()
        self.assertFalse(intent_path.exists())
        manifest_path.chmod(0o644)
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build_phase,
              patch.object(keycloakctl_cli, "perform_test") as test_phase,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as mode_errors):
          mode_rejected = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(2, mode_rejected)
        self.assertIn("run-intent readback conflict", mode_errors.getvalue())
        preflight.assert_not_called()
        build_phase.assert_not_called()
        test_phase.assert_not_called()
        self.assertEqual(manifest_before, manifest_path.read_bytes())
        self.assertFalse(intent_path.exists())
        manifest_path.chmod(0o600)

        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build_phase,
              patch.object(keycloakctl_cli, "perform_test") as test_phase,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          resumed = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(0, resumed, errors.getvalue())
        self.assertIn("full verified; local run-intent sealed", output.getvalue())
        preflight.assert_called_once_with(config, "dev")
        self.assertEqual(state["run_id"], build_phase.call_args.args[0]["run_id"])
        self.assertEqual(config, build_phase.call_args.args[1])
        self.assertEqual(1, build_phase.call_count)
        self.assertEqual(state["run_id"], test_phase.call_args.args[0]["run_id"])
        self.assertEqual(config, test_phase.call_args.args[1])
        self.assertEqual(1, test_phase.call_count)
        self.assertEqual(manifest_before, manifest_path.read_bytes())
        intent = json.loads(intent_path.read_bytes())
        self.assertEqual(sha256(manifest_before).hexdigest(), intent["source_manifest_sha256"])
        self.assertEqual(sha256(keycloakctl_cli.canonical_json(build)).hexdigest(), intent["build_sha256"])
        self.assertEqual(test["test_source_sha256"], intent["test_source_sha256"])
        self.assertEqual(build["records"]["provider"]["image_id"], intent["provider_image_id"])
        self.assertEqual(build["records"]["rp-fixture"]["image_id"], intent["rp_fixture_image_id"])
        self.assertEqual(sha256(keycloakctl_cli.canonical_json(build["receipt"])).hexdigest(),
                         intent["build_receipt_sha256"])
        self.assertEqual(sha256(keycloakctl_cli.canonical_json(test)).hexdigest(), intent["test_receipt_sha256"])
        source_files = json.loads(manifest_before)["files"]
        identity_paths = {"keycloakctl", "scripts/keycloakctl_cli.py", "scripts/keycloakctl_source.py"}
        identity = {entry["path"]: entry for entry in source_files if entry["path"] in identity_paths}
        self.assertEqual(identity_paths, set(identity))
        self.assertEqual(sha256(keycloakctl_cli.canonical_json(identity)).hexdigest(), intent["cli_helper_sha256"])

        intent_before = intent_path.read_bytes()
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build_phase,
              patch.object(keycloakctl_cli, "perform_test") as test_phase,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as resume_errors):
          resumed_again = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(0, resumed_again, resume_errors.getvalue())
        preflight.assert_called_once_with(config, "dev")
        self.assertEqual(state["run_id"], build_phase.call_args.args[0]["run_id"])
        self.assertEqual(config, build_phase.call_args.args[1])
        self.assertEqual(1, build_phase.call_count)
        self.assertEqual(state["run_id"], test_phase.call_args.args[0]["run_id"])
        self.assertEqual(config, test_phase.call_args.args[1])
        self.assertEqual(1, test_phase.call_count)
        self.assertEqual(intent_before, intent_path.read_bytes())
        self.assertEqual(manifest_before, manifest_path.read_bytes())
        intent_path.chmod(0o644)
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build_phase,
              patch.object(keycloakctl_cli, "perform_test") as test_phase,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as mode_errors):
          mode_rejected = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(2, mode_rejected)
        self.assertIn("run-intent readback conflict", mode_errors.getvalue())
        preflight.assert_not_called()
        build_phase.assert_not_called()
        test_phase.assert_not_called()
        self.assertEqual(intent_before, intent_path.read_bytes())

  def test_public_full_binds_exact_artifact_bytes_into_local_intent(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-artifact-bind-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                        "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        build = {"version": 1, "run_id": state["run_id"], "status": "complete",
                 "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test = {"version": 1, "run_id": state["run_id"], "status": "complete",
                "test_source_sha256": "a" * 64}
        baseline_raw = baseline_path.read_bytes()
        projection_raw = projection_path.read_bytes()
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test"),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(0, result, errors.getvalue())
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        intent_raw = (run_dir / "run-intent.json").read_bytes()
        intent = json.loads(intent_raw)
        self.assertEqual(sha256(config_raw).hexdigest(), intent["config_sha256"])
        self.assertEqual(sha256(baseline_raw).hexdigest(), intent["baseline_sha256"])
        self.assertEqual(sha256(projection_raw).hexdigest(), intent["projection_sha256"])
        self.assertEqual("local-only", intent["scope"])
        self.assertEqual("verified", intent["status"])
        for forbidden in (str(baseline_path), str(projection_path), "owner_approval", "approved_by",
                          "authorization", "readiness", "live"):
          self.assertNotIn(forbidden, intent_raw.decode("utf-8"))
        self.assertNotIn(baseline_raw, intent_raw)
        self.assertNotIn(projection_raw, intent_raw)

  def test_public_full_rejects_cross_mismatched_artifacts_before_local_phases(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-artifact-reject-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        projection_path.write_bytes(projection_path.read_bytes() + b" ")
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(2, result)
        self.assertIn("invalid artifacts or bindings", errors.getvalue())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        self.assertFalse((run_dir / "run-intent.json").exists())

  def test_public_full_rejects_weakened_projection_and_source_without_overwriting_sealed_state(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-artifact-conflict-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                        "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        build_record = {"version": 1, "run_id": state["run_id"], "status": "complete",
                        "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test_record = {"version": 1, "run_id": state["run_id"], "status": "complete",
                       "test_source_sha256": "a" * 64}
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test"),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build_record),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_record),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as first_errors):
          first = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(0, first, first_errors.getvalue())
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        intent_path = run_dir / "run-intent.json"
        manifest_path = run_dir / "source-manifest.json"
        prior_intent, prior_manifest = intent_path.read_bytes(), manifest_path.read_bytes()
        baseline_original = baseline_path.read_bytes()
        projection_original = projection_path.read_bytes()
        changed = json.loads(projection_original)
        changed["cases"]["LOGIN-01"]["expected_observations"] = ["different but schema-valid projection"]
        projection_raw = json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
        projection_path.write_bytes(projection_raw)
        baseline = json.loads(baseline_original)
        baseline["case_inventory"]["sha256"] = sha256(projection_raw).hexdigest()
        baseline_path = self._store_baseline(root, (json.dumps(baseline) + "\n").encode())
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build_record),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_record),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(2, result)
        self.assertIn("invalid artifacts or bindings", errors.getvalue())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()
        self.assertEqual(prior_intent, intent_path.read_bytes())
        self.assertEqual(prior_manifest, manifest_path.read_bytes())

        baseline_path = self._store_baseline(root, baseline_original)
        projection_path.write_bytes(projection_original)
        (root / "tracked-source.txt").write_text("changed source after sealing\\n", encoding="utf-8")
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build_record),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_record),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
        self.assertEqual(2, result)
        self.assertIn("run-intent readback conflict", errors.getvalue())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()
        self.assertEqual(prior_intent, intent_path.read_bytes())
        self.assertEqual(prior_manifest, manifest_path.read_bytes())

  def test_public_full_rejects_changed_valid_run_plan_before_local_phases_and_preserves_seal(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-run-plan-conflict-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline, projection = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                        "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        build_record = {"version": 1, "run_id": state["run_id"], "status": "complete",
                        "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                                   "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                        "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                        "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                                    "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test_record = {"version": 1, "run_id": state["run_id"], "status": "complete",
                       "test_source_sha256": "a" * 64}
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test"),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build_record),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_record),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = self._run_full_with_artifacts(state, config_path, baseline, projection)
        self.assertEqual(0, result, errors.getvalue())
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        intent_path, manifest_path = run_dir / "run-intent.json", run_dir / "source-manifest.json"
        before = intent_path.read_bytes(), manifest_path.read_bytes()

        run_plan_path = root / "target/keycloakctl-local-run-plan.json"
        original_plan = run_plan_path.read_bytes()
        original_baseline = baseline.read_bytes()
        mutations = {
            "assigned-operators": ("plan", lambda item: item["assigned_operators"].update(
                principals=["changed-operator@example.invalid"], scope_ref="changed-scope"), True),
            "normal-window": ("plan", lambda item: item["window"].update(
                ends_at="2026-12-01T01:30:00Z", cleanup_grace={
                    "starts_at": "2026-12-01T01:30:00Z", "ends_at": "2026-12-01T01:45:00Z"}), True),
            "normal-window-order": ("plan", lambda item: item["window"].update(
                starts_at="2026-12-01T01:00:00Z"), False),
            "cleanup-window": ("plan", lambda item: item["window"]["cleanup_grace"].update(
                ends_at="2026-12-01T01:30:00Z"), True),
            "cleanup-window-before-normal-end": ("plan", lambda item: item["window"]["cleanup_grace"].update(
                starts_at="2026-12-01T00:30:00Z"), False),
            "profile": ("plan", lambda item: item.update(profile="ci"), False),
            "operations": ("plan", lambda item: item.update(operations=["local-preflight", "local-build"]), False),
            "case-profile": ("plan", lambda item: item.update(case_ids=list(ArtifactValidationCliTest.CASE_IDS)), False),
            "target": ("baseline", lambda item: item["target"].update(os_account="different-operator"), True),
            "baseline-acl": ("baseline", lambda item: (
                item["access_policy"].update(caller_principals=["changed-baseline-caller@example.invalid"],
                                              operator_scope_ref="changed-baseline-scope")), True),
        }
        for name, (source, mutate, schema_valid) in mutations.items():
          with self.subTest(binding_group=name):
            run_plan_path.write_bytes(original_plan)
            baseline = self._store_baseline(root, original_baseline)
            candidate = json.loads(original_plan if source == "plan" else original_baseline)
            mutate(candidate)
            if source == "plan":
              run_plan_path.write_bytes(keycloakctl_cli.canonical_json(candidate))
            else:
              baseline = self._store_baseline(
                  root, (json.dumps(candidate, sort_keys=True) + "\n").encode())
            if name == "baseline-acl":
              resolved = keycloakctl_cli.validate_run_plan_bytes(
                  run_plan_path.read_bytes(), state["profile"], baseline.read_bytes(),
                  projection.read_bytes(), config_path.read_bytes())
              original_plan_value = json.loads(original_plan)
              self.assertEqual(original_plan_value["assigned_operators"], resolved["assigned_operators"])
              self.assertNotEqual(sha256(original_baseline).hexdigest(),
                                  resolved["baseline_pointer"]["sha256"])
            with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
                  patch.object(keycloakctl_cli, "perform_build") as build,
                  patch.object(keycloakctl_cli, "perform_test") as test,
                  patch.object(keycloakctl_cli, "read_build_bundle", return_value=build_record),
                  patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_record),
                  redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as changed_errors):
              rejected = self._run_full_with_artifacts(state, config_path, baseline, projection)
            self.assertEqual(2, rejected)
            expected_diagnostic = "run-intent readback conflict" if schema_valid else "invalid local run plan"
            self.assertIn(expected_diagnostic, changed_errors.getvalue())
            preflight.assert_not_called()
            build.assert_not_called()
            test.assert_not_called()
            self.assertEqual(before, (intent_path.read_bytes(), manifest_path.read_bytes()))
        run_plan_path.write_bytes(original_plan)
        baseline = self._store_baseline(root, original_baseline)

        sealed_payloads = {"run-intent.json": intent_path.read_bytes(),
                           "source-manifest.json": manifest_path.read_bytes()}
        for missing_name, retained_name in (("run-intent.json", "source-manifest.json"),
                                            ("source-manifest.json", "run-intent.json")):
          with self.subTest(missing_sealed_payload=missing_name):
            missing_path = run_dir / missing_name
            missing_path.unlink()
            with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
                  patch.object(keycloakctl_cli, "perform_build") as build_phase,
                  patch.object(keycloakctl_cli, "perform_test") as test_phase,
                  redirect_stdout(io.StringIO()) as output,
                  redirect_stderr(io.StringIO()) as errors):
              partial_resume = self._run_full_with_artifacts(
                  state, config_path, baseline, projection)
            self.assertEqual(2, partial_resume)
            self.assertIn("run-intent readback conflict", errors.getvalue())
            self.assertEqual("", output.getvalue())
            preflight.assert_not_called()
            build_phase.assert_not_called()
            test_phase.assert_not_called()
            self.assertEqual(sealed_payloads[retained_name],
                             (run_dir / retained_name).read_bytes())
            self.assertFalse(missing_path.exists())
            missing_path.write_bytes(sealed_payloads[missing_name])
            missing_path.chmod(0o600)

        # Deleting both seal payloads must not turn a completed run into an
        # apparently unsealed run that can be rebound to new target/operators.
        intent_path.unlink()
        manifest_path.unlink()
        changed_baseline = json.loads(original_baseline)
        changed_baseline["target"]["os_account"] = "replacement-target-user"
        baseline = self._store_baseline(
            root, (json.dumps(changed_baseline, sort_keys=True) + "\n").encode())
        changed_plan = json.loads(original_plan)
        changed_plan["assigned_operators"] = {
            "principals": ["replacement-operator@example.invalid"],
            "scope_ref": "replacement-scope"}
        changed_plan["window"] = {
            "starts_at": "2026-12-02T00:00:00Z",
            "ends_at": "2026-12-02T01:30:00Z",
            "cleanup_grace": {"starts_at": "2026-12-02T01:30:00Z",
                              "ends_at": "2026-12-02T01:45:00Z"}}
        run_plan_path.write_bytes(keycloakctl_cli.canonical_json(changed_plan))
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build_phase,
              patch.object(keycloakctl_cli, "perform_test") as test_phase,
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build_record),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test_record),
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          deleted_seal_resume = self._run_full_with_artifacts(
              state, config_path, baseline, projection)
        self.assertEqual(2, deleted_seal_resume)
        self.assertIn("run-intent readback conflict", errors.getvalue())
        self.assertEqual("", output.getvalue())
        preflight.assert_not_called()
        build_phase.assert_not_called()
        test_phase.assert_not_called()
        self.assertFalse(intent_path.exists())
        self.assertFalse(manifest_path.exists())

  def test_public_full_rejects_runtime_target_contradictions_before_allocating_run(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-target-binding-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(
            root, profile="readiness")
        config_path = root / "runtime.json"
        baseline = json.loads(baseline_path.read_bytes())
        baseline["target"]["ip_address"] = "100.64.12.100"
        remote = {"target_host": "ssh-alias", "target_dns_name": baseline["target"]["dns_name"],
                  "target_user": baseline["target"]["os_account"],
                  "target_ip": baseline["target"]["ip_address"]}
        base_config = {"version": 1, "profile": "readiness", "engine": "podman",
                       "remote": remote}
        config_raw = keycloakctl_cli.canonical_json(base_config)
        config_path.write_bytes(config_raw)
        baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
        baseline_path = self._store_baseline(
            root, (json.dumps(baseline, sort_keys=True) + "\n").encode())
        (root / ".gitignore").write_text("target/\\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                        "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
          valid = keycloakctl_cli.main(["validate-artifacts", "--baseline", str(baseline_path),
              "--projection", str(projection_path), "--config", str(config_path)])
        self.assertEqual(0, valid, errors.getvalue())
        self.assertEqual("artifacts valid\n", output.getvalue())
        cases = {
            "dns-name": {**remote, "target_dns_name": "other.example.net"},
            "os-account": {**remote, "target_user": "other-operator"},
            "ip-address": {**remote, "target_ip": "100.64.12.101"},
        }
        for name, conflicting_remote in cases.items():
          with self.subTest(field=name):
            candidate = {**base_config, "remote": conflicting_remote}
            config_raw = keycloakctl_cli.canonical_json(candidate)
            config_path.write_bytes(config_raw)
            candidate_baseline = json.loads(json.dumps(baseline))
            candidate_baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
            baseline_path.write_text(json.dumps(candidate_baseline, sort_keys=True) + "\n",
                                     encoding="utf-8")
            state = keycloakctl_cli.create_run(candidate, config_raw=config_raw)
            with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
                  patch.object(keycloakctl_cli, "perform_build") as build,
                  patch.object(keycloakctl_cli, "perform_test") as test,
                  redirect_stdout(io.StringIO()) as output,
                  redirect_stderr(io.StringIO()) as errors):
              result = keycloakctl_cli.main(["full", "--profile", "readiness", "--run-id", state["run_id"],
                  "--config", str(config_path), "--baseline", str(baseline_path),
                  "--projection", str(projection_path), "--run-plan",
                  str(root / "target/keycloakctl-local-run-plan.json")])
            self.assertEqual(2, result)
            self.assertIn("invalid artifacts or bindings", errors.getvalue())
            self.assertEqual("", output.getvalue())
            preflight.assert_not_called()
            build.assert_not_called()
            test.assert_not_called()
            self.assertTrue((root / "target/keycloakctl/runs" / state["run_id"] / "manifest.json").exists())

  def test_public_full_rejects_secretish_run_plan_fields_without_echo_or_state(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-run-plan-secret-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config, config_raw, baseline, projection = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        marker = "synthetic-owner-secret-7a54c0d9b3"
        plan["owner_secret"] = marker
        plan_path.write_bytes(keycloakctl_cli.canonical_json(plan))
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--new-run",
              "--config", str(config_path), "--baseline", str(baseline),
              "--projection", str(projection), "--run-plan", str(plan_path)])
        self.assertEqual(2, result)
        self.assertEqual("", output.getvalue())
        self.assertEqual("error: invalid local run plan\n", errors.getvalue())
        self.assertNotIn(marker, errors.getvalue())
        self.assertFalse((root / "target/keycloakctl/runs").exists())
        self.assertFalse((root / "target/keycloakctl/reservations").exists())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()

  def test_run_plan_rejects_submicrosecond_window_ordering(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-run-plan-submicrosecond-window-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        _, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        normal = json.loads((root / "target/keycloakctl-local-run-plan.json").read_bytes())
        cases = (
            ("normal interval reversed", {
                "starts_at": "2026-12-01T00:00:00.0000008Z",
                "ends_at": "2026-12-01T00:00:00.0000001Z",
                "cleanup_grace": {"starts_at": "2026-12-01T00:00:00.0000010Z",
                                  "ends_at": "2026-12-01T00:00:00.0000020Z"}}),
            ("cleanup overlaps normal interval", {
                "starts_at": "2026-12-01T00:00:00.0000001Z",
                "ends_at": "2026-12-01T00:00:00.0000019Z",
                "cleanup_grace": {"starts_at": "2026-12-01T00:00:00.0000011Z",
                                  "ends_at": "2026-12-01T00:00:00.0000025Z"}}),
        )
        for name, window in cases:
          with self.subTest(name=name):
            candidate = json.loads(json.dumps(normal))
            candidate["window"] = window
            with self.assertRaisesRegex(keycloakctl_cli.Rejected, "invalid local run plan"):
              keycloakctl_cli.validate_run_plan_bytes(
                  keycloakctl_cli.canonical_json(candidate), candidate["profile"],
                  baseline_path.read_bytes(), projection_path.read_bytes(), config_raw)

  def test_full_creation_refuses_submicrosecond_window_ordering_before_run_state(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-submicrosecond-window-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        _, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        plan["window"] = {
            "starts_at": "2026-12-01T00:00:00.0000001Z",
            "ends_at": "2026-12-01T00:00:00.0000019Z",
            "cleanup_grace": {
                "starts_at": "2026-12-01T00:00:00.0000011Z",
                "ends_at": "2026-12-01T00:00:00.0000025Z"}}
        plan_path.write_bytes(keycloakctl_cli.canonical_json(plan))
        (root / ".gitignore").write_text("target/\\n", encoding="utf-8")
        (root / "tracked-source.txt").write_text("local source\\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked-source.txt"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--new-run",
              "--config", str(config_path), "--baseline", str(baseline_path),
              "--projection", str(projection_path), "--run-plan", str(plan_path)])
        self.assertEqual(2, result)
        self.assertEqual("", output.getvalue())
        self.assertIn("invalid local run plan", errors.getvalue())
        self.assertFalse((root / "target/keycloakctl/runs").exists())
        self.assertFalse((root / ".keycloakctl/run-ids").exists())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()

  def test_run_plan_schema_documents_shape_only_and_cli_enforces_window_order(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-run-plan-window-order-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        _, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        plan["window"] = {
            "starts_at": "2026-12-01T02:00:00Z",
            "ends_at": "2026-12-01T01:00:00Z",
            "cleanup_grace": {"starts_at": "2026-12-01T00:30:00Z",
                              "ends_at": "2026-12-01T00:15:00Z"}}
        plan_path.write_bytes(keycloakctl_cli.canonical_json(plan))
        schema = json.loads((root / "config/keycloakctl/issue74-local-run-plan.schema.json").read_bytes())
        intent_schema = json.loads((root / "config/keycloakctl/issue74-run-intent.schema.json").read_bytes())
        import jsonschema
        checker = keycloakctl_cli.strict_intent_format_checker(jsonschema)
        validator = jsonschema.Draft202012Validator(schema, format_checker=checker)
        self.assertEqual([], list(validator.iter_errors(plan)),
                         "the standalone schema validates shape and date-time format, not ordering")
        expected_boundary = (
            "This schema declares canonical UTC date-time syntax and the date-time format. Draft "
            "2020-12 format is an annotation unless consumers enable a format checker; consumers "
            "must enforce calendar validity. keycloakctl full enables its strict checker and "
            "enforces chronological interval relationships.")
        self.assertEqual(expected_boundary, schema["$defs"]["window"].get("description"))
        self.assertEqual(expected_boundary, intent_schema["$defs"]["window"].get("description"))
        with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
              patch.object(keycloakctl_cli, "perform_build") as build,
              patch.object(keycloakctl_cli, "perform_test") as test,
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--new-run",
              "--config", str(config_path), "--baseline", str(baseline_path),
              "--projection", str(projection_path), "--run-plan", str(plan_path)])
        self.assertEqual(2, result)
        self.assertEqual("", output.getvalue())
        self.assertIn("invalid local run plan", errors.getvalue())
        preflight.assert_not_called()
        build.assert_not_called()
        test.assert_not_called()
        self.assertFalse((root / "target/keycloakctl/runs").exists())
        self.assertFalse((root / ".keycloakctl/run-ids").exists())

  def test_runtime_rejects_empty_unsupported_and_non_live_remote_operation_scope(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-run-plan-remote-scope-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root):
        _, config_raw, baseline_path, projection_path = self._full_artifact_fixture(
            root, profile="readiness")
        plan_path = root / "target/keycloakctl-local-run-plan.json"
        plan = json.loads(plan_path.read_bytes())
        plan["schema_version"] = 2
        plan["planned_remote_operations"] = ["publish"]
        baseline_raw, projection_raw = baseline_path.read_bytes(), projection_path.read_bytes()
        self.assertEqual(["publish"], keycloakctl_cli.validate_run_plan_bytes(
            keycloakctl_cli.canonical_json(plan), "readiness", baseline_raw,
            projection_raw, config_raw)["planned_remote_operations"])
        for profile, operations in (("readiness", []), ("readiness", ["deploy"]),
                                    ("dev", ["publish"])):
          candidate = json.loads(json.dumps(plan))
          candidate["profile"] = profile
          candidate["planned_remote_operations"] = operations
          with self.subTest(profile=profile, operations=operations):
            with self.assertRaisesRegex(keycloakctl_cli.Rejected, "invalid local run plan"):
              keycloakctl_cli.validate_run_plan_bytes(keycloakctl_cli.canonical_json(candidate),
                  profile, baseline_raw, projection_raw, config_raw)

  def test_run_intent_schema_is_closed_and_formats_are_enforced(self):
    schema = json.loads((ROOT / "config/keycloakctl/issue74-run-intent.schema.json").read_bytes())
    plan_schema = json.loads((ROOT / "config/keycloakctl/issue74-local-run-plan.schema.json").read_bytes())
    import jsonschema
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator.check_schema(plan_schema)
    self.assertEqual("https://json-schema.org/draft/2020-12/schema", schema["$schema"])
    self.assertIs(schema["additionalProperties"], False)
    self.assertIn("remote_operations", schema["properties"])
    self.assertIn("schema-v4:", schema["properties"]["remote_operations"]["description"])
    self.assertIn("separately cleanup-scoped", schema["properties"]["remote_operations"]["description"])
    self.assertIn("cleanup_operations", schema["properties"])
    self.assertIn("remote_operations", plan_schema["properties"])
    self.assertIn("cleanup_operations", plan_schema["properties"])
    self.assertTrue(all("window" not in clause.get("then", {}).get("required", [])
                        for clause in schema["allOf"] if clause.get("if", {}).get("properties", {}).get("schema_version", {}).get("const") == 4))
    self.assertTrue(all("window" not in clause.get("then", {}).get("required", [])
                        for clause in plan_schema["allOf"] if clause.get("if", {}).get("properties", {}).get("schema_version", {}).get("const") == 4))
    checker = keycloakctl_cli.strict_intent_format_checker(jsonschema)
    self.assertIn("date-time", checker.checkers)
    self.assertIn("uri", checker.checkers)
    self.assertIs(checker.checkers["uri"], jsonschema.FormatChecker().checkers["uri"])
    validator = jsonschema.Draft202012Validator(schema, format_checker=checker)
    minimal = {
        "document_type": "keycloakctl-local-run-intent", "schema_version": 1,
        "run_id": "a" * 32, "profile": "readiness", "config_sha256": "a" * 64,
        "baseline_sha256": "b" * 64, "projection_sha256": "c" * 64,
        "run_plan_sha256": "d" * 64,
        "baseline_pointer": {"baseline_id": "base-1", "revision": 1, "sha256": "b" * 64},
        "target": {"tailscale_node_id": "node-1", "dns_name": "host.example.net",
                   "os_account": "operator"},
        "operations": ["local-preflight", "local-build", "local-test"], "case_ids": [],
        "assigned_operators": {"principals": ["operator@example.net"], "scope_ref": "scope/operators"},
        "window": {"starts_at": "2026-12-01T00:00:00Z", "ends_at": "2026-12-01T01:00:00Z",
                   "cleanup_grace": {"starts_at": "2026-12-01T01:00:00Z",
                                     "ends_at": "2026-12-01T01:15:00Z"}},
        "build_sha256": "e" * 64, "test_source_sha256": "f" * 64,
        "source_manifest_sha256": "1" * 64, "source_manifest_count": 1,
        "cli_helper_sha256": "2" * 64, "provider_image_id": "sha256:" + "3" * 64,
        "rp_fixture_image_id": "sha256:" + "4" * 64,
        "build_receipt_sha256": "5" * 64, "test_receipt_sha256": "6" * 64,
        "status": "verified", "scope": "local-only"}
    # Calendar validity is enforced by the CLI's registered strict checker,
    # while standalone Draft 2020-12 format remains annotation-only by default.
    invalid_calendar = json.loads(json.dumps(minimal))
    invalid_calendar["window"]["starts_at"] = "2026-02-30T00:00:00Z"
    self.assertEqual([], list(jsonschema.Draft202012Validator(schema).iter_errors(invalid_calendar)))
    self.assertTrue(list(validator.iter_errors(invalid_calendar)))
    self.assertEqual([], list(validator.iter_errors(minimal)))

    for index, mutation in enumerate((
        lambda item: item.update(extra="closed"),
        lambda item: item["window"].update(starts_at="yesterday"),
        lambda item: item.update(provider_image_id="sha256:" + "G" * 64),
        lambda item: item.update(source_manifest_count=True),
        lambda item: item.update(operations=["readiness", "deploy"]),
        lambda item: item.update(case_ids=["NEG-01"]),
        lambda item: item["case_ids"].append("LOGIN-01"),
        lambda item: item.update(operations=["readiness"]),
    )):
      candidate = json.loads(json.dumps(minimal))
      mutation(candidate)
      with self.subTest(index=index):
        self.assertTrue(list(validator.iter_errors(candidate)))
    intent_qualification = json.loads(json.dumps(minimal))
    intent_qualification["profile"] = "qualification"
    intent_qualification["case_ids"] = list(ArtifactValidationCliTest.CASE_IDS)
    self.assertEqual([], list(validator.iter_errors(intent_qualification)))
    intent_dev_with_all_cases = json.loads(json.dumps(intent_qualification))
    intent_dev_with_all_cases["profile"] = "dev"
    self.assertTrue(list(validator.iter_errors(intent_dev_with_all_cases)))

    from datetime import datetime, timezone
    readiness_operations = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
    qualification_operations = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"])
    readiness_intent_v4 = json.loads(json.dumps(minimal))
    readiness_intent_v4["schema_version"] = 4
    readiness_intent_v4.pop("window")
    readiness_intent_v4["remote_operations"] = readiness_operations
    readiness_intent_v4["cleanup_operations"] = ["teardown"]
    self.assertEqual([], list(validator.iter_errors(readiness_intent_v4)))
    cleanup_only_intent_v4 = json.loads(json.dumps(readiness_intent_v4))
    cleanup_only_intent_v4["remote_operations"] = []
    self.assertEqual([], list(validator.iter_errors(cleanup_only_intent_v4)))
    keycloakctl_cli.validate_run_intent_document(cleanup_only_intent_v4)
    qualification_intent_v4 = json.loads(json.dumps(readiness_intent_v4))
    qualification_intent_v4["profile"] = "qualification"
    qualification_intent_v4["case_ids"] = list(ArtifactValidationCliTest.CASE_IDS)
    qualification_intent_v4["remote_operations"] = qualification_operations
    self.assertEqual([], list(validator.iter_errors(qualification_intent_v4)))
    for candidate in (
        dict(readiness_intent_v4, remote_operations=list(reversed(readiness_operations))),
        dict(readiness_intent_v4, remote_operations=readiness_operations + ["teardown"]),
        dict(readiness_intent_v4, remote_operations=qualification_operations),
        dict(qualification_intent_v4, remote_operations=readiness_operations),
        dict(readiness_intent_v4, window=minimal["window"]),
        dict(readiness_intent_v4, planned_remote_operations=["publish"]),
        dict(readiness_intent_v4, cleanup_operations=["publish"]),
        dict(readiness_intent_v4, profile="dev"),
    ):
      with self.subTest(v4_intent=candidate):
        self.assertTrue(list(validator.iter_errors(candidate)))
    fixed_time = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
    plan_schema_validator = jsonschema.Draft202012Validator(
        plan_schema, format_checker=keycloakctl_cli.strict_intent_format_checker(jsonschema))
    plan_value = {"document_type": "keycloakctl-local-run-plan", "schema_version": 1,
                  "profile": "readiness", "scope": "local-only",
                  "operations": ["local-preflight", "local-build", "local-test"], "case_ids": [],
                  "assigned_operators": {"principals": ["opaque-operator"], "scope_ref": "opaque-scope"},
                  "window": {"starts_at": fixed_time.isoformat().replace("+00:00", "Z"),
                             "ends_at": (fixed_time.replace(year=fixed_time.year + 1)).isoformat().replace("+00:00", "Z"),
                             "cleanup_grace": {"starts_at": (fixed_time.replace(year=fixed_time.year + 1)).isoformat().replace("+00:00", "Z"),
                                               "ends_at": (fixed_time.replace(year=fixed_time.year + 1, month=12)).isoformat().replace("+00:00", "Z")}}}
    self.assertEqual([], list(plan_schema_validator.iter_errors(plan_value)))
    versioned_plan = json.loads(json.dumps(plan_value))
    versioned_plan["schema_version"] = 2
    versioned_plan["planned_remote_operations"] = ["publish"]
    v3_plan = json.loads(json.dumps(plan_value))
    v3_plan["schema_version"] = 3
    v3_plan.pop("window")
    v3_plan["planned_remote_operations"] = ["publish", "deploy"]
    self.assertEqual([], list(plan_schema_validator.iter_errors(v3_plan)))
    v4_plan = json.loads(json.dumps(plan_value))
    v4_plan["schema_version"] = 4
    v4_plan.pop("window")
    readiness_operations = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["readiness"])
    qualification_operations = list(keycloakctl_cli.REMOTE_OPERATIONS_BY_PROFILE["qualification"])
    readiness_v4 = dict(v4_plan, remote_operations=readiness_operations,
                         cleanup_operations=["teardown"])
    self.assertEqual([], list(plan_schema_validator.iter_errors(readiness_v4)))
    for candidate in (dict(v4_plan, remote_operations=[]),
                      dict(v4_plan, remote_operations=["publish"]),
                      dict(v4_plan, remote_operations=list(reversed(readiness_operations))),
                      dict(v4_plan, remote_operations=readiness_operations + ["teardown"]),
                      dict(v4_plan, remote_operations=qualification_operations),
                      dict(v4_plan, window=plan_value["window"]),
                      dict(v4_plan, planned_remote_operations=["publish"]),
                      dict(v4_plan, cleanup_operations=["publish"]),
                      dict(v4_plan, profile="dev")):
      self.assertTrue(list(plan_schema_validator.iter_errors(candidate)))
    v4_qualification = dict(v4_plan, profile="qualification",
                            case_ids=list(ArtifactValidationCliTest.CASE_IDS),
                            remote_operations=qualification_operations,
                            cleanup_operations=["teardown"])
    self.assertEqual([], list(plan_schema_validator.iter_errors(v4_qualification)))
    for candidate in (dict(v4_qualification, case_ids=[]),
                      dict(v4_qualification, remote_operations=readiness_operations),
                      dict(v4_qualification, remote_operations=qualification_operations + ["unknown"])):
      self.assertTrue(list(plan_schema_validator.iter_errors(candidate)))
    for bad_scope, bad_profile in (([], "readiness"), (["deploy"], "readiness"),
                                   (["publish"], "dev")):
      candidate = json.loads(json.dumps(v3_plan))
      candidate["planned_remote_operations"] = bad_scope
      candidate["profile"] = bad_profile
      with self.subTest(versioned_plan=candidate):
        self.assertTrue(list(plan_schema_validator.iter_errors(candidate)))
    versioned_intent = json.loads(json.dumps(minimal))
    versioned_intent["schema_version"] = 2
    versioned_intent["planned_remote_operations"] = ["publish"]
    self.assertEqual([], list(validator.iter_errors(versioned_intent)))
    versioned_intent_v4 = json.loads(json.dumps(minimal))
    versioned_intent_v4["schema_version"] = 4
    versioned_intent_v4.pop("window")
    versioned_intent_v4["remote_operations"] = readiness_operations
    versioned_intent_v4["cleanup_operations"] = ["teardown"]
    self.assertEqual([], list(validator.iter_errors(versioned_intent_v4)))
    qualification_intent_v4 = json.loads(json.dumps(versioned_intent_v4))
    qualification_intent_v4["profile"] = "qualification"
    qualification_intent_v4["case_ids"] = list(ArtifactValidationCliTest.CASE_IDS)
    qualification_intent_v4["remote_operations"] = qualification_operations
    self.assertEqual([], list(validator.iter_errors(qualification_intent_v4)))
    for candidate in (
        dict(versioned_intent_v4, remote_operations=list(reversed(readiness_operations))),
        dict(versioned_intent_v4, remote_operations=readiness_operations + ["teardown"]),
        dict(versioned_intent_v4, remote_operations=qualification_operations),
        dict(qualification_intent_v4, remote_operations=readiness_operations),
        dict(versioned_intent_v4, window=minimal["window"]),
        dict(versioned_intent_v4, planned_remote_operations=["publish"]),
        dict(versioned_intent_v4, profile="dev"),
    ):
      with self.subTest(versioned_intent_v4=candidate):
        self.assertTrue(list(validator.iter_errors(candidate)))
    window_paths = (
        ("starts_at",), ("ends_at",), ("cleanup_grace", "starts_at"),
        ("cleanup_grace", "ends_at"))
    invalid_window_values = (
        "2026-12-01T00:00:00+00:00",
    )
    for path in window_paths:
      for value in invalid_window_values:
        candidate = json.loads(json.dumps(plan_value))
        target = candidate["window"]
        for key in path[:-1]:
          target = target[key]
        target[path[-1]] = value
        with self.subTest(profile="plan", path=path, value=value):
          self.assertTrue(list(plan_schema_validator.iter_errors(candidate)))
          schema_only = jsonschema.Draft202012Validator(plan_schema)
          self.assertTrue(list(schema_only.iter_errors(candidate)))

    # Draft 2020-12 treats format as annotation unless a consumer installs a
    # checker; the bounded runtime parser must remain the calendar authority.
    invalid_calendar_value = "2026-02-30T00:00:00Z"
    default_format_validator = jsonschema.Draft202012Validator(plan_schema)
    for path in window_paths:
      candidate = json.loads(json.dumps(plan_value))
      target = candidate["window"]
      for key in path[:-1]:
        target = target[key]
      target[path[-1]] = invalid_calendar_value
      with self.subTest(profile="plan-default-format", path=path):
        self.assertEqual([], list(default_format_validator.iter_errors(candidate)))
        self.assertTrue(list(plan_schema_validator.iter_errors(candidate)))
        with self.assertRaises(ValueError):
          keycloakctl_cli.parse_intent_datetime(invalid_calendar_value)

    for path in window_paths:
      for value in invalid_window_values:
        candidate = json.loads(json.dumps(minimal))
        target = candidate["window"]
        for key in path[:-1]:
          target = target[key]
        target[path[-1]] = value
        with self.subTest(profile="intent", path=path, value=value):
          self.assertTrue(list(validator.iter_errors(candidate)))

    precise_window_value = "2026-12-01T00:00:00.0000007Z"
    for path in window_paths:
      plan_candidate = json.loads(json.dumps(plan_value))
      plan_target = plan_candidate["window"]
      for key in path[:-1]:
        plan_target = plan_target[key]
      plan_target[path[-1]] = precise_window_value
      self.assertEqual([], list(plan_schema_validator.iter_errors(plan_candidate)))
      self.assertTrue(
          keycloakctl_cli.parse_intent_datetime(precise_window_value)[1] > 0)

      intent_candidate = json.loads(json.dumps(minimal))
      intent_target = intent_candidate["window"]
      for key in path[:-1]:
        intent_target = intent_target[key]
      intent_target[path[-1]] = precise_window_value
      self.assertEqual([], list(validator.iter_errors(intent_candidate)))

    for profile in ("dev", "ci", "readiness", "qualification"):
      profile_plan = json.loads(json.dumps(plan_value))
      profile_plan["profile"] = profile
      profile_plan["case_ids"] = list(ArtifactValidationCliTest.CASE_IDS) if profile == "qualification" else []
      self.assertEqual([], list(plan_schema_validator.iter_errors(profile_plan)), profile)
    dev_with_all_cases = json.loads(json.dumps(plan_value))
    dev_with_all_cases["profile"] = "dev"
    dev_with_all_cases["case_ids"] = list(ArtifactValidationCliTest.CASE_IDS)
    self.assertTrue(list(plan_schema_validator.iter_errors(dev_with_all_cases)))
    qualification_plan = json.loads(json.dumps(plan_value))
    qualification_plan["profile"] = "qualification"
    qualification_plan["case_ids"] = list(ArtifactValidationCliTest.CASE_IDS)
    self.assertEqual([], list(plan_schema_validator.iter_errors(qualification_plan)))
    for profile, cases in (("qualification", []), ("ci", list(ArtifactValidationCliTest.CASE_IDS))):
      intent_profile_mismatch = json.loads(json.dumps(minimal))
      intent_profile_mismatch["profile"] = profile
      intent_profile_mismatch["case_ids"] = cases
      self.assertTrue(list(validator.iter_errors(intent_profile_mismatch)), profile)

    for value in ("2026-12-01T00:00:00+99:99", "2026-12-01T00:00:00+01:99",
                  "2026-12-01T00:00:00+00:00", "2026-12-01T00:00:00+01:00"):
      with self.subTest(date_time=value):
        with self.assertRaises(ValueError):
          keycloakctl_cli.parse_intent_datetime(value)
        with self.assertRaises(Exception):
          checker.check(value, "date-time")
    checker.check("https://example.net:8443/path", "uri")
    for value in ("bad space", "https://example.net:bad/"):
      with self.subTest(uri=value):
        with self.assertRaises(Exception):
          checker.check(value, "uri")

    self.assertGreater(
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00Z"),
        keycloakctl_cli.parse_intent_datetime("2026-11-30T23:59:59Z"))
    self.assertGreater(
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.123456Z"),
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.123455Z"))
    self.assertGreater(
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.0000008Z"),
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.0000001Z"))
    self.assertGreater(
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.0000008Z"),
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.0000001Z"))
    self.assertLess(
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.0000011Z"),
        keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00.0000019Z"))

    with self.assertRaises(ValueError):
      keycloakctl_cli.parse_intent_datetime("2026-12-01T00:00:00")

  def test_public_full_rejects_tampered_sealed_hashes_before_local_phases(self):
    fields = ("build_sha256", "test_source_sha256", "cli_helper_sha256", "build_receipt_sha256",
              "test_receipt_sha256", "provider_image_id", "rp_fixture_image_id")
    for field in fields:
      with self.subTest(field=field), tempfile.TemporaryDirectory(
          prefix="keycloakctl-full-intent-hash-") as temporary:
        root = Path(temporary)
        with patch.object(keycloakctl_cli, "ROOT", root), \
             patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
                 "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                                "engine": {"enum": ["podman", "docker"]}}}):
          config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
          config_path = root / "runtime.json"
          config_path.write_bytes(config_raw)
          (root / ".gitignore").write_text("target/\n", encoding="utf-8")
          subprocess.run(["git", "init", "-q", str(root)], check=True)
          subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
          subprocess.run(["git", "-C", str(root), "-c", "user.email=test@example.invalid",
                          "-c", "user.name=Test", "commit", "-qm", "fixture"], check=True)
          state = keycloakctl_cli.create_run(config, config_raw=config_raw)
          build = {"version": 1, "run_id": state["run_id"], "status": "complete",
                   "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
          test = {"version": 1, "run_id": state["run_id"], "status": "complete",
                  "test_source_sha256": "a" * 64}
          with (patch.object(keycloakctl_cli, "perform_local_preflight"),
                patch.object(keycloakctl_cli, "perform_build"),
                patch.object(keycloakctl_cli, "perform_test"),
                patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
                patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as first_errors):
            first = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
          self.assertEqual(0, first, first_errors.getvalue())

          run_dir = root / "target/keycloakctl/runs" / state["run_id"]
          intent_path, manifest_path = run_dir / "run-intent.json", run_dir / "source-manifest.json"
          original_intent = intent_path.read_bytes()
          manifest_before = manifest_path.read_bytes()
          malformed = "not-a-sha256"
          different_valid = ("sha256:" + "b" * 64 if field.endswith("image_id") else "b" * 64)
          for tampered_value in (malformed, different_valid):
            with self.subTest(field=field, value=tampered_value):
              intent = json.loads(original_intent)
              intent[field] = tampered_value
              if tampered_value == different_valid:
                pattern = r"\Asha256:[0-9a-f]{64}\Z" if field.endswith("image_id") else r"\A[0-9a-f]{64}\Z"
                self.assertRegex(tampered_value, pattern)
                self.assertNotEqual(original_intent, keycloakctl_cli.canonical_json(intent))
              tampered_intent = keycloakctl_cli.canonical_json(intent)
              intent_path.write_bytes(tampered_intent)
              with (patch.object(keycloakctl_cli, "perform_local_preflight") as preflight,
                    patch.object(keycloakctl_cli, "perform_build") as build_phase,
                    patch.object(keycloakctl_cli, "perform_test") as test_phase,
                    patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
                    patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
                result = self._run_full_with_artifacts(state, config_path, baseline_path, projection_path)
              self.assertEqual(2, result)
              self.assertIn("run-intent readback conflict", errors.getvalue())
              preflight.assert_not_called()
              build_phase.assert_not_called()
              test_phase.assert_not_called()
              self.assertEqual(tampered_intent, intent_path.read_bytes())
              self.assertEqual(manifest_before, manifest_path.read_bytes())

  def test_public_full_new_run_accepts_exact_pretty_config_bytes(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-raw-config-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config = {"version": 1, "profile": "dev", "engine": "podman"}
        config_raw = (json.dumps(config, indent=2) + "\n").encode("ascii")
        config_path = root / "config.json"
        config_path.write_bytes(config_raw)
        _, _, baseline_path, projection_path = self._full_artifact_fixture(root, config_raw)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
        build = {"version": 1, "run_id": "", "status": "complete",
                 "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": "", "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test = {"version": 1, "run_id": "", "status": "complete",
                "test_source_sha256": "a" * 64}
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test"),
              patch.object(keycloakctl_cli, "read_build_bundle", side_effect=lambda state: {
                  **build, "run_id": state["run_id"]}),
              patch.object(keycloakctl_cli, "read_test_receipt", side_effect=lambda state, _bundle: {
                  **test, "run_id": state["run_id"]}),
              redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--new-run",
                                         "--config", str(config_path),
                                         "--baseline", str(baseline_path),
                                         "--projection", str(projection_path), "--run-plan",
                                         str(root / "target/keycloakctl-local-run-plan.json")])
        self.assertEqual(0, result, errors.getvalue())
        run_id = output.getvalue().splitlines()[0]
        self.assertRegex(run_id, r"\A[0-9a-f]{32}\Z")
        with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_id)) as directory:
          manifest = keycloakctl_cli.parse_json(keycloakctl_cli.read_regular("manifest.json", dir_fd=directory))
        self.assertEqual(sha256(config_raw).hexdigest(), manifest["config_sha256"])

  def test_public_full_cli_runs_local_steps_and_seals_intent_without_live_flag(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-local-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        config = {"version": 1, "profile": "dev", "engine": "podman"}
        config_path = root / "config.json"
        config_raw = keycloakctl_cli.canonical_json(config)
        config_path.write_bytes(config_raw)
        _, _, baseline_path, projection_path = self._full_artifact_fixture(root, config_raw)
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        tracked = root / "tracked-source.txt"
        tracked.write_text("committed source\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "tracked-source.txt"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
        tracked.write_text("dirty tracked source\n", encoding="utf-8")
        untracked = root / "untracked-build-input.bin"
        untracked.write_bytes(b"build input sentinel bytes")
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        build = {"version": 1, "run_id": state["run_id"], "status": "complete",
                 "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test = {"version": 1, "run_id": state["run_id"], "status": "complete",
                "test_source_sha256": "a" * 64}
        calls = []
        actual_validator = keycloakctl_cli.validate_full_intent_input_selection
        with (patch.object(keycloakctl_cli, "validate_full_intent_input_selection",
                           side_effect=lambda *a, **kw: (calls.append("validator"), actual_validator(*a, **kw))[1]),
              patch.object(keycloakctl_cli, "perform_local_preflight", side_effect=lambda *a: calls.append("preflight")),
              patch.object(keycloakctl_cli, "perform_build", side_effect=lambda *a: calls.append("build")),
              patch.object(keycloakctl_cli, "perform_test", side_effect=lambda *a: calls.append("test")),
              patch.object(keycloakctl_cli, "perform_preflight", side_effect=AssertionError("remote preflight reached")),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              patch.object(keycloakctl_cli, "attempt_phase", side_effect=AssertionError("phase dispatcher used")),
              redirect_stdout(io.StringIO()) as output):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--run-id", state["run_id"],
                                         "--config", str(config_path),
                                         "--baseline", str(baseline_path),
                                         "--projection", str(projection_path), "--run-plan",
                                         str(root / "target/keycloakctl-local-run-plan.json")])
        self.assertEqual(0, result)
        self.assertEqual(["preflight", "build", "test"], calls)
        self.assertIn("no remote operations performed", output.getvalue())
        with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as run_directory:
          receipt = keycloakctl_cli.parse_json(keycloakctl_cli.read_regular("run-intent.json", dir_fd=run_directory))
        self.assertEqual("local-only", receipt["scope"])
        self.assertEqual("verified", receipt["status"])
        self.assertEqual(sha256(keycloakctl_cli.canonical_json(build)).hexdigest(), receipt["build_sha256"])
        self.assertEqual(test["test_source_sha256"], receipt["test_source_sha256"])
        self.assertEqual(14, receipt["source_manifest_count"])
        with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", state["run_id"])) as run_directory:
          source_raw = keycloakctl_cli.read_regular("source-manifest.json", dir_fd=run_directory)
          source = keycloakctl_cli.parse_json(source_raw)
        self.assertEqual(receipt["source_manifest_sha256"], sha256(source_raw).hexdigest())
        files = {entry["path"]: entry for entry in source["files"]}
        self.assertEqual({".gitignore", "tracked-source.txt", "untracked-build-input.bin", "config.json",
                          "keycloakctl",                          "scripts/keycloakctl_cli.py", "scripts/keycloakctl_source.py",
                          "config/keycloakctl/config.schema.json",
                          "config/keycloakctl/issue74-artifact.schema.json",
                          "config/keycloakctl/issue66-case-projection.json",
                          "config/keycloakctl/issue74-run-intent.schema.json",
                          "config/keycloakctl/issue74-local-run-plan.schema.json",
                          "config/keycloakctl/issue74-deploy-plan.schema.json",
                          "target/keycloakctl-local-run-plan.json"}, set(files))
        self.assertEqual("0644", files["tracked-source.txt"]["mode"])
        self.assertEqual(sha256(b"dirty tracked source\n").hexdigest(), files["tracked-source.txt"]["sha256"])
        self.assertEqual(sha256(b"build input sentinel bytes").hexdigest(), files["untracked-build-input.bin"]["sha256"])
        self.assertNotIn(b"build input sentinel bytes", source_raw)
        self.assertNotIn(b"dirty tracked source", source_raw)
        self.assertEqual(0o600, (root / "target/keycloakctl/runs" / state["run_id"] / "source-manifest.json").stat().st_mode & 0o777)
        (root / "target/keycloakctl/runs/generated-output.txt").write_text("generated", encoding="utf-8")
        self.assertNotIn("target/keycloakctl/runs/generated-output.txt", files)
        intent_path = root / "target/keycloakctl/runs" / state["run_id"] / "run-intent.json"
        intent_raw = intent_path.read_bytes()
        manifest_path = root / "target/keycloakctl/runs" / state["run_id"] / "source-manifest.json"
        manifest_path.write_bytes(b"{}\\n")
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test"),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as conflict_errors):
          conflict_result = keycloakctl_cli.main(["full", "--profile", "dev", "--run-id", state["run_id"],
                                                  "--config", str(config_path),
                                                  "--baseline", str(baseline_path),
                                                  "--projection", str(projection_path), "--run-plan",
                                                  str(root / "target/keycloakctl-local-run-plan.json")])
        self.assertEqual(2, conflict_result)
        self.assertIn("run-intent readback conflict", conflict_errors.getvalue())
        self.assertEqual(b"{}\\n", manifest_path.read_bytes())
        self.assertEqual(intent_raw, intent_path.read_bytes())
        with self.assertRaises(SystemExit):
          keycloakctl_cli.main(["full", "--profile", "readiness", "--new-run"])
        with self.assertRaises(SystemExit):
          keycloakctl_cli.main(["full", "--profile", "dev", "--run-id", state["run_id"], "--allow-live"])

  def test_public_full_runs_against_snapshot_when_worktree_changes_during_local_phases(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-source-change-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        tracked = root / "tracked.txt"
        tracked.write_text("stable\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked.txt"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
        config = {"version": 1, "profile": "dev", "engine": "podman"}
        config_path = root / "config.json"
        config_raw = keycloakctl_cli.canonical_json(config)
        config_path.write_bytes(config_raw)
        _, _, baseline_path, projection_path = self._full_artifact_fixture(root, config_raw)
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        untracked = root / "input.txt"
        untracked.write_text("before\n", encoding="utf-8")
        build = {"version": 1, "run_id": state["run_id"], "status": "complete",
                 "images": {"provider": {"image_id": "sha256:" + "1" * 64},
                            "rp-fixture": {"image_id": "sha256:" + "2" * 64}},
                 "receipt": {"version": 1, "run_id": state["run_id"], "status": "complete"},
                 "records": {"provider": {"image_id": "sha256:" + "1" * 64},
                             "rp-fixture": {"image_id": "sha256:" + "2" * 64}}}
        test = {"version": 1, "run_id": state["run_id"], "status": "complete",
                "test_source_sha256": "a" * 64}
        def mutate_inputs(*_args):
          tracked.write_text("changed\n", encoding="utf-8")
          untracked.write_text("after\n", encoding="utf-8")
          config_path.write_bytes(b"changed config bytes\n")
          baseline_path.write_bytes(b"changed baseline bytes\n")
          projection_path.write_bytes(b"changed projection bytes\n")
          (root / "target/keycloakctl-local-run-plan.json").write_bytes(b"changed plan bytes\n")
        with (patch.object(keycloakctl_cli, "perform_local_preflight"),
              patch.object(keycloakctl_cli, "perform_build"),
              patch.object(keycloakctl_cli, "perform_test", side_effect=mutate_inputs),
              patch.object(keycloakctl_cli, "read_build_bundle", return_value=build),
              patch.object(keycloakctl_cli, "read_test_receipt", return_value=test),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--run-id", state["run_id"],
                                         "--config", str(config_path),
                                         "--baseline", str(baseline_path),
                                         "--projection", str(projection_path), "--run-plan",
                                         str(root / "target/keycloakctl-local-run-plan.json")])
        self.assertEqual(0, result, errors.getvalue())
        self.assertEqual("changed\n", tracked.read_text())
        self.assertEqual("after\n", untracked.read_text())
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        source = json.loads((run_dir / "source-manifest.json").read_bytes())
        files = {entry["path"]: entry for entry in source["files"]}
        self.assertEqual(sha256(b"stable\n").hexdigest(), files["tracked.txt"]["sha256"])
        self.assertEqual(sha256(b"before\n").hexdigest(), files["input.txt"]["sha256"])
        self.assertTrue((run_dir / "run-intent.json").is_file())

  def test_public_full_local_phases_use_the_validated_input_snapshot(self):
    with tempfile.TemporaryDirectory(prefix="keycloakctl-full-snapshot-boundary-") as temporary:
      root = Path(temporary)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_schema", return_value={"required": ["version", "profile"],
               "properties": {"version": {"const": 1}, "profile": {"enum": ["dev", "ci"]},
                              "engine": {"enum": ["podman", "docker"]}}}):
        (root / ".gitignore").write_text("target/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        tracked = root / "tracked.txt"
        tracked.write_text("snapshot bytes\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", ".gitignore", "tracked.txt"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
        config, config_raw, baseline_path, projection_path = self._full_artifact_fixture(root)
        config_path = root / "runtime.json"
        config_path.write_bytes(config_raw)
        state = keycloakctl_cli.create_run(config, config_raw=config_raw)
        untracked = root / "input.txt"
        untracked.write_text("untracked snapshot bytes\n", encoding="utf-8")
        observed = []

        def preflight(_config, _profile):
          self.assertNotEqual(root, keycloakctl_cli.ROOT)
          self.assertEqual("snapshot bytes\n", (keycloakctl_cli.ROOT / "tracked.txt").read_text())
          self.assertEqual("untracked snapshot bytes\n", (keycloakctl_cli.ROOT / "input.txt").read_text())
          # Mutate the live tree after snapshot creation, at the phase boundary.
          tracked.write_text("live changed bytes\n", encoding="utf-8")
          untracked.write_text("live changed untracked bytes\n", encoding="utf-8")
          observed.append("preflight")

        def build_phase(run_state, _config):
          self.assertEqual("snapshot bytes\n", (keycloakctl_cli.ROOT / "tracked.txt").read_text())
          run_id = run_state["run_id"]
          records = {name: {"version": 1, "run_id": run_id, "status": "verified",
              "image_id": "sha256:" + ("1" if name == "provider" else "2") * 64,
              "source_sha256": "c" * 64, "config_sha256": run_state["config_sha256"]}
              for name in ("provider", "rp-fixture")}
          receipt = {"version": 1, "run_id": run_id, "status": "complete", "images": records}
          with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_id)) as directory:
            for name, record in records.items():
              keycloakctl_cli.write_exclusive(directory, f"{name}.json", keycloakctl_cli.canonical_json(record))
            keycloakctl_cli.write_exclusive(directory, "build.json", keycloakctl_cli.canonical_json(receipt))
          observed.append("build")

        def test_phase(run_state, _config):
          self.assertEqual("snapshot bytes\n", (keycloakctl_cli.ROOT / "tracked.txt").read_text())
          bundle = keycloakctl_cli.read_build_bundle(run_state)
          receipt = {"version": 2, "run_id": run_state["run_id"], "status": "complete",
              "build_sha256": bundle["digest"], "test_source_sha256": "a" * 64,
              "config_sha256": run_state["config_sha256"],
              "provider_image_id": bundle["records"]["provider"]["image_id"],
              "steps": [{"name": name, "status": "pass"} for name in keycloakctl_cli.TEST_STEPS]}
          with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_state["run_id"])) as directory:
            keycloakctl_cli.write_exclusive(directory, "test.json", keycloakctl_cli.canonical_json(receipt))
          observed.append("test")

        with (patch.object(keycloakctl_cli, "perform_local_preflight", side_effect=preflight),
              patch.object(keycloakctl_cli, "perform_build", side_effect=build_phase),
              patch.object(keycloakctl_cli, "perform_test", side_effect=test_phase),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
          result = keycloakctl_cli.main(["full", "--profile", "dev", "--run-id", state["run_id"],
              "--config", str(config_path), "--baseline", str(baseline_path),
              "--projection", str(projection_path), "--run-plan",
              str(root / "target/keycloakctl-local-run-plan.json")])

        self.assertEqual(["preflight", "build", "test"], observed)
        self.assertEqual(0, result, errors.getvalue())
        self.assertEqual("live changed bytes\n", tracked.read_text())
        self.assertEqual("live changed untracked bytes\n", untracked.read_text())
        run_dir = root / "target/keycloakctl/runs" / state["run_id"]
        source_manifest = json.loads((run_dir / "source-manifest.json").read_bytes())
        captured = {entry["path"]: entry for entry in source_manifest["files"]}
        self.assertEqual(sha256(b"snapshot bytes\n").hexdigest(), captured["tracked.txt"]["sha256"])
        self.assertEqual(sha256(b"untracked snapshot bytes\n").hexdigest(), captured["input.txt"]["sha256"])
        self.assertTrue((run_dir / "build.json").is_file())
        self.assertTrue((run_dir / "test.json").is_file())
        self.assertTrue((run_dir / "run-intent.json").is_file())
        self.assertTrue((run_dir / "full-seal-marker.json").is_file())


class KeycloakctlTest(unittest.TestCase):
  def setUp(self):
    scratch = tempfile.TemporaryDirectory(prefix="keycloakctl-test-")
    self.addCleanup(scratch.cleanup)
    self.cwd = Path(scratch.name)
    self.repo = self.cwd / "repo"
    self.repo.mkdir()
    (self.repo / "scripts").mkdir()
    self.bin = self.cwd / "bin"
    self.bin.mkdir()
    fake_maven = self.bin / "mvn"
    fake_maven.write_text(
        "#!/bin/sh\n"
        "if [ -f target/surefire-reports/TEST-fixture.xml ]; then\n"
        "  touch target/surefire-reports/TEST-fixture.xml\n"
        "fi\n"
        "exit 0\n", encoding="utf-8")
    fake_maven.chmod(0o755)
    shutil.copy2(ROOT / "keycloakctl", self.repo)
    (self.repo / "requirements").mkdir()
    shutil.copy2(ROOT / "requirements/issue8-oidc.lock",
                 self.repo / "requirements/issue8-oidc.lock")
    (self.repo / "container/rp-fixture").mkdir(parents=True)
    shutil.copy2(ROOT / "container/Dockerfile", self.repo / "container/Dockerfile")
    shutil.copy2(ROOT / "container/rp-fixture/Dockerfile", self.repo / "container/rp-fixture/Dockerfile")
    shutil.copy2(ROOT / "scripts/oidc_rp_fixture.py", self.repo / "scripts/oidc_rp_fixture.py")
    for relative in ("scripts/keycloakctl_local_gates.py",):
      shutil.copy2(ROOT / relative, self.repo / relative)
    for module in ROOT.glob("scripts/keycloakctl*.py"):
      shutil.copy2(module, self.repo / "scripts")

    subprocess.run(["git", "-C", str(self.repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "Acceptance Test"], check=True)
    subprocess.run(["git", "-C", str(self.repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "fixture"], check=True)
    if (ROOT / "config/keycloakctl").is_dir():
      shutil.copytree(ROOT / "config/keycloakctl", self.repo / "config/keycloakctl")
    python311 = shutil.which("python3.11")
    self.env = {
        "HOME": str(self.cwd),
        "PATH": os.pathsep.join(filter(None, [str(self.bin),
                                                   str(Path(python311).parent) if python311 else None,
                                                   str(Path(sys.executable).absolute().parent), os.defpath])),
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(self.cwd),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
    }

  def refresh_surefire_reports(self, root):
    for report in (root / "target/surefire-reports").glob("TEST-*.xml"):
      os.utime(report, None)

  def test_acceptance_entrypoint_records_preflight_failure_without_legacy_lifecycle_dispatch(self):
    marker = self.cwd / "lifecycle-run-invoked"
    lifecycle_script = self.repo / "scripts/lifecycle.py"
    lifecycle_script.write_text("\n".join((
        "from pathlib import Path",
        "def fingerprint_source(include_build_artifacts=False): return {}",
        "def local_source_provenance(root=None): return {'source_revision': '0' * 40, 'worktree_clean': True, 'worktree_diff_sha256': '0' * 64, 'worktree_untracked_file_count': 0}",
        "def run_python_tests(): return 0",
        "def verify_surefire(): return 0",
        "def verify_provider(): return 0",
        "def _image_inventory(engine): return set()",
        "def _cleanup_owned_images(engine, baseline_ids, run_id, **kwargs): return {'status': 'pass', 'inconclusive_image_count': 0}",
        "if __name__ == '__main__':",
        f"  Path({str(marker)!r}).write_text(' '.join(__import__('sys').argv[1:]))",
        "  raise SystemExit(0)",
        "")), encoding="utf-8")
    (self.repo / "scripts/keycloakctl_source.py").write_text("\n".join((
        "IMAGE_BUILD_ARTIFACTS_BY_TARGET = {'runtime': ('artifact.jar',)}",
        "PROVIDER_IMAGE_NAME = 'localhost/decent-keycloak/provider'",
        "def fingerprint_source(**kwargs): return {'image_source_sha256': '0' * 64}",
        "def local_source_provenance(root=None): return {'source_revision': '0' * 40, 'worktree_clean': True, 'worktree_diff_sha256': '0' * 64, 'worktree_untracked_file_count': 0}",
        "def java_21_runtime(output): return True",
        "")), encoding="utf-8")
    self.install_fixture_test()
    self.write_java_acceptance_artifacts(self.repo)
    fake_java = self.bin / "java"
    fake_java.write_text(
        "\n".join((
            "#!/bin/sh",
            "echo 'openjdk version \\\"17.0.1\\\" 2024-01-16' >&2",
            "exit 0",
            "")),
        encoding="utf-8")
    fake_java.chmod(0o755)

    result = self.cli("acceptance", "--profile", "offline")

    self.assertEqual(2, result.returncode)
    self.assertIn("acceptance stage failed (preflight); receipt:", result.stderr)
    self.assertFalse(marker.exists(), "keycloakctl acceptance must own stages instead of delegating lifecycle profile run")
    receipt_path = Path(result.stderr.strip().split("receipt: ", 1)[1])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    self.assertEqual("offline", receipt["profile"])
    self.assertEqual("failed", receipt["status"])
    self.assertEqual([("preflight", "fail"), ("cleanup", "not_run")],
                     [(stage["name"], stage["status"]) for stage in receipt["stages"]])

  def test_acceptance_image_smoke_checks_images_and_runtime(self):
    state = {"run_id": "a" * 32, "config_sha256": "c" * 64}
    config = {"engine": "podman"}
    bundle = {"records": {
        "provider": {"image_id": "sha256:" + "1" * 64,
                      "source_sha256": "b" * 64, "config_sha256": "c" * 64},
        "rp-fixture": {"image_id": "sha256:" + "2" * 64,
                        "source_sha256": "b" * 64, "config_sha256": "c" * 64},
    }}
    completed = subprocess.CompletedProcess([], 0,
        "Keycloak 26.8.0\nJVM: 21.0.12.1\n", "")
    with (patch.object(keycloakctl_cli, "read_build_bundle", return_value=bundle),
          patch.object(keycloakctl_cli, "build_source_digest", return_value="b" * 64),
          patch.object(keycloakctl_cli, "verify_image_id", return_value=True) as verify,
          patch.object(keycloakctl_cli.subprocess, "run", return_value=completed) as run):
      keycloakctl_cli.perform_acceptance_image_smoke(state, config)

    self.assertEqual(2, verify.call_count)
    self.assertEqual(["podman", "run", "--rm", "--network=none", "--entrypoint",
                      "/opt/keycloak/bin/kc.sh", bundle["records"]["provider"]["image_id"],
                      "--version"], run.call_args.args[0])

  def test_acceptance_fixture_smoke_runs_smoke_and_service_help(self):
    state = {"run_id": "a" * 32, "config_sha256": "c" * 64}
    config = {"engine": "podman"}
    bundle = {"records": {
        "provider": {"image_id": "sha256:" + "1" * 64,
                      "source_sha256": "b" * 64, "config_sha256": "c" * 64},
        "rp-fixture": {"image_id": "sha256:" + "2" * 64,
                        "source_sha256": "b" * 64, "config_sha256": "c" * 64},
    }}
    results = [subprocess.CompletedProcess([], 0, "RP fixture smoke passed\n", ""),
        subprocess.CompletedProcess([], 0,
            "--serve --issuer --client-id --public-origin --route-prefix --bind-host --port", "")]
    with (patch.object(keycloakctl_cli, "read_build_bundle", return_value=bundle),
          patch.object(keycloakctl_cli, "build_source_digest", return_value="b" * 64),
          patch.object(keycloakctl_cli, "verify_image_id", return_value=True),
          patch.object(keycloakctl_cli.subprocess, "run", side_effect=results) as run):
      keycloakctl_cli.perform_acceptance_fixture_smoke(state, config)

    self.assertEqual(2, run.call_count)
    self.assertTrue(all(call.args[0][0:4] == ["podman", "run", "--rm", "--network=none"]
                        for call in run.call_args_list))

  def test_acceptance_offline_profile_keeps_built_images_and_skips_cleanup(self):
    root = self.cwd / "acceptance-profile-root"
    root.mkdir()
    source = {"tree_sha256": "a" * 64, "source_revision": "b" * 40}
    events = []

    def record_fake_build(state, config):
      records = {}
      with keycloakctl_cli.open_directory((*keycloakctl_cli.RUNS, state["run_id"])) as directory:
        for name, image_id in (("provider", "sha256:" + "1" * 64),
                               ("rp-fixture", "sha256:" + "2" * 64)):
          record = {"version": 1, "run_id": state["run_id"], "status": "verified",
                    "image_id": image_id, "source_sha256": "a" * 64,
                    "config_sha256": state["config_sha256"]}
          keycloakctl_cli.write_exclusive(directory, f"{name}.json", keycloakctl_cli.canonical_json(record))
          records[name] = record
        bundle = {"version": 1, "run_id": state["run_id"], "status": "complete", "images": records}
        keycloakctl_cli.write_exclusive(directory, "build.json", keycloakctl_cli.canonical_json(bundle))
      events.append("provider-image-build")
    with patch.object(keycloakctl_cli, "ROOT", root), \
         patch.object(keycloakctl_cli, "acceptance_source_provenance", return_value=source), \
         patch.object(keycloakctl_cli, "perform_local_preflight", side_effect=lambda *_: events.append("preflight")), \
         patch.object(keycloakctl_cli, "surefire_report_snapshot", return_value={}), \
         patch.object(keycloakctl_cli, "run_acceptance_command", side_effect=lambda name, *_: events.append(name) or 0), \
         patch.object(keycloakctl_cli, "verify_surefire_reports", return_value=0), \
         patch.object(keycloakctl_cli, "verify_provider_registration", return_value=0), \
         patch.object(keycloakctl_cli, "perform_build", side_effect=record_fake_build), \
         patch.object(keycloakctl_cli, "perform_acceptance_image_smoke", side_effect=lambda *_: events.append("image-smoke")), \
         patch.object(keycloakctl_cli, "perform_acceptance_fixture_smoke", side_effect=lambda *_: events.append("rp-fixture-smoke")), \
         patch.object(keycloakctl_cli, "verify_diff_check", return_value=0), \
         patch("scripts.image_lifecycle.cleanup_images") as cleanup:
      result = keycloakctl_cli.run_acceptance("offline")
      receipt_path = next((root / "target/keycloakctl/acceptance").glob("*.json"))
      receipt = json.loads(receipt_path.read_text())
      state = keycloakctl_cli.read_run(receipt["run_id"])
      bundle = keycloakctl_cli.read_build_bundle(state)
    self.assertEqual(0, result)
    self.assertEqual("complete", receipt["status"])
    self.assertEqual(source, receipt["source"])
    expected_stage_names = ["preflight", "java-tests", "surefire", "provider-service-registration",
                           "python-tests", "python-compile", "provider-image-build",
                           "rp-fixture-image-build", "image-smoke", "rp-fixture-smoke",
                           "diff-check", "cleanup"]
    receipt_stage_names = [stage["name"] for stage in receipt["stages"]]
    planned_stage_names = [step["name"]
                           for step in keycloakctl_cli.acceptance_plan("offline")["steps"]]
    self.assertEqual(expected_stage_names, receipt_stage_names)
    self.assertEqual(receipt_stage_names, planned_stage_names)
    self.assertEqual("not_run", receipt["stages"][-1]["status"])
    self.assertEqual(["pass"] * 11 + ["not_run"], [stage["status"] for stage in receipt["stages"]])
    self.assertEqual({"provider", "rp-fixture"}, set(bundle["records"]))
    self.assertEqual({"sha256:" + "1" * 64, "sha256:" + "2" * 64},
                     {record["image_id"] for record in bundle["records"].values()})
    self.assertEqual(["preflight", "maven", "python-tests", "python-compile",
                      "provider-image-build", "image-smoke", "rp-fixture-smoke"], events)
    cleanup.assert_not_called()

  def test_acceptance_stage_failures_are_durable_and_cleanup_remains_explicit(self):
    root = self.cwd / "acceptance-failure-root"
    root.mkdir()
    with patch.object(keycloakctl_cli, "ROOT", root), \
         patch.object(keycloakctl_cli, "acceptance_source_provenance", return_value={"tree_sha256": "d" * 64}), \
         patch.object(keycloakctl_cli, "perform_local_preflight"), \
         patch.object(keycloakctl_cli, "surefire_report_snapshot", return_value={}), \
         patch.object(keycloakctl_cli, "run_acceptance_command", return_value=0), \
         patch.object(keycloakctl_cli, "verify_surefire_reports", return_value=0), \
         patch.object(keycloakctl_cli, "verify_provider_registration", return_value=0), \
         patch.object(keycloakctl_cli, "perform_build"), \
         patch.object(keycloakctl_cli, "perform_acceptance_image_smoke", side_effect=RuntimeError("stage failure")), \
         patch.object(keycloakctl_cli, "read_build_bundle", return_value=None), \
         patch("scripts.image_lifecycle.cleanup_images") as cleanup:
      result = keycloakctl_cli.run_acceptance("offline")
    self.assertEqual(2, result)
    receipt_path = next((root / "target/keycloakctl/acceptance").glob("*.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    self.assertEqual("failed", receipt["status"])
    self.assertEqual([("preflight", "pass"), ("java-tests", "pass"), ("surefire", "pass"),
                      ("provider-service-registration", "pass"), ("python-tests", "pass"),
                      ("python-compile", "pass"), ("provider-image-build", "pass"),
                      ("rp-fixture-image-build", "pass"), ("image-smoke", "fail"),
                      ("cleanup", "not_run")],
                     [(stage["name"], stage["status"]) for stage in receipt["stages"]])
    cleanup.assert_not_called()

  def test_local_receipt_records_commit_and_dirty_worktree_provenance(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      subprocess.run(["git", "init", "-q", str(root)], check=True)
      subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True)
      subprocess.run(["git", "-C", str(root), "config", "user.name", "Acceptance Test"], check=True)
      tracked = root / "input.txt"
      tracked.write_text("committed input")
      subprocess.run(["git", "-C", str(root), "add", "input.txt"], check=True)
      subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
      revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
      tracked.write_text("dirty input")
      (root / "untracked.txt").write_text("new input")
      with patch.object(keycloakctl_source, "ROOT", root):
        provenance = keycloakctl_source.local_source_provenance()
        (root / "target/keycloakctl/acceptance").mkdir(parents=True)
        (root / "target/keycloakctl/acceptance/generated.json").write_text("generated")
        after_generated_output = keycloakctl_source.local_source_provenance()
        tracked.write_text("changed while still dirty")
        changed_provenance = keycloakctl_source.local_source_provenance()
      self.assertEqual(provenance, after_generated_output)
      self.assertEqual(revision, provenance["source_revision"])
      self.assertFalse(provenance["worktree_clean"])
      self.assertEqual(1, provenance["worktree_untracked_file_count"])
      self.assertNotEqual(provenance["worktree_diff_sha256"],
                          changed_provenance["worktree_diff_sha256"])
      self.assertFalse(changed_provenance["worktree_clean"])

  def test_acceptance_python_stage_uses_keycloakctl_owned_runner_and_canonical_inventory(self):
    self.assertIn("scripts.test_keycloakctl", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_promote", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_image_lifecycle", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_wallet_login", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue61_native_roles", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_publish", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue74_target_lifecycle", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue74_remote_adapter", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertNotIn("scripts.test_lifecycle", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertNotIn("scripts.test_remote_test_host", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue66_case_projection", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_issue74_run_intent_v6", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertEqual(34, len(keycloakctl_local_gates.PYTHON_TESTS))
    self.assertEqual(34, len(set(keycloakctl_local_gates.PYTHON_TESTS)))
    self.assertIn("scripts.test_keycloakctl_qualification_policy", keycloakctl_local_gates.PYTHON_TESTS)
    self.assertIn("scripts.test_keycloakctl_wallet80_artifact", keycloakctl_local_gates.PYTHON_TESTS)
    with patch.object(keycloakctl_local_gates, "run_python_tests", return_value=0) as runner:
      result = keycloakctl_cli.run_acceptance_command("python-tests")
    self.assertEqual(0, result)
    runner.assert_called_once_with(root=keycloakctl_cli.ROOT)

  def test_contributor_acceptance_instructions_match_retained_image_contract(self):
    instructions = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    self.assertIn("cleanup is recorded as `not_run`", instructions)
    self.assertIn("Both profiles retain their built images", instructions)
    self.assertIn("CI uses the `ci` profile", instructions)
    self.assertIn("local development defaults to Podman and uses `offline`", instructions)
    self.assertIn("`mise exec -- ./keycloakctl images cleanup`", instructions)
    self.assertIn("canonical runtime image is tagged `localhost/decent-keycloak/provider`", instructions)
    self.assertNotIn("confirm every stage and cleanup readback passed", instructions)
    self.assertNotIn("then removes only exact run-owned images", instructions)

  def test_acceptance_diff_check_rejects_committed_pr_whitespace(self):
    base = subprocess.check_output(["git", "-C", str(self.repo), "rev-parse", "HEAD"], text=True).strip()
    bad_source = self.repo / "scripts/committed_with_trailing_whitespace.py"
    bad_source.write_text("value = 'candidate' \n", encoding="utf-8")
    subprocess.run(["git", "-C", str(self.repo), "add", str(bad_source)], check=True)
    subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "candidate whitespace"], check=True)
    with patch.object(keycloakctl_cli, "ROOT", self.repo), patch.dict(os.environ, {"PR_BASE_SHA": base}):
      self.assertNotEqual(0, keycloakctl_cli.verify_diff_check())

  def test_acceptance_diff_check_rejects_untracked_whitespace_including_crlf(self):
    cases = (
        ("untracked_with_trailing_whitespace.txt", b"candidate has trailing whitespace " + bytes((10,))),
        ("untracked_crlf_with_trailing_whitespace.txt", b"candidate has trailing whitespace " + bytes((13, 10))),
    )
    for filename, content in cases:
      (self.repo / filename).write_bytes(content)
      with self.subTest(filename=filename), patch.object(keycloakctl_cli, "ROOT", self.repo), \
          patch.dict(os.environ, {"PR_BASE_SHA": ""}), \
          redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
        self.assertNotEqual(0, keycloakctl_cli.verify_diff_check())
      self.assertIn(f"{filename}:1: trailing whitespace", output.getvalue() + errors.getvalue())

  def test_acceptance_rejects_surefire_reports_untouched_by_maven(self):
    self.write_java_acceptance_artifacts(self.repo)
    snapshot = keycloakctl_cli.surefire_report_snapshot()
    self.assertEqual(2, keycloakctl_cli.verify_surefire_reports(snapshot))

  def test_acceptance_stops_after_maven_when_surefire_reports_are_missing(self):
    root = self.cwd / "missing-surefire-root"
    root.mkdir()
    with patch.object(keycloakctl_cli, "ROOT", root):
      self.assertEqual(2, keycloakctl_cli.verify_surefire_reports({}))

  def test_acceptance_diff_check_delegates_to_keycloakctl_gate_owner(self):
    with patch.object(keycloakctl_local_gates, "verify_diff_check", return_value=17) as owner:
      self.assertEqual(17, keycloakctl_cli.verify_diff_check())
    owner.assert_called_once_with(root=keycloakctl_cli.ROOT)

  def test_python_acceptance_parent_timeout_covers_suite_and_setup(self):
    self.assertGreaterEqual(
        keycloakctl_cli.PYTHON_TEST_STAGE_TIMEOUT_SECONDS,
        keycloakctl_local_gates.PYTHON_SUITE_TIMEOUT_SECONDS + 300)
    self.assertEqual(
        {"execution_error": "timeout"},
        keycloakctl_cli.python_suite_execution_diagnostics(
            subprocess.TimeoutExpired(["python-tests"], 900)))
    self.assertEqual(
        {"execution_error": "spawn-failed"},
        keycloakctl_cli.python_suite_execution_diagnostics(OSError("sensitive text")))

  def test_local_gate_owner_preserves_surefire_and_provider_contracts(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      reports = root / "target/surefire-reports"
      reports.mkdir(parents=True)
      report = reports / "TEST-gate.xml"
      report.write_text('<testsuite tests="2" failures="0" errors="0" skipped="0"/>')
      self.assertEqual(0, keycloakctl_local_gates.verify_surefire_reports(root=root))
      report.write_text('<testsuite tests="2" failures="1" errors="0" skipped="0"/>')
      self.assertEqual(1, keycloakctl_local_gates.verify_surefire_reports(root=root))
      report.write_text("not XML")
      self.assertEqual(2, keycloakctl_local_gates.verify_surefire_reports(root=root))
      report.write_text('<not-a-suite/>')
      self.assertEqual(2, keycloakctl_local_gates.verify_surefire_reports(root=root))

      self.assertEqual(2, keycloakctl_local_gates.verify_provider_registration(root=root))
      jar = root / "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar"
      jar.parent.mkdir(parents=True, exist_ok=True)
      jar.write_text("not a jar")
      self.assertEqual(2, keycloakctl_local_gates.verify_provider_registration(root=root))
      with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("META-INF/services/org.keycloak.authentication.AuthenticatorFactory", "wrong.Factory\n")
      self.assertEqual(1, keycloakctl_local_gates.verify_provider_registration(root=root))
      with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("META-INF/services/org.keycloak.authentication.AuthenticatorFactory",
            "org.decentwallet.keycloak.wallet.WalletChallengeAuthenticatorFactory\n")
      with patch.object(keycloakctl_cli, "ROOT", root):
        self.assertEqual(0, keycloakctl_cli.verify_provider_registration())

  def test_local_compile_gate_keeps_success_and_failure_exit_contracts(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      (root / "scripts").mkdir()
      (root / "container").mkdir()
      source = root / "scripts/gate.py"
      source.write_text("value = 1\n")
      self.assertEqual(0, keycloakctl_local_gates.compile_sources(root=root))
      source.write_text("def broken(:\\n")
      self.assertNotEqual(0, keycloakctl_local_gates.compile_sources(root=root))


  def test_acceptance_verifies_provider_registration_after_surefire(self):
    root = self.cwd / "provider-acceptance-root"
    reports = root / "target/surefire-reports"
    reports.mkdir(parents=True)
    (reports / "TEST-fixture.xml").write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0"/>', encoding="utf-8")
    provider_jar = root / "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar"
    provider_jar.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(provider_jar, "w") as archive:
      archive.writestr(
          "META-INF/services/org.keycloak.authentication.AuthenticatorFactory",
          "org.decentwallet.keycloak.wallet.WalletChallengeAuthenticatorFactory\n")

    with patch.object(keycloakctl_cli, "ROOT", root):
      self.assertEqual(0, keycloakctl_cli.verify_provider_registration())

  def test_acceptance_python_stage_failure_is_read_back_as_failed_receipt(self):
    root = self.cwd / "acceptance-failure-root"
    root.mkdir()
    with patch.object(keycloakctl_cli, "ROOT", root), \
         patch.object(keycloakctl_cli, "acceptance_source_provenance", return_value={"tree_sha256": "c" * 64}), \
         patch.object(keycloakctl_cli, "perform_local_preflight"), \
         patch.object(keycloakctl_cli, "surefire_report_snapshot", return_value={}), \
         patch.object(keycloakctl_cli, "run_acceptance_command", side_effect=lambda name, *_: 2 if name == "python-tests" else 0), \
         patch.object(keycloakctl_cli, "verify_surefire_reports", return_value=0), \
         patch.object(keycloakctl_cli, "verify_provider_registration", return_value=0), \
         patch("scripts.image_lifecycle.cleanup_images") as cleanup:
      result = keycloakctl_cli.run_acceptance("offline")
    self.assertEqual(2, result)
    receipt_path = next((root / "target/keycloakctl/acceptance").glob("*.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    self.assertEqual("failed", receipt["status"])
    self.assertEqual([("preflight", "pass"), ("java-tests", "pass"), ("surefire", "pass"),
                      ("provider-service-registration", "pass"), ("python-tests", "fail"),
                      ("cleanup", "not_run")],
                     [(stage["name"], stage["status"]) for stage in receipt["stages"]])
    cleanup.assert_not_called()

    output = io.StringIO()
    shutil.copytree(self.repo / "config/keycloakctl", root / "config/keycloakctl")
    with patch.object(keycloakctl_cli, "ROOT", root), \
         patch.object(keycloakctl_cli, "acceptance_source_provenance", return_value={"tree_sha256": "c" * 64}), \
         patch.object(keycloakctl_cli, "perform_local_preflight"), \
         patch.object(keycloakctl_cli, "surefire_report_snapshot", return_value={}), \
         patch.object(keycloakctl_cli, "run_acceptance_command", side_effect=lambda name, *_: 2 if name == "python-tests" else 0), \
         patch.object(keycloakctl_cli, "verify_surefire_reports", return_value=0), \
         patch.object(keycloakctl_cli, "verify_provider_registration", return_value=0), \
         redirect_stderr(output):
      result = keycloakctl_cli.main(["acceptance", "--profile", "offline"])
    self.assertEqual(2, result)
    self.assertRegex(output.getvalue(),
                     r"acceptance stage failed \(python-tests\); receipt: .+\.json\n$")

  def test_python_stage_uses_persistent_pip_cache(self):
    observed = []
    def successful_command(command, *, env=None, cwd=keycloakctl_local_gates.ROOT):
      observed.append((command, env))
      return 0

    def successful_download(command, *, env, cwd):
      observed.append((command, env))
      return 0

    with tempfile.TemporaryDirectory(prefix="pip-cache-test-") as temporary, \
         patch.object(keycloakctl_local_gates, "run", side_effect=successful_command), \
         patch.object(keycloakctl_local_gates, "run_oidc_wheel_download", side_effect=successful_download), \
         patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0), \
         patch.object(keycloakctl_local_gates.subprocess, "run",
                      return_value=subprocess.CompletedProcess([], 0, "Ran 1 test in 0.001s\n", "")):
      self.assertEqual(0, keycloakctl_local_gates.run_python_tests(root=Path(temporary)))

    download_command, download_env = next(
        (command, env) for command, env in observed if "download" in command)
    self.assertNotIn("--no-cache-dir", download_command)
    self.assertEqual(os.environ.get("PIP_CACHE_DIR"), download_env.get("PIP_CACHE_DIR"))

  def test_python_setup_failure_reports_a_sanitized_gate_name_and_exit_status(self):
    calls = []
    stderr = io.StringIO()

    def successful_setup(command, *, env=None, cwd=keycloakctl_local_gates.ROOT):
      calls.append(command)
      return 0

    with (patch.object(keycloakctl_local_gates, "run", side_effect=successful_setup),
          patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0),
          patch.object(keycloakctl_local_gates, "run_oidc_wheel_download", return_value=23),
          redirect_stderr(stderr)):
      self.assertEqual(23, keycloakctl_local_gates.run_python_tests())

    self.assertEqual(3, len(calls))
    self.assertEqual("canonical Python gate failed: oidc-wheel-download returncode=23\n",
                     stderr.getvalue())

  def test_oidc_download_failure_records_only_an_allowlisted_category(self):
    result = subprocess.CompletedProcess(
        [], 1, "", "ERROR: Could not find a version that satisfies the requirement" )
    stderr = io.StringIO()
    command = [sys.executable, "-m", "pip", "download"]
    with (patch.object(keycloakctl_local_gates.subprocess, "run", return_value=result),
          redirect_stderr(stderr), redirect_stdout(io.StringIO())):
      self.assertEqual(1, keycloakctl_local_gates.run_oidc_wheel_download(
          command, env={}, cwd=Path.cwd()))

    self.assertEqual(
        "canonical Python diagnostic: oidc-wheel-download failure_kind=package-unavailable\n",
        stderr.getvalue())
    self.assertEqual("unknown", keycloakctl_local_gates.classify_oidc_download_failure(
        "ERROR: private index URL and opaque server response"))

  def test_python_stage_rejects_successful_zero_test_summary(self):
    successful_setup = patch.object(keycloakctl_local_gates, "run", return_value=0)
    wheelhouse = patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0)
    zero_tests = patch.object(keycloakctl_local_gates.subprocess, "run", return_value=subprocess.CompletedProcess(
        [], 0, "", "Ran 0 tests in 0.000s\n"))
    with successful_setup, wheelhouse, zero_tests:
      self.assertEqual(2, keycloakctl_local_gates.run_python_tests())

  def test_wheelhouse_extractor_rejects_traversal_without_writing_outside_destination(self):
    with tempfile.TemporaryDirectory(prefix="verified-wheelhouse-") as temporary:
      root = Path(temporary)
      valid_archive = root / "valid.tar.gz"
      wheel = root / "resolver-1.0-py3-none-any.whl"
      wheel.write_bytes(b"wheel bytes")
      source = root / "resolver-src-1.0.tar.gz"
      source.write_bytes(b"source distribution")
      with tarfile.open(valid_archive, "w:gz") as archive:
        archive.add(wheel, arcname=wheel.name)
        archive.add(source, arcname=source.name)
      extracted = root / "extracted"
      self.assertEqual(0, keycloakctl_local_gates.extract_verified_wheelhouse(
          valid_archive, extracted))
      self.assertEqual(b"wheel bytes", (extracted / wheel.name).read_bytes())
      self.assertEqual(b"source distribution", (extracted / source.name).read_bytes())

      malicious_archive = root / "malicious.tar.gz"
      with tarfile.open(malicious_archive, "w:gz") as archive:
        member = tarfile.TarInfo("../escape.whl")
        member.size = 4
        archive.addfile(member, io.BytesIO(b"evil"))
      rejected = root / "rejected"
      self.assertEqual(2, keycloakctl_local_gates.extract_verified_wheelhouse(
          malicious_archive, rejected))
      self.assertFalse(rejected.exists())
      self.assertFalse((root.parent / "escape.whl").exists())

  def test_python_suite_fetches_hash_locked_wheels_then_installs_offline(self):
    with tempfile.TemporaryDirectory(prefix="python-suite-gates-") as temporary:
      root = Path(temporary)
      events = []
      def successful_command(command, **_kwargs):
        events.append(command)
        return 0
      with (patch.object(keycloakctl_local_gates, "run", side_effect=successful_command) as run,
            patch.object(keycloakctl_local_gates, "run_oidc_wheel_download",
                         side_effect=successful_command) as oidc_download_run,
            patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse",
                         return_value=0) as extract,
            patch.object(keycloakctl_local_gates.subprocess, "run",
                         return_value=subprocess.CompletedProcess(
                             [], 0, "Ran 21 tests in 0.5s" + chr(10), "")) as suite_run):
        self.assertEqual(0, keycloakctl_local_gates.run_python_tests(root=root))

      self.assertEqual([sys.executable, "-m", "unittest",
                        *keycloakctl_local_gates.PYTHON_TESTS, "-q"],
                       suite_run.call_args.args[0])
      calls = run.call_args_list
      commands = [call.args[0] for call in calls]
      oidc_download = oidc_download_run.call_args.args[0]
      self.assertEqual(1, oidc_download_run.call_count)
      source_fetch = next(command for command in commands if "--materialize-sources" in command)
      binary_fetch = next(command for command in commands
                          if "--materialize-binary-dependencies" in command)
      verify = next(command for command in commands
                    if "container/verify_resolver_runtime_inputs.py" in command)
      oidc_install = next(command for command in commands
                          if command[1:3] == ["-m", "pip"] and "install" in command
                          and command[-1:] == ["requirements/issue8-oidc.lock"])
      resolver_install = next(command for command in commands
                              if command[1:3] == ["-m", "pip"] and "install" in command
                              and command[-1:] == ["container/resolver-requirements.lock.txt"])

      self.assertIn("--dependencies", verify)
      self.assertIn("--require-hashes", oidc_download)
      self.assertIn("--only-binary=:all:", oidc_download)
      self.assertIn("https://pypi.org/simple", oidc_download)
      for install in (resolver_install, oidc_install):
        self.assertIn("--no-index", install)
        self.assertIn("--find-links", install)
        self.assertIn("--require-hashes", install)
      self.assertLess(events.index(source_fetch), events.index(binary_fetch))
      self.assertLess(events.index(binary_fetch), events.index(oidc_download))
      self.assertLess(events.index(oidc_download), events.index(oidc_install))
      extract.assert_called_once()
      self.assertFalse(any(root.rglob("resolver-wheelhouse.tar.gz")))

  def test_python_suite_timeout_fails_closed_and_cleans_temp(self):
    created = []
    timeout_values = []
    original_temporary_directory = tempfile.TemporaryDirectory

    def track_temporary_directory(*args, **kwargs):
      temporary = original_temporary_directory(*args, **kwargs)
      created.append(Path(temporary.name))
      return temporary

    def timeout_suite(command, **kwargs):
      if command[1:3] == ["-m", "pip"] and "download" in command:
        return subprocess.CompletedProcess(command, 0, "", "")
      timeout = kwargs.get("timeout")
      timeout_values.append(timeout)
      if timeout is None:
        raise AssertionError("canonical suite must have a fixed timeout")
      raise subprocess.TimeoutExpired(command, timeout)

    with (patch.object(keycloakctl_local_gates, "run", return_value=0),
          patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0),
          patch.object(keycloakctl_local_gates.tempfile, "TemporaryDirectory",
                       side_effect=track_temporary_directory),
          patch.object(keycloakctl_local_gates.subprocess, "run", side_effect=timeout_suite)):
      result = keycloakctl_local_gates.run_python_tests(root=ROOT)

    self.assertEqual(124, result)
    self.assertEqual([900], timeout_values)
    self.assertEqual(1, len(created))
    self.assertFalse(created[0].exists())

  def test_python_stage_failure_cleans_its_temporary_package_tree(self):
    created = []
    original_temporary_directory = tempfile.TemporaryDirectory

    def track_temporary_directory(*args, **kwargs):
      temporary = original_temporary_directory(*args, **kwargs)
      created.append(Path(temporary.name))
      return temporary

    with (patch.object(keycloakctl_local_gates, "run", return_value=1),
          patch.object(keycloakctl_local_gates.tempfile, "TemporaryDirectory", side_effect=track_temporary_directory)):
      result = keycloakctl_local_gates.run_python_tests()

    self.assertEqual(1, result)
    self.assertEqual(1, len(created))
    self.assertFalse(created[0].exists(), "failed canonical stage must remove its isolated temp tree")

  def test_acceptance_refuses_a_zero_test_python_suite(self):
    with patch.object(keycloakctl_local_gates, "run", return_value=0), \
         patch.object(keycloakctl_local_gates, "extract_verified_wheelhouse", return_value=0), \
         patch.object(keycloakctl_local_gates.subprocess, "run", return_value=subprocess.CompletedProcess(
             [], 0, "", "Ran 0 tests in 0.000s\n")):
      self.assertEqual(2, keycloakctl_local_gates.run_python_tests())

  def test_acceptance_rejects_base_image_pull_for_ci_profile(self):
    stderr = io.StringIO()
    with redirect_stderr(stderr):
      self.assertEqual(2, keycloakctl_cli.run_acceptance("ci", pull_base_images=True))
    self.assertIn("--pull-base-images is supported only for the offline profile", stderr.getvalue())

  def test_acceptance_offline_profile_receipt_is_the_stage_inventory(self):
    # Assert the coordinator's real receipt, not a parallel helper's partial list.
    # Exercise argparse, the real coordinator and receipt writer; mock external stages.
    receipt_marker = "issue74-receipt-env-marker-5e901a82d14f"
    code = """import json
from pathlib import Path
from unittest.mock import patch
from scripts import keycloakctl_cli as cli
root = Path.cwd() / 'public-cli-root'
root.mkdir()
import shutil
shutil.copytree(%r, root / 'config' / 'keycloakctl')
events=[]
with patch.object(cli, 'ROOT', root), \
     patch.object(cli, 'acceptance_source_provenance', return_value={'tree_sha256':'a'*64,'source_revision':'b'*40}), \
     patch.object(cli, 'perform_local_preflight', side_effect=lambda *_: events.append('preflight')), \
     patch.object(cli, 'surefire_report_snapshot', return_value={}), \
     patch.object(cli, 'run_acceptance_command', side_effect=lambda name,*_: events.append(name) or 0), \
     patch.object(cli, 'verify_surefire_reports', return_value=0), \
     patch.object(cli, 'verify_provider_registration', return_value=0), \
     patch.object(cli, 'perform_build', side_effect=lambda *_: events.append('provider-image-build')), \
     patch.object(cli, 'perform_acceptance_image_smoke', side_effect=lambda *_: events.append('image-smoke')), \
     patch.object(cli, 'perform_acceptance_fixture_smoke', side_effect=lambda *_: events.append('rp-fixture-smoke')), \
     patch.object(cli, 'verify_diff_check', return_value=0), \
     patch.object(cli, 'read_build_bundle', return_value=None):
  raise SystemExit(cli.main(['acceptance','--profile','offline']))
""" % str(ROOT / "config/keycloakctl")
    result = subprocess.run([sys.executable, "-c", code], cwd=self.cwd,
                            env={**self.env, "PYTHONPATH": str(ROOT),
                                 "KEYCLOAKCTL_TEST_SECRET": receipt_marker},
                            capture_output=True, text=True, timeout=10)
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertNotIn(receipt_marker, result.stdout)
    self.assertNotIn(receipt_marker, result.stderr)
    self.assertIn("acceptance verified:", result.stdout)
    receipt_path = Path(result.stdout.strip().splitlines()[-1].removeprefix("acceptance verified: "))
    self.assertNotIn(receipt_marker.encode(), receipt_path.read_bytes())
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    self.assertEqual("offline", receipt["profile"])
    self.assertEqual("complete", receipt["status"])
    self.assertEqual({"tree_sha256": "a" * 64, "source_revision": "b" * 40}, receipt["source"])
    self.assertEqual([("preflight", "pass"), ("java-tests", "pass"), ("surefire", "pass"),
                      ("provider-service-registration", "pass"), ("python-tests", "pass"),
                      ("python-compile", "pass"), ("provider-image-build", "pass"),
                      ("rp-fixture-image-build", "pass"), ("image-smoke", "pass"),
                      ("rp-fixture-smoke", "pass"), ("diff-check", "pass"), ("cleanup", "not_run")],
                     [(stage["name"], stage["status"]) for stage in receipt["stages"]])

  def test_acceptance_failure_writes_durable_failed_stage_receipt(self):
    root = self.cwd / "acceptance-python-compile-failure"
    root.mkdir()
    with patch.object(keycloakctl_cli, "ROOT", root), \
         patch.object(keycloakctl_cli, "acceptance_source_provenance", return_value={"tree_sha256": "e" * 64}), \
         patch.object(keycloakctl_cli, "perform_local_preflight"), \
         patch.object(keycloakctl_cli, "surefire_report_snapshot", return_value={}), \
         patch.object(keycloakctl_cli, "run_acceptance_command", side_effect=lambda name, *_: 2 if name == "python-compile" else 0), \
         patch.object(keycloakctl_cli, "verify_surefire_reports", return_value=0), \
         patch.object(keycloakctl_cli, "verify_provider_registration", return_value=0), \
         patch("scripts.image_lifecycle.cleanup_images") as cleanup:
      self.assertEqual(2, keycloakctl_cli.run_acceptance("offline"))
    receipt_path = next((root / "target/keycloakctl/acceptance").glob("*.json"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    self.assertEqual("failed", receipt["status"])
    self.assertEqual([("preflight", "pass"), ("java-tests", "pass"), ("surefire", "pass"),
                      ("provider-service-registration", "pass"), ("python-tests", "pass"),
                      ("python-compile", "fail"), ("cleanup", "not_run")],
                     [(stage["name"], stage["status"]) for stage in receipt["stages"]])
    cleanup.assert_not_called()

  def test_readiness_verification_accepts_exact_assetlinks_input_for_v6(self):
    args = keycloakctl_cli.make_parser().parse_args([
        "verify", "readiness", "--run-id", "a" * 32, "--config", "config.json",
        "--allow-live", "--assetlinks", "assetlinks.json"])
    self.assertEqual("readiness", args.scope)
    self.assertEqual("assetlinks.json", args.assetlinks)

  def test_acceptance_accepts_ci_profile_and_refuses_live_profiles(self):
    parser = keycloakctl_cli.make_parser()
    self.assertEqual("ci", parser.parse_args(["acceptance", "--profile", "ci"]).profile)
    with patch.object(keycloakctl_cli, "run_acceptance", return_value=0) as run_acceptance:
      self.assertEqual(0, keycloakctl_cli.main(["acceptance", "--profile", "ci"]))
    run_acceptance.assert_called_once_with("ci")

    for profile in ("wallet-login-qualification", "remote-test-host"):
      result = self.cli("acceptance", "--profile", profile)
      self.assertEqual(2, result.returncode)
      self.assertEqual("", result.stdout)
      self.assertIn("invalid arguments", result.stderr)

  def test_acceptance_routes_explicit_base_image_pull_option(self):
    with patch.object(keycloakctl_cli, "run_acceptance", return_value=0) as run_acceptance:
      self.assertEqual(0, keycloakctl_cli.main([
          "acceptance", "--profile", "offline", "--pull-base-images"]))
    run_acceptance.assert_called_once_with("offline", pull_base_images=True)

  def test_image_retention_commands_use_keycloakctl_dispatch(self):
    from unittest.mock import call
    commands = (
        (("cleanup",),),
        (("--engine", "docker", "cleanup", "--max-age-days", "7"),),
        (("pin", "sha256:" + "1" * 64, "integration-test"),),
        (("unpin", "sha256:" + "1" * 64, "integration-test"),),
        (("extend", "sha256:" + "1" * 64, "14"),),
    )
    with (patch("scripts.image_lifecycle.main", return_value=0) as legacy_main,
          patch("scripts.image_lifecycle.selected_engine", return_value="docker") as selected_engine,
          patch("scripts.image_lifecycle.cleanup_images", return_value={"removed": 0}) as cleanup_images,
          patch("scripts.image_lifecycle.pin_image") as pin_image,
          patch("scripts.image_lifecycle.unpin_image") as unpin_image,
          patch("scripts.image_lifecycle.extend_image") as extend_image,
          patch.dict(os.environ, {"DECENT_IMAGE_RETENTION_DAYS": "5"}),
          redirect_stdout(io.StringIO())):
      for (args,) in commands:
        self.assertEqual(0, keycloakctl_cli.main(["images", *args]))
    legacy_main.assert_not_called()
    selected_engine.assert_has_calls([call(None), call("docker"), call(None), call(None), call(None)])
    cleanup_images.assert_has_calls([
        call("docker", max_age_days=5), call("docker", max_age_days=7)])
    pin_image.assert_called_once_with("docker", "sha256:" + "1" * 64, "integration-test")
    unpin_image.assert_called_once_with("docker", "sha256:" + "1" * 64, "integration-test")
    extend_image.assert_called_once_with("docker", "sha256:" + "1" * 64, 14)

  def test_image_fingerprints_is_available_on_public_cli_without_legacy_lifecycle(self):
    self.assertEqual(tuple(sorted(keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET)),
                     keycloakctl_cli.IMAGE_FINGERPRINT_TARGETS)
    fingerprints = {"image_source_sha256": "a" * 64,
                    "image_artifacts_sha256": "b" * 64}
    for field, expected in (
        ("image_source_sha256", fingerprints["image_source_sha256"]),
        ("image_artifacts_sha256", fingerprints["image_artifacts_sha256"])):
      output = io.StringIO()
      with (patch.dict("sys.modules", {"scripts.lifecycle": None}),
            patch("scripts.keycloakctl_source.fingerprint_source", return_value=fingerprints) as fingerprint,
            redirect_stdout(output)):
        result = keycloakctl_cli.main([
            "image-fingerprints", "--target", "runtime", "--field", field])
      self.assertEqual(0, result)
      self.assertEqual(expected + "\n", output.getvalue())
      fingerprint.assert_called_once_with(include_build_artifacts=True,
          image_target="runtime", root=ROOT)
      fingerprint.reset_mock()

  def test_acceptance_source_provenance_failure_has_accurate_stage_label(self):
    with tempfile.TemporaryDirectory(prefix="acceptance-provenance-failure-") as temporary:
      root = Path(temporary)
      stderr = io.StringIO()
      with (patch.object(keycloakctl_cli, "ROOT", root),
            patch.object(keycloakctl_cli, "acceptance_source_provenance",
                         side_effect=RuntimeError("private provenance detail")),
            patch.object(keycloakctl_cli, "acceptance_run_stages") as run_stages,
            redirect_stderr(stderr)):
        self.assertEqual(2, keycloakctl_cli.run_acceptance("offline"))

      receipts = list((root / "target/keycloakctl/acceptance").glob("*.json"))
      self.assertEqual(1, len(receipts))
      receipt = json.loads(receipts[0].read_text(encoding="utf-8"))
      self.assertEqual("failed", receipt["status"])
      self.assertEqual({"provenance_status": "unavailable"}, receipt["source"])
      self.assertEqual([("source-provenance", "fail"), ("cleanup", "not_run")],
                       [(stage["name"], stage["status"]) for stage in receipt["stages"]])
      self.assertNotIn("private provenance detail", stderr.getvalue())
      self.assertIn(str(receipts[0]), stderr.getvalue())
      self.assertFalse((root / "target/keycloakctl/runs").exists())
      run_stages.assert_not_called()

  def test_source_provenance_fails_closed_when_git_execution_is_unavailable(self):
    with patch("scripts.keycloakctl_source.subprocess.run",
               side_effect=FileNotFoundError("git executable unavailable")):
      with self.assertRaisesRegex(RuntimeError, "local source provenance unavailable"):
        keycloakctl_source.local_source_provenance(ROOT)


  def test_acceptance_source_provenance_is_owned_without_legacy_lifecycle(self):
    source = {"source_revision": "1" * 40, "tree_sha256": "2" * 64}
    fingerprints = {"image_source_sha256": "3" * 64}
    with (patch.dict("sys.modules", {"scripts.lifecycle": None}),
          patch("scripts.keycloakctl_source.local_source_provenance", return_value=source),
          patch("scripts.keycloakctl_source.fingerprint_source", return_value=fingerprints)):
      self.assertEqual({**source, **fingerprints}, keycloakctl_cli.acceptance_source_provenance())

  def test_issue73_historical_proposal_does_not_misstate_current_issue_text(self):
    proposal = (ROOT / "docs/acceptance/issue-73-environment-baseline-proposal.md").read_text(
        encoding="utf-8")
    self.assertIn("At the time this proposal was drafted", proposal)
    self.assertIn("historical context rather than current issue wording", proposal)
    self.assertNotIn("The live #73 body currently describes one run manifest", proposal)

  def test_foundation_full_examples_include_required_artifact_inputs(self):
    foundation = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(
        encoding="utf-8")
    examples = [line for line in foundation.splitlines()
                if line.startswith("mise exec -- ./keycloakctl full ")]
    self.assertEqual(2, len(examples))
    for example in examples:
      self.assertIn('--baseline "$BASELINE_FILE"', example)
      self.assertIn('--projection "$PROJECTION_FILE"', example)
      self.assertIn('--run-plan "$RUN_PLAN_FILE"', example)
    self.assertIn("BASELINE_SHA256", foundation)
    self.assertIn("${XDG_DATA_HOME:-$HOME/.local/share}/keycloakctl/baselines/${BASELINE_SHA256}.json", foundation)
    self.assertIn("public checked-in canonical source-bound artifact", foundation)
    self.assertIn("restricted per-run plan JSON", foundation)

  def test_issue74_migration_map_distinguishes_available_phases_from_acceptance_ci(self):
    migration_map = (ROOT / "docs/acceptance/issue-74-offline-migration-map.md").read_text(
        encoding="utf-8")
    self.assertIn("`keycloakctl build`", migration_map)
    self.assertIn("`keycloakctl test`", migration_map)
    self.assertIn("`./keycloakctl image-fingerprints --target ... --field ...`", migration_map)
    self.assertIn("`./keycloakctl images cleanup|pin|unpin|extend`", migration_map)
    migration_contract = " ".join(migration_map.split())
    self.assertIn(
        "readiness and qualification live-profile examples use runtime-config v4",
        migration_contract)
    self.assertNotIn("readiness and qualification live-profile examples now use config v2",
                      migration_contract)
    self.assertIn("Local docs use `./keycloakctl acceptance --profile offline`; PR CI uses `./keycloakctl acceptance --profile ci`", migration_map)
    self.assertIn("`--pull-base-images` is supported by keycloakctl acceptance for the `offline` profile", migration_map)
    self.assertIn("legacy lifecycle entrypoint and compatibility profiles/plans are retired", migration_map)
    criterion_one = next(line for line in migration_map.splitlines() if line.startswith("| 1."))
    self.assertIn("Complete (live issue status; prior accepted evidence)", criterion_one)
    self.assertNotIn("remote execution is still incomplete", criterion_one)
    criterion_four = next(line for line in migration_map.splitlines() if line.startswith("| 4."))
    self.assertIn("./keycloakctl acceptance --profile ci` run commands", criterion_four)
    self.assertIn("Complete in the live issue on prior evidence", criterion_four)
    self.assertIn("The #73/#74 boundary is now reconciled against the current Issue #74 body and merged PR #100", migration_map)
    self.assertIn("for #74 remote operations each invocation's `--allow-live` is sufficient authorization", migration_map)
    self.assertIn("merged PR #106 and its passing hosted acceptance check", migration_map)
    self.assertIn("criteria 3 and 5–10 remain unchecked", migration_map)
    self.assertIn("Issue #74 remains open", migration_map)
    self.assertNotIn("criterion remains unchecked pending PR review/merge", migration_map)
    self.assertNotIn("Keep all 10 Issue #74 acceptance criteria open", migration_map)
    self.assertNotIn("This slice leaves criteria 1–6 and", migration_map)
    self.assertNotIn("`--pull-base-images` still reaches the legacy runner", migration_map)
    self.assertNotIn("Local instructions and PR workflow invoke the same `keycloakctl acceptance --profile offline` profile", migration_map)
    self.assertNotIn("no keycloakctl-owned build receipt", migration_map)
    criterion_two = next(line for line in migration_map.splitlines() if line.startswith("| 2."))
    self.assertIn("scripts/keycloakctl_local_gates.py", criterion_two)
    self.assertIn("The five standalone local-gate aliases are retired", criterion_two)
    self.assertIn("`./keycloakctl acceptance --profile offline|ci` owns acceptance", criterion_two)
    self.assertIn("as its internal gate runner", criterion_two)
    self.assertIn("legacy lifecycle module and obsolete lifecycle/remote-host suites are retired", criterion_two)
    self.assertIn("Private immediate per-run image cleanup is superseded", criterion_two)
    for remaining in ("wallet-login-qualification",
                      "remote-host transfer/deploy/Serve/tunnel/teardown execution"):
      self.assertIn(remaining, criterion_two)

    self.assertIn("#73 criterion 2 accepted", migration_map)
    self.assertIn("open Wallet/RP/device readiness prerequisites are explicitly documented as blocked", migration_map)
    self.assertIn("owner-reviewed baseline v3 revision 3", migration_map)
    self.assertIn("This does not establish runtime readiness, authorization, provisioning, or #66 qualification", migration_map)
    self.assertNotIn("no owner-approved baseline supplied", migration_map)
    self.assertIn("`keycloakctl verify readiness` for the exact OIDC discovery and synthetic RP login assertion", criterion_two)
    self.assertIn("Readiness helper and dispatch were offline-tested on the earlier snapshot", criterion_two)
    self.assertIn("The current failed readiness attempt is recorded in the document header", criterion_two)
    self.assertIn("profiles/plans/run/promote compatibility", criterion_two)
    self.assertIn("Private immediate per-run image cleanup is superseded by the explicit operator-invoked age-based cleanup command", criterion_two)
    self.assertIn("acceptance profiles intentionally retain built images and do not clean them automatically", criterion_two)
    remote_capability = next(line for line in migration_map.splitlines() if line.startswith("| remote-test-host |"))
    self.assertIn("preflight/plan/dispatch branches", remote_capability)
    self.assertIn("scripts/remote_test_host.py` helper have been removed", remote_capability)
    self.assertIn("does not set up or inspect SSH, Podman", remote_capability)
    self.assertIn("synthetic user through the bootstrap-admin secret mount", remote_capability)
    self.assertIn("exercises the RP Code + PKCE callback/token/JWKS flow", remote_capability)
    self.assertIn("Complete in the live Issue #74 body based on merged PR #106 and hosted acceptance check 48136817107; Issue #74 remains open because other criteria remain.", criterion_two)
    self.assertNotIn("self-dispatched stages (`python-tests`, Surefire, preflight", criterion_two)
    for relative in (
        "README.md",
        "CONTRIBUTING.md",
        "docs/acceptance/issue-26-image-lifecycle.md",
    ):
      docs = (ROOT / relative).read_text(encoding="utf-8")
      self.assertIn("./keycloakctl images", docs, relative)
      self.assertNotIn("scripts/image_lifecycle.py cleanup", docs, relative)
      if relative == "CONTRIBUTING.md":
        self.assertIn("Criterion 2 is recorded complete in the live Issue #74 body based on merged PR #106", docs)
        self.assertIn("hosted acceptance check 48136817107", docs)
        self.assertIn("`--allow-live` is the operator's explicit per-invocation authorization", docs)
        self.assertNotIn("criterion 2 remains unchecked in the live issue pending PR review/merge", docs)
    for relative in (
        "docs/acceptance/issue-6-postconsume-runtime.md",
        "docs/acceptance/issue-7-store-recovery.md",
        "docs/acceptance/issue-7-user-readback-recovery-profile.md",
        "docs/acceptance/issue-26-image-lifecycle.md",
    ):
      docs = (ROOT / relative).read_text(encoding="utf-8")
      self.assertIn("keycloakctl image-fingerprints", docs, relative)
      self.assertNotIn("scripts/lifecycle.py image-fingerprints", docs, relative)

  def test_issue74_migration_map_reports_artifact_validator_dependency_evidence(self):
    migration_map = (ROOT / "docs/acceptance/issue-74-offline-migration-map.md").read_text(
        encoding="utf-8")
    self.assertIn("`requirements/issue8-oidc.lock`", migration_map)
    self.assertIn("`.github/workflows/acceptance.yml`", migration_map)
    self.assertIn("Candidate `publish` dispatch now validates the sealed same-run intent/build/test receipts", migration_map)
    self.assertIn("The current live attempt completed preflight, publish, deploy, and configure", migration_map)
    self.assertEqual(10, sum(line.startswith(tuple(f"| {number}." for number in range(1, 11)))
                             for line in migration_map.splitlines()))
    self.assertIn("| 9. Exact resource teardown/readback |", migration_map)
    criterion_eight = next(line for line in migration_map.splitlines() if line.startswith("| 8."))
    self.assertIn("record-qualification-evidence --run-id RUN_ID --checkpoint FILE", criterion_eight)
    self.assertIn("integration-test` deferred/unavailable", criterion_eight)
    self.assertIn("operator_supplied_unverified", criterion_eight)
    self.assertIn("actual #66 execution, authenticated evidence and qualifying receipt remain open", criterion_eight)
    self.assertIn("public command fails closed with unavailable status", migration_map)
    self.assertIn("Existing #91 local-only records remain unchanged and are not reinterpreted as observed evidence.", migration_map)
    self.assertIn("local-intent-only plan", migration_map)
    self.assertIn("does not start containers or call Tailscale", migration_map)
    criterion_nine = next(line for line in migration_map.splitlines() if line.startswith("| 9."))
    self.assertIn("public command fails closed with unavailable status", criterion_nine)
    self.assertIn("remote observer", criterion_nine)
    self.assertIn("schema-v6/v7/v8 local run intents and schema-v2/v3 deploy plans", criterion_nine)
    self.assertIn("Public CLI dispatch permits v6/v7/v8 deploy/configure/verify-readiness/teardown", criterion_nine)
    self.assertIn("the legacy v5 path's backend publication behavior is historical and cannot be initiated through the public lifecycle", criterion_nine)

    self.assertIn(
        "The isolated locked suite on the earlier pre-publish snapshot ran `PYTHONDONTWRITEBYTECODE=1 uv run --isolated --no-project "
        "--with-requirements requirements/issue8-oidc.lock --python 3.11.13 python -m unittest "
        "scripts.test_keycloakctl scripts.test_oidc_rp_fixture -v` — **124 tests passed** "
        "(103 keycloakctl, 21 RP fixture); this is historical evidence for that earlier snapshot only.",
        migration_map)
    self.assertIn(
        "scripts.test_keycloakctl scripts.test_keycloakctl_publish scripts.test_oidc_rp_fixture -v` ran **151 tests and passed**",
        migration_map)
    self.assertIn("On an earlier publish evidence-correction snapshot,", migration_map)
    self.assertIn("The 151-test result predates the owner-adopted v3 split-origin contract and is historical.", migration_map)
    self.assertIn("## Versioned origin input contract (#74 criteria 3, 5, 6, and 10)", migration_map)
    self.assertIn("`assetlinks_origin`", migration_map)
    self.assertIn("`assetlinks_sha256`", migration_map)
    self.assertIn("Public DNS and Funnel are deferred to #116.", " ".join(migration_map.split()))
    self.assertNotIn("On this evidence-corrected candidate", migration_map)
    self.assertIn("Separately, the publish-code snapshot `e2ff6f465c62fa2f8fb3c462da2fb928c1d088d2` has canonical receipt `target/keycloakctl/acceptance/553d93f459df4712b8d60404a4f6f887.json`", migration_map)
    self.assertIn("The canonical receipt was generated under ignored `target/` and is not reviewer-accessible in the source tree.", migration_map)
    self.assertIn("[PR #88](https://github.com/jetpen/decent-keycloak/pull/88) separately reports the run ID and stage map for its final snapshot.", migration_map)
    self.assertIn("The same revision's earlier receipts failed at `python-tests` and `image-smoke`; the root cause is unknown.", migration_map)
    self.assertIn("The provider image passed five standalone smokes before a subsequent canonical run passed.", migration_map)
    self.assertNotIn("code and tests are unchanged since the 124-test pass", migration_map)
    self.assertIn("The local source manifest snapshots repository-relative tracked/untracked regular files and contained symlinks, recording mode and content hashes while excluding generated/runtime state; unsupported or escaping links fail closed.",
                  migration_map)
    foundation = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    self.assertIn("date-time` format, but Draft 2020-12 treats format as annotation by default", foundation)
    self.assertIn("a format checker to reject invalid calendar dates", foundation)
    self.assertIn("The CLI's registered strict checker does validate calendar dates", migration_map)
    self.assertIn("schemas alone do not guarantee calendar-valid timestamps", migration_map)

    self.assertIn("Ignored-but-nonexcluded build inputs are included", migration_map)
    self.assertIn("The isolated locked suite on the earlier pre-publish snapshot ran", migration_map)
    self.assertIn("Those historical receipts do not cover the current live attempt described above", migration_map)
    self.assertIn("The current live attempt completed preflight, publish, deploy, and configure, then failed RP-login readiness", migration_map)
    criterion_six = next(line for line in migration_map.splitlines() if line.startswith("| 6."))
    self.assertIn("The v8 lifecycle now re-reads the exact host-owned Tailscale Serve status after configure", criterion_six)
    self.assertIn("owning focused tests passed in the current four-module run", criterion_six)
    criterion_seven = next(line for line in migration_map.splitlines() if line.startswith("| 7."))
    self.assertIn("failed at RP issuer discovery", criterion_seven)
    self.assertIn("No readiness-pass record was created", criterion_seven)
    criterion_three = next(line for line in migration_map.splitlines() if line.startswith("| 3."))
    self.assertIn("13 offline fake tests", criterion_three)
    self.assertIn("secret retention after success or failure", criterion_three)
    self.assertIn("not connected to the CLI/deploy path", criterion_three)
    criterion_four = next(line for line in migration_map.splitlines() if line.startswith("| 4."))
    self.assertIn("3f6f5f537359c3403ef8206d63db4f90529c4556", criterion_four)
    self.assertIn("825 tests in 191.907s and passed", criterion_four)
    self.assertIn("The first canonical `./keycloakctl acceptance --profile offline` run on the v6 candidate failed at `python-tests`", migration_map)
    self.assertIn("This single-origin candidate's canonical offline receipt `target/keycloakctl/acceptance/69569580deba40cdbccccd4cb03e179f.json` records source revision `0c3d1779cdf006381d1d9318bd13b67b8b2870ef`, dirty-tree fingerprint `c3360f49ee466c0d3eceb253ad25a6b4022b9c0137e5106980207d5210335bbd`, all stages through provider/RP fixture image builds passed, and `image-smoke` failed; cleanup was `not_run`. The receipt does not qualify the current worktree snapshot.", migration_map)
    self.assertIn("The failure root cause is unknown; do not infer it from the phase label.", migration_map)
    self.assertIn("The first full 805-test Python suite run at code commit `cb2e8b76af32b7a517f56dc22f18bc1200786223` had one error and one failure because two source-coupled tests still expected the canonical inventory in `scripts/lifecycle.py`", migration_map)
    self.assertIn("commit `b42d610d0c6239a3c24ebbf84a2680672e31559d` updates those assertions to `scripts/keycloakctl_local_gates.py`", migration_map)
    self.assertIn("Rerunning `PYTHONDONTWRITEBYTECODE=1 TMPDIR=/home/ben/.hermes/cache/scratch python3.11 -m scripts.keycloakctl_local_gates python-tests` at that exact HEAD ran 805 tests in 168.023s and passed.", migration_map)
    self.assertIn(
        "Canonical offline acceptance is snapshot-bound: a receipt under ignored `target/` proves only the source "
        "revision and worktree fingerprint it records. The PR body must identify the exact candidate receipt, source "
        "revision/worktree diff fingerprint, stage map, and cleanup disposition; historical receipts do not qualify "
        "later changes. Cleanup is `not_run` by the offline profile and is not teardown evidence.", migration_map)
    self.assertIn("The local receipt is not hosted PR CI or live qualification evidence; broader Issue #74 criteria remain open.", migration_map)
    self.assertIn("Snapshot-bound offline evidence (pre-ledger-update)", migration_map)
    self.assertNotIn("receipt `target/keycloakctl/acceptance/7209a2ba5126449c99a9191facfd0cb7.json`", migration_map)
    self.assertNotIn("receipt `target/keycloakctl/acceptance/128fc168b24a4c4fa862c5e594bc8900.json`", migration_map)
    self.assertIn("the exact local receipt for this candidate is identified in the PR body; hosted PR CI and live qualification remain distinct", migration_map)
    self.assertNotIn("current candidate is unqualified", migration_map)
    self.assertIn("causing `SRE module mismatch` before the shims ran", migration_map)
    self.assertIn("Both shims now use `sys.executable`.", migration_map)
    self.assertIn("Hosted acceptance passed on merged PR #89 head `e64e6f4d3bc456426ce57be79d5cfaa36c7da277` (run `46344180160`); that is separate evidence for #89, not this candidate.", migration_map)
    self.assertNotIn("final candidate local lifecycle and workflow configuration verified", migration_map)
    self.assertNotIn("Hosted CI has not run", migration_map)
    self.assertIn("| 6. Read-only preflight topology/proxy/network/App Links |", migration_map)
    self.assertIn("oversized local tool and remote SSH output, descendant-held pipes during overflow/timeout", migration_map)
    self.assertIn("Local and remote subprocess output is capped; on POSIX, timeout/overflow terminates the local process group, while other platforms fail before spawning the probe.", migration_map)
    self.assertIn("Partial (bounded local artifact/target/node-identity and fake-only fixed-port snapshot checks plus offline-tested synthetic-login readiness; denial policy, proxy/ACL, tailnet TLS/routing, Android App Links state and live evidence remain open; public DNS/Funnel is deferred)", migration_map)
    self.assertIn("fixed-port check is exercised only with fake SSH: it rejects listeners on the target IP or wildcard addresses", migration_map)
    self.assertNotIn("The preceding candidate's canonical offline receipt `target/keycloakctl/acceptance/70e3893d22114f97a7884dc1a4b57860.json`", migration_map)
    self.assertIn("| 10. Ownership boundary and strict artifact validation | Strict baseline/projection validation accepts v3 and v4 for new environment baselines", migration_map)
    self.assertIn("separate explicit offline consumer checks exact bytes, hashes, private-store/file ownership and modes, no-follow bounded reads", migration_map)
    self.assertIn("This implementation does not itself provide owner review or live readiness", migration_map)
    self.assertNotIn("runtime/isolated-test lock remains blocked", migration_map)
    self.assertNotIn("isolated canonical test path do not have it", migration_map)

  def test_issue74_foundation_marks_superseded_full_workflow_as_historical(self):
    foundation = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    self.assertIn("Historical foundation reference, not the current Issue #74 CLI contract", foundation)
    self.assertIn("`full` remains a local-only orchestration path", foundation)
    self.assertIn("Separate `deploy`, `configure`, and `teardown` commands are now wired behind per-invocation `--allow-live`", foundation)
    normalized = " ".join(foundation.split())
    self.assertIn("A later live run completed preflight, publish, deploy, and configure; readiness failed at RP issuer discovery (HTTP 400, sanitized `issuer-discovery-fetch-failed`), and teardown verified run-owned resource absence.", normalized)
    self.assertIn("No readiness-pass record was produced", normalized)
    self.assertNotIn("no live operation has been exercised", foundation)
    self.assertIn("Offline tests cover the one-shot in-memory credential helper, public Code + PKCE RP journey, and sanitized readiness-only record.", normalized)
    self.assertIn("superseded by the adopted #73 run-intent contract", foundation)
    self.assertNotIn("The first `full` invocation runs read-only preflight", foundation)
    self.assertNotIn("Build and test remain implemented only for local profiles", foundation)

  def test_issue74_foundation_uses_allow_live_contract_and_reports_missing_adapters(self):
    foundation = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    history = " ".join(foundation.split("## Historical remote-phase design reference", 1)[1].split())
    self.assertIn("missing approval-status reader is not a blocker under the current `--allow-live` authorization contract", history)
    self.assertIn("`publish` remains an offline candidate implementation only", foundation)
    self.assertNotIn("External owner approval remains mandatory for any future live phase", foundation)

  def test_issue74_current_route_contract_does_not_claim_backend_verification(self):
    foundation = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    current = foundation.split("## Legacy shared-origin live contract", 1)[1].split("\n## ", 1)[0]
    contract = " ".join(current.split())
    for requirement in ("`TAILSCALE_IP:18080` (Keycloak)", "`TAILSCALE_IP:18081` (RP)",
                        "one active run at a time", "only the attested proxy tailnet source",
                        "does not verify the route's full behavior or App Links response"):
      with self.subTest(requirement=requirement):
        self.assertIn(requirement, contract)
    self.assertIn("Preflight success is partial and does not advance phase state", contract)
    self.assertIn("bounded, read-only `ss -H -ltn` snapshot", contract)
    self.assertIn("does not reserve the ports, inspect proxy internals, or verify ACL/route behavior", contract)

  def test_public_help_spells_out_command_and_authorization_contract(self):
    top = self.cli("--help")
    self.assertEqual(0, top.returncode, top.stderr)
    for verb in ("setup", "validate-config", "validate-artifacts", "acceptance", "preflight", "build",
                 "test", "publish", "deploy", "configure", "integration-test", "verify readiness",
                 "verify qualification", "teardown", "promote", "wallet-login-qualification", "full",
                 "image-fingerprints", "images"):
      with self.subTest(verb=verb):
        self.assertIn(verb, top.stdout)
    top_text = " ".join(top.stdout.split())
    for text in ("Profiles: `dev` and `ci` are local profiles", "readiness", "qualification", "full --new-run",
                 "full --run-id RUN_ID", "--allow-live on this invocation is sufficient authorization",
                 "run-intent-bound remote operation", "Tailscale authentication",
                 "Optional legacy --approval-ref/--approval-sha256 metadata",
                 "not required and does not authorize an action", "remote preflight adapter",
                 "`preflight` requires `--allow-live` on every standalone invocation before it reads the run manifest",
                 "stop before publish",
                 "Production deploy/configure/teardown implementations are not evidence of live acceptance.",
                 "public denial policy is inconclusive; DNS/TLS, proxy routing, and App Links are not fully qualified.",
                 "`verify readiness` makes up to 40 bounded HTTPS OIDC discovery requests",
                 "one-shot synthetic-user RP callback via the public origin",
                 "Discovery retries I/O/timeout, malformed-JSON, and non-200 failures",
                 "every 3 seconds, with a 10-second timeout per request",
                 "Redirects and issuer mismatches are rejected immediately",
                 "separate existing registry publication gate"):
      with self.subTest(text=text):
        self.assertIn(text, top_text)
    self.assertNotIn("no remote adapters are currently available", top_text)

    for command in ("publish", "deploy", "configure", "integration-test", "teardown",
                    "verify readiness", "verify qualification"):
      result = self.cli(*command.split(), "--help")
      help_text = " ".join(result.stdout.split())
      with self.subTest(command=command):
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("optional legacy audit metadata", help_text)
        self.assertIn("not required or authorization", help_text)
    full = self.cli("full", "--help")
    full_text = " ".join(full.stdout.split())
    self.assertEqual(0, full.returncode, full.stderr)
    self.assertIn("--new-run", full_text)
    self.assertIn("--run-id RUN_ID", full_text)
    self.assertIn("stop before remote mutations", full_text)
    promote = self.cli("promote", "--help")
    promote_text = " ".join(promote.stdout.split())
    self.assertEqual(0, promote.returncode, promote.stderr)
    self.assertIn("--allow-publish", promote_text)
    self.assertIn("not environment owner approval", promote_text)
    wallet = self.cli("wallet-login-qualification", "--help")
    wallet_text = " ".join(wallet.stdout.split())
    self.assertEqual(0, wallet.returncode, wallet.stderr)
    self.assertIn("--run-id RUN_ID", wallet_text)
    self.assertIn("--allow-live", wallet_text)
    self.assertNotIn("--config", wallet_text)

  def test_cli_help_labels_deferred_profile_plans_as_historical(self):
    result = self.cli("--help")
    self.assertEqual(0, result.returncode, result.stderr)
    help_text = " ".join(result.stdout.split())
    self.assertIn("dev: setup -> build -> test", help_text)
    self.assertIn("Profile plans available in the phase model (not all phases are implemented):", help_text)
    self.assertIn("readiness: setup -> preflight", help_text)
    self.assertIn("qualification: setup -> preflight", help_text)
    self.assertIn("integration-test deferred/unavailable:", help_text)
    self.assertIn("configure stage the run-scoped realm/client from bound owner artifacts and create the teardown verifier; requires --allow-live on this invocation", help_text)
    self.assertIn("teardown remove journal-verified run-owned resources and read back exact absence; requires --allow-live on this invocation", help_text)
    self.assertIn("verify run-intent-bound readiness:", help_text)
    self.assertIn("policy denial gates remain inconclusive", help_text)
    self.assertIn("deploy start the run-owned service on the verified target (v6/v7 publish Caddy on :443/:8443; v8 publishes only :8443); requires --allow-live on this invocation", help_text)
    self.assertIn("`deploy` supports schema-v6/v7 legacy topology and schema-v8 Serve-backed topology; schema-v5 intents are teardown-only", help_text)
    self.assertIn("`teardown` uses the durable journal to preflight ownership, remove exact run-owned resources with readback", help_text)
    self.assertNotIn("then exits unavailable", help_text)
    self.assertNotIn("deploy deferred/unavailable: a checked local plan is not a deployment", help_text)
    self.assertNotIn("remote services are not started", help_text)
    self.assertIn("publish candidate-only: transfers the two pinned same-run image IDs", help_text)
    self.assertIn("live qualification remains open", help_text)
    self.assertIn("promote separately authorized registry promotion", help_text)

  def test_local_setup_docs_and_mise_pin_required_toolchain_versions(self):
    docs = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    toolchain = tomllib.loads((ROOT / ".mise.toml").read_text(encoding="utf-8"))
    self.assertEqual({"python": "3.11.13", "java": "21"}, toolchain["tools"])
    self.assertIn("Run `mise exec -- ./keycloakctl --help` with Python 3.11.13.", docs)
    for path in ("README.md", "CONTRIBUTING.md", "docs/acceptance/keycloakctl-foundation.md"):
      content = (ROOT / path).read_text(encoding="utf-8")
      self.assertIn("mise exec -- ./keycloakctl acceptance --profile offline", content)
      for block in content.split("```")[1::2]:
        for line in block.splitlines():
          if "./keycloakctl" in line:
            prefix = line.split("./keycloakctl", 1)[0].rstrip()
            self.assertTrue(prefix.endswith("mise exec --"), f"local command bypasses mise: {line}")

  def test_foundation_docs_preserve_owner_attestation_until_drift(self):
    docs = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    contract = " ".join(docs.split())
    self.assertIn(
        "Treat an existing owner attestation for an environment input as current until concrete contradictory evidence, a known configuration change, or an explicit expiry/freshness rule indicates drift.",
        contract)
    self.assertIn("Do not request routine re-attestation solely because time has passed.", contract)
    self.assertIn(
        "Refresh only the affected value after a failed access/test, observed configuration drift, an owner-reported change, or an applicable explicit expiry.",
        contract)
    self.assertIn("Label owner-reported values separately from independent readback; do not upgrade them to independently verified facts.", contract)
    self.assertIn("Attestations do not establish readiness or authorize operations.", contract)

  def test_foundation_docs_keep_v3_master_private_and_defer_routes_until_ready(self):
    docs = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    contract = " ".join(docs.split())
    self.assertIn(
        "TLS handshake on the service origin without requesting a Keycloak route",
        contract)
    self.assertIn(
        "After configuration, `verify readiness` checks discovery at the exact run realm",
        contract)
    self.assertIn(
        "The Master realm is not a public route.", contract)
    self.assertIn("Both v3 probes connect directly to `remote.proxy_ip`", contract)
    self.assertIn(
        "v3 probes do not resolve that hostname or consult environment proxy settings.",
        contract)
    self.assertIn(
        "The live Issue #74 body records criteria 1, 2, and 4 complete",
        contract)
    self.assertIn("criteria 3 and 5–10 remain open", contract)
    self.assertIn(
        "this offline evidence does not establish live wallet outcomes.", contract)
    self.assertIn(
        "Offline fake-adapter coverage does not establish live readiness, qualification, or teardown.",
        contract)
    self.assertNotIn("live Issue #74 criterion remains unchecked pending PR review/merge", contract)
    self.assertNotIn(
        "Criterion 2 remains unchecked in the live Issue #74 pending PR review/merge.",
        contract)
    self.assertNotIn(
        "<service-origin>/realms/master/.well-known/openid-configuration", contract)

  def test_foundation_docs_pin_versioned_proxy_topology_contract(self):
    docs = (ROOT / "docs/acceptance/keycloakctl-foundation.md").read_text(encoding="utf-8")
    contract = " ".join(docs.split())
    self.assertIn("Version 1 retains its original contract and", contract)
    self.assertIn("`same-host` requires equal IPs, while `separate-host` requires distinct IPs", contract)
    self.assertIn("standalone JSON Schema validates that field's presence and enum", contract)
    self.assertIn("The live examples use runtime-config version 4", contract)
    self.assertIn("Runtime-config v3 retains its prior split-origin/Caddy contract", contract)
    self.assertNotIn("the live examples use version 2", contract)
    self.assertIn("Equality identifies only the same Tailscale node; it says nothing about proxy process identity, isolation, ACLs, routing, forwarded headers, or TLS.", contract)
    self.assertNotIn("proxy_ip` a separate hop", contract)

  def write_java_acceptance_artifacts(self, root):
    reports = root / "target/surefire-reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "TEST-fixture.xml").write_text(
        '<testsuite tests="1" failures="0" errors="0" skipped="0"/>', encoding="utf-8")
    provider_jar = root / "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar"
    provider_jar.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(provider_jar, "w") as archive:
      archive.writestr(
          "META-INF/services/org.keycloak.authentication.AuthenticatorFactory",
          "org.decentwallet.keycloak.wallet.WalletChallengeAuthenticatorFactory\n")

  def install_fixture_test(self):
    (self.repo / "scripts/test_fixture.py").write_text("\n".join((
        "import unittest",
        "class Fixture(unittest.TestCase):",
        "  def test_fixture(self): self.assertTrue(True)",
        "")), encoding="utf-8")


  def cli(self, *args, timeout=10):
    return subprocess.run([str(self.repo / "keycloakctl"), *args], cwd=self.cwd,
                          env=self.env, capture_output=True, text=True, timeout=timeout)

  def config_file(self, data):
    path = self.cwd / "config.json"
    path.write_text(json.dumps(data) if isinstance(data, dict) else data, encoding="utf-8")
    return path.name  # Caller-relative paths, distinct from the executable's repository.

  def test_config_validation_accepts_only_supported_closed_profile_shapes(self):
    basic = {"version": 1, "profile": "dev", "engine": "podman"}
    result = self.cli("validate-config", "--config", self.config_file(basic))
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertEqual("configuration valid\n", result.stdout)
    for profile in ("dev", "ci", "readiness", "qualification"):
      with self.subTest(profile=profile):
        example = self.repo / f"config/keycloakctl/{profile}.json"
        result = self.cli("validate-config", "--profile", profile, "--config", str(example))
        self.assertEqual(0, result.returncode, result.stderr)
        if profile in ("readiness", "qualification"):
          remote = json.loads(example.read_bytes())["remote"]
          service_origin = f"https://{profile}.example.invalid:8443"
          assetlinks_origin = f"https://{profile}.example.invalid"
          self.assertEqual(service_origin, remote["public_origin"])
          self.assertEqual(service_origin, remote.get("rp_public_origin"))
          self.assertEqual(assetlinks_origin, remote.get("assetlinks_origin"))
          self.assertIs(remote["route_attested"], False)

    marker = "test-secret-marker-68f4b979e3"
    malformed = (
        {**basic, "password": marker},
        {**basic, marker: "value"},
        {**basic, "profile": marker},
        {**basic, "version": True},
        {**basic, "version": 1.0},
        {**basic, "engine": "docker\n"},
        {**basic, "remote": {}},
        {**basic, "profile": "readiness", "remote": {"token": marker}},
        {**basic, "profile": "readiness", "remote": {"target_ip": "100.128.0.1"}},
        {**basic, "profile": "qualification", "remote": {"route_attested": "yes"}},
        {**basic, "profile": "qualification", "remote": {"target_host": "user@ben-x260"}},
        {**basic, "profile": "readiness", "remote": {"target_host": "ben-x260;id"}},
        {**basic, "profile": "readiness", "remote": {"target_user": "ben;id"}},
        {**basic, "profile": "qualification", "remote": {"public_origin": f"https://rp.invalid/?token={marker}"}},
        f'{{"version":1,"profile":"{marker}","profile":"dev","engine":"podman"}}',
        '{"version":1,"profile":"readiness","engine":"podman","remote":{"target_ip":"100.64.1.1","target_ip":"100.64.1.2"}}',
        '{"version":1,"profile":"dev","engine":NaN}',
        " " * 8193 + json.dumps(basic),
    )
    for case, data in enumerate(malformed):
      with self.subTest(case=case):
        result = self.cli("validate-config", "--config", self.config_file(data))
        self.assertEqual(2, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertEqual("error: invalid configuration\n", result.stderr)
        self.assertNotIn(marker, result.stderr)
    self.assertFalse((self.repo / "target").exists())
    self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_config_schema_versions_and_remote_topology_shape(self):
    import jsonschema

    schema = json.loads((ROOT / "config/keycloakctl/config.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    live_v1 = self.live_config()
    same_host_v2 = {**live_v1, "version": 2,
                    "remote": {**live_v1["remote"], "proxy_ip": live_v1["remote"]["target_ip"],
                               "proxy_topology": "same-host"}}
    separate_host_v2 = {**same_host_v2,
                        "remote": {**same_host_v2["remote"], "proxy_ip": "100.127.12.101",
                                   "proxy_topology": "separate-host"}}
    service_origin = "https://fictional-keycloak.example.org:8443"
    v3 = {**same_host_v2, "version": 3,
          "remote": {**same_host_v2["remote"], "public_origin": service_origin,
                     "rp_public_origin": service_origin,
                     "assetlinks_origin": "https://fictional-keycloak.example.org",
                     "assetlinks_sha256": "a" * 64,
                     "route_attested": False}}
    cases = (
        (live_v1, True),
        ({**live_v1, "remote": {**live_v1["remote"], "proxy_topology": "same-host"}}, False),
        (same_host_v2, True),
        ({**same_host_v2,
          "remote": {**same_host_v2["remote"], "proxy_ip": "100.64.12.101"}}, True),
        ({"version": 2, "profile": "readiness", "engine": "podman",
          "remote": {"proxy_topology": "same-host"}}, True),
        (separate_host_v2, True),
        ({**same_host_v2, "remote": {key: value for key, value in same_host_v2["remote"].items()
                                      if key != "proxy_topology"}}, False),
        ({**same_host_v2, "remote": {**same_host_v2["remote"], "proxy_topology": "other"}}, False),
        (v3, True),
        ({"version": 3, "profile": "readiness", "engine": "podman"}, False),
        ({**v3, "remote": {key: value for key, value in v3["remote"].items()
                            if key != "public_origin"}}, False),
        ({**v3, "remote": {key: value for key, value in v3["remote"].items()
                            if key != "assetlinks_origin"}}, False),
        ({**v3, "remote": {**v3["remote"], "assetlinks_origin":
                            "https://fictional-keycloak.example.org:443"}}, False),
        ({**same_host_v2, "remote": {**same_host_v2["remote"],
                                     "assetlinks_origin": "https://fictional-keycloak.example.org"}}, False),
        ({**live_v1, "remote": {**live_v1["remote"],
                                 "assetlinks_origin": "https://fictional-keycloak.example.org"}}, False),
        ({"version": 2, "profile": "dev", "engine": "podman"}, True),
    )
    for config, expected in cases:
      with self.subTest(config=config):
        self.assertEqual(expected, validator.is_valid(config))

  def test_version3_split_origin_validation_through_public_cli(self):
    service_origin = "https://fictional-keycloak.example.org:8443"
    v2 = {"version": 2, "profile": "readiness", "engine": "podman",
          "remote": {"proxy_ip": "100.64.12.100", "target_ip": "100.64.12.100",
                     "proxy_topology": "same-host"}}
    v3 = {**v2, "version": 3,
          "remote": {**v2["remote"], "public_origin": service_origin,
                     "rp_public_origin": service_origin,
                     "assetlinks_origin": "https://fictional-keycloak.example.org",
                     "assetlinks_sha256": "a" * 64}}
    valid_path = self.config_file(v3)
    valid = self.cli("validate-config", "--profile", "readiness", "--config", valid_path)
    self.assertEqual((0, "configuration valid\n", ""),
                     (valid.returncode, valid.stdout, valid.stderr))

    legacy_path = self.config_file(v2)
    legacy = self.cli("validate-config", "--profile", "readiness", "--config", legacy_path)
    self.assertEqual((0, "configuration valid\n", ""),
                     (legacy.returncode, legacy.stdout, legacy.stderr))

    invalid_configs = (
        {**v3, "remote": {key: value for key, value in v3["remote"].items()
                           if key != "public_origin"}},
        {**v3, "remote": {key: value for key, value in v3["remote"].items()
                           if key != "rp_public_origin"}},
        {**v3, "remote": {key: value for key, value in v3["remote"].items()
                           if key != "assetlinks_origin"}},
        {**v3, "remote": {key: value for key, value in v3["remote"].items()
                           if key != "assetlinks_sha256"}},
        {**v3, "remote": {**v3["remote"], "assetlinks_sha256": "g" * 64}},
        {**v3, "remote": {**v3["remote"],
                           "public_origin": "https://fictional-keycloak.example.org:8444",
                           "rp_public_origin": "https://fictional-keycloak.example.org:8444"}},
        {**v3, "remote": {**v3["remote"],
                           "assetlinks_origin": "https://different.example.org"}},
        {**v3, "remote": {**v3["remote"],
                           "assetlinks_origin": "https://fictional-keycloak.example.org:443"}},
        {**v3, "remote": {**v3["remote"],
                           "rp_public_origin": "https://rp.example.org:8443"}},
        {**v2, "remote": {**v2["remote"],
                           "assetlinks_origin": "https://fictional-keycloak.example.org"}},
        {**{**v3, "version": 1}, "remote": {**v3["remote"],
                                             "proxy_topology": "same-host"}},
    )
    for candidate in invalid_configs:
      with self.subTest(candidate=candidate):
        path = self.config_file(candidate)
        result = self.cli("validate-config", "--config", path)
        self.assertEqual((2, "", "error: invalid configuration\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertFalse((self.repo / "target").exists())
        self.assertFalse((self.repo / ".keycloakctl").exists())

    valid_path = self.config_file(v3)
    run_id = self.setup_run("--profile", "readiness", "--config", valid_path)
    self.install_preflight_adapters()
    refused = self.cli("preflight", "--run-id", run_id, "--config", valid_path,
                       "--baseline", "not-read.json", "--projection", "not-read.json",
                       "--allow-live")
    self.assertEqual((2, "", "error: preflight requires matching operator inputs and route-attestation acknowledgement\n"),
                     (refused.returncode, refused.stdout, refused.stderr))
    self.assertFalse((self.cwd / "tailscale.jsonl").exists())
    self.assertFalse((self.cwd / "tool.jsonl").exists())

  def test_versioned_proxy_topology_contract_through_public_cli(self):
    v1 = self.live_config()
    for candidate in (
        {**v1, "remote": {**v1["remote"], "proxy_ip": v1["remote"]["target_ip"]}},
        {**v1, "remote": {**v1["remote"], "proxy_topology": "same-host"}},
    ):
      with self.subTest(version=1, remote=candidate["remote"]):
        shutil.rmtree(self.repo / "target", ignore_errors=True)
        shutil.rmtree(self.repo / ".keycloakctl", ignore_errors=True)
        path = self.config_file(candidate)
        if "proxy_topology" in candidate["remote"]:
          self.rejection(2, "invalid configuration", "validate-config", "--config", path)
          self.assertFalse((self.repo / "target").exists())
          continue
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        artifact_args = self.preflight_artifact_args(candidate, path)
        self.rejection(2, "preflight requires matching operator inputs and route-attestation acknowledgement",
                       "preflight", "--run-id", run_id, "--config", path, "--allow-live", *artifact_args)
        self.assertFalse((self.cwd / "tailscale.jsonl").exists())
        self.assertFalse((self.cwd / "tool.jsonl").exists())
        shutil.rmtree(self.repo / "target", ignore_errors=True)
        shutil.rmtree(self.repo / ".keycloakctl", ignore_errors=True)

    v2 = {**v1, "version": 2,
          "remote": {**v1["remote"], "proxy_ip": v1["remote"]["target_ip"],
                     "proxy_topology": "same-host"}}
    with self.subTest(version=2, topology="same-host"):
      path = self.cwd / "live-v2.json"
      path.write_text(json.dumps(v2), encoding="utf-8")
      invalid_v2 = (
          {**v2, "remote": {**v2["remote"], "proxy_ip": "100.64.12.101"}},
          {**v2, "remote": {key: value for key, value in v2["remote"].items()
                             if key != "proxy_topology"}},
          {**v2, "remote": {**v2["remote"], "proxy_topology": "separate-host"}},
      )
      for invalid in invalid_v2:
        bad_path = self.config_file(invalid)
        self.rejection(2, "invalid configuration", "validate-config", "--config", bad_path)
        self.rejection(2, "invalid configuration", "setup", "--config", bad_path)
        self.assertFalse((self.repo / "target").exists())
        self.assertFalse((self.repo / ".keycloakctl").exists())
      path.write_text(json.dumps(v2), encoding="utf-8")
      result = self.cli("validate-config", "--config", path)
      self.assertEqual((0, "configuration valid\n", ""),
                       (result.returncode, result.stdout, result.stderr))
      local_v2 = {"version": 2, "profile": "dev", "engine": "podman"}
      local_path = self.config_file(local_v2)
      result = self.cli("validate-config", "--config", local_path)
      self.assertEqual((0, "configuration valid\n", ""),
                       (result.returncode, result.stdout, result.stderr))
      v2_separate = {**v2, "remote": {**v2["remote"], "proxy_ip": "100.127.12.101",
                                      "proxy_topology": "separate-host"}}
      result = self.cli("validate-config", "--config", self.config_file(v2_separate))
      self.assertEqual((0, "configuration valid\n", ""),
                       (result.returncode, result.stdout, result.stderr))
      run_id = self.setup_run("--config", str(path))
      self.install_preflight_adapters()
      artifact_args = self.preflight_artifact_args(v2, path)
      result = self.cli("preflight", "--run-id", run_id, "--config", str(path), "--allow-live", *artifact_args)
      self.assertEqual(0, result.returncode, result.stderr)
      self.assertEqual(
          "preflight partial checks passed; fixed-port availability is only a snapshot; proxy internals, Android App Links state, RP login, and admin/management denial remain unverified\n",
          result.stdout)
      self.assertTrue((self.cwd / "tailscale.jsonl").exists())
      self.assertTrue((self.cwd / "tool.jsonl").exists())
      self.assertFalse((self.cwd / "ssh.jsonl").exists())

  def test_validator_tracks_schema_profile_and_required_rules(self):
    schema_path = self.repo / "config/keycloakctl/config.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    schema["properties"]["profile"]["enum"].append("review")
    schema["required"] = ["version", "profile"]
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    result = self.cli("validate-config", "--profile", "review",
                      "--config", self.config_file({"version": 1, "profile": "review"}))
    self.assertEqual((0, "configuration valid\n", ""),
                     (result.returncode, result.stdout, result.stderr))

  def test_public_https_origin_accepts_valid_explicit_port_only(self):
    base = self.live_config()
    for origin in ("https://fictional-keycloak.example.org:443",
                   "https://fictional-keycloak.example.org:8443",
                   "https://a.example.org:65535"):
      with self.subTest(origin=origin):
        result = self.cli("validate-config", "--config", self.config_file(
            {**base, "remote": {**base["remote"], "public_origin": origin, "rp_public_origin": origin}}))
        self.assertEqual(0, result.returncode, result.stderr)
    for origin in ("https://fictional-keycloak.example.org:0",
                   "https://fictional-keycloak.example.org:65536",
                   "https://fictional-keycloak.example.org:user@other.example",
                   "https://fictional-keycloak.example.org:8443/keycloak",
                   "https://fictional-keycloak.example.org:8443?x=1",
                   "https://fictional-keycloak.example.org:8443#fragment"):
      for field in ("public_origin", "rp_public_origin"):
        with self.subTest(field=field, origin=origin):
          # Test each field's grammar without a cross-field mismatch masking it.
          result = self.cli("validate-config", "--config", self.config_file({**base, "remote": {field: origin}}))
          self.assertEqual((2, "", "error: invalid configuration\n"),
                           (result.returncode, result.stdout, result.stderr))

  def test_setup_rejects_mixed_explicit_default_port_before_reservation(self):
    for profile in ("readiness", "qualification"):
      with self.subTest(profile=profile):
        config = self.live_config(profile)
        config["remote"]["rp_public_origin"] += ":443"
        path = self.config_file(config)
        self.rejection(2, "invalid configuration", "validate-config", "--config", path)
        self.rejection(2, "invalid configuration", "setup", "--config", path)
        self.assertFalse((self.repo / "target").exists())
        self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_config_rejects_a_fifo_without_waiting_for_a_writer(self):
    path = self.cwd / "config.pipe"
    os.mkfifo(path)
    self.rejection(2, "invalid configuration", "setup", "--config", path.name)
    self.assertFalse((self.repo / "target").exists())
    self.assertFalse((self.repo / ".keycloakctl").exists())

  def run_directory(self, run_id):
    return self.repo / "target/keycloakctl/runs" / run_id

  def prepare_build_inputs(self):
    shutil.copy2(ROOT / "pom.xml", self.repo / "pom.xml")
    shutil.copytree(ROOT / "src", self.repo / "src")
    for relative in ("decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar",
                     "providers/java-json-canonicalization-1.1.jar", "providers/core-3.4.0.jar"):
      path = self.repo / "target" / relative
      path.parent.mkdir(parents=True, exist_ok=True)
      path.write_bytes(f"test artifact: {relative}".encode("ascii"))
    for relative in (
        "container/build_resolver_runtime.py", "container/verify_resolver_runtime_inputs.py",
        "container/resolver-runtime.lock.json", "container/resolver-binary-dependencies.lock.json",
        "container/resolver-requirements.lock.txt", "container/resolver-build-requirements.lock.txt",
        "container/registry-lock-constraints.txt", "container/resolver-requirements.in",
        "container/rotation_registry_roundtrip.py", "container/patch_resolver_runtime.py",
        "container/pinned_lookup_outcomes.py", "scripts/test_pinned_dht_peer_outcomes.py",
        "scripts/test_pinned_registry_lookup_outcomes.py",
        "scripts/test_pinned_adversarial_identity_peer.py", "scripts/test_rotation_registry_roundtrip.py",
        "scripts/rotation_registry_roundtrip.py", "scripts/issue5_adversarial_cases.py"):
      source = ROOT / relative
      destination = self.repo / relative
      destination.parent.mkdir(parents=True, exist_ok=True)
      shutil.copy2(source, destination)
    shutil.copytree(ROOT / "requirements", self.repo / "requirements", dirs_exist_ok=True)
    (self.repo / "container").mkdir(exist_ok=True)
    self.env["MATERIALIZER_LOG"] = str(self.cwd / "materializer.jsonl")
    (self.repo / "container/build_resolver_runtime.py").write_text('''import os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["MATERIALIZER_LOG"], "a") as log:
  log.write(" ".join(args) + "\\n")
if "--materialize-sources" in args:
  if os.environ.get("MATERIALIZER_FAIL") == "sources": raise SystemExit(23)
  destination = Path(args[args.index("--sources-directory") + 1])
  for name in ("identity", "registry"):
    source = destination / name
    (source / "src").mkdir(parents=True, exist_ok=True)
    (source / ".pinned-commit").write_text("0" * 40 + "\\n")
elif "--materialize-binary-dependencies" in args:
  if os.environ.get("MATERIALIZER_FAIL") == "binary": raise SystemExit(24)
  destination = Path(args[args.index("--binary-dependencies-directory") + 1])
  destination.mkdir(parents=True, exist_ok=True)
  (destination / "locked-test-marker").write_text("test-only")
else:
  raise SystemExit(25)
''', encoding="utf-8")
    (self.repo / "container/verify_resolver_runtime_inputs.py").write_text('''import os, sys
with open(os.environ["MATERIALIZER_LOG"], "a") as log:
  log.write("verify " + " ".join(sys.argv[1:]) + "\\n")
''', encoding="utf-8")
    git = self.cwd / "git"
    git.write_text('''#!/usr/bin/env python3.11
import sys
if sys.argv[1:] == ["rev-parse", "--verify", "HEAD"]:
  print("0123456789abcdef0123456789abcdef01234567")
else:
  raise SystemExit(97)
''', encoding="utf-8")
    git.chmod(0o700)
    mvn = self.cwd / "mvn"
    mvn.write_text('''#!/usr/bin/env python3.11
import os, sys
if os.environ.get("MAVEN_SKIP_RC") != "1": raise SystemExit(92)
if sys.argv[1:] != ["--batch-mode", "--no-transfer-progress", "package"]:
  raise SystemExit(93)
raise SystemExit(int(os.environ.get("MAVEN_BUILD_EXIT", "0")))
''', encoding="utf-8")
    mvn.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]

  def use_unavailable_engine(self):
    engine = self.cwd / "podman"
    engine.write_text("#!/bin/sh\nexit 97\n", encoding="ascii")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]

  def setup_run(self, *args):
    result = self.cli("setup", *args)
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertEqual("", result.stderr)
    self.assertRegex(result.stdout, r"\A[0-9a-f]{32}\n\Z")
    return result.stdout.strip()

  def test_setup_creates_a_minimal_run_and_only_reopens_the_named_run(self):
    first = self.setup_run()
    second = self.setup_run("--profile", "ci")
    self.assertNotEqual(first, second)
    manifest = self.run_directory(first) / "manifest.json"
    original = manifest.read_bytes()
    state = json.loads(original)
    self.assertEqual({"version", "run_id", "profile", "completed", "config_sha256"}, set(state))
    self.assertEqual((1, first, "dev", ["setup"]),
                     (state["version"], state["run_id"], state["profile"], state["completed"]))
    self.assertRegex(state["config_sha256"], r"\A[0-9a-f]{64}\Z")
    self.assertEqual(first, self.setup_run("--run-id", first))
    self.assertEqual(second, self.setup_run("--run-id", second))
    self.assertEqual(original, manifest.read_bytes())
    self.assertEqual({first, second}, {path.name for path in manifest.parent.parent.iterdir()})

    unknown = self.cli("setup", "--run-id", "f" * 32)
    self.assertEqual((2, "", "error: unknown run ID\n"),
                     (unknown.returncode, unknown.stdout, unknown.stderr))
    self.assertFalse(self.run_directory("f" * 32).exists())
    for invalid in ("../escape", str(self.cwd / "outside"), "A" * 32, "a" * 33, "a" * 32 + "\n"):
      with self.subTest(invalid=invalid):
        result = self.cli("setup", "--run-id", invalid)
        self.assertEqual((2, "", "error: invalid run ID\n"),
                         (result.returncode, result.stdout, result.stderr))
    self.assertEqual({first, second}, {path.name for path in manifest.parent.parent.iterdir()})
    self.assertFalse((self.cwd / "outside").exists())

  def test_valid_remote_setup_does_not_leak_accepted_config_sentinel_to_state_or_output(self):
    for profile in ("readiness", "qualification"):
      with self.subTest(profile=profile):
        # This sentinel is a sink canary in an accepted non-secret config value,
        # not a claimed credential field or a test of credential-provider integration.
        sentinel = f"canary-{profile[:3]}-7f93c4b06c21"
        config = json.loads((ROOT / f"config/keycloakctl/{profile}.json").read_text(
            encoding="utf-8"))
        config["remote"]["target_user"] = sentinel
        config_path = self.config_file(config)

        result = self.cli("setup", "--config", config_path)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertRegex(result.stdout, r"\A[0-9a-f]{32}\n\Z")
        self.assertNotIn(sentinel, result.stdout)
        self.assertNotIn(sentinel, result.stderr)

        for state_root in (self.repo / "target", self.repo / ".keycloakctl"):
          self.assertTrue(state_root.exists(), f"setup should create {state_root.name} state")
          for path in state_root.rglob("*"):
            if path.is_file():
              self.assertNotIn(sentinel.encode(), path.read_bytes())

  def test_target_cleanup_removes_run_state_but_keeps_reservation(self):
    config_path = self.config_file(self.live_config(profile="readiness"))
    run_id = self.setup_run("--config", config_path)
    manifest = self.run_directory(run_id) / "manifest.json"
    reservation = self.repo / ".keycloakctl/run-ids" / run_id
    reservation_before = reservation.read_bytes()

    shutil.rmtree(self.repo / "target")

    self.rejection(2, "run readback conflict", "setup", "--run-id", run_id)
    self.assertFalse(manifest.exists())
    self.assertEqual(reservation_before, reservation.read_bytes())
    new_run_id = self.setup_run()
    self.assertNotEqual(run_id, new_run_id)
    self.assertTrue(self.run_directory(new_run_id).is_dir())

  def test_phase_guards_allow_only_next_phase_without_advancing_it(self):
    result = self.cli("--help")
    self.assertEqual(0, result.returncode, result.stderr)
    for text in ("build", "test", "publish", "setup", "preflight", "deploy", "configure", "integration-test",
                 "verify readiness", "verify qualification", "teardown", "promote", "full", "images",
                 "image-fingerprints", "dev", "ci", "Issue #74 remains incomplete"):
      with self.subTest(help=text):
        self.assertIn(text, result.stdout)
    self.assertIn("builds/smokes", result.stdout)
    self.assertIn("offline and CI acceptance profiles", result.stdout)

    self.prepare_build_inputs()
    self.use_unavailable_engine()
    run_id = self.setup_run("--profile", "dev")
    dev = ("--run-id", run_id)
    original = (self.run_directory(run_id) / "manifest.json").read_bytes()
    self.rejection(2, "invalid phase order; next phase is build", "test", *dev)
    auth = ("--allow-live", "--approval-ref", "opaque ref", "--approval-sha256", "b" * 64)
    self.rejection(2, "publish requires a readiness or qualification run", "publish", *dev, *auth)
    self.rejection(3, "provider build or image readback failed", "build", *dev)
    self.rejection(3, "provider build or image readback failed", "build", *dev)
    self.assertEqual(original, (self.run_directory(run_id) / "manifest.json").read_bytes())

  def test_provider_build_binds_run_fingerprints_and_contexts_for_local_engines(self):
    sources = Path("/run/source-checkouts")
    dependencies = Path("/run/binary-dependencies")
    run_id = "e" * 32
    revision = "f" * 40
    source_hash = "a" * 64
    artifact_hash = "b" * 64
    for engine in ("docker", "podman"):
      image_id = "sha256:" + "c" * 64
      with patch.object(keycloakctl_cli.subprocess, "run", side_effect=(
          subprocess.CompletedProcess([], 0, "built\n", ""),
          subprocess.CompletedProcess([], 0, "c" * 64 + "\n", ""))) as run:
        self.assertEqual(image_id, keycloakctl_cli.build_image(
            engine, run_id, "provider", "container/Dockerfile", ".",
            resolver_sources=sources, binary_dependencies=dependencies,
            source_revision=revision, image_source_sha256=source_hash,
            image_artifacts_sha256=artifact_hash))

      build_command, inspect_command = [call.args[0] for call in run.call_args_list]
      expected_prefix = [engine, "build", "--no-cache", "--network=none", "--label",
                         f"io.decent-keycloak.run-id={run_id}", "--tag",
                         f"localhost/decent-keycloak/provider:{run_id}", "--file",
                         "container/Dockerfile"]
      self.assertEqual(expected_prefix, build_command[:len(expected_prefix)])
      build_args = [build_command[index + 1] for index, value in
                    enumerate(build_command[:-1]) if value == "--build-arg"]
      self.assertEqual([f"LIFECYCLE_RUN_ID={run_id}", f"SOURCE_REVISION={revision}",
                        f"IMAGE_SOURCE_SHA256={source_hash}",
                        f"IMAGE_ARTIFACTS_SHA256={artifact_hash}"], build_args)
      contexts = [build_command[index + 1] for index, value in
                  enumerate(build_command[:-1]) if value == "--build-context"]
      self.assertEqual([f"identity-src={sources / 'identity'}",
                        f"registry-src={sources / 'registry'}",
                        f"binary-dependencies={dependencies}"], contexts)
      self.assertIn(["--target", "runtime"], [build_command[index:index + 2]
                                               for index in range(len(build_command) - 1)])
      self.assertEqual(".", build_command[-1])
      self.assertEqual([engine, "image", "inspect", "--format", "{{.Id}}",
                        f"localhost/decent-keycloak/provider:{run_id}"], inspect_command)

    dockerfile = (ROOT / "container/Dockerfile").read_text(encoding="utf-8")
    stages = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    labels = [line for line in dockerfile.splitlines() if "io.decent.lifecycle.run-id" in line]
    self.assertEqual(len(stages), len(labels), "every provider build stage must carry the run owner label")
    for argument in ("ARG SOURCE_REVISION", "ARG IMAGE_SOURCE_SHA256", "ARG IMAGE_ARTIFACTS_SHA256"):
      self.assertEqual(len(stages), dockerfile.count(argument),
                       f"every provider build stage must require {argument}")
    self.assertEqual(len(stages), dockerfile.count('case "$IMAGE_SOURCE_SHA256"'))
    self.assertEqual(len(stages), dockerfile.count('case "$IMAGE_ARTIFACTS_SHA256"'))
    self.assertNotIn("IMAGE_SOURCE_SHA256=unknown", dockerfile)
    self.assertNotIn("IMAGE_ARTIFACTS_SHA256=unknown", dockerfile)

  def test_build_uses_local_engine_then_verifies_immutable_ids_and_resumes(self):
    # Fake only the process boundary. The executable must issue two local builds
    # and inspect each resulting immutable image ID before recording success.
    self.prepare_build_inputs()
    maven_log = self.cwd / "maven-build.log"
    mvn = self.cwd / "mvn"
    mvn.write_text('''#!/usr/bin/env python3.11
import os, sys
from pathlib import Path
if os.environ.get("MAVEN_SKIP_RC") != "1": raise SystemExit(92)
Path(os.environ["MAVEN_BUILD_LOG"]).write_text("\\n".join(sys.argv[1:]) + "\\n")
raise SystemExit(int(os.environ.get("MAVEN_BUILD_EXIT", "0")))
''', encoding="utf-8")
    mvn.chmod(0o700)
    self.env["MAVEN_BUILD_LOG"] = str(maven_log)
    engine_log = self.cwd / "engine.jsonl"
    engine = self.cwd / "docker"
    engine.write_text('''#!/usr/bin/env python3.11
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["ENGINE_LOG"], "a") as out: out.write(json.dumps(args) + "\\n")
if args[:2] == ["build", "--no-cache"]:
  print("build complete")
elif args[:3] == ["image", "inspect", "--format"]:
  image = args[-1]
  print(image if image.startswith("sha256:") else ("1" if "provider" in image else "2") * 64)
else:
  raise SystemExit(91)
''', encoding="utf-8")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["ENGINE_LOG"] = str(engine_log)
    materializer_log = self.cwd / "materializer.jsonl"
    self.env["MATERIALIZER_LOG"] = str(materializer_log)
    config = self.config_file({"version": 1, "profile": "ci", "engine": "docker"})
    run_id = self.setup_run("--profile", "ci", "--config", config)
    first = self.cli("build", "--config", config, "--run-id", run_id)
    self.assertEqual((0, "build verified\n", ""),
                     (first.returncode, first.stdout, first.stderr))
    self.assertEqual(["--batch-mode", "--no-transfer-progress", "package"],
                     maven_log.read_text().splitlines())
    commands = [json.loads(line) for line in engine_log.read_text().splitlines()]
    self.assertEqual(4, len(commands))
    provider_build = commands[0]
    self.assertEqual(["build", "--no-cache", "--network=none", "--label",
                      f"io.decent-keycloak.run-id={run_id}", "--tag",
                      f"localhost/decent-keycloak/provider:{run_id}", "--file", "container/Dockerfile"],
                     provider_build[:provider_build.index("--build-arg")])
    build_args = [provider_build[index + 1] for index, value in enumerate(provider_build[:-1])
                  if value == "--build-arg"]
    self.assertEqual(["LIFECYCLE_RUN_ID=" + run_id,
                      "SOURCE_REVISION=0123456789abcdef0123456789abcdef01234567"],
                     [value for value in build_args if value.startswith(("LIFECYCLE_RUN_ID=", "SOURCE_REVISION="))])
    for name in ("IMAGE_SOURCE_SHA256", "IMAGE_ARTIFACTS_SHA256"):
      values = [value.split("=", 1)[1] for value in build_args if value.startswith(name + "=")]
      self.assertEqual(1, len(values))
      self.assertRegex(values[0], r"\A[0-9a-f]{64}\Z")
    named_contexts = [provider_build[index + 1] for index, value in enumerate(provider_build[:-1])
                      if value == "--build-context"]
    self.assertEqual(["identity-src", "registry-src", "binary-dependencies"],
                     [value.split("=", 1)[0] for value in named_contexts])
    self.assertTrue(all(Path(value.split("=", 1)[1]).is_absolute() for value in named_contexts))
    self.assertEqual(".", provider_build[-1])
    rp_build = commands[2]
    self.assertEqual(["build", "--no-cache", "--network=none", "--label",
                      f"io.decent-keycloak.run-id={run_id}", "--tag",
                      f"localhost/decent-keycloak/rp-fixture:{run_id}", "--file",
                      "container/rp-fixture/Dockerfile"], rp_build[:rp_build.index("--build-context")])
    rp_contexts = [rp_build[index + 1] for index, value in enumerate(rp_build[:-1])
                   if value == "--build-context"]
    self.assertEqual(["binary-dependencies"], [value.split("=", 1)[0] for value in rp_contexts])
    self.assertTrue(all(Path(value.split("=", 1)[1]).is_absolute() for value in rp_contexts))
    self.assertEqual(".", rp_build[-1])
    rp_dockerfile = (self.repo / "container/rp-fixture/Dockerfile").read_text()
    self.assertIn("COPY --from=binary-dependencies /resolver-wheelhouse.tar.gz", rp_dockerfile)
    self.assertIn("python3.11 -m pip install --disable-pip-version-check --no-compile --no-index", rp_dockerfile)
    self.assertIn("--find-links=/tmp/rp-fixture-wheelhouse --require-hashes -r /tmp/rp-fixture.lock", rp_dockerfile)
    self.assertNotRegex(rp_dockerfile, r"(?m)^CMD(?:\s|$)")
    self.assertIn("cryptography==50.0.1", (self.repo / "requirements/rp-fixture.lock").read_text())
    materialized_commands = [line.split() for line in materializer_log.read_text().splitlines()]
    self.assertEqual(3, len(materialized_commands))
    self.assertIn("--materialize-sources", materialized_commands[0])
    self.assertIn("--materialize-binary-dependencies", materialized_commands[1])
    self.assertEqual("verify", materialized_commands[2][0])
    self.assertTrue(all(not Path(value.split("=", 1)[1]).exists() for value in named_contexts))
    self.assertEqual(["image", "inspect", "--format", "{{.Id}}",
                      f"localhost/decent-keycloak/provider:{run_id}"], commands[1])
    self.assertEqual(["image", "inspect", "--format", "{{.Id}}",
                      f"localhost/decent-keycloak/rp-fixture:{run_id}"], commands[3])
    self.assertTrue(all("--network=none" in command for command in commands if command[0] == "build"))
    self.assertFalse(any(token in {"push", "publish", "deploy", "run"}
                         for command in commands for token in command))
    receipt = self.run_directory(run_id) / "build.json"
    state = json.loads(receipt.read_text())
    self.assertEqual("complete", state["status"])
    self.assertEqual("sha256:" + "1" * 64, state["images"]["provider"]["image_id"])
    self.assertEqual("sha256:" + "2" * 64, state["images"]["rp-fixture"]["image_id"])
    for image in state["images"].values():
      self.assertRegex(image["source_sha256"], r"\A[0-9a-f]{64}\Z")
      self.assertRegex(image["config_sha256"], r"\A[0-9a-f]{64}\Z")
    before = receipt.read_bytes()
    materializer_count = len(materializer_log.read_text().splitlines())
    self.env["MATERIALIZER_FAIL"] = "sources"
    again = self.cli("build", "--config", config, "--run-id", run_id)
    self.assertEqual((0, "build verified\n", ""),
                     (again.returncode, again.stdout, again.stderr))
    self.assertEqual(before, receipt.read_bytes())
    self.assertEqual(materializer_count, len(materializer_log.read_text().splitlines()))
    self.assertEqual(6, len(engine_log.read_text().splitlines()))

  def test_build_stops_before_materializing_or_building_when_provider_package_fails(self):
    self.prepare_build_inputs()
    self.use_unavailable_engine()
    self.env["MAVEN_BUILD_EXIT"] = "1"
    run_id = self.setup_run()

    result = self.cli("build", "--run-id", run_id)

    self.assertEqual((3, "", ["error: offline provider package failed"]),
                     (result.returncode, result.stdout, result.stderr.splitlines()))
    run_dir = self.run_directory(run_id)
    failures = [json.loads(path.read_text()) for path in run_dir.glob("failure-*.json")]
    self.assertEqual([{"version": 1, "run_id": run_id, "phase": "provider-package", "status": "failed"}],
                     failures)
    self.assertEqual([], list(run_dir.glob("provider.json")))
    self.assertFalse((self.cwd / "materializer.jsonl").exists())
    self.assertFalse((self.cwd / "engine.jsonl").exists())

  def test_test_phase_follows_verified_build_and_runs_offline_checks_once(self):
    self.prepare_build_inputs()
    engine_log = self.cwd / "engine.jsonl"
    engine = self.cwd / "podman"
    engine.write_text('''#!/usr/bin/env python3.11
import json, os, sys
args = sys.argv[1:]
with open(os.environ["ENGINE_LOG"], "a") as out: out.write(json.dumps(args) + "\\n")
if args[0] == "build": print("build complete")
elif args[:3] == ["image", "inspect", "--format"]:
  image = args[-1]
  print(image if image.startswith("sha256:") else ("1" if "provider" in image else "2") * 64)
elif args[:3] == ["run", "--rm", "--network=none"] and args[-1] == "--help":
  print("--serve --issuer --client-id --public-origin --route-prefix --bind-host --port")
  raise SystemExit(int(os.environ.get("RP_HELP_EXIT", "0")))
elif args[:3] == ["run", "--rm", "--network=none"]:
  image = next(value for value in args if value.startswith("sha256:"))
  if image.startswith("sha256:" + "1" * 64):
    with open(os.environ["STEP_LOG"], "a") as out: out.write("image-smoke\\n")
    print("Keycloak 26.8.0\\nJVM: 21")
  else:
    with open(os.environ["STEP_LOG"], "a") as out: out.write("rp-fixture-smoke\\n")
    print("RP fixture smoke passed")
    raise SystemExit(int(os.environ.get("RP_SMOKE_EXIT", "0")))
else: raise SystemExit(91)
''', encoding="utf-8")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["ENGINE_LOG"] = str(engine_log)
    run_id = self.setup_run()
    self.rejection(2, "invalid phase order; next phase is build", "test", "--run-id", run_id)
    built = self.cli("build", "--run-id", run_id)
    self.assertEqual((0, "build verified\n", ""), (built.returncode, built.stdout, built.stderr))

    failed_java_run = self.setup_run()
    java_rebuild = self.cli("build", "--run-id", failed_java_run)
    self.assertEqual(0, java_rebuild.returncode, java_rebuild.stderr)
    failed_surefire_run = self.setup_run()
    surefire_rebuild = self.cli("build", "--run-id", failed_surefire_run)
    self.assertEqual(0, surefire_rebuild.returncode, surefire_rebuild.stderr)
    failed_python_run = self.setup_run()
    python_rebuild = self.cli("build", "--run-id", failed_python_run)
    self.assertEqual(0, python_rebuild.returncode, python_rebuild.stderr)
    failed_fixture_smoke_run = self.setup_run()
    fixture_build = self.cli("build", "--run-id", failed_fixture_smoke_run)
    self.assertEqual(0, fixture_build.returncode, fixture_build.stderr)
    failed_fixture_help_run = self.setup_run()
    fixture_help_build = self.cli("build", "--run-id", failed_fixture_help_run)
    self.assertEqual(0, fixture_help_build.returncode, fixture_help_build.stderr)
    failed_compile_run = self.setup_run()
    compile_build = self.cli("build", "--run-id", failed_compile_run)
    self.assertEqual(0, compile_build.returncode, compile_build.stderr)
    failed_diff_run = self.setup_run()
    diff_build = self.cli("build", "--run-id", failed_diff_run)
    self.assertEqual(0, diff_build.returncode, diff_build.stderr)

    test_log = self.cwd / "python-tests.log"
    surefire_log = self.cwd / "surefire.log"
    lifecycle_dispatch_log = self.cwd / "lifecycle-dispatches.log"
    step_log = self.cwd / "steps.log"
    mvn = self.cwd / "mvn"
    mvn.write_text('''#!/usr/bin/env python3.11
import os, shutil, sys
from pathlib import Path
if os.environ.get("MAVEN_SKIP_RC") != "1": raise SystemExit(92)
with open(os.environ["STEP_LOG"], "a") as out: out.write("java-tests\\n")
Path(os.environ["MAVEN_LOG"]).write_text("\\n".join(sys.argv[1:]) + "\\n")
if "clean" in sys.argv[1:]: shutil.rmtree(Path.cwd() / "target", ignore_errors=True)
raise SystemExit(int(os.environ.get("MAVEN_EXIT", "0")))
''', encoding="utf-8")
    mvn.chmod(0o700)
    (self.repo / "scripts/keycloakctl_local_gates.py").write_text('''import os, sys
from pathlib import Path

def surefire_report_snapshot(*, root=None):
  return {}

def verify_surefire_reports():
  with open(os.environ["STEP_LOG"], "a") as out: out.write("surefire\\n")
  Path(os.environ["SUREFIRE_LOG"]).write_text("verified\\n")
  return int(os.environ.get("SUREFIRE_EXIT", "0"))

def run_python_tests():
  with open(os.environ["STEP_LOG"], "a") as out: out.write("python-tests\\n")
  Path(os.environ["PYTHON_TEST_LOG"]).write_text("passed\\n")
  print(os.environ.get("PYTHON_TEST_OUTPUT", ""))
  return int(os.environ.get("PYTHON_TEST_EXIT", "0"))

def compile_sources():
  with open(os.environ["STEP_LOG"], "a") as out: out.write("python-compile\\n")
  raise SystemExit(int(os.environ.get("PYTHON_COMPILE_EXIT", "0")))

def verify_diff_check():
  with open(os.environ["STEP_LOG"], "a") as out: out.write("diff-check\\n")
  return int(os.environ.get("DIFF_CHECK_EXIT", "0"))

if __name__ == "__main__":
  if sys.argv[1:2] == ["verify-surefire"]: raise SystemExit(verify_surefire_reports())
  if sys.argv[1:] == ["python-tests"]: raise SystemExit(run_python_tests())
  if sys.argv[1:] == ["python-compile"]: compile_sources()
  if sys.argv[1:] == ["diff-check"]: raise SystemExit(verify_diff_check())
  raise SystemExit(91)
''', encoding="utf-8")
    lifecycle_path = self.repo / "scripts/lifecycle.py"
    lifecycle_path.write_text('''import os, sys

def java_21_runtime(output): return "JVM: 21" in output

if __name__ == "__main__":
  with open(os.environ["LIFECYCLE_DISPATCH_LOG"], "a") as out:
    out.write(" ".join(sys.argv[1:]) + "\\n")
  raise SystemExit(0)
''', encoding="utf-8")

    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["STEP_LOG"] = str(step_log)
    self.env["MAVEN_LOG"] = str(self.cwd / "maven.log")
    self.env["SUREFIRE_LOG"] = str(surefire_log)
    self.env["PYTHON_TEST_LOG"] = str(test_log)
    self.env["LIFECYCLE_DISPATCH_LOG"] = str(lifecycle_dispatch_log)
    lifecycle_dispatch_log.write_text("", encoding="utf-8")
    tested = self.cli("test", "--run-id", run_id)
    self.assertEqual((0, "test verified\n", ""), (tested.returncode, tested.stdout, tested.stderr))
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())
    self.assertTrue((self.run_directory(run_id) / "manifest.json").exists())
    self.assertEqual("passed\n", test_log.read_text())
    self.assertEqual(["--offline", "--batch-mode", "--no-transfer-progress", "package"],
                     (self.cwd / "maven.log").read_text().splitlines())
    self.assertEqual(["verified"], surefire_log.read_text().splitlines())
    self.assertEqual(["java-tests", "surefire", "python-tests", "python-compile", "image-smoke", "rp-fixture-smoke", "diff-check"],
                     step_log.read_text().splitlines())
    receipt = json.loads((self.run_directory(run_id) / "test.json").read_text())
    self.assertEqual("complete", receipt["status"])
    self.assertEqual([
        {"name": "java-tests", "status": "pass"},
        {"name": "surefire", "status": "pass"},
        {"name": "python-tests", "status": "pass"},
        {"name": "python-compile", "status": "pass"},
        {"name": "image-smoke", "status": "pass"},
        {"name": "rp-fixture-smoke", "status": "pass"},
        {"name": "diff-check", "status": "pass"},
    ], receipt["steps"])
    self.assertEqual("sha256:" + "1" * 64, receipt["provider_image_id"])
    engine_commands = [json.loads(line) for line in engine_log.read_text().splitlines()]
    smoke_commands = [command for command in engine_commands
                      if command[:3] == ["run", "--rm", "--network=none"]]
    self.assertEqual(3, len(smoke_commands))
    self.assertEqual(["run", "--rm", "--network=none", "--entrypoint",
                      "/opt/keycloak/bin/kc.sh", "sha256:" + "1" * 64, "--version"],
                     smoke_commands[0])
    self.assertEqual(["run", "--rm", "--network=none", "sha256:" + "2" * 64, "--smoke"],
                     smoke_commands[1])
    self.assertEqual(["run", "--rm", "--network=none", "sha256:" + "2" * 64, "--help"],
                     smoke_commands[2])

    resumed = self.cli("test", "--run-id", run_id)
    self.assertEqual((0, "test verified\n", ""), (resumed.returncode, resumed.stdout, resumed.stderr))
    self.assertEqual("passed\n", test_log.read_text())
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())
    self.assertEqual(3, sum(command[:3] == ["run", "--rm", "--network=none"]
                             for command in map(json.loads, engine_log.read_text().splitlines())))
    java_test_source = next((self.repo / "src/test/java").rglob("*.java"))
    java_test_source.write_text(java_test_source.read_text() + chr(10) + "// test input changed")
    stale_receipt = self.cli("test", "--run-id", run_id)
    self.assertEqual(2, stale_receipt.returncode)
    self.assertEqual("", stale_receipt.stdout)
    self.assertEqual(["error: test source readback conflict"], stale_receipt.stderr.splitlines())
    self.assertEqual(["java-tests", "surefire", "python-tests", "python-compile", "image-smoke", "rp-fixture-smoke", "diff-check"],
                     step_log.read_text().splitlines())

    self.env["MAVEN_EXIT"] = "23"
    test_log.unlink()
    failed_java = self.cli("test", "--run-id", failed_java_run)
    self.assertEqual(3, failed_java.returncode)
    self.assertEqual("", failed_java.stdout)
    self.assertEqual(["error: offline Java test suite failed"], failed_java.stderr.splitlines())
    java_failure = json.loads(next(self.run_directory(failed_java_run).glob("failure-*.json")).read_text())
    self.assertEqual("java-tests", java_failure["phase"])
    self.assertFalse((self.run_directory(failed_java_run) / "test.json").exists())
    self.assertFalse(test_log.exists())
    self.assertEqual(["java-tests"], step_log.read_text().splitlines()[-1:])
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())

    self.env["MAVEN_EXIT"] = "0"
    self.env["PYTHON_TEST_EXIT"] = "9"
    self.env["PYTHON_TEST_OUTPUT"] = (
        "Ran 13 tests in 2.100s" + chr(10)
        + "FAIL: scripts.test_issue74_example.ExampleTest.test_failure" + chr(10)
        + "ERROR: scripts.test_issue74_example.ExampleTest.test_error" + chr(10)
        + "FAILED (failures=1, errors=1)" + chr(10)
        + "canonical Python gate failed: oidc-wheel-download returncode=9" + chr(10)
        + "canonical Python diagnostic: oidc-wheel-download failure_kind=package-unavailable" + chr(10))
    failed_python = self.cli("test", "--run-id", failed_python_run)
    self.assertEqual((3, "", "error: Python acceptance suite failed\n"),
                     (failed_python.returncode, failed_python.stdout, failed_python.stderr))
    python_failure = json.loads(next(self.run_directory(failed_python_run).glob("failure-*.json")).read_text())
    self.assertEqual({"version": 1, "run_id": failed_python_run,
                      "phase": "python-tests", "status": "failed",
                      "diagnostics": {"returncode": 9, "tests_run": 13,
                        "failure_count": 1, "error_count": 1,
                        "gate": "oidc-wheel-download",
                        "failure_kind": "package-unavailable",
                        "test_ids": ["scripts.test_issue74_example.ExampleTest.test_failure",
                                     "scripts.test_issue74_example.ExampleTest.test_error"]}},
                     python_failure)
    self.assertFalse((self.run_directory(failed_python_run) / "test.json").exists())
    self.assertEqual(["java-tests", "surefire", "python-tests"], step_log.read_text().splitlines()[-3:])
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())

    self.env["PYTHON_TEST_EXIT"] = "0"
    test_log.unlink()
    self.env["SUREFIRE_EXIT"] = "19"
    failed_surefire = self.cli("test", "--run-id", failed_surefire_run)
    self.assertEqual(3, failed_surefire.returncode)
    self.assertEqual("", failed_surefire.stdout)
    self.assertEqual(["error: Surefire verification failed"], failed_surefire.stderr.splitlines())
    surefire_failure = json.loads(next(self.run_directory(failed_surefire_run).glob("failure-*.json")).read_text())
    self.assertEqual("surefire", surefire_failure["phase"])
    self.assertFalse((self.run_directory(failed_surefire_run) / "test.json").exists())
    self.assertFalse(test_log.exists())
    self.assertEqual(["java-tests", "surefire"], step_log.read_text().splitlines()[-2:])
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())
    engine_commands = [json.loads(line) for line in engine_log.read_text().splitlines()]
    self.assertEqual(3, sum(command[:3] == ["run", "--rm", "--network=none"]
                             for command in engine_commands))

    self.env["MAVEN_EXIT"] = "0"
    self.env["SUREFIRE_EXIT"] = "0"
    self.env["RP_SMOKE_EXIT"] = "19"
    failed_fixture_smoke = self.cli("test", "--run-id", failed_fixture_smoke_run)
    self.assertEqual((3, "", "error: RP fixture image smoke failed\n"),
                     (failed_fixture_smoke.returncode, failed_fixture_smoke.stdout,
                      failed_fixture_smoke.stderr))
    fixture_failure = json.loads(next(self.run_directory(failed_fixture_smoke_run)
                                      .glob("failure-*.json")).read_text())
    self.assertEqual("rp-fixture-smoke", fixture_failure["phase"])
    self.assertFalse((self.run_directory(failed_fixture_smoke_run) / "test.json").exists())
    engine_commands = [json.loads(line) for line in engine_log.read_text().splitlines()]
    self.assertEqual(5, sum(command[:3] == ["run", "--rm", "--network=none"]
                             for command in engine_commands))

    self.env["RP_SMOKE_EXIT"] = "0"
    self.env["RP_HELP_EXIT"] = "19"
    failed_fixture_help = self.cli("test", "--run-id", failed_fixture_help_run)
    self.assertEqual((3, "", "error: RP fixture image service CLI smoke failed\n"),
                     (failed_fixture_help.returncode, failed_fixture_help.stdout,
                      failed_fixture_help.stderr))
    fixture_help_failure = json.loads(next(self.run_directory(failed_fixture_help_run)
                                           .glob("failure-*.json")).read_text())
    self.assertEqual("rp-fixture-smoke", fixture_help_failure["phase"])
    self.assertFalse((self.run_directory(failed_fixture_help_run) / "test.json").exists())
    engine_commands = [json.loads(line) for line in engine_log.read_text().splitlines()]
    self.assertEqual(8, sum(command[:3] == ["run", "--rm", "--network=none"]
                             for command in engine_commands))

    self.env["PYTHON_COMPILE_EXIT"] = "17"
    failed_compile = self.cli("test", "--run-id", failed_compile_run)
    self.assertEqual((3, "", "error: Python compilation failed\n"),
                     (failed_compile.returncode, failed_compile.stdout, failed_compile.stderr))
    compile_failure = json.loads(next(self.run_directory(failed_compile_run)
                                      .glob("failure-*.json")).read_text())
    self.assertEqual({"version": 1, "run_id": failed_compile_run,
                      "phase": "python-compile", "status": "failed"}, compile_failure)
    self.assertFalse((self.run_directory(failed_compile_run) / "test.json").exists())
    self.assertEqual(["java-tests", "surefire", "python-tests", "python-compile"],
                     step_log.read_text().splitlines()[-4:])
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())

    self.env["PYTHON_COMPILE_EXIT"] = "0"
    self.env["RP_SMOKE_EXIT"] = "0"
    self.env["RP_HELP_EXIT"] = "0"
    self.env["DIFF_CHECK_EXIT"] = "21"
    failed_diff = self.cli("test", "--run-id", failed_diff_run)
    self.assertEqual((3, "", "error: diff check failed\n"),
                     (failed_diff.returncode, failed_diff.stdout, failed_diff.stderr))
    diff_failure = json.loads(next(self.run_directory(failed_diff_run)
                                   .glob("failure-*.json")).read_text())
    self.assertEqual({"version": 1, "run_id": failed_diff_run,
                      "phase": "diff-check", "status": "failed"}, diff_failure)
    self.assertFalse((self.run_directory(failed_diff_run) / "test.json").exists())
    self.assertEqual(["java-tests", "surefire", "python-tests", "python-compile", "image-smoke", "rp-fixture-smoke", "diff-check"],
                     step_log.read_text().splitlines()[-7:])
    self.assertEqual([], lifecycle_dispatch_log.read_text().splitlines())

  def test_build_stops_before_engine_when_locked_input_fetch_fails(self):
    self.prepare_build_inputs()
    engine_log = self.cwd / "engine.jsonl"
    engine = self.cwd / "podman"
    engine.write_text('''#!/usr/bin/env python3.11
import json, os, sys
with open(os.environ["ENGINE_LOG"], "a") as out: out.write(json.dumps(sys.argv[1:]) + "\\n")
raise SystemExit(91)
''', encoding="utf-8")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["ENGINE_LOG"] = str(engine_log)
    self.env["MATERIALIZER_FAIL"] = "sources"
    run_id = self.setup_run()

    failed = self.cli("build", "--run-id", run_id)

    self.assertEqual((3, "", "error: provider build prerequisites failed\n"),
                     (failed.returncode, failed.stdout, failed.stderr))
    run_dir = self.run_directory(run_id)
    failure = json.loads(next(run_dir.glob("failure-*.json")).read_text())
    self.assertEqual({"version": 1, "run_id": run_id,
                      "phase": "resolver-inputs", "status": "failed",
                      "diagnostics": {"step": "materialize-sources", "returncode": 23}}, failure)
    self.assertFalse(engine_log.exists())
    materialized = [line.split() for line in
                    (self.cwd / "materializer.jsonl").read_text().splitlines()]
    sources = Path(materialized[0][materialized[0].index("--sources-directory") + 1])
    self.assertFalse(sources.exists())
    self.assertFalse((self.repo / "resolver-wheelhouse.tar.gz").exists())

  def test_build_failure_is_durable_and_resume_keeps_verified_provider(self):
    self.prepare_build_inputs()
    engine_log = self.cwd / "engine.jsonl"
    engine = self.cwd / "podman"
    engine.write_text('''#!/usr/bin/env python3.11
import json, os, sys
args = sys.argv[1:]
with open(os.environ["ENGINE_LOG"], "a") as out: out.write(json.dumps(args) + "\\n")
if args[0] == "build":
  if "rp-fixture" in args[args.index("--tag") + 1] and os.environ.get("FAIL_RP") == "1":
    raise SystemExit(12)
elif args[:3] == ["image", "inspect", "--format"]:
  image = args[-1]
  print(image if image.startswith("sha256:") else "sha256:" + ("1" if "provider" in image else "2") * 64)
else:
  raise SystemExit(91)
''', encoding="utf-8")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["ENGINE_LOG"] = str(engine_log)
    self.env["FAIL_RP"] = "1"
    run_id = self.setup_run()
    failed = self.cli("build", "--run-id", run_id)
    self.assertEqual((3, "", "error: rp-fixture build or image readback failed\n"),
                     (failed.returncode, failed.stdout, failed.stderr))
    run_dir = self.run_directory(run_id)
    self.assertTrue((run_dir / "provider.json").is_file())
    self.assertFalse((run_dir / "rp-fixture.json").exists())
    self.assertFalse((run_dir / "build.json").exists())
    failures = list(run_dir.glob("failure-*.json"))
    self.assertEqual(1, len(failures))
    self.assertEqual({"version": 1, "run_id": run_id,
                      "phase": "rp-fixture", "status": "failed"}, json.loads(failures[0].read_text()))
    self.assertEqual(["build", "image", "build"],
                     [json.loads(line)[0] for line in engine_log.read_text().splitlines()])

    self.env.pop("FAIL_RP")
    resumed = self.cli("build", "--run-id", run_id)
    self.assertEqual((0, "build verified\n", ""),
                     (resumed.returncode, resumed.stdout, resumed.stderr))
    self.assertTrue((run_dir / "build.json").is_file())
    commands = [json.loads(line) for line in engine_log.read_text().splitlines()]
    self.assertEqual(6, len(commands))
    self.assertEqual("sha256:" + "1" * 64,
                     json.loads((run_dir / "provider.json").read_text())["image_id"])
    self.assertTrue(all("--network=none" in command for command in commands if command[0] == "build"))
    self.assertFalse(any(token in {"push", "publish", "deploy", "run"}
                         for command in commands for token in command))

  def test_build_rejects_invalid_immutable_id_readback_before_success(self):
    self.prepare_build_inputs()
    engine_log = self.cwd / "engine.jsonl"
    engine = self.cwd / "podman"
    engine.write_text('''#!/usr/bin/env python3.11
import json, os, sys
args = sys.argv[1:]
with open(os.environ["ENGINE_LOG"], "a") as out: out.write(json.dumps(args) + "\\n")
if args[0] == "build": print("ok")
elif args[:3] == ["image", "inspect", "--format"]: print("not-an-image-id")
else: raise SystemExit(91)
''', encoding="utf-8")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["ENGINE_LOG"] = str(engine_log)
    run_id = self.setup_run()
    result = self.cli("build", "--run-id", run_id)
    self.assertEqual((3, "", "error: provider build or image readback failed\n"),
                     (result.returncode, result.stdout, result.stderr))
    run_dir = self.run_directory(run_id)
    self.assertFalse((run_dir / "provider.json").exists())
    self.assertFalse((run_dir / "build.json").exists())
    failure = json.loads(next(run_dir.glob("failure-*.json")).read_text())
    self.assertEqual("provider", failure["phase"])
    self.assertEqual(["build", "image"],
                     [json.loads(line)[0] for line in engine_log.read_text().splitlines()])

  def test_build_resume_conflicts_if_a_provider_artifact_changes(self):
    self.prepare_build_inputs()
    engine_log = self.cwd / "engine.jsonl"
    engine = self.cwd / "podman"
    engine.write_text('''#!/usr/bin/env python3.11
import json, os, sys
args = sys.argv[1:]
with open(os.environ["ENGINE_LOG"], "a") as out: out.write(json.dumps(args) + "\\n")
if args[0] == "build": print("build complete")
elif args[:3] == ["image", "inspect", "--format"]:
  image = args[-1]
  print(image if image.startswith("sha256:") else "sha256:" + ("1" if "provider" in image else "2") * 64)
else: raise SystemExit(91)
''', encoding="utf-8")
    engine.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["ENGINE_LOG"] = str(engine_log)
    run_id = self.setup_run()
    result = self.cli("build", "--run-id", run_id)
    self.assertEqual((0, "build verified\n", ""),
                     (result.returncode, result.stdout, result.stderr))

    artifact = self.repo / "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar"
    artifact.write_bytes(b"changed provider artifact")
    resumed = self.cli("build", "--run-id", run_id)
    self.assertEqual((2, "", "error: build source or configuration readback conflict\n"),
                     (resumed.returncode, resumed.stdout, resumed.stderr))
    self.assertEqual(4, len(engine_log.read_text().splitlines()))

  def test_read_only_preflight_can_be_rechecked_without_advancing_any_phase(self):
    config = self.live_config()
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    artifact_args = self.preflight_artifact_args(config, path)
    original = self.storage_snapshot()
    for _ in range(2):
      result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                      "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                      *artifact_args)
      self.assertEqual((0, "preflight partial checks passed; fixed-port availability is only a snapshot; proxy internals, Android App Links state, RP login, and admin/management denial remain unverified\n", ""),
                       (result.returncode, result.stdout, result.stderr))
    self.assertEqual(original, self.storage_snapshot())
    manifest = self.run_directory(run_id) / "manifest.json"
    self.assertEqual(["setup"], json.loads(manifest.read_text())["completed"])
    calls = [json.loads(line) for line in (self.cwd / "tailscale.jsonl").read_text().splitlines()]
    self.assertEqual(6, len(calls))
    for call in calls:
      self.assertEqual(["ssh", "ben@ben-x260"], call[:2])
    self.assertEqual(["tailscale status --json", "ss -H -ltn", "podman info --format json"] * 2,
                     [call[2] for call in calls])
    self.assertFalse((self.cwd / "ssh.jsonl").exists())
    self.assertEqual(["tailscale version", "podman --version"] * 2,
                     (self.cwd / "tool.jsonl").read_text().splitlines())

  def install_local_preflight_tools(self, engine):
    for name in tuple(self.env):
      if name.startswith(("FAKE_", "DOCKER_", "CONTAINER_")) or name in {
          "XDG_CONFIG_HOME", "PODMAN_CONNECTIONS_CONF"}:
        self.env.pop(name)
    log = self.cwd / "local-preflight-tools.log"
    log.write_text("", encoding="utf-8")
    scripts = {
        "java": '''#!/usr/bin/env python3.11
import os, sys
open(os.environ["LOCAL_PREFLIGHT_LOG"], "a").write("java\\n")
print('openjdk version "' + os.environ.get("FAKE_JAVA", "21.0.1") + '"', file=sys.stderr)
''',
        "mvn": '''#!/usr/bin/env python3.11
import os
open(os.environ["LOCAL_PREFLIGHT_LOG"], "a").write("mvn\\n")
print("Apache Maven " + os.environ.get("FAKE_MAVEN", "3.9.9"))
''',
        "git": '''#!/usr/bin/env python3.11
import os
open(os.environ["LOCAL_PREFLIGHT_LOG"], "a").write("git\\n")
print("git version " + os.environ.get("FAKE_GIT", "2.47.1"))
''',
    }
    for name, content in scripts.items():
      path = self.cwd / name
      path.write_text(content, encoding="utf-8")
      path.chmod(0o700)
    if engine == "podman":
      content = '''#!/usr/bin/env python3.11
import json, os, sys, time
args = sys.argv[1:]
open(os.environ["LOCAL_PREFLIGHT_LOG"], "a").write("podman " + " ".join(args) + "\\n")
if args == ["--version"]: print("podman version " + os.environ.get("FAKE_ENGINE", "5.4.0"))
elif args == ["info", "--format", "json"]: print(os.environ.get("FAKE_INFO", json.dumps({"host":{"security":{"rootless":os.environ.get("FAKE_ROOTLESS", "true") == "true"}}})))
elif args == ["images", "--no-trunc", "--format", "json"]:
  if os.environ.get("FAKE_INVENTORY_DELAY"): time.sleep(float(os.environ["FAKE_INVENTORY_DELAY"]))
  print(os.environ.get("FAKE_PODMAN_INVENTORY", "[]"))
else: raise SystemExit(91)
'''
    else:
      content = '''#!/usr/bin/env python3.11
import json, os, sys
args = sys.argv[1:]
open(os.environ["LOCAL_PREFLIGHT_LOG"], "a").write("docker " + " ".join(args) + "\\n")
if args == ["--version"]: print("Docker version " + os.environ.get("FAKE_ENGINE", "27.5.1") + ", build deadbee")
elif args == ["version", "--format", "{{.Server.Version}}"]: print(os.environ.get("FAKE_DAEMON", "27.5.1"))
elif args == ["image", "ls", "--no-trunc", "--format", "{{json .}}"]: print(os.environ.get("FAKE_INVENTORY", '{"ID":"sha256:' + 'd' * 64 + '"}'))
elif args == ["buildx", "version"]:
  if os.environ.get("FAKE_BUILDX") == "missing": raise SystemExit(1)
  print("github.com/docker/buildx v0.20.1")
else: raise SystemExit(91)
'''
    executable = self.cwd / engine
    executable.write_text(content, encoding="utf-8")
    executable.chmod(0o700)
    tailscale = self.cwd / "tailscale"
    tailscale.write_text('#!/bin/sh\necho tailscale >> "$LOCAL_PREFLIGHT_LOG"\nexit 99\n', encoding="utf-8")
    tailscale.chmod(0o700)
    self.env["LOCAL_PREFLIGHT_LOG"] = str(log)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    return log

  def test_local_preflight_passes_dev_podman_and_ci_docker_without_state_or_tailscale(self):
    for profile, engine in (("dev", "podman"), ("ci", "docker")):
      with self.subTest(profile=profile):
        log = self.install_local_preflight_tools(engine)
        path = self.config_file({"version": 1, "profile": profile, "engine": engine})
        run_id = self.setup_run("--profile", profile, "--config", path)
        before = self.storage_snapshot()
        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live")
        self.assertEqual((0, "preflight passed\n", ""),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual(before, self.storage_snapshot())
        self.assertEqual(["setup"], json.loads((self.run_directory(run_id) / "manifest.json").read_text())["completed"])
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(["java", "mvn", "git"], calls[:3])
        self.assertFalse(any(call == "tailscale" for call in calls))
        self.assertIn(engine + " --version", calls)
        if engine == "podman":
          self.assertIn("podman info --format json", calls)
          self.assertIn("podman images --no-trunc --format json", calls)
        else:
          self.assertIn("docker version --format {{.Server.Version}}", calls)
          self.assertIn("docker buildx version", calls)
          self.assertIn("docker image ls --no-trunc --format {{json .}}", calls)

  def test_local_preflight_requires_exact_python_311_patch_before_tool_side_effects(self):
    calls = []

    def record_command(executable, arguments):
      calls.append((executable, arguments))
      return {
          "java": 'openjdk version "21.0.1"',
          "mvn": "Apache Maven 3.9.9",
          "git": "git version 2.47.1",
      }.get(executable, "podman version 5.4.0")

    with patch.object(keycloakctl_cli.sys, "version_info", (3, 11, 12)), \
         patch.object(keycloakctl_cli, "local_command", side_effect=record_command):
      with self.assertRaisesRegex(keycloakctl_cli.Rejected,
                                  "^preflight local tool check failed$"):
        keycloakctl_cli.perform_local_preflight(None, "dev")

    self.assertEqual([], calls)

  def test_local_preflight_accepts_empty_and_id_shaped_engine_inventories(self):
    cases = (("docker", "empty", {"FAKE_INVENTORY": ""}),
             ("docker", "row", {"FAKE_INVENTORY": json.dumps({"ID": "sha256:" + "a" * 64})}),
             ("podman", "empty", {"FAKE_PODMAN_INVENTORY": "[]"}),
             ("podman", "row", {"FAKE_PODMAN_INVENTORY": json.dumps([{"Id": "sha256:" + "b" * 64}])}))
    for engine, inventory_case, overrides in cases:
      with self.subTest(engine=engine, inventory_case=inventory_case):
        log = self.install_local_preflight_tools(engine)
        self.env.update(overrides)
        profile = "ci" if engine == "docker" else "dev"
        path = self.config_file({"version": 1, "profile": profile, "engine": engine})
        run_id = self.setup_run("--profile", profile, "--config", path)
        before = self.storage_snapshot()

        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live")

        self.assertEqual((0, "preflight passed\n", ""),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual(before, self.storage_snapshot())
        self.assertFalse(any(call == "tailscale" for call in log.read_text().splitlines()))

  def test_local_preflight_accepts_slow_but_bounded_podman_inventory(self):
    log = self.install_local_preflight_tools("podman")
    self.env["FAKE_INVENTORY_DELAY"] = "15.25"
    path = self.config_file({"version": 1, "profile": "dev", "engine": "podman"})
    run_id = self.setup_run("--profile", "dev", "--config", path)
    before = self.storage_snapshot()

    result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live", timeout=30)

    self.assertEqual((0, "preflight passed\n", ""),
                     (result.returncode, result.stdout, result.stderr))
    self.assertEqual(before, self.storage_snapshot())
    calls = log.read_text(encoding="utf-8").splitlines()
    self.assertIn("podman images --no-trunc --format json", calls)
    self.assertFalse(any(call == "tailscale" for call in calls))

  def test_local_preflight_rejects_malformed_image_inventory_rows(self):
    cases = (("docker", {"FAKE_INVENTORY": "{}"}),
             ("docker", {"FAKE_INVENTORY": json.dumps({"ID": 7})}),
             ("docker", {"FAKE_INVENTORY": json.dumps({"ID": "not-an-id"})}),
             ("podman", {"FAKE_PODMAN_INVENTORY": "[{}]"}),
             ("podman", {"FAKE_PODMAN_INVENTORY": json.dumps([{"Id": 7}])}),
             ("podman", {"FAKE_PODMAN_INVENTORY": json.dumps([{"Id": "sha256:short"}])}))
    for engine, overrides in cases:
      with self.subTest(engine=engine, overrides=overrides):
        log = self.install_local_preflight_tools(engine)
        self.env.update(overrides)
        profile = "ci" if engine == "docker" else "dev"
        path = self.config_file({"version": 1, "profile": profile, "engine": engine})
        run_id = self.setup_run("--profile", profile, "--config", path)
        before = self.storage_snapshot()

        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live")

        self.assertEqual((2, "", "error: preflight local tool check failed\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual(before, self.storage_snapshot())
        self.assertFalse(any(call == "tailscale" for call in log.read_text().splitlines()))

  def test_java_21_version_parser_accepts_supported_output_and_rejects_other_majors(self):
    cases = (
        ("openjdk version \"21.0.13\" 2026-10-20\n", True),
        ("openjdk version \"21\" 2026-10-20\n", True),
        ("Keycloak 26.8.0\nJVM: 21.0.13+9-LTS\n", True),
        ("openjdk version \"17.0.13\" 2026-10-20\n", False),
        ("openjdk version \"27.0.1\" 2026-10-21\n", False),
        ("Keycloak 26.8.0\nJVM: 17.0.13\n", False),
    )
    for output, expected in cases:
      with self.subTest(output=output):
        self.assertEqual(expected, keycloakctl_source.java_21_runtime(output))


  def test_image_id_normalizer_accepts_podman_and_docker_ids_only(self):
    raw_id = "a" * 64
    self.assertEqual("sha256:" + raw_id, keycloakctl_cli.normalize_image_id(raw_id))
    self.assertEqual("sha256:" + raw_id,
                     keycloakctl_cli.normalize_image_id("sha256:" + raw_id))
    self.assertEqual("sha256:" + raw_id,
                     keycloakctl_cli.normalize_image_id("  " + raw_id + "  "))
    for invalid in ("short-id", "A" * 64, "sha256:" + "b" * 63):
      with self.subTest(invalid=invalid):
        self.assertIsNone(keycloakctl_cli.normalize_image_id(invalid))

  def test_image_source_fingerprint_ignores_docs_lifecycle_and_project_configuration(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      for relative in keycloakctl_source.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("image input\\n")
      source = root / "src/main/java/example/Provider.java"
      source.parent.mkdir(parents=True, exist_ok=True)
      source.write_text("source code\\n")
      excluded = (root / "README.md", root / "pom.xml",
                  root / "container/resolver-runtime.lock.json")
      for path in excluded:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("excluded input\\n")

      baseline = keycloakctl_source.fingerprint_source(root=root)
      self.assertEqual({"image_source_sha256", "image_source_file_count"}, set(baseline))
      self.assertEqual(12, baseline["image_source_file_count"])
      for path in excluded:
        path.write_text("changed but excluded\\n")
      self.assertEqual(baseline, keycloakctl_source.fingerprint_source(root=root))
      source.write_text("changed image input\\n")
      changed = keycloakctl_source.fingerprint_source(root=root)
      self.assertNotEqual(baseline["image_source_sha256"], changed["image_source_sha256"])

  def test_target_artifact_fingerprints_are_separate_and_reported_by_cli(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      for relative in keycloakctl_source.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("source input\\n")
      artifact_files = sorted({relative for files in
          keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET.values() for relative in files})
      for relative in artifact_files:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("compiled jar\\n")
      (root / "src/main/java/example/Provider.java").parent.mkdir(parents=True, exist_ok=True)
      (root / "src/main/java/example/Provider.java").write_text("source code\\n")
      schema = root / "config/keycloakctl/config.schema.json"
      schema.parent.mkdir(parents=True, exist_ok=True)
      schema.write_bytes((ROOT / "config/keycloakctl/config.schema.json").read_bytes())

      source = keycloakctl_source.fingerprint_source(root=root)
      runtime = keycloakctl_source.fingerprint_source(
          root=root, include_build_artifacts=True)
      issue6 = keycloakctl_source.fingerprint_source(root=root,
          include_build_artifacts=True, image_target="issue6-postconsume-test-runtime")
      issue7 = keycloakctl_source.fingerprint_source(root=root,
          include_build_artifacts=True, image_target="issue7-store-recovery-test-runtime")
      self.assertEqual(3, runtime["image_artifact_file_count"])
      self.assertEqual(4, issue6["image_artifact_file_count"])
      self.assertEqual(4, issue7["image_artifact_file_count"])
      self.assertNotIn("image_artifacts_sha256", source)

      test_artifact = root / keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET[
          "issue6-postconsume-test-runtime"][-1]
      test_artifact.write_text("different compiled injector jar\\n")
      changed_issue6 = keycloakctl_source.fingerprint_source(root=root,
          include_build_artifacts=True, image_target="issue6-postconsume-test-runtime")
      unchanged_runtime = keycloakctl_source.fingerprint_source(
          root=root, include_build_artifacts=True)
      self.assertNotEqual(issue6["image_artifacts_sha256"],
                          changed_issue6["image_artifacts_sha256"])
      self.assertEqual(runtime["image_artifacts_sha256"],
                       unchanged_runtime["image_artifacts_sha256"])

      with patch.object(keycloakctl_cli, "ROOT", root):
        for target in keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET:
          output = io.StringIO()
          with redirect_stdout(output):
            self.assertEqual(0, keycloakctl_cli.main([
                "image-fingerprints", "--target", target,
                "--field", "image_artifacts_sha256"]))
          self.assertRegex(output.getvalue().strip(), r"^[0-9a-f]{64}$")

  def test_target_artifact_fingerprint_fails_closed_when_required_file_is_missing(self):
    with tempfile.TemporaryDirectory() as temporary:
      root = Path(temporary)
      for relative in keycloakctl_source.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("source input\\n")
      for relative in keycloakctl_source.IMAGE_BUILD_ARTIFACTS_BY_TARGET["runtime"]:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("runtime artifact\\n")
      with self.assertRaisesRegex(RuntimeError, "required container image artifact"):
        keycloakctl_source.fingerprint_source(root=root, include_build_artifacts=True,
            image_target="issue6-postconsume-test-runtime")

  def test_image_source_revision_fingerprint_uses_committed_files_not_dirty_worktree(self):
    with tempfile.TemporaryDirectory(prefix="image-source-revision-") as temporary:
      root = Path(temporary)
      for relative in keycloakctl_source.IMAGE_SOURCE_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"committed:{relative}".encode())
      for relative in keycloakctl_source.IMAGE_SOURCE_DIRECTORIES:
        path = root / relative / "fingerprint-fixture.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"committed:{relative}".encode())
      for command in (
          ["git", "init", "--quiet"],
          ["git", "config", "user.email", "fixture@example.invalid"],
          ["git", "config", "user.name", "Fingerprint Fixture"],
          ["git", "add", "--all"],
          ["git", "commit", "--quiet", "-m", "image-source fixture"]):
        subprocess.run(command, cwd=root, check=True, capture_output=True)
      revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root,
                                         text=True).strip()
      committed = keycloakctl_source.fingerprint_image_source_at_revision(revision, root=root)
      self.assertEqual(keycloakctl_source.fingerprint_source(root=root), committed)
      changed_path = root / "container/Dockerfile"
      changed_path.write_bytes(b"dirty source")
      self.assertNotEqual(keycloakctl_source.fingerprint_source(root=root), committed)
      self.assertEqual(committed,
                       keycloakctl_source.fingerprint_image_source_at_revision(revision, root=root))

  def test_local_preflight_rejects_bad_toolchain_or_engine_readback(self):
    cases = (("java", {"FAKE_JAVA": "17.0.12"}),
             ("mvn", {"FAKE_MAVEN": "not-a-version"}),
             ("git", {"FAKE_GIT": "not-a-version"}),
             ("podman", {"FAKE_ENGINE": "not-a-version"}),
             ("podman", {"FAKE_ROOTLESS": "false"}),
             ("podman", {"FAKE_INFO": "not-json"}),
             ("podman", {"FAKE_PODMAN_INVENTORY": "not-json"}),
             ("docker", {"FAKE_ENGINE": "not-a-version"}),
             ("docker", {"FAKE_DAEMON": "unavailable"}),
             ("docker", {"FAKE_BUILDX": "missing"}),
             ("docker", {"FAKE_INVENTORY": "not-json"}))
    for engine, overrides in cases:
      with self.subTest(engine=engine, overrides=overrides):
        selected_engine = "podman" if engine in {"java", "mvn", "git"} else engine
        log = self.install_local_preflight_tools(selected_engine)
        self.env.update(overrides)
        profile = "ci" if selected_engine == "docker" else "dev"
        path = self.config_file({"version": 1, "profile": profile, "engine": selected_engine})
        run_id = self.setup_run("--profile", profile, "--config", path)
        before = self.storage_snapshot()
        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live")
        self.assertEqual((2, "", "error: preflight local tool check failed\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual(before, self.storage_snapshot())
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertFalse(any(call == "tailscale" for call in calls))

    log = self.install_local_preflight_tools("podman")
    (self.cwd / "mvn").unlink()
    path = self.config_file({"version": 1, "profile": "dev", "engine": "podman"})
    run_id = self.setup_run("--profile", "dev", "--config", path)
    before = self.storage_snapshot()
    result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                      "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64)
    self.assertEqual((2, "", "error: preflight local tool check failed\n"),
                     (result.returncode, result.stdout, result.stderr))
    self.assertEqual(before, self.storage_snapshot())
    calls = log.read_text(encoding="utf-8").splitlines()
    self.assertTrue(calls)
    self.assertTrue(all(call == "java" for call in calls))

  def test_local_preflight_rejects_remote_engine_endpoints_before_engine_invocation(self):
    cases = (("docker", {"DOCKER_HOST": "tcp://remote.invalid:2376"}, None),
             ("docker", {"DOCKER_CONTEXT": "remote"}, "context"),
             ("docker", {}, "current-context"),
             ("docker", {}, "relative-current-context"),
             ("podman", {"CONTAINER_HOST": "ssh://user@remote.invalid/run/podman.sock"}),
             ("podman", {"CONTAINER_CONNECTION": "remote"}, "connection"))
    for case in cases:
      engine, endpoint_vars = case[:2]
      fixture = case[2] if len(case) == 3 else None
      with self.subTest(engine=engine, endpoint_vars=endpoint_vars):
        log = self.install_local_preflight_tools(engine)
        self.env.update(endpoint_vars)
        if fixture in {"context", "current-context", "relative-current-context"}:
          docker_dir = (self.repo / "docker-config" if fixture == "relative-current-context"
                        else self.cwd / ".docker")
          metadata = docker_dir / "contexts/meta/remote-id"
          metadata.mkdir(parents=True, exist_ok=True)
          (metadata / "meta.json").write_text(json.dumps({"Name": "remote", "Endpoints": {"docker": {"Host": "tcp://remote.invalid:2376"}}}))
          if fixture in {"current-context", "relative-current-context"}:
            (docker_dir / "config.json").write_text(json.dumps({"currentContext": "remote"}))
          self.env["DOCKER_CONFIG"] = ("docker-config" if fixture == "relative-current-context"
                                       else str(docker_dir))
        if fixture == "connection":
          connections = self.cwd / ".config/containers"
          connections.mkdir(parents=True)
          (connections / "podman-connections.json").write_text(json.dumps({
              "Default": "remote", "Connection list": [{"Name": "remote", "URI": "ssh://user@remote.invalid/run/podman.sock"}]}))
          self.env["XDG_CONFIG_HOME"] = str(self.cwd / ".config")
        profile = "ci" if engine == "docker" else "dev"
        path = self.config_file({"version": 1, "profile": profile, "engine": engine})
        run_id = self.setup_run("--profile", profile, "--config", path)
        before = self.storage_snapshot()
        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live")
        self.assertEqual((2, "", "error: preflight local tool check failed\n"),
                         (result.returncode, result.stdout, result.stderr))
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertFalse(any(call.startswith(engine + " ") for call in calls))
        self.assertFalse(any(call == "tailscale" for call in calls))
        self.assertEqual(before, self.storage_snapshot())

  def test_preflight_adapters_use_the_pinned_interpreter_with_inherited_pythonpath(self):
    self.install_preflight_adapters()
    python311_stdlib = subprocess.check_output(
        [sys.executable, "-c", "import sysconfig; print(sysconfig.get_path('stdlib'))"],
        text=True).strip()
    self.env["PYTHONPATH"] = python311_stdlib
    for executable, arguments in (("tailscale", ["version"]), ("podman", ["--version"])):
      with self.subTest(executable=executable):
        result = subprocess.run([executable, *arguments], cwd=self.cwd, env=self.env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(0, result.returncode, result.stderr)
    self.assertEqual(["tailscale version", "podman --version"],
                     (self.cwd / "tool.jsonl").read_text(encoding="utf-8").splitlines())

  def install_preflight_adapters(self, *, ip="100.64.12.100", rootless=True, malformed=False,
                                 ssh_status=0):
    tailscale = self.cwd / "tailscale"
    tailscale.write_text("#!" + sys.executable + "\n" + '''import json, os, sys
args = sys.argv[1:]
if args == ["version"]:
  with open(os.environ["TOOL_LOG"], "a") as out: out.write("tailscale version" + chr(10))
  if os.environ.get("FAIL_TOOL") == "tailscale": raise SystemExit(1)
  if os.environ.get("OVERSIZED_LOCAL_TOOL") == "tailscale":
    getattr(sys, os.environ["OVERSIZED_LOCAL_STREAM"]).write("x" * 65537)
    raise SystemExit(0)
  raise SystemExit(0)
if args[:1] != ["ssh"] or len(args) != 3: raise SystemExit(91)
with open(os.environ["TAILSCALE_LOG"], "a") as out: out.write(json.dumps(args) + chr(10))
if os.environ.get("SSH_STATUS", "0") != "0": raise SystemExit(int(os.environ["SSH_STATUS"]))
command = args[2]
if command == "tailscale status --json":
  if os.environ.get("OVERSIZED_REMOTE_STDOUT"):
    sys.stdout.write("x" * 65537)
  elif os.environ.get("OVERSIZED_REMOTE_STDERR"):
    sys.stderr.write("x" * 65537)
  else:
    self_status = {"DNSName": os.environ["TARGET_DNS_NAME"], "TailscaleIPs": [os.environ["TARGET_IP"]]}
    if not os.environ.get("OMIT_NODE_ID"):
      self_status["ID"] = os.environ.get("TARGET_NODE_ID", "node-17")
    print(json.dumps({"Self": self_status}))
elif command == "ss -H -ltn":
  sys.stdout.write(os.environ.get("LISTENING_SOCKETS", ""))
elif command == "podman info --format json":
  if os.environ.get("MALFORMED"): print("not json")
  elif os.environ.get("FAKE_INFO"): print(os.environ["FAKE_INFO"])
  else: print(json.dumps({"host": {"security": {"rootless": os.environ["ROOTLESS"] == "true"}}}))
elif command.startswith("python3 -c "):
  if os.environ.get("FAIL_TLS_METADATA"):
    raise SystemExit(3)
  print(json.dumps({"verified": True}, separators=(",", ":")))
else: raise SystemExit(91)
''', encoding="utf-8")
    tailscale.chmod(0o700)
    podman = self.cwd / "podman"
    podman.write_text("#!" + sys.executable + "\n" + '''import os, sys
args = sys.argv[1:]
with open(os.environ["TOOL_LOG"], "a") as out:
  out.write("podman " + " ".join(args) + chr(10))
if os.environ.get("FAIL_TOOL") == "podman": raise SystemExit(1)
if args == ["--version"] and os.environ.get("OVERSIZED_LOCAL_TOOL") == "podman":
  getattr(sys, os.environ["OVERSIZED_LOCAL_STREAM"]).write("x" * 65537)
  raise SystemExit(0)
''', encoding="utf-8")
    podman.chmod(0o700)
    self.env["PATH"] = str(self.cwd) + os.pathsep + self.env["PATH"]
    self.env["TAILSCALE_LOG"] = str(self.cwd / "tailscale.jsonl")
    self.env["TOOL_LOG"] = str(self.cwd / "tool.jsonl")
    self.env["TARGET_IP"] = ip
    self.env["TARGET_DNS_NAME"] = "ben-x260.tailnet.ts.net"
    self.env["ROOTLESS"] = "true" if rootless else "false"
    self.env["MALFORMED"] = "1" if malformed else ""
    self.env["SSH_STATUS"] = str(ssh_status)
    self.env["TARGET_NODE_ID"] = "node-17"
    self.env["OMIT_NODE_ID"] = ""
    self.env["FAIL_TOOL"] = ""

  def preflight_artifact_args(self, config, config_path, *, tailscale_node_id=None):
    """Create a temporary, schema-valid artifact pair bound to this fake config."""
    fixture = ArtifactValidationCliTest()
    fixture.setUp()
    self.addCleanup(fixture.doCleanups)
    self.env["XDG_DATA_HOME"] = str(fixture.xdg_data_home)
    config_file = Path(config_path)
    if not config_file.is_absolute():
      config_file = self.cwd / config_file
    config_raw = config_file.read_bytes()
    fixture.config_raw = config_raw
    fixture.baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    remote = config["remote"]
    target = fixture.baseline["target"]
    self.assertEqual("node-17", target["tailscale_node_id"])
    if tailscale_node_id is not None:
      target["tailscale_node_id"] = tailscale_node_id
    target["dns_name"] = remote.get("target_dns_name", target["dns_name"])
    target["ip_address"] = remote.get("target_ip", target.get("ip_address"))
    target["os_account"] = remote.get("target_user", target["os_account"])
    fixture.baseline["route"]["public_origin"] = remote.get(
        "public_origin", fixture.baseline["route"]["public_origin"])
    fixture.baseline["route"]["rp_public_origin"] = remote.get(
        "rp_public_origin", fixture.baseline["route"]["rp_public_origin"])
    fixture.baseline["route"]["assetlinks_origin"] = remote.get(
        "assetlinks_origin", fixture.baseline["route"]["assetlinks_origin"])
    fixture.baseline["case_inventory"]["sha256"] = sha256(fixture.projection_bytes()).hexdigest()
    fixture.write_artifacts()
    return ("--baseline", str(fixture.baseline_path),
            "--projection", str(fixture.projection_path))

  @unittest.skipUnless(os.name == "posix", "bounded subprocess capture requires POSIX")
  def test_bounded_subprocess_returns_when_child_exits_after_output_eof(self):
    child = ("import os, time; os.write(2, b'java version output'); "
             "os.close(1); os.close(2); time.sleep(0.2)")
    result = keycloakctl_cli.run_bounded_subprocess([sys.executable, "-c", child], timeout=2)
    self.assertEqual((0, b"", b"java version output"),
                     (result.returncode, result.stdout, result.stderr))

  @unittest.skipUnless(os.name == "posix", "bounded subprocess capture requires POSIX")
  def test_bounded_subprocess_streams_input_and_keeps_timeout_diagnostic_bounded(self):
    with tempfile.TemporaryFile(mode="w+b") as source:
      source.write(b"streamed archive")
      source.seek(0)
      child = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"
      result = keycloakctl_cli.run_bounded_subprocess(
          [sys.executable, "-c", child], timeout=2, stdin=source)
      self.assertEqual(b"streamed archive", result.stdout)
    self.assertTrue(source.closed)

    marker = b"tailscale ssh: authentication expired"
    child = ("import os, time; os.write(2, " + repr(marker) + "); "
             "os.close(1); time.sleep(5)")
    with self.assertRaises(subprocess.TimeoutExpired) as caught:
      keycloakctl_cli.run_bounded_subprocess(
          [sys.executable, "-c", child], timeout=0.2, stderr_limit=128)
    self.assertEqual(marker, caught.exception.stderr)

  @unittest.skipUnless(os.name == "posix", "bounded subprocess capture requires POSIX")
  def test_bounded_subprocess_times_out_when_child_keeps_running_after_output_eof(self):
    child = "import os, time; os.close(1); os.close(2); time.sleep(5)"
    with self.assertRaises(subprocess.TimeoutExpired):
      keycloakctl_cli.run_bounded_subprocess([sys.executable, "-c", child], timeout=0.5)

  def test_bounded_subprocess_kills_process_group_on_overflow_and_pipe_timeout(self):
    if os.name != "posix":
      self.skipTest("process-group termination is POSIX-specific")
    child_script = "import time; time.sleep(2)"
    cases = (("overflow", keycloakctl_cli.OutputLimitExceeded, 5),
             ("held-pipe", subprocess.TimeoutExpired, 0.1))
    for mode, expected_error, timeout in cases:
      with self.subTest(mode=mode):
        runner = self.cwd / f"{mode}.py"
        runner.write_text(
            "import subprocess, sys\n"
            f"child = subprocess.Popen([sys.executable, '-c', {child_script!r}])\n"
            "if sys.argv[1] == 'overflow':\n"
            "  sys.stdout.write('x' * 65537)\n"
            "  sys.stdout.flush()\n"
            "else:\n"
            "  print('child started')\n",
            encoding="utf-8")
        started = time.monotonic()
        with self.assertRaises(expected_error):
          keycloakctl_cli.run_bounded_subprocess(
              [sys.executable, str(runner), mode], timeout=timeout)
        self.assertLess(time.monotonic() - started, 1.5)

  def test_bounded_subprocess_rejects_non_posix_before_spawn(self):
    with patch.object(keycloakctl_cli.os, "name", "nt"):
      with patch.object(keycloakctl_cli.subprocess, "Popen") as spawn:
        with self.assertRaisesRegex(OSError, "POSIX pipe support"):
          keycloakctl_cli.run_bounded_subprocess(["unused"], timeout=1)
        spawn.assert_not_called()

  def test_bounded_subprocess_reaps_child_when_post_spawn_initialization_fails(self):
    if os.name != "posix":
      self.skipTest("process-group termination is POSIX-specific")
    pid_file = self.cwd / "blocked-child.pid"
    runner = self.cwd / "blocked-child.py"
    runner.write_text(
        "import os, time\n"
        f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
        "time.sleep(30)\n",
        encoding="utf-8")
    real_monotonic = time.monotonic
    failed = False

    def fail_after_child_starts():
      nonlocal failed
      if not failed:
        deadline = real_monotonic() + 2
        while not pid_file.exists() and real_monotonic() < deadline:
          time.sleep(0.01)
        self.assertTrue(pid_file.exists(), "child did not start before initialization")
        failed = True
        raise OSError("simulated post-spawn initialization failure")
      return real_monotonic()

    child_pid = None
    try:
      with patch.object(keycloakctl_cli.time, "monotonic",
                        side_effect=fail_after_child_starts):
        with self.assertRaisesRegex(OSError, "simulated post-spawn initialization failure"):
          keycloakctl_cli.run_bounded_subprocess(
              [sys.executable, str(runner)], timeout=5)
      child_pid = int(pid_file.read_text(encoding="utf-8"))
      with self.assertRaises(ProcessLookupError):
        os.kill(child_pid, 0)
    finally:
      if pid_file.exists():
        child_pid = child_pid or int(pid_file.read_text(encoding="utf-8"))
        try:
          os.kill(child_pid, signal.SIGKILL)
        except ProcessLookupError:
          pass
        try:
          os.waitpid(child_pid, 0)
        except ChildProcessError:
          pass

  def test_local_command_kills_oversized_tool_before_its_timeout(self):
    if os.name != "posix":
      self.skipTest("process-group termination is POSIX-specific")
    tool = self.cwd / "oversized-local-tool"
    for stream in ("stdout", "stderr"):
      with self.subTest(stream=stream):
        tool.write_text(
            f"#!{sys.executable}\n"
            "import sys, time\n"
            f"sys.{stream}.write('x' * 65537)\n"
            f"sys.{stream}.flush()\n"
            "time.sleep(30)\n",
            encoding="utf-8")
        tool.chmod(0o700)
        with patch.object(keycloakctl_cli.shutil, "which", return_value=str(tool)):
          with patch.object(keycloakctl_cli, "ROOT", self.cwd):
            started = time.monotonic()
            with self.assertRaisesRegex(keycloakctl_cli.Rejected,
                                        "^preflight local tool check failed$"):
              keycloakctl_cli.local_command("fixture-tool", [])
            self.assertLess(time.monotonic() - started, 3)

  def test_remote_preflight_bounds_local_tool_version_output(self):
    for tool, stream in (("tailscale", "stdout"), ("tailscale", "stderr"),
                         ("podman", "stdout"), ("podman", "stderr")):
      with self.subTest(tool=tool, stream=stream):
        config = self.live_config()
        path = self.config_file(config)
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        artifact_args = self.preflight_artifact_args(config, path)
        self.env["OVERSIZED_LOCAL_TOOL"] = tool
        self.env["OVERSIZED_LOCAL_STREAM"] = stream

        result = self.cli("preflight", "--run-id", run_id, "--config", path,
                          "--allow-live", "--approval-ref", "fixture-ref",
                          "--approval-sha256", "a" * 64, *artifact_args)

        self.assertEqual((2, "", "error: preflight local tool check failed\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertFalse((self.cwd / "tailscale.jsonl").exists())
        self.assertFalse((self.cwd / "ssh.jsonl").exists())

  def test_preflight_rejects_oversized_remote_output_before_next_probe(self):
    for output_variable in ("OVERSIZED_REMOTE_STDOUT", "OVERSIZED_REMOTE_STDERR"):
      with self.subTest(output_variable=output_variable):
        config = self.live_config()
        path = self.config_file(config)
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        artifact_args = self.preflight_artifact_args(config, path)
        self.env["OVERSIZED_REMOTE_STDOUT"] = "1" if output_variable == "OVERSIZED_REMOTE_STDOUT" else ""
        self.env["OVERSIZED_REMOTE_STDERR"] = "1" if output_variable == "OVERSIZED_REMOTE_STDERR" else ""
        (self.cwd / "tailscale.jsonl").unlink(missing_ok=True)
        (self.cwd / "tool.jsonl").unlink(missing_ok=True)

        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                          "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                          *artifact_args)

        self.assertEqual((2, "", "error: preflight SSH probe failed: identity\n"),
                         (result.returncode, result.stdout, result.stderr))
        calls = [json.loads(line) for line in
                 (self.cwd / "tailscale.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(["tailscale status --json"], [call[2] for call in calls])
        self.assertEqual(["tailscale version", "podman --version"],
                         (self.cwd / "tool.jsonl").read_text(encoding="utf-8").splitlines())

  def test_preflight_rejects_missing_baseline_target_ip_before_probes(self):
    config = self.live_config()
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    artifact_args = self.preflight_artifact_args(config, path)
    baseline_path = Path(artifact_args[1])
    baseline = json.loads(baseline_path.read_bytes())
    baseline["target"].pop("ip_address")
    baseline_path = write_baseline_to_xdg_store(
        Path(self.env["XDG_DATA_HOME"]).parent, json.dumps(baseline).encode())
    artifact_args = ("--baseline", str(baseline_path), *artifact_args[2:])

    result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                      "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                      *artifact_args)

    self.assertEqual((2, "", "error: preflight target does not match pinned baseline\n"),
                     (result.returncode, result.stdout, result.stderr))
    self.assertFalse((self.cwd / "tailscale.jsonl").exists())
    self.assertFalse((self.cwd / "tool.jsonl").exists())

  def test_preflight_rejects_tls_metadata_before_any_mutation(self):
    config = self.live_config()
    config["version"] = 3
    config["remote"]["proxy_topology"] = "same-host"
    config["remote"]["proxy_ip"] = config["remote"]["target_ip"]
    config["remote"]["public_origin"] = "https://ben-x260.tailnet.ts.net:8443"
    config["remote"]["rp_public_origin"] = config["remote"]["public_origin"]
    config["remote"]["assetlinks_origin"] = "https://ben-x260.tailnet.ts.net"
    config["remote"]["assetlinks_sha256"] = "a" * 64
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    self.env["FAIL_TLS_METADATA"] = "1"
    artifact_args = self.preflight_artifact_args(config, path)
    before = self.storage_snapshot()

    result = self.cli("preflight", "--run-id", run_id, "--config", path,
                      "--allow-live", *artifact_args)

    self.assertEqual((2, "", "error: preflight SSH probe failed: tls-source\n"),
                     (result.returncode, result.stdout, result.stderr))
    calls = [json.loads(line)[2] for line in
             (self.cwd / "tailscale.jsonl").read_text(encoding="utf-8").splitlines()]
    self.assertEqual(["tailscale status --json", "ss -H -ltn",
                      "podman info --format json"], calls[:3])
    self.assertEqual(4, len(calls))
    self.assertTrue(calls[-1].startswith("python3 -c "))
    self.assertEqual(before, self.storage_snapshot())

  def test_preflight_checks_bound_tailnet_ports_read_only_before_podman_probe(self):
    cases = (
        ("", "pass", ""),
        ("LISTEN 0 4096 100.64.12.100:18080 0.0.0.0:*\n", "occupied",
         "preflight fixed port unavailable"),
        ("LISTEN 0 4096 [::]:18081 [::]:*\n", "occupied",
         "preflight fixed port unavailable"),
        ("LISTEN 0 4096 0.0.0.0:18080 0.0.0.0:*\n", "occupied",
         "preflight fixed port unavailable"),
        ("LISTEN 0 4096 127.0.0.1:18080 0.0.0.0:*\n", "pass", ""),
        ("not ss output\n", "malformed", "preflight invalid port response"),
    )
    for listener_output, outcome, error in cases:
      with self.subTest(listener_output=listener_output):
        config = self.live_config()
        path = self.config_file(config)
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        self.env["LISTENING_SOCKETS"] = listener_output
        (self.cwd / "tailscale.jsonl").unlink(missing_ok=True)
        (self.cwd / "tool.jsonl").unlink(missing_ok=True)
        artifact_args = self.preflight_artifact_args(config, path)
        before = self.storage_snapshot()

        result = self.cli("preflight", "--run-id", run_id, "--config", path,
                          "--allow-live", *artifact_args)

        if not (self.cwd / "tailscale.jsonl").exists():
          self.fail(f"remote preflight did not reach fake SSH: rc={result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}")
        remote_calls = [json.loads(line)[2] for line in
                        (self.cwd / "tailscale.jsonl").read_text(encoding="utf-8").splitlines()]
        if outcome == "pass":
          self.assertEqual((0, "preflight partial checks passed; fixed-port availability is only a snapshot; proxy internals, Android App Links state, RP login, and admin/management denial remain unverified\n", ""),
                           (result.returncode, result.stdout, result.stderr))
          self.assertEqual(["tailscale status --json", "ss -H -ltn", "podman info --format json"],
                           remote_calls)
        else:
          self.assertEqual((2, "", f"error: {error}\n"),
                           (result.returncode, result.stdout, result.stderr))
          self.assertEqual(["tailscale status --json", "ss -H -ltn"], remote_calls)
        self.assertFalse(any("tailscale serve" in command or "tunnel" in command
                             for command in remote_calls))
        self.assertEqual(before, self.storage_snapshot())

  def test_preflight_rejects_non_string_baseline_origins_before_probes(self):
    for field in ("public_origin", "rp_public_origin"):
      with self.subTest(field=field):
        config = self.live_config()
        path = self.config_file(config)
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        artifact_args = self.preflight_artifact_args(config, path)
        baseline_path = Path(artifact_args[1])
        baseline = json.loads(baseline_path.read_bytes())
        baseline["route"][field] = 17
        baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
        before = self.storage_snapshot()

        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                          "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                          *artifact_args)

        self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertFalse((self.cwd / "tailscale.jsonl").exists())
        self.assertFalse((self.cwd / "tool.jsonl").exists())
        self.assertEqual(before, self.storage_snapshot())

  def test_preflight_rejects_missing_or_mismatched_baseline_tailscale_node_id(self):
    cases = (("node-17", {}, True),
             ("node-17", {"TARGET_NODE_ID": "node-18"}, False),
             ("node-17", {"OMIT_NODE_ID": "1"}, False),
             ("node-99", {}, False))
    for baseline_node_id, overrides, should_pass in cases:
      with self.subTest(baseline_node_id=baseline_node_id, overrides=overrides):
        config = self.live_config()
        path = self.config_file(config)
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        artifact_args = self.preflight_artifact_args(
            config, path, tailscale_node_id=baseline_node_id)
        baseline_path = Path(artifact_args[1])
        baseline = json.loads(baseline_path.read_bytes())
        self.assertEqual(baseline_node_id, baseline["target"]["tailscale_node_id"])
        self.env.update(overrides)
        (self.cwd / "tailscale.jsonl").unlink(missing_ok=True)
        (self.cwd / "tool.jsonl").unlink(missing_ok=True)

        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                          "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                          *artifact_args)

        if should_pass:
          self.assertEqual((0, "preflight partial checks passed; fixed-port availability is only a snapshot; proxy internals, Android App Links state, RP login, and admin/management denial remain unverified\n", ""),
                           (result.returncode, result.stdout, result.stderr))
          remote_calls = [json.loads(line) for line in
                          (self.cwd / "tailscale.jsonl").read_text(encoding="utf-8").splitlines()]
          self.assertEqual(["tailscale status --json", "ss -H -ltn", "podman info --format json"],
                           [call[2] for call in remote_calls])
          tool_calls = (self.cwd / "tool.jsonl").read_text(encoding="utf-8").splitlines()
          self.assertEqual(["tailscale version", "podman --version"], tool_calls)
        else:
          self.assertEqual((2, "", "error: preflight identity mismatch\n"),
                           (result.returncode, result.stdout, result.stderr))
          remote_calls = [json.loads(line) for line in
                          (self.cwd / "tailscale.jsonl").read_text(encoding="utf-8").splitlines()]
          self.assertEqual(1, len(remote_calls))
          self.assertEqual("tailscale status --json", remote_calls[0][2])
          tool_log = self.cwd / "tool.jsonl"
          self.assertEqual(["tailscale version", "podman --version"],
                           tool_log.read_text(encoding="utf-8").splitlines())

  def test_preflight_fails_closed_on_target_identity_and_remote_rootless_check(self):
    cases = (("identity mismatch", {"TARGET_IP": "100.64.12.101"}),
             ("identity mismatch", {"TARGET_DNS_NAME": "other-device.tailnet.ts.net"}),
             ("identity mismatch", {"TARGET_DNS_NAME": "ben-x260.other-tailnet.ts.net"}),
             ("not rootless", {"ROOTLESS": "false"}),
             ("invalid Podman response", {"MALFORMED": "1"}),
             ("SSH probe failed: identity", {"SSH_STATUS": "255"}),
             ("local tool check failed", {"FAIL_TOOL": "podman"}),
             ("local tool check failed", {"FAIL_TOOL": "tailscale"}))
    for message, overrides in cases:
      with self.subTest(message=message):
        config = self.live_config()
        path = self.config_file(config)
        run_id = self.setup_run("--config", path)
        self.install_preflight_adapters()
        artifact_args = self.preflight_artifact_args(config, path)
        self.env.update(overrides)
        before = self.storage_snapshot()
        result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                          "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                          *artifact_args)
        self.assertEqual((2, "", f"error: preflight {message}\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual(before, self.storage_snapshot())


  def test_public_preflight_checks_invocation_authorization_before_reading_run(self):
    run_id = "a" * 32
    with patch.object(keycloakctl_cli, "ROOT", self.repo), \
         patch.object(keycloakctl_cli, "read_run",
                      side_effect=AssertionError("run metadata read before authorization")) as read_run, \
         redirect_stdout(io.StringIO()) as output, \
         redirect_stderr(io.StringIO()) as errors:
      result = keycloakctl_cli.main(["preflight", "--run-id", run_id])
    self.assertEqual(2, result)
    self.assertEqual("", output.getvalue())
    self.assertIn("preflight requires --allow-live on this invocation", errors.getvalue())
    read_run.assert_not_called()

  def test_remote_preflight_requires_authorization_before_any_remote_probe(self):
    config = self.live_config("qualification")
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    for flags, expected in (
        ((), "preflight requires --allow-live on this invocation"),
    ):
      result = self.cli("preflight", "--run-id", run_id, "--config", path, *flags)
      self.assertEqual((2, "", f"error: {expected}\n"),
                       (result.returncode, result.stdout, result.stderr))
      self.assertFalse((self.cwd / "tailscale.jsonl").exists())
      self.assertFalse((self.cwd / "tool.jsonl").exists())

  def test_preflight_accepts_finite_float_fields_in_podman_info(self):
    config = self.live_config("readiness")
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    self.env["FAKE_INFO"] = json.dumps({
        "host": {"security": {"rootless": True}},
        "metrics": {"fractional": 0.25},
    })
    artifacts = self.preflight_artifact_args(config, path)

    result = self.cli("preflight", "--run-id", run_id, "--config", path,
                      "--allow-live", *artifacts)

    self.assertEqual(0, result.returncode, result.stderr)
    self.assertIn("preflight partial checks passed", result.stdout)

  def test_remote_preflight_is_repeatable_without_changing_the_run_intent(self):
    config = self.live_config("readiness")
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    artifacts = self.preflight_artifact_args(config, path)
    command = ("preflight", "--run-id", run_id, "--config", path,
               "--allow-live", *artifacts)
    first = self.cli(*command)
    self.assertEqual(0, first.returncode, first.stderr)
    self.assertIn("preflight partial checks passed", first.stdout)
    self.assertFalse((self.run_directory(run_id) / "run-intent.json").exists())
    self.assertEqual(["tailscale status --json", "ss -H -ltn", "podman info --format json"],
                     [json.loads(line)[2] for line in (self.cwd / "tailscale.jsonl").read_text().splitlines()])

  def test_preflight_requires_an_explicit_expected_tailscale_dns_name(self):
    config = self.live_config()
    del config["remote"]["target_dns_name"]
    path = self.config_file(config)
    run_id = self.setup_run("--config", path)
    self.install_preflight_adapters()
    artifact_args = self.preflight_artifact_args(config, path)

    result = self.cli("preflight", "--run-id", run_id, "--config", path, "--allow-live",
                      "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
                      *artifact_args)

    self.assertEqual((2, "", "error: preflight requires matching operator inputs and route-attestation acknowledgement\n"),
                     (result.returncode, result.stdout, result.stderr))

  def test_preflight_binds_exact_pretty_config_bytes_before_fake_adapters(self):
    config = self.live_config()
    config_raw = (json.dumps(config, indent=2) + "\n").encode("utf-8")
    config_path = self.cwd / "pretty-runtime.json"
    config_path.write_bytes(config_raw)
    with patch.object(keycloakctl_cli, "ROOT", self.repo):
      state = keycloakctl_cli.create_run(config, config_raw=config_raw)
    self.install_preflight_adapters()
    artifact_args = self.preflight_artifact_args(config, config_path.name)
    common = ("preflight", "--run-id", state["run_id"], "--config", config_path.name,
              "--allow-live", "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64,
              *artifact_args)

    valid = self.cli(*common)
    self.assertEqual((0, "preflight partial checks passed; fixed-port availability is only a snapshot; proxy internals, Android App Links state, RP login, and admin/management denial remain unverified\n", ""),
                     (valid.returncode, valid.stdout, valid.stderr))
    calls_before_mutation = (self.cwd / "tailscale.jsonl").read_bytes()
    tools_before_mutation = (self.cwd / "tool.jsonl").read_bytes()

    config_path.write_text(json.dumps(config, indent=4) + "\n", encoding="utf-8")
    changed_bytes = self.cli(*common)
    self.assertEqual((2, "", "error: run configuration readback conflict\n"),
                     (changed_bytes.returncode, changed_bytes.stdout, changed_bytes.stderr))
    self.assertEqual(calls_before_mutation, (self.cwd / "tailscale.jsonl").read_bytes())
    self.assertEqual(tools_before_mutation, (self.cwd / "tool.jsonl").read_bytes())

  def test_remote_preflight_authorizes_before_artifacts_and_binds_them_before_fake_ssh(self):
    config = self.live_config()
    config_raw = keycloakctl_cli.canonical_json(config)
    config_path = self.cwd / "runtime.json"
    config_path.write_bytes(config_raw)
    run_id = self.setup_run("--config", config_path.name)
    self.install_preflight_adapters()

    artifact_args = self.preflight_artifact_args(config, config_path.name)
    baseline_path = Path(artifact_args[1])

    common = ("preflight", "--run-id", run_id, "--config", config_path.name)
    approved = ("--allow-live", "--approval-ref", "fixture-ref",
                "--approval-sha256", "a" * 64)
    before = self.storage_snapshot()

    denied = self.cli(*common)
    self.assertEqual((2, "", "error: preflight requires --allow-live on this invocation\n"),
                     (denied.returncode, denied.stdout, denied.stderr))
    self.assertFalse((self.cwd / "tailscale.jsonl").exists())
    self.assertFalse((self.cwd / "tool.jsonl").exists())

    missing = self.cli(*common, *approved)
    self.assertEqual((2, "", "error: preflight requires --baseline and --projection\n"),
                     (missing.returncode, missing.stdout, missing.stderr))
    one_missing = self.cli(*common, *approved, "--baseline", str(baseline_path))
    self.assertEqual((2, "", "error: preflight requires --baseline and --projection\n"),
                     (one_missing.returncode, one_missing.stdout, one_missing.stderr))
    self.assertFalse((self.cwd / "tailscale.jsonl").exists())
    self.assertFalse((self.cwd / "tool.jsonl").exists())

    baseline = json.loads(baseline_path.read_bytes())
    original_route = dict(baseline["route"])
    baseline["route"].update(public_origin="https://fictional-other.example.org/",
                             rp_public_origin="https://fictional-other.example.org")
    baseline_path = write_baseline_to_xdg_store(
        Path(self.env["XDG_DATA_HOME"]).parent, json.dumps(baseline).encode())
    artifact_args = ("--baseline", str(baseline_path), *artifact_args[2:])
    # No network adapter should be attempted after a pinned-origin mismatch.
    mismatch = self.cli(*common, *approved, *artifact_args)
    self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                     (mismatch.returncode, mismatch.stdout, mismatch.stderr))
    self.assertFalse((self.cwd / "tailscale.jsonl").exists())
    self.assertFalse((self.cwd / "tool.jsonl").exists())

    baseline["route"] = original_route
    baseline_path = write_baseline_to_xdg_store(
        Path(self.env["XDG_DATA_HOME"]).parent, json.dumps(baseline).encode())
    artifact_args = ("--baseline", str(baseline_path), *artifact_args[2:])
    valid = self.cli(*common, *approved,
                     *artifact_args)
    self.assertEqual((0, "preflight partial checks passed; fixed-port availability is only a snapshot; proxy internals, Android App Links state, RP login, and admin/management denial remain unverified\n", ""),
                     (valid.returncode, valid.stdout, valid.stderr))
    calls = [json.loads(line) for line in (self.cwd / "tailscale.jsonl").read_text().splitlines()]
    self.assertEqual(["tailscale status --json", "ss -H -ltn", "podman info --format json"],
                     [call[2] for call in calls])
    self.assertEqual(before, self.storage_snapshot())

  def test_direct_readiness_helper_refuses_origin_probes_outside_authorized_dispatch(self):
    config = {"version": 3, "remote": {
        "public_origin": "https://qualification.example.invalid:8443",
        "rp_public_origin": "https://qualification.example.invalid:8443",
        "assetlinks_origin": "https://qualification.example.invalid",
        "assetlinks_sha256": "0" * 64,
    }}
    state = {"profile": "readiness"}
    with patch.object(keycloakctl_cli, "verify_readiness_origins") as origin_probe:
      with self.assertRaisesRegex(
          keycloakctl_cli.Rejected, "authorized CLI dispatcher"):
        keycloakctl_cli.attempt_phase("verify readiness", state, config)
    origin_probe.assert_not_called()

  def test_direct_live_preflight_requires_invocation_authorization_before_checks(self):
    config = {"version": 3, "remote": {}}
    state = {"profile": "readiness"}
    denied_args = type("Args", (), {"allow_live": False})()
    for args in (None, denied_args):
      with self.subTest(args_present=args is not None):
        with patch.object(keycloakctl_cli, "guard_phase") as phase_guard, \
             patch.object(keycloakctl_cli, "preflight_artifact_bytes") as artifact_read, \
             patch.object(keycloakctl_cli, "perform_preflight") as remote_preflight:
          with self.assertRaisesRegex(
              keycloakctl_cli.Rejected, "preflight requires --allow-live"):
            keycloakctl_cli.attempt_phase("preflight", state, config, args)
        phase_guard.assert_not_called()
        artifact_read.assert_not_called()
        remote_preflight.assert_not_called()

  def test_public_remote_preflight_requires_one_bound_origin_for_both_live_profiles(self):
    origin = "https://fictional-keycloak.example.org:8443"
    other_host = "https://fictional-rp.example.org:8443"
    other_port = "https://fictional-keycloak.example.org:9443"
    placeholder = "https://fictional.example.invalid:8443"
    invalid_config = "invalid configuration"
    invalid_binding = "invalid artifacts or bindings"
    missing_inputs = "preflight requires matching operator inputs and route-attestation acknowledgement"
    # Both named pairs are ordered (public_origin, rp_public_origin).
    cases = {
        "split runtime hosts": dict(baseline=(origin, other_host), runtime=(origin, other_host), error=invalid_config),
        "split runtime ports": dict(baseline=(origin, origin), runtime=(origin, other_port), error=invalid_config),
        "runtime path": dict(baseline=(origin, origin), runtime=(origin + "/keycloak", origin), error=invalid_config),
        "runtime slash": dict(baseline=(origin, origin), runtime=(origin, origin + "/"), error=invalid_config),
        "split baseline hosts": dict(baseline=(origin, other_host), runtime=(origin, origin), error=invalid_binding),
        "split baseline ports": dict(baseline=(origin, other_port), runtime=(origin, origin), error=invalid_binding),
        "baseline differs from config": dict(baseline=(other_host + "/", other_host),
                                             runtime=(origin, origin), error=invalid_binding),
        "baseline port differs from config": dict(baseline=(other_port, other_port),
                                                  runtime=(origin, origin), error=invalid_binding),
        "baseline has fragment": dict(baseline=(origin + "#", origin), runtime=(origin, origin), error=invalid_binding),
        "port-qualified placeholder": dict(baseline=(placeholder, placeholder),
                                           runtime=(placeholder, placeholder), error=missing_inputs),
        "missing RP field": dict(baseline=(origin, origin), runtime=(origin, None), error=missing_inputs),
        "shared non-default port": dict(baseline=(origin + "/", origin), runtime=(origin, origin), error=None),
    }
    self.install_preflight_adapters()
    for profile in ("readiness", "qualification"):
      for case, inputs in cases.items():
        with self.subTest(profile=profile, case=case):
          baseline_public, baseline_rp = inputs["baseline"]
          runtime_public, runtime_rp = inputs["runtime"]
          error = inputs["error"]
          tool_log, ssh_log = self.cwd / "tool.jsonl", self.cwd / "tailscale.jsonl"
          tool_log.unlink(missing_ok=True)
          ssh_log.unlink(missing_ok=True)
          config = self.live_config(profile)
          config["remote"].update(public_origin=runtime_public, rp_public_origin=runtime_rp)
          if runtime_rp is None:
            del config["remote"]["rp_public_origin"]
          if error == invalid_config:
            # A malformed invocation must fail during config load (not at the
            # run hash). Seed a run that would otherwise allow preflight.
            seed = self.live_config(profile)
            seed["remote"].update(public_origin=origin, rp_public_origin=origin)
          else:
            seed = config
          run_id = self.setup_run("--config", self.config_file(seed))
          path = self.config_file(config)
          artifact_args = self.preflight_artifact_args(config, path)
          baseline_path = Path(artifact_args[1])
          baseline = json.loads(baseline_path.read_bytes())
          baseline["route"].update(public_origin=baseline_public, rp_public_origin=baseline_rp)
          baseline_path = write_baseline_to_xdg_store(
              Path(self.env["XDG_DATA_HOME"]).parent, json.dumps(baseline).encode())
          artifact_args = ("--baseline", str(baseline_path), *artifact_args[2:])
          baseline_raw = baseline_path.read_bytes()
          config_raw = (self.cwd / path).read_bytes()
          self.assertEqual(sha256(config_raw).hexdigest(), baseline["runtime_config"]["sha256"])
          projection_path = Path(artifact_args[3])
          projection_raw = projection_path.read_bytes()
          before = self.storage_snapshot()
          common = ("preflight", "--run-id", run_id, "--config", path, *artifact_args)
          self.rejection(2, "preflight requires --allow-live on this invocation", *common)
          self.assertFalse(tool_log.exists())
          self.assertFalse(ssh_log.exists())
          result = self.cli(*common, "--allow-live", "--approval-ref", "fixture-ref",
                            "--approval-sha256", "a" * 64)
          if error is None:
            self.assertEqual((0, "preflight partial checks passed; fixed-port availability is only a snapshot; "
                                 "proxy internals, Android App Links state, RP login, and admin/management "
                                 "denial remain unverified\n", ""),
                             (result.returncode, result.stdout, result.stderr))
            self.assertEqual(["tailscale version", "podman --version"], tool_log.read_text().splitlines())
            self.assertEqual(
                [["ssh", "ben@ben-x260", command] for command in
                 ("tailscale status --json", "ss -H -ltn", "podman info --format json")],
                [json.loads(line) for line in ssh_log.read_text().splitlines()])
          else:
            self.assertEqual((2, "", f"error: {error}\n"), (result.returncode, result.stdout, result.stderr))
            self.assertFalse(tool_log.exists())
            self.assertFalse(ssh_log.exists())
          self.assertEqual(before, self.storage_snapshot())
          self.assertEqual((baseline_raw, projection_raw, config_raw),
                           (baseline_path.read_bytes(), projection_path.read_bytes(), (self.cwd / path).read_bytes()))

  def test_full_accepts_only_local_profiles_and_requires_one_run_selector(self):
    base = ("full", "--profile", "dev")
    unknown = "f" * 32
    self.rejection(2, "invalid arguments; see --help", *base)
    self.rejection(2, "invalid arguments; see --help", *base, "--run-id", unknown, "--new-run")
    artifact_args = ("--baseline", "baseline.json", "--projection", "projection.json")
    self.rejection(2, "unknown run ID", *base, "--run-id", unknown, "--config", str(self.cwd / "config.json"),
                   *artifact_args, "--run-plan", "run-plan.json")
    self.rejection(2, "invalid arguments; see --help", "full", "--profile", "invalid", "--new-run")
    self.rejection(2, "invalid arguments; see --help", *base, "--new-run", "--allow-live")
    self.assertFalse((self.repo / "target").exists())
    self.assertFalse((self.repo / ".keycloakctl").exists())

  def rejection(self, code, message, *args):
    result = self.cli(*args)
    self.assertEqual((code, "", f"error: {message}\n"),
                     (result.returncode, result.stdout, result.stderr))

  def live_config(self, profile="readiness"):
    return {"version": 1, "profile": profile, "engine": "podman", "remote": {
        "target_host": "ben-x260", "target_dns_name": "ben-x260.tailnet.ts.net",
        "target_user": "ben",
        "target_ip": "100.64.12.100", "proxy_ip": "100.127.12.101",
        "public_origin": "https://fictional-keycloak.example.org",
        "rp_public_origin": "https://fictional-keycloak.example.org", "route_attested": True,
    }}

  def test_full_resume_accepts_only_the_same_local_run(self):
    run_id = "a" * 32
    self.rejection(2, "unknown run ID", "full", "--profile", "dev", "--run-id", run_id,
                   "--config", str(self.cwd / "config.json"), "--baseline", "baseline.json",
                   "--projection", "projection.json", "--run-plan", "run-plan.json")
    self.rejection(2, "invalid arguments; see --help", "full", "--profile", "qualification",
                   "--run-id", run_id)
    self.assertFalse((self.repo / "target").exists())
    self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_allow_live_alone_authorizes_initiation_without_echoing_legacy_metadata(self):
    run_id = self.setup_run("--profile", "readiness")
    config_path = self.config_file(self.live_config())
    prefix = ("deploy", "--run-id", run_id, "--config", config_path, "--allow-live")
    self.rejection(2, "deploy has invalid optional legacy audit metadata",
                   *prefix, "--approval-ref", "marker-ref")
    self.rejection(2, "deploy has invalid optional legacy audit metadata",
                   *prefix, "--approval-sha256", "a" * 64)
    self.rejection(2, "deploy has invalid optional legacy audit metadata",
                   *prefix, "--approval-ref", "marker-ref", "--approval-sha256", "bad")
    result = self.cli(*prefix)
    self.assertEqual(2, result.returncode)
    self.assertIn("run configuration readback conflict", result.stderr)
    self.assertNotIn("marker-ref", result.stdout + result.stderr)
    self.assertNotIn("e" * 64, result.stdout + result.stderr)

  def test_full_profile_parser_accepts_readiness_and_qualification(self):
    for profile in ("readiness", "qualification"):
      with self.subTest(profile=profile):
        parsed = keycloakctl_cli.make_parser().parse_args(
            ["full", "--profile", profile, "--new-run", "--config", "runtime.json",
             "--baseline", "baseline.json", "--projection", "cases.json", "--run-plan", "run-plan.json"])
        self.assertEqual(profile, parsed.profile)

  def test_live_and_publish_authorization_are_distinct_and_not_persisted(self):
    config = self.live_config("qualification")
    config_path = str(self.cwd / "qualification.json")
    Path(config_path).write_text(json.dumps(config), encoding="utf-8")
    qual = ("--run-id", self.setup_run("--config", config_path))
    readiness_config_path = str(self.cwd / "readiness.json")
    Path(readiness_config_path).write_text(json.dumps(self.live_config("readiness")), encoding="utf-8")
    ready = ("--run-id", self.setup_run("--config", readiness_config_path))
    original = self.storage_snapshot()
    for command, run in (("publish", qual), ("deploy", qual), ("configure", qual),
                         ("integration-test", qual), ("teardown", qual),
                         ("verify readiness", ready), ("verify qualification", qual)):
      with self.subTest(command=command):
        args = (*command.split(), *run)
        if command == "deploy":
          args = (*args, "--config", self.config_file(config))
        elif command == "configure":
          args = (*args, "--config", self.config_file(config),
                  "--baseline", "baseline.json", "--projection", "projection.json")
        elif command == "teardown":
          args = (*args, "--config", self.config_file(config))
        elif command == "verify readiness":
          args = (*args, "--config", readiness_config_path)
        denied = f"{command} requires --allow-live on this invocation"
        self.rejection(2, f"{command} requires --allow-live on this invocation", *args)
        if command == "deploy":
          # Configured deploy checks the invocation gate before run state and helpers.
          self.rejection(2, "deploy requires --allow-live on this invocation", *args)
          continue
        authorized = ("run-intent readback conflict" if command == "teardown"
                      else "publish requires --config" if command == "publish"
                      else "deploy requires --config" if command == "deploy"
                      else "run-intent readback conflict")
        self.rejection(2, authorized, *args, "--allow-live")
        self.rejection(2, f"{command} requires --allow-live on this invocation", *args)

    self.rejection(2, "run-intent readback conflict", "verify", "readiness", *qual,
                   "--config", config_path, "--allow-live", "--approval-ref", "opaque ref",
                   "--approval-sha256", "c" * 64)
    self.rejection(2, "run-intent readback conflict", "integration-test", *ready,
                   "--allow-live", "--approval-ref", "opaque ref", "--approval-sha256", "c" * 64)
    self.rejection(2, "run-intent readback conflict", "verify", "qualification", *qual,
                   "--allow-live", "--approval-ref", "opaque ref", "--approval-sha256", "c" * 64)
    promote = ("promote", "--receipt", str(self.cwd / "reviewed-receipt.json"),
               "--destination", "docker://registry.invalid/example:rc-test")
    self.rejection(2, "promote requires --allow-publish on this invocation", *promote)
    self.rejection(2, "invalid arguments; see --help", *promote, "--allow-live")
    self.rejection(2, "promotion preflight failed: receipt or destination rejected", *promote, "--allow-publish")
    self.rejection(2, "promote requires --allow-publish on this invocation", *promote)
    self.assertEqual(original, self.storage_snapshot())
    for raw in original.values():
      for forbidden in (b"allow-live", b"allow-publish", b"attested", b"fictional-keycloak", b"100.64.12.100"):
        self.assertNotIn(forbidden, raw)

  def storage_snapshot(self):
    return {path.relative_to(self.repo): path.read_bytes()
            for directory in (self.repo / "target", self.repo / ".keycloakctl")
            for path in directory.rglob("*") if path.is_file()}

  def test_invalid_config_never_creates_state_or_exposes_unknown_values(self):
    marker = "synthetic-credential-value-53394840d528"
    path = self.config_file({"version": 1, "profile": "dev", "client_secret": marker})
    self.rejection(2, "invalid configuration", "setup", "--config", path)
    self.rejection(2, "invalid configuration", "full", "--profile", "dev", "--new-run", "--config", path,
                   "--baseline", "baseline.json", "--projection", "projection.json", "--run-plan", "run-plan.json")
    self.rejection(2, "invalid arguments; see --help", "setup", "--profile", marker)
    self.assertEqual({}, self.storage_snapshot())
    self.assertFalse((self.repo / "target").exists())
    self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_public_setup_rejects_sensitive_unknown_fields_before_state_or_output(self):
    examples = {profile: json.loads((self.repo / f"config/keycloakctl/{profile}.json").read_text())
                for profile in ("dev", "ci", "readiness", "qualification")}
    cases = []
    for profile, example in examples.items():
      cases.append((profile, "top-level", {**example, "password": f"marker-{profile}-password-8ce7"}))
      cases.append((profile, "top-level", {**example, "client_secret": f"marker-{profile}-client-secret-a934"}))
      if "remote" in example:
        cases.append((profile, "nested", {**example, "remote": {
            **example["remote"], "token": f"marker-{profile}-remote-token-53d1"}}))
        cases.append((profile, "nested", {**example, "remote": {
            **example["remote"], "api_key": f"marker-{profile}-remote-api-key-731c"}}))

    for profile, field_group, config in cases:
      with self.subTest(profile=profile, field_group=field_group, keys=set(config)):
        marker_values = [value for key, value in config.items()
                         if key in ("password", "client_secret")]
        marker_values += [value for key, value in config.get("remote", {}).items()
                          if key in ("token", "api_key")]
        result = self.cli("setup", "--config", self.config_file(config))
        self.assertEqual(2, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertEqual("error: invalid configuration\n", result.stderr)
        for marker in marker_values:
          self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertFalse((self.repo / "target/keycloakctl/runs").exists())
        self.assertFalse((self.repo / "target/keycloakctl/acceptance").exists())
        self.assertFalse((self.repo / ".keycloakctl/run-ids").exists())
        self.assertFalse((self.repo / "target").exists())
        self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_remote_preflight_rejects_missing_or_placeholder_operator_inputs(self):
    config = self.live_config()
    missing_rp_origin = dict(config["remote"])
    missing_rp_origin.pop("rp_public_origin")
    placeholder = "https://readiness.example.invalid"
    self.install_preflight_adapters()
    for remote in ({}, {**config["remote"], "route_attested": False},
                   {**config["remote"], "public_origin": placeholder, "rp_public_origin": placeholder},
                   missing_rp_origin,
                   {**config["remote"], "proxy_ip": config["remote"]["target_ip"]}):
      with self.subTest(remote=remote):
        path = self.config_file({**config, "remote": remote})
        run_id = self.setup_run("--config", path)
        original = self.storage_snapshot()
        self.rejection(2, "preflight requires matching operator inputs and route-attestation acknowledgement",
                       "preflight", "--run-id", run_id, "--config", path, "--allow-live",
                       "--baseline", "baseline.json", "--projection", "projection.json",
                       "--approval-ref", "fixture-ref", "--approval-sha256", "a" * 64)
        self.assertFalse((self.cwd / "tool.jsonl").exists())
        self.assertFalse((self.cwd / "tailscale.jsonl").exists())
        self.assertEqual(original, self.storage_snapshot())

  def reservation(self, run_id):
    return self.repo / ".keycloakctl/run-ids" / run_id

  def test_readback_refuses_copied_forged_missing_or_symlinked_manifests(self):
    self.prepare_build_inputs()
    self.use_unavailable_engine()
    first, second = self.setup_run(), self.setup_run()
    manifest = self.run_directory(first) / "manifest.json"
    other = self.run_directory(second) / "manifest.json"
    original = manifest.read_bytes()
    marker = "run-readback-secret-marker-c11abb6fb07"
    manifest.write_bytes(other.read_bytes())
    self.rejection(2, "run readback conflict", "build", "--run-id", first)
    self.rejection(3, "provider build or image readback failed", "build", "--run-id", second)
    forged = {**json.loads(original), "completed": ["setup", "build"]}
    for raw in (json.dumps(forged).encode(), json.dumps({**json.loads(original), "token": marker}).encode(),
                original.replace(b'{', b'{"version":1,', 1)):
      with self.subTest(case=raw[:20]):
        # Even if a local editor also changes the hash, invalid state is rejected.
        self.reservation(first).write_text(sha256(raw).hexdigest(), encoding="ascii")
        manifest.write_bytes(raw)
        self.rejection(2, "run readback conflict", "test", "--run-id", first)
        self.assertEqual(raw, manifest.read_bytes())

    manifest.unlink()
    self.rejection(2, "run readback conflict", "setup", "--run-id", first)
    self.reservation(first).write_text(sha256(original).hexdigest(), encoding="ascii")
    outside = self.cwd / "outside.json"
    outside.write_bytes(original)
    manifest.symlink_to(outside)
    self.rejection(2, "run readback conflict", "setup", "--run-id", first)
    self.assertEqual(original, outside.read_bytes())
    manifest.unlink()
    manifest.write_bytes(original)
    self.reservation(first).unlink()
    self.rejection(2, "run readback conflict", "setup", "--run-id", first)

  def test_teardown_never_treats_phase_completion_as_ownership_proof(self):
    config = self.live_config()
    run_id = self.setup_run("--config", self.config_file(config))
    state_path = self.run_directory(run_id) / "manifest.json"
    original = state_path.read_bytes()
    for command in ("deploy", "configure", "teardown"):
      deploy_args = ["--run-id", run_id]
      if command == "deploy":
        deploy_args.extend(("--config", self.config_file(config)))
      elif command == "configure":
        deploy_args.extend(("--config", self.config_file(config), "--baseline", "baseline.json",
                            "--projection", "projection.json"))
      else:
        deploy_args.extend(("--config", self.config_file(config)))
      result = self.cli(command, *deploy_args)
      self.assertEqual((2, "", f"error: {command} requires --allow-live on this invocation\n"),
                       (result.returncode, result.stdout, result.stderr))
      self.assertEqual(original, state_path.read_bytes())
    auth = ("--allow-live", "--approval-ref", "opaque ref", "--approval-sha256", "d" * 64)
    result = self.cli("teardown", "--run-id", run_id, "--config", self.config_file(config), *auth)
    self.assertEqual((2, "", "error: run-intent readback conflict\n"),
                     (result.returncode, result.stdout, result.stderr))
    self.assertEqual(original, state_path.read_bytes())
    forged = {**json.loads(original), "completed": ["setup", "preflight", "build", "test",
                                                       "publish", "deploy"]}
    raw = json.dumps(forged, separators=(",", ":")).encode() + b"\n"
    self.reservation(run_id).write_text(sha256(raw).hexdigest(), encoding="ascii")
    state_path.write_bytes(raw)
    auth = ("--allow-live", "--approval-ref", "opaque ref", "--approval-sha256", "d" * 64)
    result = self.cli("teardown", "--run-id", run_id, "--config", self.config_file(config), *auth)
    self.assertEqual((2, "", "error: run readback conflict\n"),
                     (result.returncode, result.stdout, result.stderr))
    self.assertEqual(raw, state_path.read_bytes())

  def use_fixed_run_id(self, run_id):
    # Force a collision across real executable processes. No runtime credentials
    # or production test flags; inject only the UUID source at interpreter startup.
    (self.cwd / "sitecustomize.py").write_text(
        f"import uuid\nuuid.uuid4 = lambda: uuid.UUID('{run_id}')\n", encoding="ascii")
    existing_pythonpath = self.env.get("PYTHONPATH", "")
    self.env["PYTHONPATH"] = os.pathsep.join(
        (str(self.cwd), existing_pythonpath))

  def test_concurrent_setup_exclusively_creates_one_run_and_never_reuses_its_id(self):
    run_id = "a" * 32
    self.use_fixed_run_id(run_id)
    with ThreadPoolExecutor(max_workers=2) as pool:
      first = pool.submit(self.cli, "setup", "--profile", "dev")
      second = pool.submit(self.cli, "setup", "--profile", "ci")
      results = sorted((first.result(), second.result()), key=lambda result: result.returncode)
    self.assertEqual((0, run_id + "\n", ""), (results[0].returncode, results[0].stdout, results[0].stderr))
    self.assertEqual((2, "", "error: run ID already reserved or run directory exists\n"),
                     (results[1].returncode, results[1].stdout, results[1].stderr))
    original = self.storage_snapshot()
    self.assertEqual(run_id, self.setup_run("--run-id", run_id))
    self.assertEqual(2, len(original))
    self.assertEqual(original, self.storage_snapshot())

    shutil.rmtree(self.repo / "target", ignore_errors=True)  # Run manifests follow the required target/ layout.
    self.rejection(2, "run ID already reserved or run directory exists", "setup")
    self.rejection(2, "run readback conflict", "setup", "--run-id", run_id)
    self.assertEqual(original[self.reservation(run_id).relative_to(self.repo)],
                     self.reservation(run_id).read_bytes())

  def test_setup_never_overwrites_a_preexisting_run_directory(self):
    run_id = "b" * 32
    self.use_fixed_run_id(run_id)
    directory = self.run_directory(run_id)
    directory.mkdir(parents=True)
    manifest = directory / "manifest.json"
    manifest.write_bytes(b"existing bytes without a reservation\n")
    self.rejection(2, "run ID already reserved or run directory exists", "setup")
    self.assertEqual(b"existing bytes without a reservation\n", manifest.read_bytes())
    self.rejection(2, "run readback conflict", "setup", "--run-id", run_id)
    shutil.rmtree(directory)
    self.rejection(2, "run ID already reserved or run directory exists", "setup")
    self.assertFalse(directory.exists())


class ArtifactValidationCliTest(unittest.TestCase):
  CASE_IDS = ["LOGIN-01", "TLS-01", "TLS-02", *(f"NEG-{index:02d}" for index in range(1, 8))]

  def setUp(self):
    self.scratch = tempfile.TemporaryDirectory(prefix="keycloakctl-artifacts-")
    self.addCleanup(self.scratch.cleanup)
    self.root = Path(self.scratch.name)
    self.repo = self.root / "repo"
    (self.repo / "scripts").mkdir(parents=True)
    (self.repo / "config/keycloakctl").mkdir(parents=True)
    shutil.copy2(ROOT / "keycloakctl", self.repo / "keycloakctl")
    shutil.copy2(ROOT / "scripts/keycloakctl_cli.py", self.repo / "scripts/keycloakctl_cli.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_source.py", self.repo / "scripts/keycloakctl_source.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_baseline_store.py",
                 self.repo / "scripts/keycloakctl_baseline_store.py")
    shutil.copy2(ROOT / "scripts/keycloakctl_local_gates.py", self.repo / "scripts/keycloakctl_local_gates.py")
    shutil.copy2(ROOT / "config/keycloakctl/issue74-artifact.schema.json",
                 self.repo / "config/keycloakctl/issue74-artifact.schema.json")
    shutil.copy2(ROOT / "config/keycloakctl/issue66-case-projection.json",
                 self.repo / "config/keycloakctl/issue66-case-projection.json")
    shutil.copy2(ROOT / "config/keycloakctl/config.schema.json",
                 self.repo / "config/keycloakctl/config.schema.json")
    (self.repo / "requirements").mkdir()
    shutil.copy2(ROOT / "requirements/issue8-oidc.lock",
                 self.repo / "requirements/issue8-oidc.lock")
    self.bin = self.root / "bin"
    self.bin.mkdir()
    python311 = self.bin / "python3.11"
    python311.write_text("#!/bin/sh\nexec " + sys.executable + ' "$@"\n', encoding="utf-8")
    python311.chmod(0o755)
    self.config_raw = keycloakctl_cli.canonical_json({
        "version": 3, "profile": "readiness", "engine": "podman",
        "remote": {"proxy_topology": "same-host",
            "public_origin": "https://keycloak.example.net:8443",
            "rp_public_origin": "https://keycloak.example.net:8443",
            "assetlinks_origin": "https://keycloak.example.net",
            "assetlinks_sha256": "d" * 64}})
    self.baseline = {
        "document_type": "environment-baseline", "schema_version": 3,
        "baseline_id": "env-2026-01", "revision": 1,
        "created_at": "2026-11-27T12:00:00Z", "supersedes": None,
        "runtime_config": {"sha256": sha256(self.config_raw).hexdigest(), "artifact_ref": "config-v1.json"},
        "case_inventory": {"sha256": "1" * 64, "artifact_ref": "restricted/cases-v1", "case_ids": self.CASE_IDS},
        "target": {"tailscale_node_id": "node-17", "dns_name": "keycloak.example.net",
                   "ip_address": "192.0.2.17", "os_account": "operator"},
        "access_policy": {"caller_principals": ["operator@example.net"],
                          "ssh_acl_attestation": {"sha256": "2" * 64, "artifact_ref": "restricted/acl"},
                          "operator_scope_ref": "restricted/operators"},
        "route": {"route_id": "route-17", "configuration_sha256": "3" * 64,
                  "public_origin": "https://keycloak.example.net:8443/",
                  "rp_public_origin": "https://keycloak.example.net:8443",
                  "assetlinks_origin": "https://keycloak.example.net",
                  "assetlinks_path": "/.well-known/assetlinks.json",
                  "service_path_allowlist": ["/realms/", "/rp/callback"],
                  "forwarded_header_contract_sha256": "4" * 64,
                  "owner_attestation_ref": "restricted/route"},
        "caddy_policy": {"image_reference": "docker.io/library/caddy:2.11.9",
                         "image_digest": "sha256:" + "b" * 64,
                         "template_ref": "restricted/caddyfile.template",
                         "template_sha256": "c" * 64,
                         "network_scope": "run-scoped-private-podman-network",
                         "host_binding": "target-tailscale-ip",
                         "published_ports": [443, 8443],
                         "backend_host_ports": False,
                         "tls": {"source": "tailscale-issued-https",
                                 "certificate_ref": "tls/certificate.pem",
                                 "private_key_ref": "tls/private-key.pem",
                                 "directory_mode": "0700",
                                 "private_key_mode": "0600",
                                 "mount_mode": "read-only"}},
        "software_constraints": {"keycloak_source_ref": "source/keycloak", "rp_fixture_source_ref": "source/rp",
                                 "realm_config": {"artifact_ref": "realm.json", "sha256": "5" * 64},
                                 "oidc_client_config": {"artifact_ref": "client.json", "sha256": "6" * 64}},
        "profiles": {"readiness": {"readiness_state": "pending", "plan_ref": "plans/readiness",
                                    "plan_sha256": "7" * 64},
                      "qualification": {"readiness_state": "pending", "plan_ref": "plans/qualification",
                                        "plan_sha256": "8" * 64}},
        "secret_roles": [{"role": "runtime credential", "custodian": "operator"}],
        "clock_policy": {"source": "host-os-utc", "require_os_sync": True, "max_drift_seconds": 30},
        "retention_seconds": 86400,
        "resource_policy": {"fresh_disposable_identity": True,
                            "teardown_policy": {"sha256": "9" * 64, "artifact_ref": "restricted/teardown"}},
        "owner_review_ref": "restricted/owner-review"
    }
    self.projection_raw = (ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes()
    self.projection = json.loads(self.projection_raw)
    self.baseline["case_inventory"]["sha256"] = sha256(self.projection_bytes()).hexdigest()
    self.config_path = self.root / "runtime.json"
    self.config_path.write_bytes(self.config_raw)
    self.xdg_data_home = self.root / "xdg-data"
    self.baseline_store = self.xdg_data_home / "keycloakctl/baselines"
    self.baseline_store.mkdir(parents=True)
    self.baseline_store.chmod(0o700)
    environment = patch.dict(os.environ, {"XDG_DATA_HOME": str(self.xdg_data_home)})
    environment.start()
    self.addCleanup(environment.stop)
    self.baseline_path = self.baseline_store / "pending.json"
    self.projection_path = self.root / "projection.json"
    self.write_artifacts()

  def projection_bytes(self):
    return json.dumps(self.projection, sort_keys=True, separators=(",", ":")).encode()

  def write_artifacts(self, *, baseline=None, projection=None, baseline_raw=None, projection_raw=None):
    raw = (baseline_raw if baseline_raw is not None else
           (json.dumps(self.baseline if baseline is None else baseline) + "\n").encode())
    new_path = self.baseline_store / f"{sha256(raw).hexdigest()}.json"
    if self.baseline_path != new_path:
      self.baseline_path.unlink(missing_ok=True)
    self.baseline_path = new_path
    self.baseline_path.write_bytes(raw)
    self.baseline_path.chmod(0o600)
    projection_value = self.projection if projection is None else projection
    self.projection_path.write_bytes(projection_raw if projection_raw is not None else
                                     json.dumps(projection_value, sort_keys=True,
                                                separators=(",", ":")).encode())

  def cli(self, *args):
    return subprocess.run([str(self.repo / "keycloakctl"), *args], cwd=self.root,
                          capture_output=True, text=True, env={**os.environ,
                              "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(self.root),
                              "XDG_DATA_HOME": str(self.xdg_data_home),
                              "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", "")})

  def validate(self):
    return self.cli("validate-artifacts", "--baseline", str(self.baseline_path),
                    "--projection", str(self.projection_path), "--config", str(self.config_path))

  def assert_rejected_without_leak(self, marker=None):
    before = (self.baseline_path.read_bytes(), self.projection_path.read_bytes(), self.config_path.read_bytes())
    result = self.validate()
    after = (self.baseline_path.read_bytes(), self.projection_path.read_bytes(), self.config_path.read_bytes())
    self.assertEqual(before, after)
    self.assertEqual(2, result.returncode, (result.stdout, result.stderr))
    self.assertEqual("", result.stdout)
    self.assertEqual("error: invalid artifacts or bindings\n", result.stderr)
    if marker:
      self.assertNotIn(marker, result.stdout + result.stderr)

  def test_public_cli_rejects_environment_baseline_v2_without_writing(self):
    old = self.baseline.copy()
    old["schema_version"] = 2
    self.write_artifacts(baseline=old)
    before = (self.baseline_path.read_bytes(), self.projection_path.read_bytes(), self.config_path.read_bytes())
    result = self.validate()
    after = (self.baseline_path.read_bytes(), self.projection_path.read_bytes(), self.config_path.read_bytes())
    self.assertEqual(before, after)
    self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                     (result.returncode, result.stdout, result.stderr))

  def test_public_cli_accepts_valid_baseline_projection_and_exact_config_bytes(self):
    result = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""), (result.returncode, result.stdout, result.stderr))

  def test_acceptance_subcommand_uses_current_interpreter_without_uv_bootstrap(self):
    (self.repo / "scripts/keycloakctl_cli.py").write_text(
        "print('acceptance stayed on the invoking interpreter')" + chr(10), encoding="utf-8")
    capture = self.root / "uv-was-not-called"
    fake_uv = self.bin / "uv"
    fake_uv.write_text(r"""#!/bin/sh
printf 'called' > "$CAPTURE"
exit 99
""", encoding="utf-8")
    fake_uv.chmod(0o755)
    result = subprocess.run([sys.executable, "-S", str(self.repo / "keycloakctl"),
        "acceptance", "--profile", "offline"], cwd=self.root,
        capture_output=True, text=True, env={**os.environ, "PATH": str(self.bin),
            "CAPTURE": str(capture), "PYTHONPATH": "", "TMPDIR": str(self.root),
            "XDG_DATA_HOME": str(self.xdg_data_home)})
    self.assertEqual((0, "acceptance stayed on the invoking interpreter" + chr(10), ""),
                     (result.returncode, result.stdout, result.stderr))
    self.assertFalse(capture.exists())

  def test_entrypoint_does_not_bootstrap_when_locked_jsonschema_is_present(self):
    site_packages = self.root / "locked-site-packages"
    metadata = site_packages / "jsonschema-4.26.0.dist-info"
    metadata.mkdir(parents=True)
    (metadata / "METADATA").write_text(chr(10).join((
        "Metadata-Version: 2.1", "Name: jsonschema", "Version: 4.26.0", "")), encoding="utf-8")
    (site_packages / "jsonschema").mkdir()
    (site_packages / "jsonschema/__init__.py").write_text("pass" + chr(10), encoding="utf-8")
    (self.repo / "scripts/keycloakctl_cli.py").write_text(
        "print('direct execution')" + chr(10), encoding="utf-8")
    capture = self.root / "uv-should-not-run"
    fake_uv = self.bin / "uv"
    fake_uv.write_text(r"""#!/bin/sh
printf 'called' > "$CAPTURE"
exit 99
""", encoding="utf-8")
    fake_uv.chmod(0o755)
    result = subprocess.run([sys.executable, "-S", str(self.repo / "keycloakctl"),
        "validate-artifacts"], cwd=self.root, capture_output=True, text=True,
        env={**os.environ, "PATH": str(self.bin), "PYTHONPATH": str(site_packages),
            "CAPTURE": str(capture), "TMPDIR": str(self.root),
            "XDG_DATA_HOME": str(self.xdg_data_home)})
    self.assertEqual((0, "direct execution" + chr(10), ""),
                     (result.returncode, result.stdout, result.stderr))
    self.assertFalse(capture.exists())

  def test_entrypoint_excludes_ambient_modules_from_locked_runtime(self):
    ambient = self.root / "ambient-pythonpath"
    ambient.mkdir()
    (ambient / "jsonschema.py").write_text("raise RuntimeError('ambient shadow')" + chr(10), encoding="utf-8")
    (ambient / "jsonschema-4.25.0.dist-info").mkdir()
    (ambient / "jsonschema-4.25.0.dist-info/METADATA").write_text(
        chr(10).join(("Metadata-Version: 2.1", "Name: jsonschema", "Version: 4.25.0", "")),
        encoding="utf-8")
    capture = self.root / "locked-pythonpath.txt"
    fake_uv = self.bin / "uv"
    fake_uv.write_text(r"""#!/bin/sh
printf '%s' "$PYTHONPATH" > "$CAPTURE"
printf 'uv stub invoked\n'
""", encoding="utf-8")
    fake_uv.chmod(0o755)
    environment = {**os.environ, "CAPTURE": str(capture), "PATH": str(self.bin),
        "PYTHONPATH": str(ambient), "TMPDIR": str(self.root),
        "XDG_DATA_HOME": str(self.xdg_data_home)}
    result = subprocess.run([sys.executable, "-S", str(self.repo / "keycloakctl"),
        "validate-artifacts"], cwd=self.root, capture_output=True, text=True, env=environment)
    self.assertEqual((0, "uv stub invoked\n", ""),
                     (result.returncode, result.stdout, result.stderr))
    self.assertEqual(str(self.repo), capture.read_text(encoding="utf-8"))

  def test_entrypoint_bootstraps_when_jsonschema_module_and_metadata_are_split(self):
    ambient = self.root / "ambient-jsonschema"
    metadata_root = self.root / "distribution-metadata"
    ambient.mkdir()
    metadata_root.mkdir()
    (ambient / "jsonschema.py").write_text("raise RuntimeError('shadow module')" + chr(10), encoding="utf-8")
    (metadata_root / "jsonschema-4.26.0.dist-info").mkdir()
    (metadata_root / "jsonschema-4.26.0.dist-info/METADATA").write_text(
        chr(10).join(("Metadata-Version: 2.1", "Name: jsonschema", "Version: 4.26.0", "")),
        encoding="utf-8")
    (metadata_root / "jsonschema").mkdir()
    (metadata_root / "jsonschema/__init__.py").write_text("pass" + chr(10), encoding="utf-8")
    (self.repo / "scripts/keycloakctl_cli.py").write_text(
        "print('direct execution')" + chr(10), encoding="utf-8")
    capture = self.root / "split-dependency-fallback.txt"
    fake_uv = self.bin / "uv"
    fake_uv.write_text(r"""#!/bin/sh
printf 'invoked' > "$CAPTURE"
printf 'uv fallback\n'
""", encoding="utf-8")
    fake_uv.chmod(0o755)
    environment = {**os.environ, "CAPTURE": str(capture), "PATH": str(self.bin),
        "PYTHONPATH": os.pathsep.join((str(ambient), str(metadata_root))),
        "TMPDIR": str(self.root), "XDG_DATA_HOME": str(self.xdg_data_home)}
    result = subprocess.run([sys.executable, "-S", str(self.repo / "keycloakctl"),
        "validate-artifacts"], cwd=self.root, capture_output=True, text=True, env=environment)
    self.assertEqual((0, "uv fallback\n", ""),
                     (result.returncode, result.stdout, result.stderr))
    self.assertTrue(capture.exists())

  def test_entrypoint_uses_locked_runtime_for_unlocked_jsonschema_version(self):
    site_packages = self.root / "ambient-site-packages"
    metadata = site_packages / "jsonschema-4.25.0.dist-info"
    metadata.mkdir(parents=True)
    (metadata / "METADATA").write_text(chr(10).join((
        "Metadata-Version: 2.1", "Name: jsonschema", "Version: 4.25.0", "")), encoding="utf-8")
    (site_packages / "jsonschema.py").write_text("pass" + chr(10), encoding="utf-8")
    (self.repo / "scripts/keycloakctl_cli.py").write_text(
        "print('direct execution')" + chr(10), encoding="utf-8")
    capture = self.root / "uv-version-fallback.txt"
    fake_uv = self.bin / "uv"
    fake_uv.write_text(r"""#!/bin/sh
printf '%s\\n' "$@" > "$CAPTURE"
printf 'uv stub invoked\\n'
""", encoding="utf-8")
    fake_uv.chmod(0o755)
    environment = {**os.environ, "CAPTURE": str(capture), "PATH": str(self.bin),
        "PYTHONPATH": str(site_packages), "TMPDIR": str(self.root),
        "XDG_DATA_HOME": str(self.xdg_data_home)}
    result = subprocess.run([sys.executable, "-S", str(self.repo / "keycloakctl"),
        "validate-artifacts", "--baseline", str(self.baseline_path),
        "--projection", str(self.projection_path), "--config", str(self.config_path)],
        cwd=self.root, capture_output=True, text=True, env=environment)
    self.assertEqual(0, result.returncode, result.stderr)
    self.assertTrue(capture.exists(), "unlocked ambient jsonschema must not bypass the locked runtime")

  def test_entrypoint_preserves_arguments_and_working_directory_without_cwd_pythonpath(self):
    capture = self.root / "uv-arguments.txt"
    (self.root / "jsonschema.py").write_text("raise RuntimeError('shadowed')\n", encoding="utf-8")
    fake_uv = self.bin / "uv"
    fake_uv.write_text(r"""#!/bin/sh
printf '%s\n' "$PYTHONPATH" > "$CAPTURE"
pwd > "$CWD_CAPTURE"
printf '%s\n' "$@" >> "$CAPTURE"
printf 'uv stub invoked\n'
""", encoding="utf-8")
    fake_uv.chmod(0o755)
    environment = {**os.environ, "CAPTURE": str(capture),
                   "CWD_CAPTURE": str(self.root / "uv-cwd.txt"), "PATH": str(self.bin),
                   "PYTHONPATH": "", "TMPDIR": str(self.root),
                   "XDG_DATA_HOME": str(self.xdg_data_home)}
    result = subprocess.run([sys.executable, "-S", str(self.repo / "keycloakctl"),
        "validate-artifacts", "--baseline", str(self.baseline_path),
        "--projection", str(self.projection_path), "--config", str(self.config_path)],
        cwd=self.root, capture_output=True, text=True, env=environment)
    self.assertEqual((0, "uv stub invoked\n", ""),
                     (result.returncode, result.stdout, result.stderr))
    captured = capture.read_text(encoding="utf-8").splitlines()
    self.assertEqual(str(self.repo), captured[0])
    self.assertEqual(str(self.root), (self.root / "uv-cwd.txt").read_text(encoding="utf-8").strip())
    self.assertEqual(["run", "--quiet", "--isolated", "--no-project",
        "--with-requirements", str(self.repo / "requirements/issue8-oidc.lock"),
        "--with", "pip", "--python", "3.11.13", "python", str(self.repo / "scripts/keycloakctl_cli.py"),
        "validate-artifacts", "--baseline", str(self.baseline_path),
        "--projection", str(self.projection_path), "--config", str(self.config_path)],
        captured[1:])

  def test_entrypoint_reports_missing_uv_without_traceback(self):
    bare_python = sys.executable
    shim = self.bin / "python3.11"
    shim.write_text("#!/bin/sh" + chr(10) + "exec " + str(bare_python) + " -S " + chr(34) + "$@" + chr(34) + chr(10), encoding="utf-8")
    shim.chmod(0o755)
    result = subprocess.run([str(self.repo / "keycloakctl"), "validate-artifacts",
        "--baseline", str(self.baseline_path), "--projection", str(self.projection_path),
        "--config", str(self.config_path)], cwd=self.root, capture_output=True, text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "",
             "TMPDIR": str(self.root), "XDG_DATA_HOME": str(self.xdg_data_home),
             "PATH": str(self.bin)})
    self.assertEqual((2, "", "error: install uv to run the CLI with its locked dependencies\n"),
                     (result.returncode, result.stdout, result.stderr))

  def test_entrypoint_reports_uv_launch_error_without_claiming_it_is_missing(self):
    bare_python = sys.executable
    shim = self.bin / "python3.11"
    shim.write_text("#!/bin/sh" + chr(10) + "exec " + str(bare_python) + " -S " + chr(34) + "$@" + chr(34) + chr(10), encoding="utf-8")
    shim.chmod(0o755)
    uv = self.bin / "uv"
    uv.write_text("#!/bin/sh" + chr(10) + "exit 0" + chr(10), encoding="utf-8")
    uv.chmod(0o600)
    result = subprocess.run([str(self.repo / "keycloakctl"), "validate-artifacts",
        "--baseline", str(self.baseline_path), "--projection", str(self.projection_path),
        "--config", str(self.config_path)], cwd=self.root, capture_output=True, text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "",
             "TMPDIR": str(self.root), "XDG_DATA_HOME": str(self.xdg_data_home),
             "PATH": str(self.bin)})
    self.assertEqual(2, result.returncode)
    self.assertEqual("", result.stdout)
    self.assertIn("error: unable to start uv", result.stderr)
    self.assertNotIn("install uv", result.stderr)
    self.assertNotIn("Traceback", result.stderr)

  def test_entrypoint_supplies_locked_dependencies_to_bare_python(self):
    bare_python = sys.executable
    shim = self.bin / "python3.11"
    shim.write_text("#!/bin/sh" + chr(10) + "exec " + str(bare_python) + " -S " + chr(34) + "$@" + chr(34) + chr(10), encoding="utf-8")
    shim.chmod(0o755)
    result = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (result.returncode, result.stdout, result.stderr))

  def test_public_cli_binds_v4_serve_dependency_to_v4_baseline_and_exact_config(self):
    service_origin = "https://keycloak.example.net:8443"
    dependency = {"owner": "host-tailscale-serve",
                  "mode": "persistent-read-only", "run_owned_caddy": "forbidden"}
    config = {"version": 4, "profile": "readiness", "engine": "podman",
              "remote": {"proxy_topology": "same-host", "public_origin": service_origin,
                         "rp_public_origin": service_origin,
                         "assetlinks_origin": "https://keycloak.example.net",
                         "assetlinks_sha256": "a" * 64,
                         "assetlinks_dependency": dependency}}
    config_raw = keycloakctl_cli.canonical_json(config)
    self.config_path.write_bytes(config_raw)
    baseline = json.loads(json.dumps(self.baseline))
    baseline["schema_version"] = 4
    baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    baseline["caddy_policy"]["published_ports"] = [8443]
    self.baseline = baseline
    self.write_artifacts(baseline=baseline)
    accepted = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (accepted.returncode, accepted.stdout, accepted.stderr))

    wrong_dependency = json.loads(json.dumps(config))
    wrong_dependency["remote"]["assetlinks_dependency"]["run_owned_caddy"] = "allowed"
    wrong_raw = keycloakctl_cli.canonical_json(wrong_dependency)
    changed_baseline = json.loads(json.dumps(baseline))
    changed_baseline["runtime_config"]["sha256"] = sha256(wrong_raw).hexdigest()
    self.config_path.write_bytes(wrong_raw)
    self.write_artifacts(baseline=changed_baseline)
    self.assert_rejected_without_leak()

    self.config_path.write_bytes(config_raw)
    old_baseline = json.loads(json.dumps(baseline))
    old_baseline["schema_version"] = 3
    self.write_artifacts(baseline=old_baseline)
    self.assert_rejected_without_leak()

  def test_public_cli_binds_v3_split_origins_to_exact_baseline_config(self):
    service_origin = "https://keycloak.example.net:8443"
    config = {"version": 3, "profile": "readiness", "engine": "podman",
              "remote": {"proxy_topology": "same-host", "public_origin": service_origin,
                         "rp_public_origin": service_origin,
                         "assetlinks_origin": "https://keycloak.example.net",
                         "assetlinks_sha256": "a" * 64}}
    config_raw = keycloakctl_cli.canonical_json(config)
    self.config_path.write_bytes(config_raw)
    baseline = json.loads(json.dumps(self.baseline))
    baseline["runtime_config"]["sha256"] = sha256(config_raw).hexdigest()
    self.baseline = baseline
    self.write_artifacts(baseline=baseline)
    accepted = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (accepted.returncode, accepted.stdout, accepted.stderr))

    changed_config = json.loads(json.dumps(config))
    changed_config["remote"]["assetlinks_origin"] = "https://other.example.net"
    changed_raw = keycloakctl_cli.canonical_json(changed_config)
    changed_baseline = json.loads(json.dumps(baseline))
    changed_baseline["runtime_config"]["sha256"] = sha256(changed_raw).hexdigest()
    self.config_path.write_bytes(changed_raw)
    self.write_artifacts(baseline=changed_baseline)
    self.assert_rejected_without_leak()

    explicit_default_port = json.loads(json.dumps(config))
    explicit_default_port["remote"]["assetlinks_origin"] = "https://keycloak.example.net:443"
    explicit_raw = keycloakctl_cli.canonical_json(explicit_default_port)
    explicit_baseline = json.loads(json.dumps(baseline))
    explicit_baseline["runtime_config"]["sha256"] = sha256(explicit_raw).hexdigest()
    self.config_path.write_bytes(explicit_raw)
    self.write_artifacts(baseline=explicit_baseline)
    self.assert_rejected_without_leak()

    missing_assetlinks = json.loads(json.dumps(config))
    del missing_assetlinks["remote"]["assetlinks_origin"]
    missing_raw = keycloakctl_cli.canonical_json(missing_assetlinks)
    missing_baseline = json.loads(json.dumps(baseline))
    missing_baseline["runtime_config"]["sha256"] = sha256(missing_raw).hexdigest()
    self.config_path.write_bytes(missing_raw)
    self.write_artifacts(baseline=missing_baseline)
    self.assert_rejected_without_leak()

    route_mismatch = json.loads(json.dumps(baseline))
    route_mismatch["route"]["public_origin"] = "https://other.example.net:8443"
    route_mismatch["route"]["rp_public_origin"] = "https://other.example.net:8443"
    self.write_artifacts(baseline=route_mismatch)
    self.config_path.write_bytes(config_raw)
    self.assert_rejected_without_leak()

  def test_public_validate_artifacts_requires_restricted_content_addressed_baseline(self):
    valid_raw = self.baseline_path.read_bytes()
    valid_digest = sha256(valid_raw).hexdigest()
    self.assertEqual(f"{valid_digest}.json", self.baseline_path.name)
    valid = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (valid.returncode, valid.stdout, valid.stderr))

    outside_path = self.root / "outside-baseline.json"
    outside_path.write_bytes(valid_raw)
    cases = [("outside-store", outside_path)]

    wrong_name = self.baseline_store / ("0" * 64 + ".json")
    wrong_name.write_bytes(valid_raw)
    wrong_name.chmod(0o600)
    cases.append(("digest-filename", wrong_name))

    mismatched = self.baseline_store / (valid_digest + "-bytes.json")
    mismatched.write_bytes(valid_raw + b" ")
    mismatched.chmod(0o600)
    cases.append(("digest-bytes", mismatched))

    self.baseline_path.chmod(0o640)
    mode_denied = self.validate()
    self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                     (mode_denied.returncode, mode_denied.stdout, mode_denied.stderr))
    self.baseline_path.chmod(0o600)

    linked_raw = b"symlink target bytes"
    linked = self.baseline_store / f"{sha256(linked_raw).hexdigest()}.json"
    linked.symlink_to(self.baseline_path.name)
    cases.append(("symlink", linked))

    oversized_raw = b" " * 65537
    oversized = self.baseline_store / f"{sha256(oversized_raw).hexdigest()}.json"
    oversized.write_bytes(oversized_raw)
    oversized.chmod(0o600)
    cases.append(("size", oversized))

    for name, path in cases:
      with self.subTest(case=name):
        before = path.lstat()
        result = self.cli("validate-artifacts", "--baseline", str(path),
                          "--projection", str(self.projection_path),
                          "--config", str(self.config_path))
        self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                         (result.returncode, result.stdout, result.stderr))
        self.assertEqual(before.st_ino, path.lstat().st_ino)
        self.assertFalse((self.repo / "target").exists())
        self.assertFalse((self.repo / ".keycloakctl").exists())

    self.baseline_store.chmod(0o755)
    denied = self.validate()
    self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                     (denied.returncode, denied.stdout, denied.stderr))
    self.baseline_store.chmod(0o700)

    sitecustomize = self.repo / "sitecustomize.py"
    sitecustomize.write_text("\n".join((
        "import os, stat",
        "from types import SimpleNamespace",
        "_fstat = os.fstat",
        "def _owner_mismatch(fd):",
        "    info = _fstat(fd)",
        "    if stat.S_ISREG(info.st_mode):",
        "        return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1, st_size=info.st_size)",
        "    return info",
        "os.fstat = _owner_mismatch",
    )) + "\n", encoding="utf-8")
    owner_env = {**os.environ, "XDG_DATA_HOME": str(self.xdg_data_home),
                 "PYTHONPATH": str(self.repo), "PYTHONDONTWRITEBYTECODE": "1"}
    owner_denied = subprocess.run(
        [str(self.repo / "keycloakctl"), "validate-artifacts", "--baseline",
         str(self.baseline_path), "--projection", str(self.projection_path),
         "--config", str(self.config_path)], cwd=self.root, capture_output=True,
        text=True, env=owner_env, check=False)
    self.assertEqual((2, "", "error: invalid artifacts or bindings\n"),
                     (owner_denied.returncode, owner_denied.stdout, owner_denied.stderr))
    self.assertFalse((self.repo / "target").exists())
    self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_public_artifact_validation_requires_one_bound_origin_for_both_live_profiles(self):
    origin = "https://keycloak.example.net:8443"
    other_host = "https://other.example.net:8443"
    other_port = "https://keycloak.example.net:9443"
    # Both named pairs are ordered (public_origin, rp_public_origin).
    cases = {
        "shared": dict(baseline=(origin, origin), runtime=(origin, origin), valid=True),
        "legacy baseline slash": dict(baseline=(origin + "/", origin), runtime=(origin, origin), valid=True),
        "split baseline hosts": dict(baseline=(origin, "https://rp.example.net:8443"),
                                     runtime=(origin, origin), valid=False),
        "split baseline ports": dict(baseline=(origin, other_port), runtime=(origin, origin), valid=False),
        "different bound config": dict(baseline=(origin, origin), runtime=(other_host, other_host), valid=False),
        "different bound port": dict(baseline=(origin, origin), runtime=(other_port, other_port), valid=False),
        "matching public only": dict(baseline=(origin, origin), runtime=(origin, None), valid=False),
        "matching RP only": dict(baseline=(origin, origin), runtime=(None, origin), valid=False),
        "conflicting public only": dict(baseline=(origin, origin), runtime=(other_host, None), valid=False),
        "conflicting RP only": dict(baseline=(origin, origin), runtime=(None, other_host), valid=False),
        "RP baseline slash": dict(baseline=(origin, origin + "/"), runtime=(origin, origin), valid=False),
        "baseline path": dict(baseline=(origin + "/keycloak", origin), runtime=(origin, origin), valid=False),
        "runtime userinfo": dict(baseline=(origin, origin),
                                 runtime=("https://user@keycloak.example.net:8443", origin), valid=False),
        "runtime query": dict(baseline=(origin, origin), runtime=(origin, origin + "?"), valid=False),
    }
    for profile in ("readiness", "qualification"):
      for case, inputs in cases.items():
        with self.subTest(profile=profile, case=case):
          baseline_public, baseline_rp = inputs["baseline"]
          runtime_public, runtime_rp = inputs["runtime"]
          config = json.loads(self.config_raw)
          config["profile"] = profile
          remote = config["remote"]
          for key, value in (("public_origin", runtime_public),
                             ("rp_public_origin", runtime_rp)):
            if value is None:
              remote.pop(key, None)
            else:
              remote[key] = value
          config_raw = keycloakctl_cli.canonical_json(config)
          self.config_path.write_bytes(config_raw)
          baseline = {**self.baseline,
                      "runtime_config": {**self.baseline["runtime_config"], "sha256": sha256(config_raw).hexdigest()},
                      "route": {**self.baseline["route"], "public_origin": baseline_public,
                                "rp_public_origin": baseline_rp}}
          self.write_artifacts(baseline=baseline)
          if inputs["valid"]:
            result = self.validate()
            self.assertEqual((0, "artifacts valid\n", ""),
                             (result.returncode, result.stdout, result.stderr))
          else:
            self.assert_rejected_without_leak()
          self.assertFalse((self.repo / "target").exists())
          self.assertFalse((self.repo / ".keycloakctl").exists())

  def test_public_validate_artifacts_is_bound_to_the_shared_canonical_schema_path(self):
    schema_path = self.repo / "config/keycloakctl/issue74-artifact.schema.json"
    original_schema = schema_path.read_bytes()
    valid = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (valid.returncode, valid.stdout, valid.stderr))

    changed_schema = json.loads(original_schema)
    changed_schema["allOf"] = [{"required": ["owner_selected_schema_probe"]}]
    schema_path.write_bytes(json.dumps(changed_schema).encode("utf-8"))
    rejected = self.validate()
    self.assertEqual(2, rejected.returncode)
    self.assertEqual("", rejected.stdout)
    self.assertEqual("error: invalid artifacts or bindings\n", rejected.stderr)

  def test_projection_must_match_the_exact_canonical_utf8_artifact(self):
    canonical = self.projection_bytes()
    self.write_artifacts()
    valid = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (valid.returncode, valid.stdout, valid.stderr))

    changed = json.loads(canonical)
    changed["cases"]["TLS-01"]["expected_observations"].remove("trust_not_weakened")
    changed_canonical = json.dumps(changed, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False).encode("utf-8")
    self.assertNotEqual(canonical, changed_canonical)
    malformed = {
        "changed valid observations": changed_canonical,
        "reordered keys": json.dumps(dict(reversed(list(self.projection.items()))),
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        "whitespace": json.dumps(self.projection, sort_keys=True, indent=2,
                                  ensure_ascii=False).encode("utf-8"),
        "BOM": b"\xef\xbb\xbf" + canonical,
        "trailing newline": canonical + b"\n",
    }
    for name, raw in malformed.items():
      with self.subTest(name=name):
        baseline = dict(self.baseline)
        baseline["case_inventory"] = dict(self.baseline["case_inventory"])
        baseline["case_inventory"]["sha256"] = sha256(raw).hexdigest()
        self.write_artifacts(baseline=baseline, projection_raw=raw)
        self.assert_rejected_without_leak()

  def test_schema_is_draft_2020_12_and_uses_standard_format_validation(self):
    import jsonschema
    schema = json.loads((self.repo / "config/keycloakctl/issue74-artifact.schema.json").read_text())
    self.assertEqual("https://json-schema.org/draft/2020-12/schema", schema["$schema"])
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    self.assertTrue(validator.is_valid(self.baseline))
    invalid = json.loads(json.dumps(self.baseline))
    invalid["target"]["ip_address"] = "999.2.3.4"
    self.assertFalse(validator.is_valid(invalid))

  def test_duplicate_keys_are_rejected_without_echoing_raw_content(self):
    marker = "secret-marker-74-artifact"
    self.write_artifacts(baseline_raw=(b'{"document_type":"environment-baseline","token":"' +
                                      marker.encode() + b'","token":"x"}'))
    self.assert_rejected_without_leak(marker)

  def test_malformed_and_oversized_artifacts_fail_with_fixed_diagnostic(self):
    marker = "oversized-secret-marker-no-output"
    self.write_artifacts(baseline_raw=b"{" + marker.encode() + b"x" * 65536)
    self.assert_rejected_without_leak(marker)
    self.write_artifacts(baseline_raw=b"{ malformed json }")
    self.assert_rejected_without_leak()

  def test_unknown_fields_and_float_or_nonfinite_json_numbers_are_rejected(self):
    invalid = dict(self.baseline)
    invalid["unrecognized"] = "closed"
    self.write_artifacts(baseline=invalid)
    self.assert_rejected_without_leak()
    raw = json.dumps(self.baseline, separators=(",", ":")).encode()
    for number in (b"1.0", b"NaN", b"Infinity"):
      with self.subTest(number=number):
        changed = raw.replace(b'"retention_seconds":86400', b'"retention_seconds":' + number)
        self.write_artifacts(baseline_raw=changed)
        self.assert_rejected_without_leak()

  def test_case_inventory_order_and_exact_ten_case_projection_are_enforced(self):
    invalid = json.loads(json.dumps(self.projection))
    invalid["case_ids"][0], invalid["case_ids"][1] = invalid["case_ids"][1], invalid["case_ids"][0]
    self.write_artifacts(projection=invalid)
    self.assert_rejected_without_leak()
    invalid = json.loads(json.dumps(self.projection))
    del invalid["cases"]["NEG-07"]
    self.write_artifacts(projection=invalid)
    self.assert_rejected_without_leak()

  def test_cross_artifact_hash_and_runtime_config_exact_bytes_are_bound(self):
    bad = json.loads(json.dumps(self.baseline))
    bad["case_inventory"]["sha256"] = "b" * 64
    self.write_artifacts(baseline=bad)
    self.assert_rejected_without_leak()
    self.write_artifacts()
    self.config_path.write_bytes(self.config_raw + b" ")
    self.assert_rejected_without_leak()

  def test_format_checker_registers_and_enforces_date_time_and_uri(self):
    import jsonschema
    from jsonschema.exceptions import FormatError

    checker = keycloakctl_cli.strict_intent_format_checker(jsonschema)
    self.assertIn("date-time", checker.checkers)
    self.assertIn("uri", checker.checkers)
    for value, format_name in (("2026-02-30T12:00:00Z", "date-time"),
                               ("https://bad host.example", "uri"),
                               ("https://example.net:bad/", "uri")):
      with self.subTest(value=value, format=format_name):
        with self.assertRaises(FormatError):
          checker.check(value, format_name)

  def test_cli_rejects_invalid_date_time_and_non_public_https_origins(self):
    invalid = json.loads(json.dumps(self.baseline))
    invalid["created_at"] = "2026-02-30T12:00:00Z"
    self.write_artifacts(baseline=invalid)
    self.assert_rejected_without_leak()

    offset_baseline = json.loads(json.dumps(self.baseline))
    offset_baseline["created_at"] = "2026-11-27T12:00:00+05:00"
    self.write_artifacts(baseline=offset_baseline)
    valid_rfc3339_offset = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""),
                     (valid_rfc3339_offset.returncode, valid_rfc3339_offset.stdout,
                      valid_rfc3339_offset.stderr))

    for origin in ("http://keycloak.example.net/", "https://user@keycloak.example.net/",
                   "https://keycloak.example.net:8443//",
                   "https://keycloak.example.net/path", "https://keycloak.example.net/?token=x",
                   "https://keycloak.example.net/#fragment", "mailto:operator@example.net"):
      with self.subTest(origin=origin):
        invalid = json.loads(json.dumps(self.baseline))
        invalid["route"]["public_origin"] = origin
        self.write_artifacts(baseline=invalid)
        self.assert_rejected_without_leak()

    for origin in ("http://keycloak.example.net:8443", "https://user@keycloak.example.net:8443",
                   "https://keycloak.example.net:8443/", "https://keycloak.example.net:8443/path",
                   "https://keycloak.example.net:8443?token=x", "https://keycloak.example.net:8443#fragment",
                   "mailto:operator@example.net", "https://keycloak.example.net:9443/"):
      with self.subTest(rp_origin=origin):
        invalid = json.loads(json.dumps(self.baseline))
        invalid["route"]["rp_public_origin"] = origin
        self.write_artifacts(baseline=invalid)
        self.assert_rejected_without_leak()

    valid = json.loads(json.dumps(self.baseline))
    valid["route"]["public_origin"] = "https://keycloak.example.net:8443/"
    valid["route"]["rp_public_origin"] = "https://keycloak.example.net:8443"
    self.write_artifacts(baseline=valid)
    result = self.validate()
    self.assertEqual((0, "artifacts valid\n", ""), (result.returncode, result.stdout, result.stderr))

  def test_schema_rejects_invalid_address_format_and_secret_value_fields(self):
    invalid = json.loads(json.dumps(self.baseline))
    invalid["target"]["ip_address"] = "999.2.3.4"
    self.write_artifacts(baseline=invalid)
    self.assert_rejected_without_leak()
    marker = "do-not-print-or-persist-this-secret-74"
    invalid = json.loads(json.dumps(self.baseline))
    invalid["runtime_secret"] = marker
    self.write_artifacts(baseline=invalid)
    self.assert_rejected_without_leak(marker)
    self.assertEqual([], list((self.repo / "target").glob("**/*")) if (self.repo / "target").exists() else [])


class Issue73CanonicalFieldContractStatusTest(unittest.TestCase):
  def test_issue_73_and_74_docs_share_the_owner_selected_canonical_schema(self):
    issue73_path = ROOT / "docs/acceptance/issue-73-environment-baseline-proposal.md"
    issue74_path = ROOT / "docs/acceptance/issue-74-offline-migration-map.md"
    status_path = ROOT / "docs/acceptance/issue-73-field-contract-status.md"
    storage_path = ROOT / "docs/acceptance/keycloakctl-operator-config-storage.md"
    issue73 = issue73_path.read_text(encoding="utf-8")
    issue74 = issue74_path.read_text(encoding="utf-8")
    issue74_contract = " ".join(issue74.split())
    self.assertTrue(status_path.is_file(), "field-contract status note is missing")
    self.assertTrue(storage_path.is_file(), "durable operator config design is missing")
    storage = storage_path.read_text(encoding="utf-8")
    status = status_path.read_text(encoding="utf-8")
    checkpoint_path = ROOT / "docs/acceptance/issue-73-criterion-2-checkpoint.md"
    self.assertTrue(checkpoint_path.is_file(), "Criterion 2 checkpoint is missing")
    checkpoint = checkpoint_path.read_text(encoding="utf-8")

    canonical = "config/keycloakctl/issue74-artifact.schema.json"
    for document in (issue73, issue74, status):
      with self.subTest(document=document[:60]):
        self.assertIn(canonical, document)
    self.assertFalse((ROOT / "config/keycloakctl/issue73-baseline-projection-draft.schema.json").exists())
    schema = json.loads((ROOT / canonical).read_text(encoding="utf-8"))
    self.assertIn("owner-selected canonical field-level schema", schema["description"].lower())
    route_fields = schema["$defs"]["environmentBaseline"]["properties"]["route"]["properties"]
    self.assertIn("Keycloak/RP service HTTPS origin", route_fields["public_origin"]["description"])
    self.assertIn("distinct same-host standard-port Asset Links origin",
                  route_fields["public_origin"]["description"])
    self.assertIn("v3 binds the separate association origin",
                  route_fields["rp_public_origin"]["description"])
    self.assertNotIn("Shared public HTTPS origin", route_fields["public_origin"]["description"])
    self.assertNotIn("field-level schema review remains pending", issue73.lower())
    self.assertNotIn("field-level schema review remains pending", issue74.lower())
    self.assertIn("remains the canonical shared validator schema", status.lower())
    self.assertIn("#73 is open; criteria 1, 2, and 4 are evidenced, while criterion 3 remains gated", status.lower())
    self.assertNotIn("#73 is closed", status.lower())
    for unresolved in ("restricted baseline", "source-bound projection", "readback", "readiness", "authorization"):
      with self.subTest(unresolved=unresolved):
        self.assertIn(unresolved, status.lower())
    self.assertIn("| 1 |", status)
    self.assertIn("met and checked", status.lower())
    self.assertIn("ben accepted provisioning/cleanup and repo-owned test-rp fixture responsibility", status.lower())
    self.assertIn("adopted the `ben-x260` split-origin design as a non-operational candidate", status.lower())
    self.assertIn("| 2 |", status)
    self.assertIn("exact ten-case source-bound projection is checked in", status.lower())
    self.assertIn("criterion 2 is accepted", status.lower())
    self.assertIn("owner-reviewed environment-baseline v3 revision 3", status.lower())
    self.assertIn("exact ten-case source-bound projection is checked in", status.lower())
    self.assertIn("the unavailable host-matched wallet #80 source-bound artifact/component receipt", status.lower())
    self.assertIn("pre-reconciliation status snapshot", checkpoint.lower())
    self.assertIn("criterion2-acceptance-reconciliation.v1.json", checkpoint.lower())
    self.assertIn("supersedes only that criterion-status conclusion", status.lower())
    self.assertIn("status: criterion 2 accepted", checkpoint.lower())
    self.assertIn("open prerequisites gate live readiness under criterion 3", checkpoint.lower())
    self.assertIn("zero fixture requests, zero taps", checkpoint.lower())
    self.assertIn("rp live callback/readiness", checkpoint.lower())
    self.assertIn("have not been performed", checkpoint.lower())
    self.assertIn("lowercase exact-byte sha-256 filename", status.lower())
    self.assertIn("selected environment baseline through the restricted xdg baseline store", status.lower())
    self.assertIn("does not open the separate realm/client artifact store", status.lower())
    self.assertIn("validator implementation alone does not establish owner identity, review, baseline truth", status.lower())
    self.assertIn("| 3 |", status)
    self.assertIn("attempted; not accepted", status.lower())
    self.assertIn("failed readiness at rp issuer discovery", status.lower())
    self.assertIn("teardown subsequently verified the exact run-owned resources absent", status.lower())
    self.assertIn("previously discussed operation window has expired", status.lower())
    self.assertIn("| 4 |", status)
    self.assertIn("no live #66 case or secrets published", status.lower())
    self.assertIn("met and checked", status.lower())
    self.assertIn("~/.config/keycloakctl/profiles/", storage)
    self.assertIn("${XDG_DATA_HOME:-$HOME/.local/share}/keycloakctl/baselines/", storage)
    self.assertIn("explicit `--config FILE`", storage)
    self.assertIn("owner review of a baseline", storage)
    self.assertIn("case execution, readiness, authorization, or full #73 acceptance", storage)
    self.assertIn("does not discover profiles automatically", issue74)
    self.assertIn("does not satisfy #73 live readiness or #66 qualification gates", issue74)
    self.assertIn("custody/readback are recorded separately in the [#73 Criterion 2 checkpoint](issue-73-criterion-2-checkpoint.md)", issue74_contract)


class WalletLoginQualificationPublicCommandTest(unittest.TestCase):
  def setUp(self):
    endpoint = patch.object(keycloakctl_cli, "podman_endpoint_is_local", return_value=True)
    endpoint.start()
    self.addCleanup(endpoint.stop)
    source = patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64)
    source.start()
    self.addCleanup(source.stop)

  def test_image_readback_requires_run_tag_to_resolve_to_same_immutable_id(self):
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    inspected = subprocess.CompletedProcess([], 0, stdout=("1" * 64).encode(), stderr=b"")
    with patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=[inspected, inspected]) as run:
      self.assertTrue(keycloakctl_cli.wallet_login_image_readback(image_id, run_id))
    self.assertEqual(2, run.call_count)
    self.assertEqual(image_id, run.call_args_list[0].args[0][-1])
    self.assertEqual(f"{keycloakctl_source.PROVIDER_IMAGE_NAME}:{run_id}",
        run.call_args_list[1].args[0][-1])

  def test_image_readback_rejects_run_tag_that_resolves_to_another_image(self):
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    same = subprocess.CompletedProcess([], 0, stdout=("1" * 64).encode(), stderr=b"")
    different = subprocess.CompletedProcess([], 0, stdout=("2" * 64).encode(), stderr=b"")
    with patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=[same, different]):
      self.assertFalse(keycloakctl_cli.wallet_login_image_readback(image_id, run_id))

  def write_valid_run(self, root, image_id):
    with patch.object(keycloakctl_cli, "ROOT", root), \
         patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}):
      state = keycloakctl_cli.create_run({"version": 1, "profile": "dev", "engine": "podman"})
      run_id = state["run_id"]
      records = {name: {"version": 1, "run_id": run_id, "status": "verified",
          "image_id": image_id if name == "provider" else "sha256:" + "2" * 64,
          "source_sha256": "d" * 64, "config_sha256": state["config_sha256"]}
          for name in ("provider", "rp-fixture")}
      build_receipt = {"version": 1, "run_id": run_id, "status": "complete", "images": records}
      with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_id)) as directory:
        for name, record in records.items():
          keycloakctl_cli.write_exclusive(directory, f"{name}.json", keycloakctl_cli.canonical_json(record))
        keycloakctl_cli.write_exclusive(directory, "build.json", keycloakctl_cli.canonical_json(build_receipt))
      bundle = keycloakctl_cli.read_build_bundle(state)
      if bundle is None:
        raise AssertionError("synthetic build bundle did not validate")
      test_receipt = {"version": 2, "run_id": run_id, "status": "complete",
          "build_sha256": bundle["digest"], "test_source_sha256": "f" * 64,
          "config_sha256": state["config_sha256"], "provider_image_id": image_id,
          "steps": [{"name": name, "status": "pass"} for name in keycloakctl_cli.TEST_STEPS]}
      with keycloakctl_cli.open_directory(("target", "keycloakctl", "runs", run_id)) as directory:
        test_raw = keycloakctl_cli.canonical_json(test_receipt)
        keycloakctl_cli.write_exclusive(directory, "test.json", test_raw)
        from scripts import keycloakctl_wallet_intent
        wallet_intent = keycloakctl_wallet_intent.build_wallet_login_intent(
            run_id=run_id, config_sha256=state["config_sha256"],
            build_bundle_sha256=sha256(keycloakctl_cli.canonical_json(bundle)).hexdigest(),
            build_receipt_sha256=sha256(keycloakctl_cli.canonical_json(bundle["receipt"])).hexdigest(),
            test_receipt_sha256=sha256(test_raw).hexdigest(),
            test_source_sha256="f" * 64, provider_image_id=image_id,
            source_revision="f" * 40, image_source_sha256="9" * 64,
            image_source_file_count=11, image_artifacts_sha256="8" * 64,
            image_artifact_file_count=3, root=keycloakctl_wallet_intent.SOURCE_ROOT)
        keycloakctl_cli.write_exclusive(directory,
            keycloakctl_wallet_intent.INTENT_FILENAME,
            keycloakctl_cli.canonical_json(wallet_intent))
      return state, bundle, test_receipt

  def test_wallet_login_intent_public_command_seals_exact_immutable_scope(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-intent-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      with (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64),
          patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
              "image_source_sha256": "9" * 64, "image_source_file_count": 11,
              "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})),
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors,
      ):
        result = keycloakctl_cli.main(["wallet-login-intent", "--run-id", state["run_id"]])
      self.assertEqual(0, result, errors.getvalue())
      run_dir = root / "target/keycloakctl/runs" / state["run_id"]
      intent_path = run_dir / "wallet-login-run-intent.json"
      raw = intent_path.read_bytes()
      intent = json.loads(raw)
      self.assertEqual(0o600, intent_path.stat().st_mode & 0o777)
      self.assertEqual("keycloakctl-wallet-login-run-intent", intent["document_type"])
      self.assertEqual(1, intent["schema_version"])
      self.assertEqual("wallet-login-qualification", intent["profile"])
      self.assertEqual("local-podman", intent["target"])
      self.assertEqual(["wallet-login-qualification"], intent["operations"])
      self.assertEqual(13, len(intent["case_ids"]))
      self.assertEqual(["default", "wallet-login-adversarial"], intent["runtime_profiles"])
      self.assertEqual(image_id, intent["provider_image_id"])
      self.assertEqual("verified", intent["status"])
      self.assertEqual("local-only", intent["scope"])
      with (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64),
          patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
              "image_source_sha256": "9" * 64, "image_source_file_count": 11,
              "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})),
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as replay_errors,
      ):
        replay = keycloakctl_cli.main(["wallet-login-intent", "--run-id", state["run_id"]])
      self.assertEqual(0, replay, replay_errors.getvalue())
      self.assertEqual(raw, intent_path.read_bytes())

  def test_wallet_login_qualification_refuses_unbound_intent_before_podman_or_live_adapters(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-unbound-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      (root / "target/keycloakctl/runs" / state["run_id"] / "wallet-login-run-intent.json").unlink()
      with (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "podman_endpoint_is_local") as podman_endpoint,
          patch.object(keycloakctl_cli, "provider_build_fingerprints") as source_fingerprints,
          patch.object(keycloakctl_cli, "wallet_login_image_readback") as image_readback,
          patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as live_adapter,
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors,
      ):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"],
                                       "--allow-live"])
      self.assertEqual(2, result)
      self.assertIn("run-intent", errors.getvalue())
      podman_endpoint.assert_not_called()
      source_fingerprints.assert_not_called()
      image_readback.assert_not_called()
      live_adapter.assert_not_called()

  def test_wallet_login_qualification_refuses_wrong_operation_scope_before_runtime_adapters(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-wrong-scope-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      intent_path = root / "target/keycloakctl/runs" / state["run_id"] / "wallet-login-run-intent.json"
      intent = json.loads(intent_path.read_bytes())
      intent["operations"] = ["publish"]
      intent_path.write_bytes(keycloakctl_cli.canonical_json(intent))
      intent_path.chmod(0o600)
      with (
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64),
          patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
              "image_source_sha256": "9" * 64, "image_source_file_count": 11,
              "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})),
          patch.object(keycloakctl_cli, "podman_endpoint_is_local") as podman_endpoint,
          patch.object(keycloakctl_cli, "wallet_login_image_readback") as image_readback,
          patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as live_adapter,
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors,
      ):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"],
                                       "--allow-live"])
      self.assertEqual(2, result)
      self.assertIn("run-intent", errors.getvalue())
      podman_endpoint.assert_not_called()
      image_readback.assert_not_called()
      live_adapter.assert_not_called()

  def test_missing_allow_live_refuses_before_run_or_adapter_access(self):
    with patch.object(keycloakctl_cli, "read_run") as read_run, \
         patch.object(keycloakctl_cli, "WalletLoginQualificationAdapters", create=True) as adapters, \
         redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
      with self.assertRaises(SystemExit):
        keycloakctl_cli.main(["wallet-login-qualification", "--run-id", "a" * 32])
    self.assertIn("allow-live", errors.getvalue())
    read_run.assert_not_called()
    adapters.assert_not_called()

  def test_remote_podman_endpoint_refuses_before_image_or_live_adapter(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-remote-podman-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      with (
          patch.dict(os.environ, {"CONTAINER_HOST": "ssh://user@remote.invalid/run/podman.sock"}),
          patch.object(keycloakctl_cli, "ROOT", root),
          patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}),
          patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64),
          patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
              "image_source_sha256": "9" * 64, "image_source_file_count": 11,
              "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})),
          patch.object(keycloakctl_cli, "podman_endpoint_is_local", return_value=False) as podman_endpoint,
          patch.object(keycloakctl_cli, "wallet_login_image_readback") as image_readback,
          patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as live_adapter,
          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors,
      ):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"],
                                       "--allow-live"])
      self.assertEqual(2, result)
      self.assertIn("local Podman", errors.getvalue())
      podman_endpoint.assert_called_once_with()
      image_readback.assert_not_called()
      live_adapter.assert_not_called()

  def test_stale_test_source_receipt_refuses_before_image_or_live_adapter(self):
    from scripts import keycloakctl_wallet_login

    image_id = "sha256:" + "1" * 64
    expected = keycloakctl_wallet_login.EXPECTED_GATE_STATUSES
    evidence = {"exit_code": 0, "gate_statuses": expected,
                "evidence_classification": "complete"}
    with tempfile.TemporaryDirectory(prefix="wallet-login-stale-source-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "test_source_digest", return_value="e" * 64), \
           patch.object(keycloakctl_cli, "podman_endpoint_is_local", return_value=True), \
           patch.object(keycloakctl_cli, "wallet_login_image_readback", return_value=True) as image_readback, \
           patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
               "image_source_sha256": "9" * 64, "image_source_file_count": 11,
               "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})), \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter", return_value=evidence) as live_adapter, \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"],
                                       "--allow-live"])
      self.assertEqual(2, result)
      self.assertIn("test receipt source", errors.getvalue())
      image_readback.assert_not_called()
      live_adapter.assert_not_called()
      run_dir = root / "target/keycloakctl/runs" / state["run_id"]
      self.assertFalse((run_dir / "wallet-login-attempt.json").exists())
      self.assertFalse((run_dir / "wallet-login-receipt.json").exists())

  def test_success_reads_existing_run_and_image_then_writes_sanitized_13_gate_receipt(self):
    from scripts import keycloakctl_wallet_intent

    image_id = "sha256:" + "1" * 64
    gate_names = ("current_identity", "exact_missing_identity", "registry_unavailable",
        "malformed_result", "history_incomplete", "ambiguous_registry_result",
        "mixed_legacy_rotated_head", "valid_current_key_proof", "stale_key_denial",
        "owner_key_rotation", "independent_rotation_readback", "account_denial_concurrency",
        "runtime_provider")
    gate_statuses = {name: ("unavailable" if name in {
        "malformed_result", "history_incomplete", "ambiguous_registry_result",
        "mixed_legacy_rotated_head"} else "pass") for name in gate_names}
    with tempfile.TemporaryDirectory(prefix="wallet-login-qualification-") as temporary:
      root = Path(temporary)
      state, bundle, _ = self.write_valid_run(root, image_id)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64), \
           patch.object(keycloakctl_cli, "podman_endpoint_is_local", return_value=True), \
           patch.object(keycloakctl_cli, "wallet_login_image_readback", return_value=True) as image_readback, \
           patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
               "image_source_sha256": "9" * 64, "image_source_file_count": 11,
               "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})), \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter",
               return_value={"exit_code": 0, "gate_statuses": gate_statuses,
                             "evidence_classification": "complete"}) as live_adapter, \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"], "--allow-live"])
      self.assertEqual(0, result, errors.getvalue())
      image_readback.assert_called_once_with(image_id, state["run_id"])
      live_adapter.assert_called_once_with(state["run_id"], image_id)
      run_dir = root / "target/keycloakctl/runs" / state["run_id"]
      receipt = json.loads((run_dir / "wallet-login-receipt.json").read_bytes())
      attempt = json.loads((run_dir / "wallet-login-attempt.json").read_bytes())
      self.assertEqual(4, attempt["version"])
      self.assertEqual("wallet-login-qualification", attempt["profile"])
      intent_path = run_dir / keycloakctl_wallet_intent.INTENT_FILENAME
      intent_sha256 = sha256(intent_path.read_bytes()).hexdigest()
      self.assertEqual(intent_sha256, attempt["wallet_login_run_intent_sha256"])
      self.assertEqual("local-podman", attempt["target"])
      self.assertEqual(["default", "wallet-login-adversarial"], attempt["runtime_profiles"])
      self.assertEqual(list(gate_names), attempt["gate_names"])
      self.assertEqual("attempted", attempt["status"])
      self.assertEqual(bundle["digest"], attempt["build_receipt_sha256"])
      self.assertEqual(image_id, attempt["image"]["immutable_id"])
      self.assertEqual(state["run_id"], receipt["run_id"])
      self.assertEqual(4, receipt["version"])
      self.assertEqual(intent_sha256, receipt["wallet_login_run_intent_sha256"])
      self.assertEqual("local-podman", receipt["target"])
      self.assertEqual(["default", "wallet-login-adversarial"], receipt["runtime_profiles"])
      self.assertEqual("f" * 64, receipt["test_source_sha256"])
      self.assertEqual({"status": "built", "engine": "podman",
          "run_owned_tag": f"localhost/decent-keycloak/provider:{state['run_id']}",
          "immutable_id": image_id, "retained": True},
          receipt["image"])
      self.assertEqual({"source_revision": "f" * 40,
          "image_source_sha256": "9" * 64, "image_source_file_count": 11,
          "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3,
          "wallet_intent_source_sha256": keycloakctl_wallet_intent.wallet_intent_source_sha256(
              keycloakctl_wallet_intent.SOURCE_ROOT)},
          receipt["source"])
      self.assertEqual(bundle["digest"], receipt["build_receipt_sha256"])
      self.assertEqual(sha256((run_dir / "test.json").read_bytes()).hexdigest(),
          receipt["test_receipt_sha256"])
      self.assertEqual(image_id, receipt["image"]["immutable_id"])
      self.assertEqual(gate_statuses, receipt["wallet_login_acceptance_gates"])
      self.assertEqual(receipt["source"], attempt["source"])
      self.assertEqual(receipt["image"], attempt["image"])
      self.assertEqual("complete", receipt["evidence_classification"])
      self.assertEqual({"version", "profile", "run_id", "wallet_login_run_intent_sha256",
          "exit_code", "build_receipt_sha256",
          "test_receipt_sha256", "test_source_sha256", "target", "runtime_profiles",
          "image", "source", "status", "evidence_classification",
          "wallet_login_acceptance_gates"}, set(receipt))
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64), \
           patch.object(keycloakctl_cli, "wallet_login_image_readback", return_value=True), \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as replay_adapter, \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        replay = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"], "--allow-live"])
      self.assertNotEqual(0, replay)
      replay_adapter.assert_not_called()
      self.assertEqual(receipt, json.loads((run_dir / "wallet-login-receipt.json").read_bytes()))

  def test_malformed_run_manifest_stops_before_build_or_live_adapters(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-manifest-reject-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      run_dir = root / "target/keycloakctl/runs" / state["run_id"]
      (run_dir / "manifest.json").write_bytes(b"{malformed")
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "read_build_bundle") as build_reader, \
           patch.object(keycloakctl_cli, "wallet_login_image_readback") as image_readback, \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as live_adapter, \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"], "--allow-live"])
      self.assertNotEqual(0, result)
      build_reader.assert_not_called()
      image_readback.assert_not_called()
      live_adapter.assert_not_called()
      self.assertFalse((run_dir / "wallet-login-attempt.json").exists())

  def test_malformed_build_receipt_stops_before_image_and_live_adapters(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-build-reject-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      build_path = root / "target/keycloakctl/runs" / state["run_id"] / "build.json"
      build_path.write_bytes(b"{malformed")
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "wallet_login_image_readback") as image_readback, \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as live_adapter, \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"], "--allow-live"])
      self.assertNotEqual(0, result)
      image_readback.assert_not_called()
      live_adapter.assert_not_called()
      self.assertFalse((build_path.parent / "wallet-login-attempt.json").exists())

  def test_mismatched_test_receipt_stops_before_image_and_live_adapters(self):
    image_id = "sha256:" + "1" * 64
    with tempfile.TemporaryDirectory(prefix="wallet-login-test-reject-") as temporary:
      root = Path(temporary)
      state, _, test_receipt = self.write_valid_run(root, image_id)
      test_receipt["provider_image_id"] = "sha256:" + "3" * 64
      test_path = root / "target/keycloakctl/runs" / state["run_id"] / "test.json"
      test_path.write_bytes(keycloakctl_cli.canonical_json(test_receipt))
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "wallet_login_image_readback") as image_readback, \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter") as live_adapter, \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"], "--allow-live"])
      self.assertNotEqual(0, result)
      image_readback.assert_not_called()
      live_adapter.assert_not_called()
      self.assertFalse((test_path.parent / "wallet-login-attempt.json").exists())

  def test_incomplete_or_failed_gate_evidence_cannot_be_written_as_complete(self):
    image_id = "sha256:" + "1" * 64
    gate_statuses = {name: "inconclusive" for name in (
        "current_identity", "exact_missing_identity", "registry_unavailable",
        "malformed_result", "history_incomplete", "ambiguous_registry_result",
        "mixed_legacy_rotated_head", "valid_current_key_proof", "stale_key_denial",
        "owner_key_rotation", "independent_rotation_readback",
        "account_denial_concurrency", "runtime_provider")}
    with tempfile.TemporaryDirectory(prefix="wallet-login-qualification-fail-") as temporary:
      root = Path(temporary)
      state, _, _ = self.write_valid_run(root, image_id)
      with patch.object(keycloakctl_cli, "ROOT", root), \
           patch.object(keycloakctl_cli, "config_fields", return_value={"profile": {"enum": ["dev", "ci", "readiness", "qualification"]}}), \
           patch.object(keycloakctl_cli, "test_source_digest", return_value="f" * 64), \
           patch.object(keycloakctl_cli, "wallet_login_image_readback", return_value=True), \
           patch.object(keycloakctl_cli, "provider_build_fingerprints", return_value=("f" * 40, {
               "image_source_sha256": "9" * 64, "image_source_file_count": 11,
               "image_artifacts_sha256": "8" * 64, "image_artifact_file_count": 3})), \
           patch.object(keycloakctl_cli, "run_wallet_login_live_adapter", return_value={
               "exit_code": 1, "gate_statuses": gate_statuses,
               "evidence_classification": "partial"}), \
           redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        result = keycloakctl_cli.main(["wallet-login-qualification", "--run-id", state["run_id"], "--allow-live"])
      self.assertNotEqual(0, result)
      run_dir = root / "target/keycloakctl/runs" / state["run_id"]
      self.assertEqual("attempted", json.loads((run_dir / "wallet-login-attempt.json").read_bytes())["status"])
      receipt = json.loads((run_dir / "wallet-login-receipt.json").read_bytes())
      self.assertEqual("failed", receipt["status"])
      self.assertEqual("partial", receipt["evidence_classification"])
      self.assertTrue(all(status == "inconclusive" for status in receipt["wallet_login_acceptance_gates"].values()))


class WalletLoginClassifierOwnerTest(unittest.TestCase):
  def test_legacy_lifecycle_entrypoint_is_absent_after_owner_migration(self):
    self.assertFalse((ROOT / "scripts/lifecycle.py").exists())

  def test_image_readback_is_bounded_and_mismatch_or_adapter_error_fails_closed(self):
    image_id = "sha256:" + "1" * 64
    run_id = "a" * 32
    result = subprocess.CompletedProcess(["podman"], 0, ("1" * 64).encode(), b"")
    with patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=[result, result]) as run:
      self.assertTrue(keycloakctl_cli.wallet_login_image_readback(image_id, run_id))
    self.assertEqual(2, run.call_count)
    self.assertEqual([image_id, f"{keycloakctl_source.PROVIDER_IMAGE_NAME}:{run_id}"],
        [call.args[0][-1] for call in run.call_args_list])
    for call in run.call_args_list:
      self.assertEqual("podman", call.args[0][0])
      self.assertEqual(10, call.kwargs["timeout"])
      self.assertEqual(4096, call.kwargs["stdout_limit"])
      self.assertEqual(4096, call.kwargs["stderr_limit"])
    mismatch = subprocess.CompletedProcess(["podman"], 0, ("2" * 64).encode(), b"")
    with patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=[result, mismatch]):
      self.assertFalse(keycloakctl_cli.wallet_login_image_readback(image_id, run_id))
    with patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=OSError("raw engine failure")):
      self.assertFalse(keycloakctl_cli.wallet_login_image_readback(image_id, run_id))

  def test_live_adapter_passes_bounded_subprocess_contract(self):
    from scripts import keycloakctl_wallet_login as wallet
    image_id = "sha256:" + "1" * 64
    def bounded(arguments, **kwargs):
      profile = kwargs["env"]["WALLET_IT_PROFILE"]
      prefix = ("evidence=" if profile == "default"
          else "wallet-login-adversarial-evidence=")
      return subprocess.CompletedProcess(arguments, 0, (prefix + "{}\n").encode(), b"")
    with patch.object(keycloakctl_cli, "run_bounded_subprocess", side_effect=bounded) as run:
      exit_code, matrix, adversarial = wallet.WalletLoginQualificationAdapters(ROOT).live_evidence(
          "a" * 32, image_id)
    self.assertEqual(0, exit_code)
    self.assertEqual({}, matrix)
    self.assertEqual({}, adversarial)
    self.assertEqual(2, run.call_count)
    for call in run.call_args_list:
      self.assertEqual(900, call.kwargs["timeout"])
      self.assertEqual(4 * 1024 * 1024, call.kwargs["stdout_limit"])
      self.assertEqual(4 * 1024 * 1024, call.kwargs["stderr_limit"])
      self.assertEqual(image_id, call.kwargs["env"]["WALLET_IT_IMAGE"])

  def test_live_adapter_exception_returns_only_unavailable_classification(self):
    from scripts import keycloakctl_wallet_login as wallet

    class BrokenAdapter:
      def live_evidence(self, _run_id, _image_id):
        raise RuntimeError("secret raw adapter diagnostic")
    result = keycloakctl_cli.run_wallet_login_live_adapter(
        "a" * 32, "sha256:" + "1" * 64, adapters=BrokenAdapter())
    self.assertEqual(2, result["exit_code"])
    self.assertEqual("unavailable", result["evidence_classification"])
    self.assertEqual(set(wallet.WALLET_LOGIN_GATES), set(result["gate_statuses"]))
    self.assertTrue(all(value == "inconclusive" for value in result["gate_statuses"].values()))
    self.assertNotIn("secret raw adapter diagnostic", repr(result))

  def test_missing_required_attempt_evidence_is_inconclusive(self):
    from scripts import keycloakctl_wallet_login as wallet
    evidence = {"registry_matrix": {"current_identity": {"attempts": [
        {"direct_resolution": "resolved", "exact_readback": True,
         "provider_http": 202, "status_http": 200, "status_pending": False,
         "outcome": "current_accepted"},
        {"direct_resolution": "resolved", "provider_http": 202,
         "status_http": 200, "status_pending": False, "outcome": "current_accepted"},
    ]}}}
    self.assertEqual("inconclusive", wallet.classify_matrix(evidence)["current_identity"])

  def test_bootstrap_and_runtime_mismatch_distinguish_missing_from_false(self):
    from scripts import keycloakctl_wallet_login as wallet
    matrix = {"registry_matrix": {
        "unavailable_registry": {"attempts": [{"direct_resolution": "unavailable", "provider_http": 503,
          "status_http": 200, "status_pending": True, "no_acceptance_or_callback": True,
          "no_authorization_code": True, "outcome": "registry_unavailable"} for _ in range(2)]},
    }}
    self.assertEqual("inconclusive", wallet.classify_matrix(matrix)["registry_unavailable"])
    matrix["registry_matrix"]["unavailable_registry"].update({
        "bootstrap_override_readback": False, "bootstrap_restore_readback": True})
    self.assertEqual("fail", wallet.classify_matrix(matrix)["registry_unavailable"])
    runtime = {"resolver_runtime": {"runtime_qualification_status": "runtime_facts_verified",
        "single_use_object_provider_path": "infinispan",
        "single_use_object_provider_evidence": "request_correlated_consumed_transaction",
        "transaction_consume_witness_count": 1, "database_mode_effective": "dev-file",
        "cache_mode_effective": "distributed"}}
    self.assertEqual("fail", wallet.classify_matrix(runtime)["runtime_provider"])
    runtime["resolver_runtime"].pop("cache_mode_effective")
    self.assertEqual("inconclusive", wallet.classify_matrix(runtime)["runtime_provider"])

  def test_account_denial_missing_case_fact_is_inconclusive_but_false_fact_fails(self):
    from scripts import keycloakctl_wallet_login as wallet
    concurrency = {"case_count": 3, "max_concurrent_flows": 3, "overlap_observed": True,
        "all_policy_denied": True, "all_request_correlated": True}
    facts = {"local_account_mapping_decision_observed": True, "request_correlated_denial": True,
        "status_pending": True, "no_acceptance_or_callback": True, "no_authorization_code": True,
        "response_body_safe": True, "headers_safe": True, "location_safe": True, "redirects_safe": True}
    evidence = {"account_denial_concurrency": concurrency, "account_denial_cases": {
        name: {"outcome": "policy_denied", "current_registry_proof_http": 403, **facts}
        for name in ("unmapped-account", "disabled-account", "ambiguous-account")}}
    del evidence["account_denial_cases"]["unmapped-account"]["location_safe"]
    self.assertEqual("inconclusive", wallet.wallet_login_account_denial_gate_status(evidence))
    evidence["account_denial_cases"]["unmapped-account"]["location_safe"] = False
    self.assertEqual("fail", wallet.wallet_login_account_denial_gate_status(evidence))


if __name__ == "__main__":
  unittest.main()
