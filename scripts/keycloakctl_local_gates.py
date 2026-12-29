"""Local/offline acceptance gates dispatched by keycloakctl."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
PYTHON_SUITE_TIMEOUT_SECONDS = 900

# This inventory is the canonical keycloakctl Python acceptance suite.
PYTHON_TESTS = (
  "scripts.test_wallet_login_result",
  "scripts.test_issue8_oidc",
  "scripts.test_wallet_login_transport_e2e",
  "scripts.test_owner_rotation_probe",
  "scripts.test_signup_intent_probe",
  "scripts.test_self_contained_resolver_runtime",
  "scripts.test_owner_rotation_envelope",
  "scripts.test_live_gate_order",
  "scripts.test_registry_acceptance_matrix",
  "scripts.test_issue7_user_readback_profile",
  "scripts.test_issue7_store_recovery_profile",
  "scripts.test_acceptance_ledger",
  "scripts.test_acceptance_workflow",
  "scripts.test_keycloakctl",
  "scripts.test_keycloakctl_wallet_login",
  "scripts.test_issue74_deployment_record",
  "scripts.test_issue74_observed_deployment",
  "scripts.test_issue74_deploy_plan",
  "scripts.test_issue74_remote_adapter",
  "scripts.test_keycloakctl_publish",
  "scripts.test_keycloakctl_promote",
  "scripts.test_issue74_bootstrap_secret",
  "scripts.test_issue74_target_lifecycle",
  "scripts.test_keycloakctl_evidence",
  "scripts.test_issue74_restricted_artifacts",
  "scripts.test_issue66_case_projection",
  "scripts.test_oidc_rp_fixture",
  "scripts.test_issue74_readiness",
  "scripts.test_issue6_single_node_profile",
  "scripts.test_image_lifecycle",
  "scripts.test_issue61_native_roles",
  "scripts.test_keycloakctl_qualification_policy",
  "scripts.test_keycloakctl_wallet80_artifact",
  "scripts.test_issue74_run_intent_v6",
)


def surefire_report_snapshot(*, root: Path = ROOT) -> dict[Path, tuple[int, int, int]]:
  reports = sorted((root / "target/surefire-reports").glob("TEST-*.xml"))
  return {report: (report.stat().st_mtime_ns, report.stat().st_ctime_ns, report.stat().st_size)
          for report in reports}


def verify_surefire_reports(before_maven: dict[Path, tuple[int, int, int]] | None = None,
                            *, root: Path = ROOT) -> int:
  reports = sorted((root / "target/surefire-reports").glob("TEST-*.xml"))
  if not reports:
    print("Surefire produced no XML reports", file=sys.stderr)
    return 2
  if before_maven is not None:
    after_maven = surefire_report_snapshot(root=root)
    stale = [report for report in reports if before_maven.get(report) == after_maven.get(report)]
    if stale:
      print("Surefire reports were not refreshed by this Maven invocation", file=sys.stderr)
      return 2
  suites = []
  try:
    for report in reports:
      report_root = ET.parse(report).getroot()
      suites.extend([report_root] if report_root.tag == "testsuite"
                    else report_root.findall(".//testsuite"))
    if not suites:
      print("Surefire reports contain no testsuite records", file=sys.stderr)
      return 2
    totals = {key: sum(int(suite.attrib.get(key, "0")) for suite in suites)
              for key in ("tests", "failures", "errors", "skipped")}
  except (ET.ParseError, OSError, ValueError) as error:
    print(f"invalid Surefire report: {type(error).__name__}", file=sys.stderr)
    return 2
  print("Surefire totals: " + ", ".join(f"{key}={value}" for key, value in totals.items()))
  return 0 if totals["tests"] > 0 and all(
      totals[key] == 0 for key in ("failures", "errors", "skipped")) else 1


def compile_sources_command() -> list[str]:
  return [
    sys.executable,
    "-c",
    "from pathlib import Path; import py_compile; "
    "[py_compile.compile(str(path), doraise=True) for folder in ('scripts', 'container') "
    "for path in Path(folder).glob('*.py')]",
  ]


def compile_sources(*, root: Path = ROOT) -> int:
  environment = dict(os.environ)
  environment["PYTHONDONTWRITEBYTECODE"] = "1"
  return run(compile_sources_command(), env=environment, cwd=root)


def run(command: list[str], *, env: dict[str, str] | None = None,
        cwd: Path = ROOT) -> int:
  print("+ " + shlex.join(command), flush=True)
  return subprocess.run(command, cwd=cwd, env=env, check=False).returncode


def classify_oidc_download_failure(output: str) -> str:
  """Return a fixed category without retaining package-manager output."""
  categories = (
      ("tls", ("CERTIFICATE_VERIFY_FAILED", "SSLError")),
      ("dns", ("NameResolutionError", "Temporary failure in name resolution",
                "getaddrinfo failed")),
      ("network", ("ReadTimeout", "ConnectTimeout", "ConnectionError",
                    "Network is unreachable", "Connection reset", "Max retries exceeded")),
      ("hash-mismatch", ("THESE PACKAGES DO NOT MATCH THE HASHES", "hashes do not match")),
      ("package-unavailable", ("No matching distribution found",
                                "Could not find a version that satisfies the requirement")),
      ("storage", ("No space left on device",)),
      ("permission", ("Permission denied",)),
  )
  for category, markers in categories:
    if any(marker in output for marker in markers):
      return category
  return "unknown"


def run_oidc_wheel_download(command: list[str], *, env: dict[str, str], cwd: Path) -> int:
  """Run the locked wheel download and emit only a bounded failure category."""
  print("+ " + shlex.join(command), flush=True)
  try:
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True,
                            text=True, check=False)
  except OSError:
    print("canonical Python diagnostic: oidc-wheel-download failure_kind=exec-error",
          file=sys.stderr)
    return 127
  if result.returncode:
    output = (result.stdout if isinstance(result.stdout, str) else "") + "\n" + (
        result.stderr if isinstance(result.stderr, str) else "")
    category = classify_oidc_download_failure(output)
    print(f"canonical Python diagnostic: oidc-wheel-download failure_kind={category}",
          file=sys.stderr)
  else:
    if result.stdout:
      print(result.stdout, end="")
    if result.stderr:
      print(result.stderr, end="", file=sys.stderr)
  return result.returncode


def run_python_tests(*, root: Path = ROOT) -> int:
  with tempfile.TemporaryDirectory(prefix="decent-keycloak-tests-") as temporary:
    run_dir = Path(temporary)
    install_dir = run_dir / "site-packages"
    oidc_install_dir = run_dir / "oidc-site-packages"
    sources = run_dir / "resolver-sources"
    dependencies = run_dir / "resolver-dependencies"
    resolver_wheelhouse = run_dir / "resolver-wheelhouse"
    oidc_wheelhouse = run_dir / "oidc-wheelhouse"
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    commands = (
      ("resolver-source-materialization",
       [sys.executable, "container/build_resolver_runtime.py", "--materialize-sources",
        "--sources-directory", str(sources)]),
      ("resolver-dependency-materialization",
       [sys.executable, "container/build_resolver_runtime.py", "--materialize-binary-dependencies",
        "--binary-dependencies-directory", str(dependencies)]),
      ("resolver-input-verification",
       [sys.executable, "container/verify_resolver_runtime_inputs.py", "--sources", str(sources),
        "--dependencies", str(dependencies)]),
      ("oidc-wheel-download",
       [sys.executable, "-m", "pip", "download", "--disable-pip-version-check",
        "--require-hashes", "--only-binary=:all:", "--index-url", "https://pypi.org/simple",
        "--dest", str(oidc_wheelhouse), "-r", "requirements/issue8-oidc.lock"]),
    )
    for step, command in commands:
      result = (run_oidc_wheel_download(command, env=env, cwd=root)
                if step == "oidc-wheel-download" else run(command, env=env, cwd=root))
      if result:
        print(f"canonical Python gate failed: {step} returncode={result}", file=sys.stderr)
        return result
    extract_result = extract_verified_wheelhouse(dependencies / "resolver-wheelhouse.tar.gz", resolver_wheelhouse)
    if extract_result:
      print(f"canonical Python gate failed: resolver-wheelhouse-extraction returncode={extract_result}",
            file=sys.stderr)
      return extract_result
    installs = (
      ("resolver-dependency-install",
       [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-compile",
        "--no-index", "--find-links", str(resolver_wheelhouse), "--require-hashes",
        "--target", str(install_dir), "-r", "container/resolver-requirements.lock.txt"]),
      ("oidc-dependency-install",
       [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-compile",
        "--no-index", "--find-links", str(oidc_wheelhouse), "--require-hashes",
        "--target", str(oidc_install_dir), "-r", "requirements/issue8-oidc.lock"]),
    )
    for step, command in installs:
      result = run(command, env=env, cwd=root)
      if result:
        print(f"canonical Python gate failed: {step} returncode={result}", file=sys.stderr)
        return result
    registry_file = sources / "registry/src/decent_registry/dht/libp2p_dht.py"
    result = run([
      sys.executable, "container/patch_resolver_runtime.py", "--site-packages",
      str(install_dir), "--registry-file", str(registry_file),
    ], cwd=root)
    if result:
      print(f"canonical Python gate failed: resolver-runtime-patching returncode={result}",
            file=sys.stderr)
      return result
    suite_env = dict(os.environ)
    suite_env["PYTHONDONTWRITEBYTECODE"] = "1"
    source_paths = [str(oidc_install_dir), str(install_dir), str(sources / "identity/src"),
                    str(sources / "registry/src")]
    suite_env["PYTHONPATH"] = os.pathsep.join(
        source_paths + [suite_env.get("PYTHONPATH", "")])
    suite = [sys.executable, "-m", "unittest", *PYTHON_TESTS, "-q"]
    try:
      result = subprocess.run(suite, cwd=root, env=suite_env, capture_output=True,
                              text=True, check=False,
                              timeout=PYTHON_SUITE_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
      print("canonical Python suite failed or timed out", file=sys.stderr)
      return 124
    if result.stdout:
      print(result.stdout, end="")
    if result.stderr:
      print(result.stderr, end="", file=sys.stderr)
    summary = re.search(r"\bRan (\d+) tests? in ", result.stdout + result.stderr)
    if result.returncode == 0 and (not summary or int(summary.group(1)) == 0):
      print("canonical Python suite reported no executed tests", file=sys.stderr)
      return 2
    return result.returncode


def extract_verified_wheelhouse(archive_path: Path, destination: Path) -> int:
  """Extract only flat, hash-verified resolver archives into an isolated directory."""
  import shutil
  import tarfile
  from pathlib import PurePosixPath

  if destination.exists() or destination.is_symlink():
    return 2
  try:
    destination.mkdir(mode=0o700)
    with tarfile.open(archive_path, "r:gz") as archive:
      members = archive.getmembers()
      names: set[str] = set()
      if not members:
        raise ValueError("empty wheelhouse")
      for member in members:
        name = member.name
        if (not member.isfile() or PurePosixPath(name).name != name
            or not name.endswith((".whl", ".tar.gz")) or name in names):
          raise ValueError("invalid wheelhouse member")
        names.add(name)
        source = archive.extractfile(member)
        if source is None:
          raise ValueError("wheelhouse member is unavailable")
        with source, (destination / name).open("xb") as output:
          shutil.copyfileobj(source, output)
    return 0
  except (OSError, tarfile.TarError, ValueError):
    shutil.rmtree(destination, ignore_errors=True)
    return 2


def verify_provider_registration(*, root: Path = ROOT) -> int:
  jar = root / "target/decent-keycloak-wallet-authenticator-spike-0.1.0-SNAPSHOT.jar"
  if not jar.is_file():
    print("provider JAR is missing", file=sys.stderr)
    return 2
  import zipfile
  descriptor = "META-INF/services/org.keycloak.authentication.AuthenticatorFactory"
  expected = "org.decentwallet.keycloak.wallet.WalletChallengeAuthenticatorFactory"
  try:
    with zipfile.ZipFile(jar) as archive:
      lines = archive.read(descriptor).decode("utf-8").splitlines()
  except (KeyError, OSError, UnicodeDecodeError, zipfile.BadZipFile) as error:
    print(f"provider service registration is invalid: {type(error).__name__}", file=sys.stderr)
    return 2
  if expected not in lines:
    print("provider factory is not registered in the production JAR", file=sys.stderr)
    return 1
  print("provider service registration verified")
  return 0


def verify_diff_check(*, root: Path = ROOT,
                      environ: dict[str, str] | None = None) -> int:
  """Check PR base, tracked staged/unstaged files, and nonignored untracked files."""
  environment = os.environ if environ is None else environ
  commands = []
  pull_request_base = environment.get("PR_BASE_SHA")
  if pull_request_base:
    commands.append(["git", "diff", "--check", f"{pull_request_base}...HEAD"])
  commands.append(["git", "diff", "--check", "HEAD"])
  for command in commands:
    try:
      checked = subprocess.run(command, cwd=root, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", check=False)
    except (OSError, UnicodeError):
      print("git whitespace check could not run", file=sys.stderr)
      return 2
    if checked.stdout:
      print(checked.stdout, end="", flush=True)
    if checked.stderr:
      print(checked.stderr, end="", file=sys.stderr, flush=True)
    if checked.returncode:
      return checked.returncode

  try:
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=root, capture_output=True, check=False)
  except OSError:
    print("untracked-file whitespace check could not run", file=sys.stderr)
    return 2
  if untracked.returncode:
    if untracked.stderr:
      print(os.fsdecode(untracked.stderr), end="", file=sys.stderr, flush=True)
    return untracked.returncode
  for raw_path in sorted(filter(None, untracked.stdout.split(bytes((0,))))):
    command = ["git", "diff", "--no-index", "--check", "--", "/dev/null",
               os.fsdecode(raw_path)]
    try:
      checked = subprocess.run(command, cwd=root, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", check=False)
    except (OSError, UnicodeError):
      print("untracked-file whitespace check could not run", file=sys.stderr)
      return 2
    if checked.stdout:
      print(checked.stdout, end="", flush=True)
    if checked.stderr:
      print(checked.stderr, end="", file=sys.stderr, flush=True)
    if checked.returncode not in (0, 1):
      return checked.returncode
  return 0


def _parse_surefire_snapshot(encoded: str) -> dict[Path, tuple[int, int, int]]:
  try:
    raw = json.loads(encoded)
    if not isinstance(raw, dict):
      raise ValueError
    snapshot = {}
    for name, values in raw.items():
      if (not isinstance(name, str) or not isinstance(values, list) or len(values) != 3
          or any(type(value) is not int for value in values)):
        raise ValueError
      snapshot[Path(name)] = tuple(values)
    return snapshot
  except (json.JSONDecodeError, TypeError, ValueError):
    raise ValueError("invalid Surefire snapshot") from None


def main(argv: list[str] | None = None) -> int:
  actions = {
    "verify-provider": lambda: verify_provider_registration(),
    "verify-surefire": lambda before=None: verify_surefire_reports(before),
    "python-tests": lambda: run_python_tests(),
    "python-compile": lambda: compile_sources(),
    "diff-check": lambda: verify_diff_check(),
  }
  arguments = sys.argv[1:] if argv is None else argv
  if arguments and arguments[0] == "verify-surefire":
    if len(arguments) == 1:
      return actions["verify-surefire"]()
    if len(arguments) == 3 and arguments[1] == "--before-json":
      try:
        before = _parse_surefire_snapshot(arguments[2])
      except ValueError:
        print("invalid Surefire snapshot", file=sys.stderr)
        return 2
      return actions["verify-surefire"](before)
  elif len(arguments) == 1 and arguments[0] in actions:
    return actions[arguments[0]]()
  print("usage: python -m scripts.keycloakctl_local_gates "
        "{verify-provider|verify-surefire [--before-json JSON]|python-tests|python-compile|diff-check}",
        file=sys.stderr)
  return 2


if __name__ == "__main__":
  raise SystemExit(main())
