"""Workflow guardrails for the wallet-login acceptance job."""

from pathlib import Path
import unittest


ROOT = Path(__file__).parents[1]


class AcceptanceWorkflowTest(unittest.TestCase):
  def test_checkout_does_not_persist_github_token_into_build_steps(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()
    checkout = workflow.split("      - name: Check out source\n", 1)[1].split(
        "      - name: Set up Java 21\n", 1)[0]

    self.assertIn("uses: actions/checkout@", checkout)
    self.assertIn("persist-credentials: false", checkout)

  def test_workflow_is_limited_to_setup_offline_acceptance_and_diagnostics(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()
    lines = workflow.splitlines()
    permissions = workflow.split("permissions:\n", 1)[1].split("\nconcurrency:", 1)[0]
    self.assertEqual("  contents: read\n", permissions)

    uses = [line.strip()[6:] for line in lines if line.strip().startswith("uses:")]
    self.assertEqual([
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
        "actions/setup-java@b843ebf9b913146b38da2eaa7aeddf76074ae1ad # v6.1.0",
        "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97 # v7.0.0",
        "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2",
    ], uses)

    run_commands = [line.strip()[5:] for line in lines if line.strip().startswith("run:")]
    self.assertEqual([
        "python -m pip install --require-hashes -r requirements/issue8-oidc.lock",
        "mvn --batch-mode --no-transfer-progress package",
        "./keycloakctl acceptance --profile ci",
        "|",
    ], run_commands)
    diagnostic, upload = workflow.split("      - name: Diagnose local preflight failure (sanitized)\n", 1)[1].split(
        "      - name: Upload sanitized acceptance diagnostics\n", 1)
    self.assertIn("if: failure() && steps.acceptance.outcome == 'failure'", diagnostic)
    self.assertEqual([
        "name: keycloakctl-acceptance-diagnostics",
        "path: |",
        "target/keycloakctl/acceptance/*.json",
        "if-no-files-found: ignore",
        "retention-days: 7",
    ], [line.strip() for line in upload.split("        with:\n", 1)[1].splitlines()])
    self.assertIn("persist-credentials: false", workflow)
    self.assertNotIn("secrets.", workflow)
    self.assertNotIn("GITHUB_TOKEN", workflow)

  def test_pr_workflow_checks_commits_while_local_runs_check_the_worktree(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()
    local_gates = (ROOT / "scripts/keycloakctl_local_gates.py").read_text()
    events = workflow.split("permissions:", 1)[0]

    self.assertNotIn("  push:", events)
    self.assertIn("  pull_request:", events)
    self.assertIn('environment.get("PR_BASE_SHA")', local_gates)
    self.assertIn('f"{pull_request_base}...HEAD"', local_gates)
    self.assertIn('["git", "diff", "--check", "HEAD"]', local_gates)
    self.assertIn('["git", "ls-files", "--others", "--exclude-standard", "-z"]', local_gates)
    self.assertIn('"--no-index", "--check"', local_gates)

  def test_provider_image_build_uses_repository_dockerfile_path(self):
    keycloakctl = (ROOT / "scripts/keycloakctl_cli.py").read_text()

    self.assertIn('"--file", dockerfile', keycloakctl)
    self.assertIn('"provider", "container/Dockerfile", "."', keycloakctl)
    self.assertIn('"--target", "runtime"', keycloakctl)

  def test_provider_image_build_is_network_isolated(self):
    keycloakctl = (ROOT / "scripts/keycloakctl_cli.py").read_text()

    self.assertIn('"--network=none"', keycloakctl)

  def test_resolver_sources_are_run_scoped_and_cleaned_up(self):
    local_gates = (ROOT / "scripts/keycloakctl_local_gates.py").read_text()

    self.assertIn("tempfile.TemporaryDirectory", local_gates)
    self.assertIn("--materialize-sources", local_gates)
    self.assertIn("temporary", local_gates)


  def test_local_checks_use_keycloakctl_instead_of_duplicate_image_builds(self):
    readme = (ROOT / "README.md").read_text()
    local_checks = readme.split("## Build and verify locally", 1)[1].split(
        "## Build an installable local image", 1)[0]

    self.assertIn("./keycloakctl acceptance --profile offline", local_checks)
    self.assertNotIn("podman build ", local_checks)
  def test_acceptance_job_does_not_set_up_an_unused_container_engine(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()

    self.assertNotIn("docker/setup-buildx-action", workflow)
    self.assertNotIn("CONTAINER_ENGINE:", workflow)
    self.assertIn("- name: Run keycloakctl acceptance stages", workflow)

  def test_acceptance_workflow_uses_the_shared_ci_profile(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()
    local_gates = (ROOT / "scripts/keycloakctl_local_gates.py").read_text()

    self.assertIn("run: ./keycloakctl acceptance --profile ci", workflow)
    self.assertIn('"scripts.test_keycloakctl"', local_gates)
    self.assertIn('"scripts.test_keycloakctl_promote"', local_gates)
    self.assertNotIn('"scripts.test_lifecycle"', local_gates)
    self.assertNotIn('"scripts.test_remote_test_host"', local_gates)
    self.assertIn('"python-tests"', local_gates)

  def test_setup_python_caches_locked_dependencies_between_workflow_runs(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()
    setup_python = workflow.split("      - name: Set up the acceptance Python\n", 1)[1].split(
        "      - name: Install pinned OIDC validation dependency\n", 1)[0]

    self.assertIn("cache: pip", setup_python)
    self.assertIn("cache-dependency-path: requirements/issue8-oidc.lock", setup_python)

  def test_setup_java_caches_maven_dependencies_between_workflow_runs(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()
    setup_java = workflow.split("      - name: Set up Java 21\n", 1)[1].split(
        "      - name: Set up the acceptance Python\n", 1)[0]

    self.assertIn("cache: maven", setup_java)

  def test_acceptance_workflow_requests_java_21_without_a_patch_pin(self):
    workflow = (ROOT / ".github/workflows/acceptance.yml").read_text()

    self.assertIn("java-version: '21'", workflow)
    self.assertNotIn("21.0.12.1+1", workflow)


if __name__ == "__main__":
  unittest.main()
