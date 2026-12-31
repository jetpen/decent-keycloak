"""Offline tests for projection-bound qualification aggregation policy."""

from __future__ import annotations

from io import BytesIO
import json
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import MagicMock, patch
from uuid import uuid4

from scripts import keycloakctl_qualification_policy as policy
from scripts import keycloakctl_qualification_attempt as attempt
from scripts import keycloakctl_qualification_origin as origin
from scripts import keycloakctl_qualification_android as android


ROOT = Path(__file__).resolve().parents[1]


class QualificationAggregationPolicyTests(unittest.TestCase):
  def setUp(self):
    self.run_id = uuid4().hex
    self.run_intent_sha256 = "a" * 64
    self.projection_raw = (ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes()
    self.projection = json.loads(self.projection_raw)
    self.projection_sha256 = sha256(self.projection_raw).hexdigest()

  def observations(self, dispositions=None, omitted=()):
    dispositions = dispositions or {}
    omitted = set(omitted)
    return [
      policy.Observation(
        case_id=case_id,
        observation_id=observation_id,
        run_id=self.run_id,
        run_intent_sha256=self.run_intent_sha256,
        projection_sha256=self.projection_sha256,
        disposition=dispositions.get((case_id, observation_id), "pass"),
        source_id=f"fake-source-{case_id}",
      )
      for case_id in self.projection["case_ids"]
      for observation_id in self.projection["cases"][case_id]["expected_observations"]
      if (case_id, observation_id) not in omitted
    ]

  def evaluate(self, observations):
    return policy.evaluate_observations(
      observations,
      run_id=self.run_id,
      run_intent_sha256=self.run_intent_sha256,
      projection_raw=self.projection_raw,
      root=ROOT,
    )

  def test_all_projection_bound_observations_pass_without_producing_a_receipt(self):
    rows = self.observations()
    evaluation = self.evaluate(reversed(rows))
    self.assertEqual("pass", evaluation.outcome)
    self.assertEqual(self.projection["case_ids"], [case.case_id for case in evaluation.cases])
    expected_ids = [
      observation_id
      for case_id in self.projection["case_ids"]
      for observation_id in self.projection["cases"][case_id]["expected_observations"]
    ]
    self.assertEqual(expected_ids, [
      observation.observation_id
      for case in evaluation.cases
      for observation in case.observations
    ])
    expected_count = sum(
      len(self.projection["cases"][case_id]["expected_observations"])
      for case_id in self.projection["case_ids"]
    )
    self.assertEqual(expected_count, sum(len(case.observations) for case in evaluation.cases))
    self.assertFalse(hasattr(evaluation, "qualifying"))
    self.assertFalse(hasattr(evaluation, "to_receipt"))

  def test_verified_contradiction_fails_even_when_other_observations_pass(self):
    rows = self.observations()
    rows[0] = replace(rows[0], disposition="fail")
    evaluation = self.evaluate(rows)
    self.assertEqual("fail", evaluation.outcome)
    self.assertEqual("fail", evaluation.cases[0].observations[0].disposition)

  def test_blocked_not_run_and_missing_observations_remain_non_qualifying(self):
    rows = self.observations()
    rows[0] = replace(rows[0], disposition="blocked")
    rows[1] = replace(rows[1], disposition="not_run")
    rows.pop(2)
    evaluation = self.evaluate(rows)
    self.assertEqual("non_qualifying", evaluation.outcome)
    flattened = [observation for case in evaluation.cases for observation in case.observations]
    self.assertEqual("blocked", flattened[0].disposition)
    self.assertEqual("not_run", flattened[1].disposition)
    self.assertIsNone(flattened[2].disposition)

  def test_observation_scope_must_match_run_intent_projection_and_case_inventory(self):
    first = self.observations()[0]
    changed = (
      replace(first, run_id="b" * 32),
      replace(first, run_intent_sha256="b" * 64),
      replace(first, projection_sha256="b" * 64),
      replace(first, case_id="SIGNUP-01"),
      replace(first, case_id=17),
      replace(first, disposition="unknown"),
      replace(first, source_id=""),
    )
    for row in changed:
      with self.subTest(row=row):
        rows = self.observations()
        rows[0] = row
        with self.assertRaisesRegex(ValueError, "invalid qualification observations"):
          self.evaluate(rows)

  def test_duplicate_observations_and_noncanonical_projection_are_rejected(self):
    rows = self.observations()
    duplicate_rows = rows.copy()
    duplicate_rows[1] = duplicate_rows[0]
    with self.assertRaisesRegex(ValueError, "invalid qualification observations"):
      self.evaluate(duplicate_rows)
    with self.assertRaisesRegex(ValueError, "invalid qualification observations"):
      self.evaluate(iter(rows + [rows[0]]))

    altered = json.loads(self.projection_raw)
    altered["cases"][self.projection["case_ids"][0]]["expected_observations"].pop()
    with self.assertRaisesRegex(ValueError, "invalid qualification observations"):
      policy.evaluate_observations(
        self.observations(),
        run_id=self.run_id,
        run_intent_sha256=self.run_intent_sha256,
        projection_raw=json.dumps(altered, sort_keys=True, separators=(",", ":")).encode(),
        root=ROOT,
      )


class QualificationAttemptTests(unittest.TestCase):
  def setUp(self):
    storage = self.enterContext(TemporaryDirectory())
    self.directory = Path(storage)
    self.projection = (ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes()
    self.ids = json.loads(self.projection)["case_ids"]
    self.binding = dict(run_id="a" * 32, intent_sha256="b" * 64,
                        projection_raw=self.projection, root=ROOT)

  def execute(self, driver):
    return attempt.execute(self.directory, driver, **self.binding)

  def test_orders_cases_and_records_start_before_driver(self):
    seen = []

    def driver(case):
      seen.append(case)
      progress = attempt.read_progress(self.directory, **self.binding)
      self.assertEqual("unresolved", dict(progress)[case])
      return "completed"

    self.assertEqual(tuple((case, "completed") for case in self.ids), self.execute(driver))
    self.assertEqual(self.ids, seen)
    self.assertFalse(any("receipt" in f.name for f in self.directory.iterdir()))
    self.assertTrue(all(f.stat().st_mode & 0o777 == 0o600 for f in self.directory.iterdir()))

  def test_interruption_blocks_replay_and_leaves_later_cases_not_run(self):
    def driver(case):
      if case == self.ids[2]:
        raise KeyboardInterrupt
      return "completed"

    with self.assertRaises(KeyboardInterrupt):
      self.execute(driver)
    progress = attempt.read_progress(self.directory, **self.binding)
    self.assertEqual(["completed", "completed", "unresolved"] + ["not_run"] * 7,
                     [status for _, status in progress])
    with self.assertRaises(attempt.AttemptRejected):
      self.execute(lambda case: self.fail(f"replayed {case}"))

  def test_blocked_case_stops_without_promoting_a_receipt(self):
    progress = self.execute(lambda _: "blocked")
    self.assertEqual(["blocked"] + ["not_run"] * 9, [status for _, status in progress])
    with self.assertRaises(attempt.AttemptRejected):
      attempt.read_progress(self.directory, **{**self.binding, "intent_sha256": "c" * 64})

  def test_untrusted_result_is_not_persisted(self):
    with self.assertRaises(attempt.AttemptRejected):
      self.execute(lambda _: {"status": "completed", "token": "secret-marker"})
    self.assertEqual("unresolved", attempt.read_progress(self.directory, **self.binding)[0][1])
    self.assertFalse(any(b"secret-marker" in f.read_bytes() for f in self.directory.iterdir()))

  def test_concurrent_invocation_cannot_enter_driver(self):
    entered, release = Event(), Event()

    def driver(_):
      entered.set()
      self.assertTrue(release.wait(5))
      return "blocked"

    with ThreadPoolExecutor(max_workers=1) as pool:
      running = pool.submit(self.execute, driver)
      try:
        self.assertTrue(entered.wait(5))
        with self.assertRaises(attempt.AttemptRejected):
          self.execute(lambda case: self.fail(f"concurrent replay of {case}"))
      finally:
        release.set()
      self.assertEqual("blocked", running.result(timeout=5)[0][1])

  def test_symlink_checkpoint_stops_before_driver(self):
    (self.directory / "integrated-attempt-LOGIN-01-start.json").symlink_to("missing")
    with self.assertRaises(attempt.AttemptRejected):
      self.execute(lambda case: self.fail(f"unexpected execution of {case}"))
    self.assertFalse((self.directory / "integrated-attempt.json").exists())

  def test_reverse_scan_keeps_a_consistent_prefix_across_two_interleavings(self):
    self.execute(lambda _: "completed")
    real_read = attempt._read
    visible = set()
    first, second, *_ = self.ids

    def interleave(fd, name):
      if name == f"integrated-attempt-{second}-end.json":
        visible.add(first)
      if name == f"integrated-attempt-{first}-end.json":
        visible.add(second)
      return real_read(fd, name) if name == "integrated-attempt.json" or any(
        name.startswith(f"integrated-attempt-{case}-") for case in visible) else None

    with patch.object(attempt, "_read", side_effect=interleave):
      statuses = [status for _, status in attempt.read_progress(self.directory, **self.binding)]
    self.assertEqual(["completed"] + ["not_run"] * 9, statuses)
    self.assertEqual({first, second}, visible)


class QualificationAssociationSourceTests(unittest.TestCase):
  HOST = "example.tailnet.ts.net"
  IP = "100.64.1.5"
  PACKAGE = "org.example.wallet"
  CERT = "a1" * 32

  def setUp(self):
    self.projection = (ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes()
    self.binding = dict(run_id="1" * 32, intent_sha256="2" * 64,
                        projection_raw=self.projection, root=ROOT, host=self.HOST,
                        target_ip=self.IP, wallet_package=self.PACKAGE, wallet_signer=self.CERT)
    self.body = self.statement(self.PACKAGE, self.CERT)

  def statement(self, package, signer):
    return json.dumps([{"relation": ["delegate_permission/common.handle_all_urls"],
      "target": {"namespace": "android_app", "package_name": package,
                 "sha256_cert_fingerprints": [":".join(signer[i:i+2].upper()
                                                        for i in range(0, 64, 2))]}}]).encode()

  def observe(self, body=None, *, status=200, content_type="application/json", **changes):
    body = self.body if body is None else body
    inputs = {**self.binding, "expected_body_sha256": sha256(body).hexdigest(), **changes}
    with patch.object(origin.OriginHTTPSReader, "fetch_with_headers",
                      autospec=True, return_value=(status, content_type, body, False)) as fetch:
      result = origin.read_association(**inputs)
    adapter, url = fetch.call_args.args
    self.assertEqual(self.IP, adapter.proxy_ip)
    self.assertEqual(f"https://{self.HOST}/.well-known/assetlinks.json", url)
    self.assertEqual(1, fetch.call_count)
    return dict((row.observation_id, row.disposition) for row in result), result

  def test_reads_only_owning_association_observations_bound_to_run(self):
    statuses, rows = self.observe()
    self.assertEqual({"assetlinks_served_without_redirect": "pass",
                      "assetlinks_wallet_package_matches": "pass",
                      "assetlinks_wallet_signer_matches": "pass"}, statuses)
    for row in rows:
      self.assertEqual((self.binding["run_id"], self.binding["intent_sha256"],
                        sha256(self.projection).hexdigest(), "LOGIN-01", "public-origin"),
                       (row.run_id, row.run_intent_sha256, row.projection_sha256,
                        row.case_id, row.source_id))

  def test_digest_redirect_and_content_type_do_not_prove_association(self):
    for params in ({"status": 302}, {"content_type": "text/html"},
                   {"expected_body_sha256": "f" * 64}):
      with self.subTest(params=params):
        statuses, _ = self.observe(**params)
        self.assertEqual("fail", statuses["assetlinks_served_without_redirect"])
        self.assertNotIn("assetlinks_wallet_package_matches", statuses)

  def test_signer_from_another_package_does_not_qualify(self):
    body = (self.statement(self.PACKAGE, "bb" * 32)[:-1] + b"," +
            self.statement("org.example.other", self.CERT)[1:])
    statuses, _ = self.observe(body)
    self.assertEqual("pass", statuses["assetlinks_wallet_package_matches"])
    self.assertEqual("fail", statuses["assetlinks_wallet_signer_matches"])

  def test_duplicate_json_members_never_become_package_facts(self):
    body = self.body.replace(b'"target": {', b'"target": {}, "target": {')
    self.assertNotEqual(body, self.body)
    statuses, _ = self.observe(body)
    self.assertEqual({"assetlinks_served_without_redirect": "fail"}, statuses)

  def test_transport_failure_is_blocked_without_retry_or_error_text(self):
    with patch.object(origin.OriginHTTPSReader, "fetch_with_headers",
                      side_effect=TimeoutError("private-marker")) as fetch:
      result = origin.read_association(expected_body_sha256=sha256(self.body).hexdigest(),
                                       **self.binding)
    fetch.assert_called_once()
    self.assertEqual([("assetlinks_served_without_redirect", "blocked")],
                     [(row.observation_id, row.disposition) for row in result])
    self.assertNotIn("private-marker", repr(result))

  def test_bad_input_refused_before_fetch(self):
    for changes in ({"host": self.HOST + ":8443"}, {"target_ip": "127.0.0.1"},
                    {"projection_raw": b"{}"}):
      with self.subTest(changes=changes), patch.object(origin.OriginHTTPSReader,
          "fetch_with_headers") as fetch, self.assertRaises(origin.OriginSourceRejected):
        origin.read_association(expected_body_sha256="f" * 64, **{**self.binding, **changes})
      fetch.assert_not_called()


class QualificationServiceSourceTests(unittest.TestCase):
  def setUp(self):
    self.binding = dict(run_id="a" * 32, intent_sha256="b" * 64, root=ROOT,
                        projection_raw=(ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes(),
                        host="example.tailnet.ts.net", target_ip="100.64.1.5")
    self.issuer = f"https://example.tailnet.ts.net:8443/realms/r-{'a' * 32}"
    self.metadata = {"issuer": self.issuer, **{
      key: f"{self.issuer}/protocol/openid-connect/{suffix}" for key, suffix in (
        ("authorization_endpoint", "auth"), ("token_endpoint", "token"), ("jwks_uri", "certs"))}}

  def observe(self, response):
    with patch.object(origin.OriginHTTPSReader, "fetch_with_headers",
                      autospec=True, return_value=(*response, False)) as fetch:
      result = origin.read_service_origin(**self.binding)
    adapter, url = fetch.call_args.args
    self.assertEqual(self.binding["target_ip"], adapter.proxy_ip)
    self.assertEqual(self.issuer + "/.well-known/openid-configuration", url)
    fetch.assert_called_once()
    return result

  def test_exact_discovery_proves_only_the_service_origin(self):
    rows = self.observe((200, "application/json", json.dumps(self.metadata).encode()))
    self.assertEqual([(row.observation_id, row.disposition) for row in rows],
                     [("https_origin_verified", "pass")])
    self.assertEqual(self.binding["run_id"], rows[0].run_id)
    self.assertEqual(self.binding["intent_sha256"], rows[0].run_intent_sha256)

  def test_wrong_realm_and_rewritten_endpoints_fail(self):
    for key, value in (("issuer", self.issuer.replace("r-", "other-")),
                       ("token_endpoint", self.metadata["token_endpoint"].replace(":8443", "")),
                       ("jwks_uri", self.metadata["jwks_uri"] + "?unexpected=1")):
      with self.subTest(field=key):
        body = json.dumps({**self.metadata, key: value}).encode()
        self.assertEqual("fail", self.observe((200, "application/json", body))[0].disposition)

  def test_redirect_is_a_failure_unavailable_upstream_is_blocked(self):
    for response, expected in (((302, "text/html", b""), "fail"),
                               ((503, "text/html", b""), "blocked"),
                               ((200, "application/json", b'{}'), "fail")):
      with self.subTest(status=response[0]):
        self.assertEqual(expected, self.observe(response)[0].disposition)

  def test_proxy_probes_exact_read_only_routes_and_drops_response_bodies(self):
    urls = []

    def fetch(adapter, url):
      self.assertEqual(self.binding["target_ip"], adapter.proxy_ip)
      urls.append(url)
      return ((400, "text/plain", b"request rejected", False) if url.endswith("/rp/callback")
              else (404, "text/html", b"private-marker", False))

    with patch.object(origin.OriginHTTPSReader, "fetch_with_headers",
                      autospec=True, side_effect=fetch):
      receipt = origin.read_proxy_routes(**self.binding)
    self.assertEqual([
      "https://example.tailnet.ts.net:8443" + suffix for suffix in (
        "/rp/callback", "/admin/", "/realms/master", "/realms/master/.well-known/openid-configuration",
        "/management/", "/health", "/metrics")
    ] + ["https://example.tailnet.ts.net" + suffix for suffix in (
      "/admin/", "/.well-known/assetlinks.json/extra", "/health", "/metrics")], urls)
    self.assertTrue(all(row.outcome == "pass" for row in receipt))
    self.assertNotIn("private-marker", repr(receipt))
    self.assertFalse(any(isinstance(row, policy.Observation) for row in receipt))

  def test_proxy_distinguishes_redirect_unavailable_and_wrong_callback_body(self):
    responses = ((400, "text/plain", b"not the RP", False), (302, "text/html", b"", False),
                 (503, "text/html", b"", False)) + ((404, "", b"", False),) * 8
    with patch.object(origin.OriginHTTPSReader, "fetch_with_headers",
                      side_effect=responses):
      readbacks = origin.read_proxy_routes(**self.binding)
    self.assertEqual(["fail", "fail", "blocked"], [row.outcome for row in readbacks[:3]])

  def test_wire_reader_rejects_truncated_length_and_chunked_framing(self):
    prefix = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
    for suffix, valid in (
        (b"Content-Length: 2\r\n\r\n{}", True),
        (b"Content-Length: 0\r\n", False),
        (b"Content-Length: 3\r\n\r\n{}", False),
        (b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", True),
        (b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n", False),
        (b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n", False),
        (b"Transfer-Encoding: chunked\r\n\r\n-1\r\n{}\r\n0\r\n\r\n", False),
        (b"Transfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n", False),
    ):
      with self.subTest(suffix=suffix):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.makefile.return_value = BytesIO(prefix + suffix)
        context = MagicMock()
        context.wrap_socket.return_value = sock
        reader = origin.OriginHTTPSReader(self.binding["target_ip"])
        with patch.object(origin.ssl, "SSLContext", return_value=context), patch.object(
            origin.socket, "create_connection", return_value=sock):
          if valid:
            self.assertEqual((200, "application/json", b"{}", False), reader.fetch_with_headers(self.issuer))
          else:
            with self.assertRaises(ValueError):
              reader.fetch_with_headers(self.issuer)

  def test_callback_route_not_found_diagnostic_invalidates_matching_body(self):
    response = origin._read_http(BytesIO(b"HTTP/1.1 400 Bad Request\r\n"
      b"X-Issue74-RP-Diagnostic: route-not-found\r\nContent-Type: text/plain\r\n"
      b"Content-Length: 16\r\n\r\nrequest rejected"))
    with patch.object(origin.OriginHTTPSReader, "fetch_with_headers",
                      side_effect=[response] + [(404, "", b"", False)] * 10):
      self.assertEqual("fail", origin.read_proxy_routes(**self.binding)[0].outcome)

  def test_wire_reader_requires_identity_body_and_version_compatible_framing(self):
    exact_body = b"{}"
    for version, headers, body, accepted in (
        (b"1.0", b"Content-Length: 2", exact_body, True),
        (b"1.0", b"Transfer-Encoding: chunked", b"2\r\n{}\r\n0\r\n\r\n", False),
        (b"1.1", b"Content-Length: 2\r\nContent-Encoding: gzip", exact_body, False),
    ):
      with self.subTest(version=version, headers=headers):
        wire = BytesIO(b"HTTP/" + version + b" 200 OK\r\nContent-Type: application/json\r\n" + headers
                       + b"\r\n\r\n" + body)
        if accepted:
          self.assertEqual((200, "application/json", exact_body, False), origin._read_http(wire))
        else:
          with self.assertRaisesRegex(ValueError, "unsupported HTTPS encoding"):
            origin._read_http(wire)
          self.assertEqual(body, wire.read(), "unsupported encoding must not consume the body")


class QualificationAndroidReadbackTests(unittest.TestCase):
  def setUp(self):
    self.device = android.DevicePin("emulator-5554", "Pixel_9", 37, "x86_64", "aosp/test/generic:37/build/id:userdebug/test-keys")
    self.apk = "a" * 64
    self.package = "org.example.wallet"
    self.path = "/data/app/~~test/org.example.wallet-test/base.apk"
    self.host = "example.tailnet.ts.net"
    self.calls = []
    self.reads = {
      ("getprop", "ro.boot.qemu.avd_name"): "Pixel_9",
      ("getprop", "sys.boot_completed"): "1",
      ("getprop", "dev.bootcomplete"): "1",
      ("getprop", "ro.build.version.sdk"): "37",
      ("getprop", "ro.product.cpu.abi"): "x86_64",
      ("getprop", "ro.build.fingerprint"): self.device.fingerprint,
      ("pm", "path", self.package): f"package:{self.path}",
      ("sha256sum", self.path): f"{self.apk}  {self.path}",
      ("pm", "get-app-links", self.package): self.state("verified"),
    }

  def state(self, value):
    return (f"  {self.package}:\n    ID: synthetic\n    Domain verification state:\n"
            f"      {self.host}: {value}\n    User 0:\n      Selection state:\n"
            f"        Enabled:\n          {self.host}\n")

  def runner(self, serial, operation):
    self.assertEqual(self.device.serial, serial)
    self.calls.append(operation)
    return self.reads[operation]

  def read(self):
    with patch.object(android, "_shell", side_effect=self.runner):
      return android.read_app_link_state(device=self.device,
        run_id="b" * 32, intent_sha256="c" * 64, projection_raw=(ROOT / "config/keycloakctl/issue66-case-projection.json").read_bytes(),
        root=ROOT, package=self.package, apk_sha256=self.apk, host=self.host)

  def test_verified_exact_apk_is_only_a_device_precondition(self):
    readback = self.read()
    self.assertEqual(("verified", "b" * 32, "c" * 64),
                     (readback.state, readback.run_id, readback.intent_sha256))
    self.assertNotIsInstance(readback, policy.Observation)
    self.assertNotIn(self.path, repr(readback))
    self.assertNotIn("private-marker", repr(readback))
    self.assertEqual(2, self.calls.count(("sha256sum", self.path)))

  def test_user_preference_never_substitutes_for_system_verification(self):
    for raw, expected in (("none", "not-verified"), ("approved", "not-verified"),
                          ("1024", "verifier-error")):
      with self.subTest(raw=raw):
        self.reads[("pm", "get-app-links", self.package)] = self.state(raw)
        self.assertEqual(expected, self.read().state)

  def test_wrong_device_or_installed_apk_stops_before_domain_query(self):
    domain_query = ("pm", "get-app-links", self.package)
    for command, changed in ((("getprop", "ro.boot.qemu.avd_name"), "Other"),
                             (("sha256sum", self.path), f"{'c' * 64}  {self.path}")):
      with self.subTest(command=command):
        original = self.reads[command]
        self.reads[command] = changed
        self.calls.clear()
        self.assertEqual("blocked", self.read().state)
        self.assertNotIn(domain_query, self.calls)
        self.reads[command] = original

  def test_malformed_duplicate_host_or_package_is_blocked(self):
    for body in (self.state("verified").replace(f"{self.host}: verified", f"{self.host}: verified\n      {self.host}: verified"),
                 self.state("verified").replace(self.package, "org.example.other")):
      self.reads[("pm", "get-app-links", self.package)] = body
      self.assertEqual("blocked", self.read().state)

  def test_install_change_during_readback_discards_verified_state(self):
    command = ("sha256sum", self.path)
    original_runner = self.runner

    def change_install(serial, operation):
      out = original_runner(serial, operation)
      if operation == ("pm", "get-app-links", self.package):
        self.reads[command] = f"{'e' * 64}  {self.path}"
      return out

    with patch.object(self, "runner", change_install):
      self.assertEqual("blocked", self.read().state)

  def test_verifier_section_nested_under_user_is_not_system_evidence(self):
    self.reads[("pm", "get-app-links", self.package)] = (
      f"  {self.package}:\n    User 0:\n      Domain verification state:\n        {self.host}: verified\n")
    self.assertEqual("blocked", self.read().state)

  def test_shell_wire_ignores_ambient_server_and_bounds_both_streams(self):
    frames = struct.pack("<BI", 2, 3) + b"err" + struct.pack("<BI", 1, 3) + b"ok\n"
    for end, expected in ((frames + struct.pack("<BI", 3, 1) + b"\0", "ok"),
                          (struct.pack("<BI", 2, android._CAP + 1), None),
                          (struct.pack("<BI", 1, android._CAP + 1), None)):
      stream = BytesIO(b"OKAYOKAY" + end)
      sock = MagicMock()
      sock.__enter__.return_value = sock
      sock.recv.side_effect = stream.read
      with patch.dict("os.environ", {"ADB_SERVER_SOCKET": "tcp:192.0.2.1:5037"}), patch.object(
          android.socket, "create_connection", return_value=sock) as dial:
        if expected is None:
          with self.assertRaises(ValueError):
            android._shell(self.device.serial, ("getprop", "sys.boot_completed"))
        else:
          self.assertEqual(expected, android._shell(self.device.serial, ("getprop", "sys.boot_completed")))
      dial.assert_called_once_with(("127.0.0.1", 5037), timeout=10)
      self.assertEqual([b"host:transport:emulator-5554", b"shell,v2,raw:getprop sys.boot_completed"],
                       [call.args[0][4:] for call in sock.sendall.call_args_list])


if __name__ == "__main__":
  unittest.main()
