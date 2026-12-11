"""Offline tests for projection-bound qualification aggregation policy."""

from __future__ import annotations

import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import unittest
from uuid import uuid4

from scripts import keycloakctl_qualification_policy as policy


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


if __name__ == "__main__":
  unittest.main()
