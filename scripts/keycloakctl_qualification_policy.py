"""Offline aggregation policy for projection-bound case observations.

This policy consumes records from source-specific adapters after those adapters
have performed their own readback/authentication. It does not authenticate a
source, execute cases, persist evidence, or produce a qualification receipt.
The public ``integration-test`` command remains unavailable until those
producer and receipt contracts are implemented.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Iterable, Literal

from scripts.keycloakctl_evidence import (
  HEX_PATTERN,
  RUN_ID_PATTERN,
  STATUSES,
  canonical_projection_bytes,
)


Disposition = Literal["pass", "fail", "blocked", "not_run", "non_qualifying"]
_INVALID = "invalid qualification observations"


@dataclass(frozen=True)
class Observation:
  """One source-produced disposition bound to a run and projection.

  ``source_id`` names the source or human witness. This value is not itself
  authentication; the future adapter that constructs the observation owns
  that verification boundary.
  """

  case_id: str
  observation_id: str
  run_id: str
  run_intent_sha256: str
  projection_sha256: str
  disposition: Disposition
  source_id: str


@dataclass(frozen=True)
class ObservationAssessment:
  case_id: str
  observation_id: str
  disposition: Disposition | None


@dataclass(frozen=True)
class CaseAssessment:
  case_id: str
  observations: tuple[ObservationAssessment, ...]


@dataclass(frozen=True)
class Evaluation:
  """In-memory policy result, not a qualification receipt."""

  outcome: Literal["pass", "fail", "non_qualifying"]
  cases: tuple[CaseAssessment, ...]


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
  result: dict[str, object] = {}
  for key, value in pairs:
    if key in result:
      raise ValueError(_INVALID)
    result[key] = value
  return result


def _projection(raw: bytes, root: Path) -> tuple[list[str], dict[str, list[str]]]:
  if type(raw) is not bytes or raw != canonical_projection_bytes(root):
    raise ValueError(_INVALID)
  document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members)
  if type(document) is not dict:
    raise ValueError(_INVALID)
  case_ids = document.get("case_ids")
  cases = document.get("cases")
  if type(case_ids) is not list or not case_ids or type(cases) is not dict:
    raise ValueError(_INVALID)
  if (any(type(case_id) is not str for case_id in case_ids)
      or len(case_ids) != len(set(case_ids)) or set(cases) != set(case_ids)):
    raise ValueError(_INVALID)
  expected: dict[str, list[str]] = {}
  for case_id in case_ids:
    case = cases[case_id]
    if type(case) is not dict:
      raise ValueError(_INVALID)
    observation_ids = case.get("expected_observations")
    if (type(observation_ids) is not list or not observation_ids
        or any(type(value) is not str or not value for value in observation_ids)
        or len(observation_ids) != len(set(observation_ids))):
      raise ValueError(_INVALID)
    expected[case_id] = observation_ids
  return case_ids, expected


def evaluate_observations(observations: Iterable[Observation], *, run_id: str,
                          run_intent_sha256: str, projection_raw: bytes,
                          root: Path) -> Evaluation:
  """Aggregate already-verified observations without authenticating or writing.

  Input order is ignored; results follow the canonical projection order.
  The result's ``pass`` means only that every in-scope disposition says pass.
  It is not a qualification claim: this function has no receipt serializer or
  persistence path, and the current public reader continues to reject
  operator-supplied declarations as qualifying evidence.
  """
  try:
    if (type(run_id) is not str or RUN_ID_PATTERN.fullmatch(run_id) is None
        or type(run_intent_sha256) is not str
        or HEX_PATTERN.fullmatch(run_intent_sha256) is None
        or not isinstance(root, Path)):
      raise ValueError(_INVALID)
    case_ids, expected = _projection(projection_raw, root)
    projection_sha256 = sha256(projection_raw).hexdigest()
    expected_count = sum(len(observation_ids) for observation_ids in expected.values())
    seen: dict[tuple[str, str], Observation] = {}
    for index, observation in enumerate(observations):
      if index >= expected_count:
        raise ValueError(_INVALID)
      if type(observation) is not Observation:
        raise ValueError(_INVALID)
      if (type(observation.case_id) is not str
          or type(observation.observation_id) is not str
          or type(observation.run_id) is not str
          or type(observation.run_intent_sha256) is not str
          or type(observation.projection_sha256) is not str
          or type(observation.disposition) is not str
          or type(observation.source_id) is not str
          or observation.case_id not in expected
          or observation.observation_id not in expected[observation.case_id]
          or observation.run_id != run_id
          or observation.run_intent_sha256 != run_intent_sha256
          or observation.projection_sha256 != projection_sha256
          or observation.disposition not in STATUSES
          or not observation.source_id.strip()):
        raise ValueError(_INVALID)
      key = (observation.case_id, observation.observation_id)
      if key in seen:
        raise ValueError(_INVALID)
      seen[key] = observation

    cases = tuple(
      CaseAssessment(
        case_id=case_id,
        observations=tuple(
          ObservationAssessment(
            case_id=case_id,
            observation_id=observation_id,
            disposition=(seen[(case_id, observation_id)].disposition
                         if (case_id, observation_id) in seen else None),
          )
          for observation_id in expected[case_id]
        ),
      )
      for case_id in case_ids
    )
    dispositions = [item.disposition for case in cases for item in case.observations]
    if any(value == "fail" for value in dispositions):
      outcome: Literal["pass", "fail", "non_qualifying"] = "fail"
    elif all(value == "pass" for value in dispositions):
      outcome = "pass"
    else:
      outcome = "non_qualifying"
    return Evaluation(outcome=outcome, cases=cases)
  except ValueError as error:
    if str(error) == _INVALID:
      raise
    raise ValueError(_INVALID) from None
  except (AttributeError, KeyError, TypeError, UnicodeError, RecursionError, OverflowError):
    raise ValueError(_INVALID) from None
