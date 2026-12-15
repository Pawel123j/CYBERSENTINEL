"""Pure detection and credential logic, no database needed."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel_backend.detection import (
    BRUTE_FORCE,
    RULES,
    SUCCESS_AFTER_BRUTE_FORCE,
    Occurrence,
    densest_window,
    mitre_name,
    risk_score,
)
from cybersentinel_backend.security import (
    hash_password,
    new_session_token,
    token_digest,
    validate_new_password,
    verify_password,
)

T0 = datetime(2026, 1, 1, 8, 0, tzinfo=UTC)
WINDOW = timedelta(minutes=5)


def at(*seconds: int) -> list[Occurrence]:
    return [Occurrence(uuid.uuid4(), T0 + timedelta(seconds=value)) for value in seconds]


def test_threshold_is_inclusive() -> None:
    assert len(densest_window(at(0, 10, 20, 30, 40), T0, WINDOW, 5)) == 5
    assert densest_window(at(0, 10, 20, 30), T0, WINDOW, 5) == []


def test_window_is_closed_on_both_ends() -> None:
    # 0 and 300 s are exactly one window apart: same burst.
    assert len(densest_window(at(0, 75, 150, 225, 300), T0, WINDOW, 5)) == 5
    # One second wider and the five failures no longer fit.
    assert densest_window(at(0, 75, 150, 225, 301), T0, WINDOW, 5) == []


def test_order_of_arrival_does_not_matter() -> None:
    occurrences = at(40, 0, 30, 10, 20)
    burst = densest_window(occurrences, T0 + timedelta(seconds=30), WINDOW, 5)
    assert [item.occurred_at for item in burst] == sorted(item.occurred_at for item in burst)
    assert len(burst) == 5


def test_pivot_outside_the_burst_does_not_alert() -> None:
    occurrences = at(0, 10, 20, 30, 40, 1000)
    assert densest_window(occurrences, T0 + timedelta(seconds=1000), WINDOW, 5) == []


def test_largest_burst_containing_the_pivot_wins() -> None:
    occurrences = at(0, 10, 20, 30, 40, 50, 60, 400)
    assert len(densest_window(occurrences, T0 + timedelta(seconds=20), WINDOW, 5)) == 7


@pytest.mark.parametrize(
    ("count", "expected"),
    [(1, 70), (5, 78), (16, 100), (1000, 100)],
)
def test_risk_score_grows_with_evidence_and_is_bounded(count: int, expected: int) -> None:
    assert risk_score(BRUTE_FORCE, count) == expected


def test_risk_score_starts_at_rule_severity() -> None:
    assert risk_score(SUCCESS_AFTER_BRUTE_FORCE, 1) == 90


def test_every_rule_has_an_attack_mapping() -> None:
    techniques = {rule.mitre_technique for rule in RULES}
    assert techniques == {"T1110.001", "T1078", "T1098.007", "T1136.001"}
    assert mitre_name("T1110.001") == "Brute Force: Password Guessing"
    assert mitre_name("T9999") == "T9999"


def test_password_hash_round_trip_and_salting() -> None:
    first = hash_password("correct horse battery staple")
    second = hash_password("correct horse battery staple")
    assert first != second
    assert first.startswith("scrypt$")
    assert "correct horse" not in first
    assert verify_password("correct horse battery staple", first)
    assert not verify_password("correct horse battery stapl", first)


@pytest.mark.parametrize("stored", ["", "plain", "bcrypt$1$2$3$4$5", "scrypt$x$8$1$aa$bb"])
def test_malformed_hashes_never_verify(stored: str) -> None:
    assert not verify_password("anything", stored)


@pytest.mark.parametrize("password", ["short", "x" * 257])
def test_password_length_policy(password: str) -> None:
    with pytest.raises(ValueError, match="characters"):
        validate_new_password(password)


def test_session_tokens_are_random_and_stored_as_digests() -> None:
    token = new_session_token()
    assert token != new_session_token()
    assert len(token) >= 43
    assert token_digest(token) != token
    assert len(token_digest(token)) == 64
