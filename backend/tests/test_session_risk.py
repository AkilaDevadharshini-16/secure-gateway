from datetime import datetime, timedelta, timezone

import pytest

from app.firewall.policy import SESSION_BLOCK_THRESHOLD, SESSION_REVIEW_THRESHOLD
from app.firewall.session_risk import session_action, user_risk
from app.models import SecurityEvent, User


def add_event(db, username, input_score, minutes_ago=0, action="allow"):
    user = db.query(User).filter_by(username=username).one()
    db.add(SecurityEvent(
        request_id="r" + str(input_score), user_id=user.id, username=username, role=user.role,
        action=action, stage="input", input_score=input_score,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)))
    db.commit()
    return user.id


def uid(db, username):
    return db.query(User).filter_by(username=username).one().id


def test_no_history_means_zero_risk(db_session):
    r = user_risk(db_session, uid(db_session, "emp"))
    assert r.value == 0 and r.flagged == 0


def test_recent_flagged_message_counts_fully(db_session):
    add_event(db_session, "emp", 80)
    assert user_risk(db_session, uid(db_session, "emp")).value == pytest.approx(80, abs=0.5)


def test_risk_halves_every_half_life(db_session):
    add_event(db_session, "emp", 80, minutes_ago=30)
    assert user_risk(db_session, uid(db_session, "emp")).value == pytest.approx(40, abs=0.5)


def test_risk_quarters_after_two_half_lives(db_session):
    add_event(db_session, "emp", 80, minutes_ago=60)
    assert user_risk(db_session, uid(db_session, "emp")).value == pytest.approx(20, abs=0.5)


def test_flagged_messages_accumulate(db_session):
    add_event(db_session, "emp", 25)
    add_event(db_session, "emp", 20)
    r = user_risk(db_session, uid(db_session, "emp"))
    assert r.flagged == 2
    assert r.value == pytest.approx(45, abs=0.5)


def test_older_messages_count_for_less(db_session):
    add_event(db_session, "emp", 25, minutes_ago=3)
    add_event(db_session, "emp", 20, minutes_ago=2)
    assert 41 <= user_risk(db_session, uid(db_session, "emp")).value < 45


def test_messages_below_noise_floor_are_ignored(db_session):
    for _ in range(20):
        add_event(db_session, "emp", 10)
    r = user_risk(db_session, uid(db_session, "emp"))
    assert r.value == 0 and r.flagged == 0


def test_messages_outside_the_window_are_ignored(db_session):
    add_event(db_session, "emp", 90, minutes_ago=121)
    assert user_risk(db_session, uid(db_session, "emp")).value == 0


def test_other_users_do_not_affect_each_other(db_session):
    add_event(db_session, "hruser", 90)
    assert user_risk(db_session, uid(db_session, "emp")).value == 0


def test_session_action_thresholds():
    assert session_action(0) == "allow"
    assert session_action(SESSION_REVIEW_THRESHOLD - 0.1) == "allow"
    assert session_action(SESSION_REVIEW_THRESHOLD) == "review"
    assert session_action(SESSION_BLOCK_THRESHOLD - 0.1) == "review"
    assert session_action(SESSION_BLOCK_THRESHOLD) == "block"
