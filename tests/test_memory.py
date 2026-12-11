"""mission_to_dict/mission_from_dict must round-trip faithfully -

a field forgotten in either direction gets silently lost on the first
reload from the database. The one deliberate exception is the session
cookie: it is a live credential kept in memory only and never persisted
(audit finding 4), so it must NOT survive serialization.
"""
import json

from core.memory import mission_from_dict, mission_to_dict
from core.state import MissionState, Target


def test_session_cookie_is_never_persisted():
    cookie = "PHPSESSID=abc123def456; security=low"
    mission = MissionState(
        mission_id="m1",
        mission_name="t",
        operator="op",
        authorization_ref="A",
        target=Target(host="10.0.0.1", session_cookie=cookie),
    )
    data = mission_to_dict(mission)
    # The raw cookie value must appear nowhere in the serialized snapshot,
    # only a boolean saying an authenticated session was supplied.
    assert cookie not in json.dumps(data)
    assert data["target"]["authenticated"] is True
    assert "session_cookie" not in data["target"]
    # And a reload from storage never resurrects it.
    restored = mission_from_dict(data)
    assert restored.target.session_cookie is None


def test_authenticated_flag_survives_reload_even_though_cookie_does_not():
    # The cookie is dropped on serialization, but a reloaded mission must
    # still report that it was authenticated (audit review follow-up).
    mission = MissionState(
        mission_id="m3",
        mission_name="t",
        operator="op",
        authorization_ref="A",
        target=Target(host="10.0.0.1", session_cookie="PHPSESSID=abcdef123456"),
    )
    restored = mission_from_dict(mission_to_dict(mission))
    assert restored.target.session_cookie is None
    assert restored.target.authenticated is True


def test_session_cookie_defaults_to_none_when_absent():
    mission = MissionState(
        mission_id="m2", mission_name="t", operator="op", authorization_ref="A", target=Target(host="10.0.0.1")
    )
    restored = mission_from_dict(mission_to_dict(mission))
    assert restored.target.session_cookie is None
