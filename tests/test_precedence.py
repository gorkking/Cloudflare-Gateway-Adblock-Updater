import os
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

os.environ.setdefault("CLOUDFLARE_API_TOKEN", "test-token")
os.environ.setdefault("CLOUDFLARE_ACCOUNT_ID", "test-account")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import update_gateway as ug


CONFLICT = {
    "result": None,
    "success": False,
    "errors": [{"code": 2011, "message": "A rule with this precedence already exists."}],
    "messages": [],
}


def rules():
    return [
        {"id": "custom", "name": "Block Security Threats", "precedence": 10000, "enabled": True},
        {"id": "pro", "name": "Hagezi Pro++", "precedence": 10500, "enabled": True, "description": "Version: old"},
        {"id": "dyn", "name": "Hagezi-DynDNS", "precedence": 20000, "enabled": True},
    ]


def test_existing_policy_keeps_precedence_when_target_is_occupied():
    existing = {"id": "pro", "name": "Hagezi Pro++", "precedence": 10500}
    assert ug.choose_precedence(10000, rules(), existing) == 10500


def test_existing_policy_uses_configured_precedence_when_free():
    existing = {"id": "pro", "name": "Hagezi Pro++", "precedence": 10500}
    free_rules = [r for r in rules() if r["id"] != "custom"]
    assert ug.choose_precedence(10000, free_rules, existing) == 10000


def test_existing_policy_keeps_its_own_precedence():
    existing = {"id": "pro", "name": "Hagezi Pro++", "precedence": 10000}
    own = [{"id": "pro", "name": "Hagezi Pro++", "precedence": 10000}]
    assert ug.choose_precedence(10000, own, existing) == 10000


def test_new_policy_steps_to_nearest_free_precedence():
    occupied_rules = rules() + [{"id": "x", "name": "Other", "precedence": 30000}]
    assert ug.choose_precedence(30000, occupied_rules, None) == 30001
    assert ug.choose_precedence(10000, rules(), None) == 10001


def test_next_free_skips_a_run_of_occupied_values():
    assert ug.next_free_precedence(30000, {30000, 30001, 30002}) == 30003


def test_detects_409_code_2011():
    assert ug.is_precedence_conflict(409, CONFLICT) is True
    assert ug.is_precedence_conflict(409, {"errors": [{"code": 1, "message": "nope"}]}) is False
    assert ug.is_precedence_conflict(400, CONFLICT) is False


def test_precedence_mismatch_does_not_force_update_when_target_occupied(monkeypatch):
    monkeypatch.setattr(ug, "Fresh_Start", False)
    monkeypatch.setattr(ug, "CHECK_VERSIONS", True)
    monkeypatch.setattr(ug, "fetch_blocklist_version", lambda *a, **k: "same")
    policy_rules = rules()
    policy_rules[1]["description"] = "Block domains, Version: same"
    should, _, reason = ug.should_update_filter(
        {"name": "Hagezi Pro++", "url": "https://example.invalid", "priority": 10000},
        policy_rules,
    )
    assert should is False
    assert reason == "Version unchanged"


def test_put_retries_after_409_2011_without_touching_other_rules(monkeypatch):
    calls = []

    async def fake_request(session, method, url, data=None):
        calls.append((method, url, dict(data)))
        if data["precedence"] == 10000:
            return {"status": 409, "data": CONFLICT}
        return {"status": 200, "data": {"success": True}}

    monkeypatch.setattr(ug, "async_api_request", fake_request)
    monkeypatch.setattr(ug, "_refresh_rules", lambda cached: rules())

    existing = {"id": "pro", "name": "Hagezi Pro++", "precedence": 10500}
    payload = {"name": "Hagezi Pro++", "precedence": 10000}
    assert ug._put_policy_avoiding_precedence_conflict(existing, payload, rules()) is True
    assert [c[0] for c in calls] == ["PUT", "PUT"]
    assert calls[0][2]["precedence"] == 10000
    assert calls[1][2]["precedence"] == 10500
    assert all("/rules/pro" in c[1] for c in calls)
    assert all(c[0] != "DELETE" for c in calls)


def test_post_retries_after_409_2011_with_next_free_precedence(monkeypatch):
    calls = []

    def fake_request(method, url, data=None, **kwargs):
        calls.append((method, dict(data)))
        resp = Mock()
        if data["precedence"] == 30000:
            resp.status_code = 409
            resp.json.return_value = CONFLICT
            resp.text = "conflict"
        else:
            resp.status_code = 200
            resp.json.return_value = {"success": True, "result": {"id": "new"}}
            resp.text = "ok"
        return resp

    monkeypatch.setattr(ug, "api_request", fake_request)
    monkeypatch.setattr(
        ug,
        "_refresh_rules",
        lambda cached: rules() + [{"id": "other", "name": "Taken", "precedence": 30000}],
    )
    payload = {"name": "Hagezi DoH/VPN", "precedence": 30000}
    assert ug._post_policy_avoiding_precedence_conflict(payload, rules()) is True
    assert [c[1]["precedence"] for c in calls] == [30000, 30001]
    assert all(c[0] == "POST" for c in calls)


def test_missing_location_does_not_abort_policy_write(monkeypatch):
    monkeypatch.setattr(ug, "get_location_id_by_name", lambda name: None)
    captured = {}

    def fake_post(payload, cached):
        captured["payload"] = payload
        return True

    monkeypatch.setattr(ug, "_post_policy_avoiding_precedence_conflict", fake_post)
    ok = ug.update_policy_for_filter(
        {"name": "Hagezi DoH/VPN", "priority": 30000, "location_ids": ["Home-Router"]},
        ["list-1"],
        10,
        rules(),
        "v1",
    )
    assert ok is True
    assert "dns.location" not in captured["payload"]["traffic"]
    assert "list-1" in captured["payload"]["traffic"]
    assert captured["payload"]["precedence"] == 30000
