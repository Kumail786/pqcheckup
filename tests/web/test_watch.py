"""Continuous monitoring: the watch form, webhook guards, the re-check pass, and unsubscribe."""

from __future__ import annotations

import pytest

from pqcheckup import serialization
from pqcheckup.models import TargetSpec
from pqcheckup.web import notify
from tests.web.conftest import Web


# --------------------------------------------------------------------------- webhook guards
def test_check_webhook_url_rejects_non_https() -> None:
    with pytest.raises(notify.WebhookError):
        notify.check_webhook_url("http://hooks.example.com/x", timeout_s=2.0)


def test_check_webhook_url_rejects_private_address() -> None:
    with pytest.raises(notify.WebhookError):
        notify.check_webhook_url("https://10.0.0.1/hook", timeout_s=2.0)


def test_check_webhook_url_rejects_nonstandard_port() -> None:
    # Port is checked before any DNS, so an attacker cannot aim the POST at an arbitrary port.
    for url in ("https://hooks.example.com:8080/x", "https://hooks.example.com:22/x"):
        with pytest.raises(notify.WebhookError):
            notify.check_webhook_url(url, timeout_s=2.0)


def test_post_webhook_blocks_literal_private_target() -> None:
    # Full send path: a literal private/loopback IP is refused at resolve, never connected to.
    with pytest.raises(notify.WebhookError):
        notify.post_webhook("https://127.0.0.1/hook", {"text": "x"}, timeout_s=2.0)
    with pytest.raises(notify.WebhookError):
        notify.post_webhook("https://169.254.169.254/latest", {"text": "x"}, timeout_s=2.0)


def test_post_webhook_pins_and_rechecks_the_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    # Defence-in-depth against DNS rebinding: even if resolve() handed back a private pinned IP,
    # open_tcp re-checks the pinned address and refuses to connect to it.
    from pqcheckup.models import ResolvedTarget

    poisoned = ResolvedTarget(host="rebind.example", ip="169.254.169.254", port=443)
    monkeypatch.setattr(notify, "resolve", lambda *a, **k: poisoned)
    with pytest.raises(notify.WebhookError):
        notify.post_webhook("https://rebind.example/hook", {"text": "x"}, timeout_s=2.0)


def test_grade_change_payload_carries_slack_and_discord_text() -> None:
    p = notify.grade_change_payload(
        "example.org",
        "A",
        "C",
        result_url="https://pqcheckup.com",
        stop_url="https://x/stop",
        deadline=None,
    )
    assert p["text"] == p["content"]
    assert "dropped from grade A to C" in str(p["text"])
    assert p["old_grade"] == "A" and p["new_grade"] == "C"


# --------------------------------------------------------------------------- subscribe flow
def _watch_ids(web: Web) -> list[str]:
    with web.ctx.db.connect() as conn:
        return [r[0] for r in conn.execute("SELECT id FROM watches").fetchall()]


def _set_last_grade(web: Web, watch_id: str, grade: str) -> None:
    with web.ctx.db.connect() as conn:
        conn.execute("UPDATE watches SET last_grade = ? WHERE id = ?", (grade, watch_id))


def test_subscribe_creates_watch_and_pings(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        notify, "post_webhook", lambda url, payload, **kw: sent.append((url, payload))
    )
    resp = web.post(
        "/watch",
        {
            "domain": "example.org",
            "port": "443",
            "webhook_url": "https://hooks.slack.com/services/abc",
        },
    )
    assert resp.status_code == 303, resp.text[:400]
    assert resp.headers["location"] == "/watch/thanks"
    assert web.ctx.db.count_active_watches() == 1
    assert len(sent) == 1
    url, payload = sent[0]
    assert url == "https://hooks.slack.com/services/abc"
    assert payload["event"] == "watch_confirmed"
    assert "example.org" in str(payload["text"])


def test_subscribe_with_unreachable_webhook_creates_nothing(
    web: Web, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(url: str, payload: dict, **kw: object) -> None:
        raise notify.WebhookDeliveryError("the webhook did not accept the message")

    monkeypatch.setattr(notify, "post_webhook", boom)
    resp = web.post(
        "/watch",
        {"domain": "example.org", "port": "443", "webhook_url": "https://hooks.slack.com/nope"},
    )
    assert resp.status_code == 400
    # The specific delivery outcome is not leaked back (no oracle); a generic message is shown.
    assert "deliver a confirmation" in resp.text
    assert "did not accept" not in resp.text
    assert web.ctx.db.count_active_watches() == 0


def test_subscribe_requires_webhook(web: Web) -> None:
    resp = web.post("/watch", {"domain": "example.org", "port": "443", "webhook_url": ""})
    assert resp.status_code == 400
    assert "paste a webhook URL" in resp.text
    assert web.ctx.db.count_active_watches() == 0


def test_result_page_offers_a_watch(web: Web) -> None:
    scan_id = web.scan_id()
    text = web.client.get(f"/r/{scan_id}").text
    assert "Watch this site" in text
    assert 'action="/watch"' in text


# --------------------------------------------------------------------------- re-check pass
def _make_watch(web: Web, *, host: str = "example.org") -> str:
    jobs = web.ctx.jobs
    options = jobs.endpoint_options(
        TargetSpec(host=host, port=443), ssh=False, frameworks=(), shelf_life_years=None
    )
    watch_id = "watch-" + host.replace(".", "-")
    web.ctx.db.create_watch(
        watch_id=watch_id,
        target=f"{host}:443",
        ssh=False,
        options_json=serialization.dumps(options, indent=None),
        webhook_url="https://hooks.slack.com/services/abc",
        created_at=web.ctx.iso_now(),
    )
    return watch_id


def test_monitor_baseline_records_grade_without_alert(
    web: Web, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[object] = []
    monkeypatch.setattr(notify, "post_webhook", lambda *a, **k: sent.append(a))
    watch_id = _make_watch(web)
    counts = web.ctx.jobs.monitor_once()
    assert counts["watches_checked"] == 1
    assert counts["watch_alerts"] == 0
    assert sent == []  # first check only sets the baseline
    assert web.ctx.db.get_watch(watch_id).last_grade == "B"  # fake scanner's grade


def test_monitor_alerts_on_grade_change(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict] = []
    monkeypatch.setattr(notify, "post_webhook", lambda url, payload, **kw: sent.append(payload))
    watch_id = _make_watch(web)
    _set_last_grade(web, watch_id, "A")  # was A, scanner now reports B -> change
    counts = web.ctx.jobs.monitor_once()
    assert counts["watch_alerts"] == 1
    assert len(sent) == 1
    assert sent[0]["event"] == "grade_change"
    assert sent[0]["old_grade"] == "A" and sent[0]["new_grade"] == "B"
    assert web.ctx.db.get_watch(watch_id).last_grade == "B"


def test_monitor_silent_when_grade_unchanged(web: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[object] = []
    monkeypatch.setattr(notify, "post_webhook", lambda *a, **k: sent.append(a))
    watch_id = _make_watch(web)
    _set_last_grade(web, watch_id, "B")  # already B, scanner reports B -> no change
    counts = web.ctx.jobs.monitor_once()
    assert counts["watch_alerts"] == 0
    assert sent == []


def test_monitor_disabled_does_nothing(web: Web) -> None:
    import dataclasses

    from pqcheckup.web.jobs import JobManager

    _make_watch(web)
    off = dataclasses.replace(web.ctx.settings, monitor_enabled=False)
    jobs = JobManager(off, web.ctx.db, web.scanner)
    assert jobs.monitor_once() == {}


def test_webhook_failure_counts_down_and_does_not_advance_baseline(
    web: Web, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: object, **k: object) -> None:
        raise notify.WebhookError("gone")

    monkeypatch.setattr(notify, "post_webhook", boom)
    watch_id = _make_watch(web)
    _set_last_grade(web, watch_id, "A")  # change pending
    web.ctx.jobs.monitor_once()
    row = web.ctx.db.get_watch(watch_id)
    assert row.fail_count == 1
    assert row.last_grade == "A"  # not advanced, so the change still alerts next pass


# --------------------------------------------------------------------------- unsubscribe
def test_stop_deactivates_watch(web: Web) -> None:
    watch_id = _make_watch(web)
    assert web.ctx.db.count_active_watches() == 1
    resp = web.client.get(f"/watch/{watch_id}/stop")
    assert resp.status_code == 200
    assert "Watch stopped" in resp.text
    assert web.ctx.db.count_active_watches() == 0


def test_stop_unknown_token_is_graceful(web: Web) -> None:
    resp = web.client.get("/watch/unknowntoken123/stop")
    assert resp.status_code == 200
    assert "Nothing to stop" in resp.text


def test_optout_removes_watches(web: Web) -> None:
    _make_watch(web, host="example.org")
    assert web.ctx.db.count_active_watches() == 1
    assert web.ctx.db.delete_watches_for_domain("example.org") == 1
    assert web.ctx.db.count_active_watches() == 0
