"""Regression tests for the security/perf hardening pass.

Each test pins a behavior changed in response to an audit finding (numbers
below refer to that audit). Grouped in one file so the whole pass is
reviewable in one place; the units live across core/, tools/, agents/ and
api/.
"""
import httpx
import pytest

from agents.base_agent import BaseAgent
from api.routes.reports import _is_within
from core.state import (
    Finding,
    Lead,
    MissionState,
    Severity,
    Target,
    _redact,
    _redact_blob,
    is_valid_target_host,
)
from tools.base import ToolResult
from tools.crawler_tool import CrawlerTool
from tools.dalfox_tool import DalfoxTool
from tools.nikto_tool import NiktoTool
from tools.nuclei_tool import NucleiTool
from tools.sqlmap_tool import SqlmapTool

COOKIE = "PHPSESSID=abcdef123456; security=low"


def _mission(cookie: str | None = COOKIE) -> MissionState:
    return MissionState(
        mission_id="m",
        mission_name="t",
        operator="op",
        authorization_ref="A",
        target=Target(host="10.0.0.1", session_cookie=cookie),
    )


# --- Finding 7: redaction covers pairs, values, titles and nested logs ---

def test_redact_scrubs_individual_cookie_pairs_and_values():
    text = "echoed one pair PHPSESSID=abcdef123456 and the bare token abcdef123456"
    out = _redact(text, COOKIE)
    assert "abcdef123456" not in out
    assert "PHPSESSID=abcdef123456" not in out


def test_redact_keeps_short_flag_values():
    # "low" (3 chars) is below the value threshold: scrubbing it everywhere
    # would mangle unrelated text, and the pair "security=low" is already
    # redacted as a whole.
    assert "low" in _redact("the security level is low", COOKIE)


def test_redact_blob_recurses_into_nested_structures():
    blob = {"errors": [{"message": f"url with {COOKIE} inside"}], "n": 3}
    out = _redact_blob(blob, COOKIE)
    assert COOKIE not in str(out)
    assert out["n"] == 3


def test_add_finding_redacts_title_and_all_text_fields():
    state = _mission()
    state.add_finding(
        Finding(
            title=f"leak {COOKIE}",
            severity=Severity.LOW,
            description=f"desc {COOKIE}",
            affected_component=f"comp {COOKIE}",
            evidence=f"evidence {COOKIE}",
            discovered_by="x",
        )
    )
    f = state.findings[0]
    for field in (f.title, f.description, f.affected_component, f.evidence):
        assert COOKIE not in field


def test_add_lead_redacts_title_and_rationale():
    state = _mission()
    state.add_lead(Lead(title=f"t {COOKIE}", rationale=f"r {COOKIE}", source="s", confidence=0.5))
    lead = state.leads[0]
    assert COOKIE not in lead.title and COOKIE not in lead.rationale


def test_add_error_redacts_message():
    state = _mission()
    state.add_error("agent", f"boom at http://h/?c={COOKIE}")
    assert COOKIE not in state.errors[-1]["message"]


# --- Finding 20: target_host grammar ---

@pytest.mark.parametrize("host", ["10.0.0.1", "example.com", "a.b.c.example.co.uk", "::1", "2001:db8::1"])
def test_is_valid_target_host_accepts_hosts_and_ips(host):
    assert is_valid_target_host(host)


@pytest.mark.parametrize(
    "host",
    ["", "   ", "http://example.com", "example.com/admin", "a b", "example.com?x=1", "-oN/x", "evil\x00.com", "u@h"],
)
def test_is_valid_target_host_rejects_url_shaped_and_bad_input(host):
    assert not is_valid_target_host(host)


# --- Finding 11: LLM field coerced to a list before iteration ---

@pytest.mark.parametrize("value", [5, "a string", None, {"k": "v"}])
def test_as_list_coerces_non_list_to_empty(value):
    assert BaseAgent._as_list(value) == []


def test_as_list_keeps_a_real_list():
    assert BaseAgent._as_list(["a", "b"]) == ["a", "b"]


# --- Finding 6: sqlmap needs an injection point, not just the phrase ---

def _tool_result(stdout: str) -> ToolResult:
    return ToolResult(tool="t", command=["t"], returncode=0, stdout=stdout, stderr="", success=True)


def test_sqlmap_not_vulnerable_without_injection_point():
    parsed = SqlmapTool().parse_output(_tool_result("the target is vulnerable (maybe?)"))
    assert parsed["vulnerable"] is False


def test_sqlmap_vulnerable_with_injection_point():
    stdout = "Parameter: id (GET)\n    Type: boolean-based blind\nthe parameter is vulnerable"
    parsed = SqlmapTool().parse_output(_tool_result(stdout))
    assert parsed["vulnerable"] is True
    assert parsed["injection_points"]


# --- Finding 15: dalfox/nuclei reject junk records ---

def test_dalfox_skips_non_object_lines_and_empty_verified():
    stdout = "\n".join(
        [
            "42",  # valid JSON, not an object - must not abort the parse
            '{"type":"V"}',  # verified but no evidence - dropped
            '{"type":"V","param":"q","payload":"<script>"}',  # real one - kept
        ]
    )
    parsed = DalfoxTool().parse_output(_tool_result(stdout))
    assert parsed["vulnerable"] is True
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["param"] == "q"


def test_nuclei_skips_empty_and_non_object_records():
    stdout = "\n".join(["{}", "7", '{"template-id":"x","info":{"severity":"high","name":"X"}}'])
    parsed = NucleiTool().parse_output(_tool_result(stdout))
    assert len(parsed["matches"]) == 1
    assert parsed["matches"][0]["template_id"] == "x"


# --- Finding 13: nikto run metadata is not a finding ---

def test_nikto_drops_run_metadata_but_keeps_real_items():
    stdout = (
        "+ Target IP:          10.0.0.1\n"
        "+ Target Hostname:    host\n"
        "+ Start Time:         2026-01-01\n"
        "+ 8 item(s) reported on remote host\n"
        "+ End Time:           2026-01-01\n"
        "+ /admin/: Admin login page found.\n"
    )
    parsed = NiktoTool().parse_output(_tool_result(stdout))
    assert parsed["items"] == ["/admin/: Admin login page found."]


def test_nikto_clean_scan_yields_no_items():
    stdout = "+ Target IP:          10.0.0.1\n+ 0 item(s) reported on remote host\n"
    assert NiktoTool().parse_output(_tool_result(stdout))["items"] == []


# --- Finding 1: crawler never follows a redirect off the authorized origin ---

@pytest.mark.asyncio
async def test_crawler_does_not_follow_cross_origin_redirect():
    seen_hosts: list[str] = []
    seen_cookies: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        seen_cookies.append(request.headers.get("cookie"))
        if request.url.host == "target" and request.url.path == "/":
            return httpx.Response(302, headers={"location": "http://evil.example/secret"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html></html>")

    transport = httpx.MockTransport(handler)
    await CrawlerTool().crawl("http://target/", cookie="SID=secretsession", transport=transport)

    assert "evil.example" not in seen_hosts  # off-origin redirect never fetched
    assert all(h == "target" for h in seen_hosts)
    # ...and the cookie therefore never left the authorized origin.
    assert all(c is None or "target" for c in seen_cookies)


@pytest.mark.asyncio
async def test_crawler_follows_same_origin_redirect():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "http://target/moved"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html></html>")

    transport = httpx.MockTransport(handler)
    result = await CrawlerTool().crawl("http://target/", transport=transport)
    assert "http://target/moved" in result.visited


@pytest.mark.asyncio
async def test_crawler_skips_body_over_the_byte_cap():
    big = "<html><body>" + ("x" * 5000) + '<a href="/p?z=1">l</a></body></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, text=big)

    transport = httpx.MockTransport(handler)
    result = await CrawlerTool().crawl("http://target/", max_response_bytes=100, transport=transport)
    assert not any("z=1" in u for u in result.urls_with_params)


# --- Finding 19: report download path containment ---

def test_is_within_accepts_contained_path(tmp_path):
    d = str(tmp_path)
    assert _is_within(d, str(tmp_path / "report.html"))


def test_is_within_rejects_escaping_path(tmp_path):
    d = str(tmp_path / "reports")
    assert not _is_within(d, str(tmp_path / "etc" / "passwd"))


# --- Finding 1 (perf): global concurrent-mission cap returns 429 ---

@pytest.mark.asyncio
async def test_create_mission_returns_429_at_capacity():
    from httpx import ASGITransport, AsyncClient

    from core.config import get_settings
    from main import app

    settings = get_settings()
    original = settings.max_concurrent_missions
    settings.max_concurrent_missions = 0  # any new mission is over capacity
    try:
        async with app.router.lifespan_context(app):
            transport = ASGITransport(app=app)
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                r = await client.post(
                    "/api/missions",
                    json={
                        "mission_name": "t",
                        "operator": "op",
                        "target_host": "10.0.0.1",
                        "authorization_ref": "A",
                    },
                )
                assert r.status_code == 429
    finally:
        settings.max_concurrent_missions = original
