"""Retry, rate-limit and failure paths against loopback fakes only.

Every provider here is an in-process HTTP server on 127.0.0.1 or a fake
session. The shared conftest fixture blocks every other socket, so a test that
tried to reach a real provider, Ollama or the internet would fail.
"""

import json
import logging

import pytest
import requests

from exposureiq.ai.chat import Chat
from exposureiq.ai.config import AIConfig, ConfigError, confirm_remote
from exposureiq.ai.policy import RateLimiter, RateLimitError
from exposureiq.ai.provider import OpenAIProvider, ProviderError, make_provider
from exposureiq.ai.service import AIService, AIUnavailable, NotConfigured
from exposureiq.ai.tools import ReadOnlyTools
from exposureiq.insight.digest import scan_digest

from test_ai_provider import FAKE_KEY, fake_server

WAIT_MESSAGE = "AI request limit reached. Wait one minute before trying again."


def remote_config(url):
    return confirm_remote(AIConfig(mode="remote", base_url=url, model="fake", api_key=FAKE_KEY), accepted=True)


def exposed_text(result, service, caplog):
    """Everything a user or a log reader could see after one request."""
    return json.dumps(result) + json.dumps(service.audit) + caplog.text


class FlakySession(requests.Session):
    """Raise a key-bearing timeout for the first posts, then use loopback."""

    def __init__(self, failures):
        super().__init__()
        self.failures = failures
        self.posts = 0

    def post(self, url, **kwargs):
        self.posts += 1
        if self.posts <= self.failures:
            raise requests.Timeout(FAKE_KEY)
        return super().post(url, **kwargs)


def test_timeout_then_success_retries_once_and_returns_the_reply(caplog):
    caplog.set_level(logging.DEBUG)
    with fake_server([200]) as (url, calls):
        session = FlakySession(failures=1)
        provider = OpenAIProvider(remote_config(url), session=session)
        response = provider.complete([{"role": "user", "content": "check"}])
        assert response.content == '{"ready":true}'
        assert session.posts == 2 and provider.attempts == 2 and len(calls) == 1
        assert calls[0]["authorization"] == "Bearer " + FAKE_KEY
    assert FAKE_KEY not in caplog.text


def test_repeated_timeouts_stop_after_one_retry_with_a_clear_message(caplog):
    caplog.set_level(logging.DEBUG)
    with fake_server([200]) as (url, calls):
        session = FlakySession(failures=5)
        provider = OpenAIProvider(remote_config(url), session=session)
        with pytest.raises(ProviderError) as error:
            provider.complete([{"role": "user", "content": "check"}])
        assert error.value.kind == "timeout" and "including after one retry" in str(error.value)
        assert session.posts == 2 and not calls
    assert error.value.__cause__ is None and error.value.__suppress_context__
    assert FAKE_KEY not in str(error.value) + caplog.text


@pytest.mark.parametrize("statuses,expected_calls", [([500], 2), ([502, 503], 2), ([503, 200], 2),
                                                     ([429], 1), ([401], 1), ([404], 1)])
def test_retries_stay_bounded_for_every_status(statuses, expected_calls):
    with fake_server(statuses, body=FAKE_KEY) as (url, calls):
        provider = OpenAIProvider(remote_config(url))
        try:
            provider.complete([{"role": "user", "content": "check"}])
        except ProviderError as error:
            assert FAKE_KEY not in str(error)
        assert len(calls) == expected_calls == provider.attempts


def test_provider_rate_limit_refuses_before_any_request():
    with fake_server([200]) as (url, calls):
        provider = OpenAIProvider(remote_config(url))
        provider.limiter = RateLimiter(limit=0)
        with pytest.raises(RateLimitError) as error:
            provider.complete([{"role": "user", "content": "check"}])
        assert str(error.value) == WAIT_MESSAGE
        assert not calls and provider.attempts == 0


def test_shared_rate_limit_stops_a_retry_without_an_extra_request():
    with fake_server([503]) as (url, calls):
        provider = OpenAIProvider(remote_config(url))
        provider.limiter = RateLimiter(limit=1)
        with pytest.raises(RateLimitError, match="Wait one minute"):
            provider.complete([{"role": "user", "content": "check"}])
        assert len(calls) == 1 and provider.attempts == 1


def test_summary_falls_back_after_repeated_5xx_and_hides_the_key(ai_scan_factory, caplog):
    caplog.set_level(logging.DEBUG)
    with fake_server([503], body=FAKE_KEY) as (url, calls):
        service = AIService(remote_config(url), use_cache=False)
        result = service.summary(ai_scan_factory())
        assert len(calls) == 2
    assert result["source"] == "template" and "using the template" in result["reason"]
    assert service.audit[0]["error_kind"] == "unavailable"
    assert service.audit[0]["error"] == "The AI provider is unavailable (5xx), including after one retry."
    assert FAKE_KEY not in exposed_text(result, service, caplog)


def test_summary_no_fallback_reports_failure_without_the_key(ai_scan_factory):
    with fake_server([500], body=FAKE_KEY) as (url, calls):
        service = AIService(remote_config(url), use_cache=False)
        with pytest.raises(AIUnavailable) as error:
            service.summary(ai_scan_factory(), no_fallback=True)
        assert len(calls) == 2
    assert "--no-fallback" in str(error.value) and FAKE_KEY not in str(error.value)
    assert FAKE_KEY not in json.dumps(service.audit)


@pytest.mark.parametrize("status,part,expected_calls", [
    (503, "unavailable (5xx), including after one retry", 2),
    (429, "AI rate limit reached (429).", 1),
    (401, "key was rejected", 1),
])
def test_chat_failure_reply_is_clear_and_never_contains_the_key(status, part, expected_calls, ai_scan_factory, caplog):
    caplog.set_level(logging.DEBUG)
    scan = ai_scan_factory()
    with fake_server([status], body=FAKE_KEY, retry_after="7") as (url, calls):
        service = AIService(remote_config(url), use_cache=False)
        result = Chat(scan_digest(scan), ReadOnlyTools(scan), service).ask("What should I fix first?")
        assert len(calls) == expected_calls
    assert result["source"] == "template" and result["retryable"]
    assert result["reason"].startswith(ProviderError(kind=result["failure_kind"]).safe_message)
    assert "I answered from your saved scan." in result["reason"]
    assert part in result["reason"] and service.audit[0]["error_kind"] == result["failure_kind"]
    assert FAKE_KEY not in exposed_text(result, service, caplog)


def test_chat_rate_limit_reply_names_the_wait_and_sends_nothing(ai_scan_factory):
    scan = ai_scan_factory()
    with fake_server([200]) as (url, calls):
        service = AIService(remote_config(url), use_cache=False)
        service.limiter = RateLimiter(limit=0)
        result = Chat(scan_digest(scan), ReadOnlyTools(scan), service).ask("What should I fix first?")
        assert not calls
    assert result["policy_refusal"] and result["reason"] == "rate limit"
    assert "wait one minute" in result["headline"]["text"]
    assert not service.audit and FAKE_KEY not in json.dumps(result)


def test_off_mode_makes_no_request_and_rejects_programmatic_chat(ai_scan_factory, monkeypatch):
    def no_request(*args, **kwargs):
        pytest.fail("Off mode must not create a provider or send a request.")

    monkeypatch.setattr(requests.Session, "post", no_request)
    monkeypatch.setattr("exposureiq.ai.chat.make_provider", no_request)
    monkeypatch.setattr("exposureiq.ai.service.make_provider", no_request)
    scan = ai_scan_factory()
    service = AIService(AIConfig(), use_cache=False)

    with pytest.raises(NotConfigured, match="not configured"):
        Chat(scan_digest(scan), ReadOnlyTools(scan), service).ask("What should I fix first?", no_fallback=True)
    with pytest.raises(NotConfigured, match="not configured"):
        service.summary(scan, no_fallback=True)
    with pytest.raises(ConfigError, match="AI is off"):
        service.test_connection()
    with pytest.raises(ConfigError, match="off"):
        make_provider(AIConfig())

    result = Chat(scan_digest(scan), ReadOnlyTools(scan), service).ask("What should I fix first?")
    assert result["source"] == "template" and result["failure_kind"] == "not_configured"
    assert not result["retryable"] and not service.audit
