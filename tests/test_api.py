import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from baz import api


def test_parallel_agents_never_pass_the_limit(tmp_path):
    ledger = tmp_path / "slots.db"
    began = time.time()

    def take(_):
        api.wait(ledger, limit=5, window=1.0)
        return time.time()

    with ThreadPoolExecutor(12) as pool:
        times = sorted(pool.map(take, range(18)))
    # 18 requests at 5 a second need three full waits; the seventh is never within a window of the first.
    assert times[-1] - began >= 2.9
    assert all(later - first > 0.8 for first, later in zip(times, times[5:], strict=False))


def test_old_slots_are_forgotten(tmp_path):
    ledger = tmp_path / "slots.db"
    for _ in range(3):
        api.wait(ledger, limit=3, window=0.2)
    time.sleep(0.25)
    assert api.wait(ledger, limit=3, window=0.2) < 0.15
    assert sqlite3.connect(ledger).execute("SELECT count(*) FROM slots").fetchone() == (1,)


def typing(monkeypatch, saved=None, **values):
    for name in ("BAZ_LLM", "LLM_API_BASE", "LLM_API_KEY", "LLM_RPM", *api.ROLES):
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(api, "saved_in_windows", lambda name: (saved or {}).get(name, ""))
    monkeypatch.setattr(api, "setting", lambda name, default="": {"GATEWAY_API_KEY": "saved-key"}.get(name, default))


def test_typed_models_reach_every_role(monkeypatch):
    typing(monkeypatch, BAZ_LLM="openai/stealth/tinsel-alpha", BAZ_LLM_REVIEWER="z-ai/glm-5.4",
           LLM_API_BASE="https://openrouter.ai/api/v1", LLM_API_KEY="k", LLM_RPM="20")
    config, summary = api.settings()
    assert config["model"] == config["modelOverrides"]["claude-opus-5"] == "stealth/tinsel-alpha"
    assert config["modelOverrides"]["claude-opus-5-6"] == "z-ai/glm-5.4"
    assert config["env"]["ANTHROPIC_BASE_URL"] == "https://openrouter.ai/api"
    assert "at most 15 " in summary
    assert api.model_id("openai/gpt-6-luna") == "openai/gpt-6-luna"


def test_the_older_baz_variables_are_ignored(monkeypatch):
    old = {"BAZ_LLM": "openai/nvidia/x", "LLM_API_BASE": "https://old.example/v1", "LLM_API_KEY": "old"}
    typing(monkeypatch, saved=old, **old)
    config, _ = api.settings()
    assert "nvidia" not in str(config)
    assert "old.example" not in str(config)


def test_a_key_never_goes_to_the_wrong_provider(monkeypatch):
    for half in ({"LLM_API_BASE": "https://new.example/v1"}, {"LLM_API_KEY": "new"}):
        typing(monkeypatch, BAZ_LLM="a/b", **half)
        with pytest.raises(SystemExit):
            api.settings()
