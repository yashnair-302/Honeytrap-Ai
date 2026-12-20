"""Gemini is used only with a model and a key; otherwise every agent keeps to its rules."""

from agents.models import LanguageModel


def test_gemini_without_a_key_falls_back_to_rules(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_MODEL_ID", "gemini-2.5-flash")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_KEY_PARAMETER", raising=False)
    model = LanguageModel.from_environment()
    assert not model.available
    assert model.status()["mode"] == "deterministic"


def test_gemini_with_a_key_is_named_as_gemini(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_MODEL_ID", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-real")
    model = LanguageModel.from_environment()
    assert model.available
    assert model.status()["mode"] == "gemini"
    assert "Google Gemini" in model.label
