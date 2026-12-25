"""The Streamlit pages must open and run without an exception. The API is replaced by the in-process app."""
from pathlib import Path

import pytest
import requests
from fastapi.testclient import TestClient

from api.main import app

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")


@pytest.fixture
def page(monkeypatch):
    api = TestClient(app)
    path = lambda url: "/" + url.split("/", 3)[3]
    monkeypatch.setattr(requests, "post", lambda url, json, headers, timeout: api.post(path(url), json=json, headers=headers))
    monkeypatch.setattr(requests, "get", lambda url, headers, timeout: api.get(path(url), headers=headers))
    return AppTest.from_file(APP, default_timeout=60).run()


def test_every_mode_opens(page):
    modes = page.sidebar.radio[0].options
    assert len(modes) == 4
    for mode in modes:
        page.sidebar.radio[0].set_value(mode).run()
        assert not page.exception, mode


@pytest.mark.parametrize("kind", ["UPI Transaction", "Voice Call", "Text Message", "Unified Cross-Modal"])
def test_every_manual_check_shows_a_result(page, kind):
    page.sidebar.radio[0].set_value("Manual Test").run()
    next(s for s in page.selectbox if s.label == "Test Type").set_value(kind).run()
    page.button[len(page.button) - 1].click().run()
    assert not page.exception
    assert any("Second opinion" in m.value for m in page.markdown)
