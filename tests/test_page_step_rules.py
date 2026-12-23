"""Small rules of auth/page_step.py and auth/settle.py that need no browser."""

from __future__ import annotations

from agent_auth.auth import settle
from agent_auth.auth.page_step import Found, new_words, same_question


def found(*words: str, label: str = "Answer") -> Found:
    ask = {"kind": "question", "show": "", "inputs": [{"id": "i0", "label": label}], "choices": []}
    return Found(None, "d", "https://a.example", {"ask": ask, "seen": {"words": list(words)}})


def test_a_new_question_under_the_same_label_is_not_the_last_one_turned_down():
    pet, car = found("Security question", "First pet?"), found("Security question", "First car?")
    assert same_question(pet, car) and new_words(pet, car)
    assert not new_words(pet, pet)
    assert not new_words(pet, found("Security question", "That answer is wrong. Try again."))
    assert not new_words(pet, found("Security question", "First pet?", "One attempt left"))
    assert not new_words(found("Q?", "90 seconds left"), found("Q?", "80 seconds left"))


class Page:
    main_frame = object()

    def __init__(self):
        self.on_ = {}

    def on(self, name, does):
        self.on_[name] = does


class call:
    resource_type, method, url = "fetch", "POST", "https://a.example/api?x"

    def __init__(self, body: str = ""):
        self.post_data_buffer = body.encode()


def test_one_address_for_every_call_is_no_heartbeat():
    page = Page()
    watch = settle.watch(page)
    for i in range(6):
        page.on_["request"](r := call(f"question {i}"))
        assert watch.busy()
        page.on_["requestfinished"](r)
    for _ in range(4):
        page.on_["request"](r := call("alive"))
        page.on_["requestfinished"](r)
    page.on_["request"](call("alive"))
    assert not watch.busy()
    watch.sent()
    page.on_["request"](call("alive"))
    assert watch.busy(), "after something was sent, it counts anew"


def test_the_answer_to_what_was_sent_is_waited_for_longer(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(settle.time, "monotonic", lambda: now[0])
    for sent, busy in ((True, True), (False, False)):
        page = Page()
        watch = settle.watch(page)
        if sent:
            watch.sent()
        page.on_["request"](call())
        now[0] += settle.BACKGROUND_S + 1
        assert watch.busy() is busy and watch.asking()
        now[0] += settle.SLOW_SITE_S
        assert not watch.busy()
