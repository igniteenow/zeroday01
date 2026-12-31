"""Browser settle: canary-poll early exit, bounded negative wait, and
first-use launch (a never-ensured browser must not silently no-op)."""

from __future__ import annotations

from zeroday.browser import Browser


class FakePage:
    def __init__(self, flag_after_polls=None):
        self.flag_after_polls = flag_after_polls
        self.polls = 0
        self.waits = []
        self.gotos = []
        self.resets = 0

    def add_init_script(self, script):
        pass

    def goto(self, url, wait_until=None, timeout=None):
        self.gotos.append(url)

    def evaluate(self, js):
        if "__ROBO_SINKS__ = []" in js:
            self.resets += 1
            return None
        self.polls += 1
        return (self.flag_after_polls is not None
                and self.polls >= self.flag_after_polls)

    def wait_for_timeout(self, ms):
        self.waits.append(ms)


def _browser_with_page(page):
    b = Browser("http://t.local")
    b._browser = object()  # _ensure_sync short-circuits as launched
    b._page = page
    return b


def test_goto_returns_early_on_canary_flag():
    page = FakePage(flag_after_polls=3)
    b = _browser_with_page(page)
    assert b._goto_sync("http://t.local/#/search?q=x", settle_ms=2000)
    # 3 polls => only 2 x 50ms waits, not the full 2s settle.
    assert sum(page.waits) == 100
    assert page.resets == 1  # stale canary state cleared pre-navigation


def test_goto_negative_visit_pays_bounded_settle():
    page = FakePage(flag_after_polls=None)
    b = _browser_with_page(page)
    assert b._goto_sync("http://t.local/#/search?q=benign", settle_ms=700)
    assert sum(page.waits) == 700


def test_goto_custom_poll_js_early_exit():
    page = FakePage(flag_after_polls=1)
    b = _browser_with_page(page)
    assert b._goto_sync("http://t.local/", settle_ms=900,
                        poll_js="() => true")
    assert sum(page.waits) == 0


def test_goto_unavailable_browser_returns_false():
    b = Browser("http://t.local")
    b._available = False  # launch already failed; must not fake success
    assert b._goto_sync("http://t.local/profile") is False
