"""Knowledge base (3.29.0): data model of a visual SOP (standard operating procedure).

Pure Python on purpose: the portal reads it to show the guides, and tools/kb-screens/capture.py reads the same
file to take the annotated screenshots, so the text and the pictures can never drift apart.

A SOP is a title, who may use it (any of `perms`), and a list of steps. A `Shot` in the list starts a new
picture: the plain-text steps that follow it are explained by that picture, and its `marks` put a numbered red
box on the page element of each step (step number -> CSS / Playwright selector). Step numbers run through the
whole SOP (1, 2, 3 ... across pictures).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Shot:
    url: str | None = None                 # page to open first (None: stay on the page the previous shot left)
    do: list = field(default_factory=list)      # actions before the picture (fill in example values, open a menu)
    marks: dict = field(default_factory=dict)   # step number -> selector (str) or several selectors (list)
    then: list = field(default_factory=list)    # actions after the picture (e.g. press Save so later guides have data)
    clip: str | None = None                # crop the picture to this element (default: the browser window)
    full: bool = False                     # whole page instead of the browser window
    width: int = 1280                      # browser window width for this picture (e.g. 412 = a phone)
    height: int = 760
    login: tuple | None = None             # (user, password): sign in as someone else first; ("", "") = signed out
    caption: str = ""                      # one line under the picture


@dataclass
class SOP:
    module: str          # start (getting started) | admin | ruddho | sutra | boraddo | shutro
    slug: str
    title: str
    summary: str
    perms: list          # shown to users holding ANY of these (empty = every signed-in user)
    steps: list          # Shot or str (Markdown-lite: **bold**, `code`, *italic*)
    pages: list = field(default_factory=list)    # URL prefixes where the "?" help menu offers this guide
    need: list = field(default_factory=list)     # "Before you start" bullets
    result: str = ""                             # what the user sees when it worked
    tips: list = field(default_factory=list)     # "Good to know / if something goes wrong" bullets
    related: list = field(default_factory=list)  # other slugs of the same module ("module/slug" for another one)
    level: str = "basic"                         # basic | advanced (shown as a badge)

    # ---- helpers used by the portal and the capture tool
    def sections(self) -> list[dict]:
        """[{"shot": Shot | None, "index": n (1-based picture number) or 0, "steps": [(number, text), ...]}]"""
        out: list[dict] = []
        cur = {"shot": None, "index": 0, "steps": []}
        n_shot = n_step = 0
        for s in self.steps:
            if isinstance(s, Shot):
                if cur["shot"] is not None or cur["steps"]:
                    out.append(cur)
                n_shot += 1
                cur = {"shot": s, "index": n_shot, "steps": []}
            else:
                n_step += 1
                cur["steps"].append((n_step, s))
        if cur["shot"] is not None or cur["steps"]:
            out.append(cur)
        return out

    def shots(self) -> list[Shot]:
        return [s for s in self.steps if isinstance(s, Shot)]

    def image(self, index: int) -> str:
        return f"kb/{self.module}/{self.slug}-{index}.webp"

    def meta_file(self) -> str:
        """Marks of every picture (positions, kind, typed value) for the animated player (3.31.0)."""
        return f"kb/{self.module}/{self.slug}.json"

    @property
    def key(self) -> str:
        return f"{self.module}/{self.slug}"

    def step_count(self) -> int:
        return sum(1 for s in self.steps if not isinstance(s, Shot))


# Actions (tuples) understood by the capture tool:
#   ("goto", url) ("click", sel) ("fill", sel, text) ("select", sel, value-or-label) ("check", sel) ("uncheck", sel)
#   ("press", sel, key) ("hover", sel) ("wait", ms) ("waitfor", sel) ("eval", js) ("scroll", sel)
#   ("upload", sel, filename, text) ("fake_agent", host_name) ("agent_sync", host_name) ("reload_until", sel)
def click(sel): return ("click", sel)
def fill(sel, text): return ("fill", sel, text)
def select(sel, value): return ("select", sel, value)
def check(sel): return ("check", sel)
def goto(url): return ("goto", url)
def wait(ms): return ("wait", ms)
def js(code): return ("eval", code)
def press(sel, key): return ("press", sel, key)
