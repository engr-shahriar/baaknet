"""Knowledge base catalogue: every SOP of every module, in the order they are listed (3.29.0)."""
from __future__ import annotations

from .model import SOP
from . import sops_admin, sops_boraddo, sops_ruddho, sops_shutro, sops_sutra

# "start" = Getting started (guides for every user: sign in, account, bell, dashboard), apart from Administration
# since 3.31.0 so that the Administration knowledge base is only for people with an Administration permission.
MODULE_ORDER = ["start", "admin", "ruddho", "sutra", "boraddo", "shutro"]
SOPS: list[SOP] = [*sops_admin.SOPS, *sops_ruddho.SOPS, *sops_sutra.SOPS, *sops_boraddo.SOPS, *sops_shutro.SOPS]
BY_KEY: dict[str, SOP] = {s.key: s for s in SOPS}



def by_module(module: str) -> list[SOP]:
    return [s for s in SOPS if s.module == module]


def capture_order() -> list[SOP]:
    """Order for tools/kb-screens/capture.py: users and roles first, then each module (earlier guides make the
    demo data later ones show). Sign-in last, so the capture tool stays signed in."""
    first = [BY_KEY[k] for k in ("admin/add-user", "admin/create-role", "admin/user-groups")]
    mods = [s for s in SOPS if s.module not in ("admin", "start")]
    for k in ("boraddo/prefixes", "shutro/stakeholders"):   # the pool / the stakeholder list first
        mods.remove(BY_KEY[k])
        mods.insert(next(i for i, s in enumerate(mods) if s.module == k.split("/")[0]), BY_KEY[k])
    admin = [s for s in SOPS if s.module in ("admin", "start") and s not in first and s.key != "start/sign-in"]
    return first + mods + admin + [BY_KEY["start/sign-in"]]
