"""NRD demonstration without waiting a week.

A live resolver returns 0 from NRD for its first 7 days (the cold-start
guard: everything looks new to a resolver that has seen nothing). This
script drives the real NewDomainModule with simulated timestamps, as if the
resolver had been observing for 40 days, and shows the score for domains
first seen at different ages.

usage:  python tools/demo_nrd.py
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.modules.base import QueryContext          # noqa: E402
from engine.modules.nrd import NewDomainModule        # noqa: E402
from feeds.first_seen import FirstSeenStore           # noqa: E402

DAY = 86400.0
now = time.time()
# the resolver started observing 40 days ago, so the 7-day warm-up is over
nrd = NewDomainModule(first_seen=FirstSeenStore(started_at=now - 40 * DAY))

# domains first seen at different ages
history = {"old-site.example": 35, "month-old.example": 25,
           "two-weeks.example": 14, "five-days.example": 5}
for domain, days in history.items():
    nrd.first_seen.observe(domain, now=now - days * DAY)

print(f"{'domain':24s} {'first seen':>12s} {'NRD score':>10s}  rule")
for domain in ["brand-new.example", *history]:
    ctx = QueryContext(qname=domain, qtype="A", client_id="demo", timestamp=now)
    res = nrd.evaluate(ctx)
    age = res.features["observed_age_s"] / DAY
    rule = ("<= 7 days -> 1.0" if age <= 7 else
            ">= 30 days -> 0.0" if age >= 30 else "linear between 7 and 30 days")
    print(f"{domain:24s} {age:9.1f} d  {res.score:10.3f}  {rule}"
          f"{'  (warming up)' if res.features['warming_up'] else ''}")
