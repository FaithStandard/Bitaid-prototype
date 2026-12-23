"""Experiment 13 — how often to review closed cases at random, and whether the rate can follow the cost
of judging (Specification §10.3).

A. Deterrence. The bloc of experiment 2h (three seats of a tier-1 panel, unanimous wrong verdict, rational
   appeals, relative momentum) against the random review at half, once and twice the published rate, with
   the review counting votes across its panels (15 of 30, 30 of 60, 60 of 90; expulsion at 72 of 90).
   Net gain per defection in units of the case value V. Open flagging is left out: it only adds detection.

B. Load. Unpaid preliminary seats per 100 closed cases beside the paid tier-1 seats, by share disputed.

C. The rate over time. Fixed at half for two years; then rate = half x (baseline ratio / ratio now), the
   ratio being the median arbitration fee over the median responder pay per case in the last six months,
   moved at most 10% per 2,016 blocks and kept between half and twice the published rate. Money is in
   satoshis, so both medians carry bitcoin's price; the review burden feeds back into the fee.
   Compared with deflating the fee by mining difficulty instead.
"""
import json
import random
import statistics

import e2h_bloc_momentum as m


def staged_review(rng, B, acc):
    diff = rng.betavariate(m.DIFF_ALPHA, m.DIFF_BETA)
    p = 0.5 + (acc - 0.5) * (1.0 - diff)
    pool = [False] * (B - 3) + [True] * (m.N - B)
    seats = rng.sample(pool, 90)
    yes = 0
    for s, need in enumerate((15, 30, 60)):
        yes += sum(1 for h in seats[s * 30:(s + 1) * 30] if h and rng.random() < p)
        if yes < need:
            return False, False
    return True, yes >= 72


m.staged_review = staged_review
out = {"deterrence": [], "load": [], "adjust": {}}

print("A. net gain per defection, in case values (below 0 = cheating loses)")
print(f"{'bloc':>5} {'acc':>5} {'V BTC':>7} | {'half':>8} {'today':>8} {'double':>8}")
for f in (0.10, 0.20, 0.25, 0.33):
    for acc in (0.95, 0.85):
        for V in (0.005, 0.05, 0.5):
            row = []
            for mult in (0.5, 1.0, 2.0):
                r = m.sim_stream(f, V, acc, rr_override=m.base_review_rate(V) * mult,
                                 n_cases=400_000 if f < 0.2 else 120_000, seed=11)
                row.append(r["net_per_defection_V"])
            out["deterrence"].append({"bloc": f, "acc": acc, "V": V, "half": row[0], "today": row[1], "double": row[2]})
            print(f"{f:5.2f} {acc:5.2f} {V:7.3f} | " + " ".join(f"{x:8.3f}" for x in row))

print("\nA2. the same, 0.05 BTC case, 95% accuracy, when wronged parties seldom appeal")
print(f"{'bloc':>5} {'appeal':>7} | {'half':>8} {'today':>8} {'double':>8}")
out["low_appeal"] = []
for f in (0.20, 0.25):
    for appeal in (0.75, 0.5, 0.25, 0.0):
        m.FRICTION = 1.0 - appeal
        row = [m.sim_stream(f, 0.05, 0.95, rr_override=0.10 * k, n_cases=120_000, seed=11)["net_per_defection_V"]
               for k in (0.5, 1.0, 2.0)]
        out["low_appeal"].append({"bloc": f, "appeal": appeal, "half": row[0], "today": row[1], "double": row[2]})
        print(f"{f:5.2f} {appeal:7.0%} | " + " ".join(f"{x:8.3f}" for x in row))
m.FRICTION = 0.05

print("\nA3. a serial cheat nobody disputes: chance at least one of n cases is reviewed (5% band)")
out["serial"] = []
for n in (10, 30, 50, 100):
    row = [round(1 - (1 - 0.05 * k) ** n, 3) for k in (0.5, 1.0, 2.0)]
    out["serial"].append({"n": n, "half": row[0], "today": row[1], "double": row[2]})
    print(f"   {n:4d} cases: " + " / ".join(f"{x:.0%}" for x in row))

print("\nB. seats per 100 closed cases: paid tier-1 seats, unpaid review seats at half / today / double (5% band)")
for d in (0.02, 0.05, 0.10, 0.20):
    paid = 100 * d * 3
    un = [100 * 0.05 * k * 3 for k in (0.5, 1, 2)]
    out["load"].append({"disputed": d, "paid": paid, "unpaid": un})
    print(f"   {d:4.0%} disputed: {paid:5.1f} paid, unpaid {un[0]:.1f} / {un[1]:.1f} / {un[2]:.1f}")


def run(cost, pay, price, difficulty=None, fake=0.0, years=8, seed=1):
    """cost, pay, price, difficulty: functions of the year. Returns the multiple of today's rate by year."""
    rng = random.Random(seed)
    per_year = 26
    mult, base, fees, pays, hist = 0.5, None, [], [], []
    for t in range(years * per_year):
        y = t / per_year
        # unpaid reviews are a cost the paid seats carry: at 5% disputed, today's rate adds as much again
        f_real = cost(y) * (1 + mult) / 1.5
        fees.append([f_real / price(y) * rng.lognormvariate(0, 0.5) for _ in range(40)])
        week = [pay(y) / price(y) * rng.lognormvariate(0, 1.0) for _ in range(120)]
        week += [min(week)] * int(len(week) * fake / (1 - fake)) if y >= 2 else []
        pays.append(week)
        win = 13
        fee_m = statistics.median(x for w in fees[-win:] for x in w)
        if difficulty:
            ratio = fee_m * difficulty(y)
        else:
            ratio = fee_m / statistics.median(x for w in pays[-win:] for x in w)
        if y >= 2:
            base = base or ratio
            want = 0.5 * base / ratio
            mult = min(max(want, mult / 1.1), mult * 1.1)
            mult = min(2.0, max(0.5, mult))
        if t % per_year == per_year - 1:
            hist.append(round(mult, 2))
    return hist


def flat(v=1.0):
    return lambda y: v


def after2(rate):
    return lambda y: rate ** max(0.0, y - 2)


print("\nC. rate as a multiple of today's, at the end of each year (years 1-2 fixed at 0.5)")
cases = {
    "nothing changes": dict(cost=flat(), pay=flat(), price=flat()),
    "bitcoin doubles every year": dict(cost=flat(), pay=flat(), price=lambda y: 2 ** y),
    "bitcoin halves every year": dict(cost=flat(), pay=flat(), price=lambda y: 0.5 ** y),
    "judging 30% cheaper a year": dict(cost=after2(0.7), pay=flat(), price=lambda y: 1.5 ** y),
    "judging 50% cheaper a year": dict(cost=after2(0.5), pay=flat(), price=lambda y: 1.5 ** y),
    "judging 30% cheaper, responders too": dict(cost=after2(0.7), pay=after2(0.7), price=flat()),
    "judging twice as dear from year 4": dict(cost=lambda y: 2.0 if y >= 4 else after2(0.5)(y), pay=flat(), price=flat()),
    "50% cheaper, 10% of cases faked with tiny pay": dict(cost=after2(0.5), pay=flat(), price=flat(), fake=0.10),
    "difficulty instead: nothing changes, x1.42 a year": dict(cost=flat(), pay=flat(), price=flat(), difficulty=lambda y: 1.42 ** y),
    "difficulty instead: judging 30% cheaper a year": dict(cost=after2(0.7), pay=flat(), price=flat(), difficulty=lambda y: 1.42 ** y),
}
for name, kw in cases.items():
    h = run(**kw)
    out["adjust"][name] = h
    print(f"   {name:50s} {h}")

json.dump(out, open("e13_review_rate.json", "w"), indent=1)
