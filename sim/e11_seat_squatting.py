#!/usr/bin/env python3
"""
e11_seat_squatting.py — Economic & game-theory simulation for PR #48 (§5.2, §11.5):
  1. Aggressor squatting & GPS spoofing (thin vs. dense neighborhoods)
  2. Honest responder EV under breakdowns, Tor/cell dropouts, and RF jamming
     across forfeiture levels (5%, 25%, 50%, 100%) and excuse-panel strictness
  3. Malicious baiting caller + RF jammer (100% to caller vs. §12 split)
  4. Accept -> Release address harvesting by fresh-key stalkers

Standard library only, seeded for reproducibility.
"""

import math
import random
from dataclasses import dataclass

SEED = 20261201
SEATS = 5
BOND = 1.0                 # 1.0 exposure bond unit (e.g. $200)
LOSER_PAYS_FEE = 0.05      # 5% of bond
AVG_HONEST_PAY = 0.35      # avg responder share of bounty + outcome reward per attended case
CALLER_BAIT_COST = 0.08    # caller tx fees + jammer/ops cost + risk of misuse seizure


def coarse_eta_band(eta_secs: float) -> int:
    if eta_secs < 180:
        return 0  # <3 min
    if eta_secs < 420:
        return 1  # 3-7 min
    if eta_secs < 900:
        return 2  # 7-15 min
    return 3      # >15 min


@dataclass
class Candidate:
    cid: int
    honest: bool
    labor_score: int
    claimed_eta: float
    bond: float
    arrival_t: float
    tie_hash: int


def rank_candidates(cands, policy: str):
    if policy == "FCFS":
        return sorted(cands, key=lambda c: (c.arrival_t, c.tie_hash))[:SEATS]
    if policy == "ETA-first":
        return sorted(cands, key=lambda c: (c.claimed_eta, -c.labor_score, -c.bond, c.tie_hash))[:SEATS]
    # Labor-first: standing (labor_score > 0 / higher score) -> coarse ETA band -> bond -> hash
    return sorted(
        cands,
        key=lambda c: (-c.labor_score, coarse_eta_band(c.claimed_eta), -c.bond, c.tie_hash),
    )[:SEATS]


def exp1_squatting_and_spoofing(rng: random.Random, trials: int = 5000):
    print("=" * 78)
    print("EXP 1: AGGRESSOR SQUATTING + GPS SPOOFING (5 fresh Sybils claiming ETA=1s, car)")
    print("=" * 78)
    policies = [
        ("FCFS (old)", "FCFS", 0.0),
        ("ETA-first + 0%", "ETA-first", 0.0),
        ("Labor-first + 0%", "Labor-first", 0.0),
        ("Labor-first + 5%", "Labor-first", 0.05),
        ("Labor-first + 25%", "Labor-first", 0.25),
        ("Labor-first + 100%", "Labor-first", 1.00),
    ]
    for env_name, n_vet, n_new in [("DENSE (6 vet, 3 new)", 6, 3), ("THIN  (2 vet, 2 new)", 2, 2)]:
        print(f"\n--- {env_name} ---")
        print(f"{'Policy':<20} {'HonestSeats/5':>13} {'ZeroHonest%':>12} {'SybilSeats/5':>13} {'AtkCost/Case(B)':>16}")
        for label, pol, forfeit_frac in policies:
            tot_honest = 0
            zero_honest = 0
            tot_sybil = 0
            tot_atk_cost = 0.0
            for _ in range(trials):
                cands = []
                cid = 0
                for _ in range(n_vet):
                    cands.append(Candidate(
                        cid=cid,
                        honest=True,
                        labor_score=rng.randint(3, 50),
                        claimed_eta=rng.uniform(120, 600),
                        bond=BOND,
                        arrival_t=rng.uniform(2.0, 18.0),
                        tie_hash=rng.getrandbits(32),
                    ))
                    cid += 1
                for _ in range(n_new):
                    cands.append(Candidate(
                        cid=cid,
                        honest=True,
                        labor_score=0,
                        claimed_eta=rng.uniform(120, 600),
                        bond=BOND,
                        arrival_t=rng.uniform(2.0, 18.0),
                        tie_hash=rng.getrandbits(32),
                    ))
                    cid += 1
                # 5 scripted Sybils: instant accept (0.5s), spoofed ETA=1s, labor_score=0
                for _ in range(5):
                    cands.append(Candidate(
                        cid=cid,
                        honest=False,
                        labor_score=0,
                        claimed_eta=1.0,
                        bond=BOND,
                        arrival_t=rng.uniform(0.2, 1.0),
                        tie_hash=rng.getrandbits(32),
                    ))
                    cid += 1
                seated = rank_candidates(cands, pol)
                h = sum(1 for c in seated if c.honest)
                s = len(seated) - h
                tot_honest += h
                if h == 0:
                    zero_honest += 1
                tot_sybil += s
                # Each squatted Sybil seat that does not release before deadline forfeits forfeit_frac * BOND
                tot_atk_cost += s * forfeit_frac * BOND
            print(
                f"{label:<20} {tot_honest/trials:>13.2f} {100.0*zero_honest/trials:>11.1f}% "
                f"{tot_sybil/trials:>13.2f} {tot_atk_cost/trials:>16.2f}"
            )


def exp2_honest_responder_ev(rng: random.Random, cases: int = 20000):
    print("\n" + "=" * 78)
    print("EXP 2: HONEST RESPONDER EV UNDER BREAKDOWNS, DROPOUTS & RF JAMMING")
    print(f"       (avg payout = {AVG_HONEST_PAY:.2f} B/case; loser-pays fee = {LOSER_PAYS_FEE:.2f} B)")
    print("=" * 78)
    envs = [
        # (name, p_abort, p_release_in_time, p_jam, p_jam_arrive_offline, p_jam_release_in_time, p_sudden_catastrophe)
        ("Normal city",       0.06, 0.95, 0.01, 0.80, 0.15, 0.005),
        ("Rough / poor cell", 0.10, 0.85, 0.05, 0.70, 0.20, 0.015),
        ("Hostile RF-jammed", 0.08, 0.80, 0.15, 0.60, 0.25, 0.020),
    ]
    for excuse_acc in (0.85, 0.60):
        print(f"\n--- Tier-1 Force-Majeure Excuse Approval Rate = {int(excuse_acc*100)}% ---")
        print(f"{'Environment':<19} {'Forfeit':>8} {'Unexcused%':>11} {'BondLoss/100':>13} {'NetEV/Case(B)':>14} {'Viable?':>9}")
        for name, p_abort, p_rel, p_jam, p_jam_arr, p_jam_rel, p_cat in envs:
            for ff in (0.05, 0.25, 0.50, 1.00):
                unexcused = 0
                net_total = 0.0
                bond_loss_total = 0.0
                for _ in range(cases):
                    u = rng.random()
                    if u < p_cat:
                        # Sudden phone destruction / crash before deadline: asks Tier-1 excuse
                        if rng.random() < excuse_acc:
                            pass  # excused, 0 lost
                        else:
                            unexcused += 1
                            loss = ff * BOND + LOSER_PAYS_FEE
                            bond_loss_total += ff * BOND
                            net_total -= loss
                    elif u < p_cat + p_jam:
                        # RF jamming encountered
                        v = rng.random()
                        if v < p_jam_arr:
                            # Arrives via offline map, records POV, attested later -> paid!
                            net_total += AVG_HONEST_PAY
                        elif v < p_jam_arr + p_jam_rel:
                            # Turns back, exits jammer, sends Release before deadline -> 0 lost
                            pass
                        else:
                            # Stuck in jammer past deadline -> asks Tier-1 excuse
                            if rng.random() < excuse_acc:
                                pass
                            else:
                                unexcused += 1
                                loss = ff * BOND + LOSER_PAYS_FEE
                                bond_loss_total += ff * BOND
                                net_total -= loss
                    elif u < p_cat + p_jam + p_abort:
                        # Breakdown / traffic abort
                        if rng.random() < p_rel:
                            # Taps Release before deadline -> 0 lost
                            pass
                        else:
                            # Missed deadline (e.g. slow Tor / bad signal) -> asks Tier-1 excuse
                            if rng.random() < excuse_acc:
                                pass
                            else:
                                unexcused += 1
                                loss = ff * BOND + LOSER_PAYS_FEE
                                bond_loss_total += ff * BOND
                                net_total -= loss
                    else:
                        # Normal successful attendance
                        net_total += AVG_HONEST_PAY
                ev = net_total / cases
                bl100 = 100.0 * bond_loss_total / cases
                viable = "YES" if ev > 0.15 else ("MARGINAL" if ev > 0.0 else "NO (EV<0)")
                print(f"{name:<19} {int(ff*100):>7}% {100.0*unexcused/cases:>10.2f}% {bl100:>13.2f} {ev:>14.3f} {viable:>9}")


def exp3_baiting_caller(rng: random.Random, trials: int = 10000):
    print("\n" + "=" * 78)
    print("EXP 3: MALICIOUS BAITING CALLER + RF JAMMER (seizing 1..3 jammed responders)")
    print("=" * 78)
    print(f"{'Payout rule':<36} {'Jammed=1 EV(B)':>15} {'Jammed=2 EV(B)':>15} {'Jammed=3 EV(B)':>15}")
    for label, caller_gain_per_seized in [
        ("100% seized bond -> caller (UNSAFE)", 1.00 * BOND),
        ("§12 split (capped 0.05 B -> caller)", LOSER_PAYS_FEE),
    ]:
        evs = []
        for n_jammed in (1, 2, 3):
            # Even if attacker succeeds in causing unexcused no-show 40% of the time per jammed seat
            p_unexcused = 0.40
            tot = 0.0
            for _ in range(trials):
                seized = sum(1 for _ in range(n_jammed) if rng.random() < p_unexcused)
                tot += seized * caller_gain_per_seized - CALLER_BAIT_COST
            evs.append(tot / trials)
        print(f"{label:<36} {evs[0]:>+15.3f} {evs[1]:>+15.3f} {evs[2]:>+15.3f}")


def exp4_address_harvesting(rng: random.Random, trials: int = 5000):
    print("\n" + "=" * 78)
    print("EXP 4: ACCEPT -> RELEASE ADDRESS HARVESTING (1 fresh stalker key, ETA=1s)")
    print("=" * 78)
    for env_name, n_vet, n_new in [
        ("Dense (6 vet, 3 new)", 6, 3),
        ("Medium (3 vet, 2 new)", 3, 2),
        ("Thin (1 vet, 1 new)", 1, 1),
    ]:
        for pol in ("ETA-first", "Labor-first"):
            hits = 0
            for _ in range(trials):
                cands = []
                cid = 0
                for _ in range(n_vet):
                    cands.append(Candidate(cid, True, rng.randint(3, 50), rng.uniform(120, 600), BOND, rng.uniform(2, 18), rng.getrandbits(32)))
                    cid += 1
                for _ in range(n_new):
                    cands.append(Candidate(cid, True, 0, rng.uniform(120, 600), BOND, rng.uniform(2, 18), rng.getrandbits(32)))
                    cid += 1
                # 1 stalker key claiming ETA=1s
                cands.append(Candidate(cid, False, 0, 1.0, BOND, 0.5, rng.getrandbits(32)))
                seated = rank_candidates(cands, pol)
                if any(not c.honest for c in seated):
                    hits += 1
            print(f"{env_name:<24} {pol:<12} -> stalker unlocks victim address in {100.0*hits/trials:5.1f}% of alerts")


if __name__ == "__main__":
    rng = random.Random(SEED)
    exp1_squatting_and_spoofing(rng)
    exp2_honest_responder_ev(rng)
    exp3_baiting_caller(rng)
    exp4_address_harvesting(rng)
