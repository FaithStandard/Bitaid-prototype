"""Compare independent ballots offline. Usage: python score.py a.csv b.csv ..."""
import csv
from itertools import combinations
from pathlib import Path
import sys

CASES = "K7 D2 R8 M4 T9 B6 H3 P5".split()
HEADER = ["case", "q1", "q3", "evidence"]


def read_ballot(path):
    votes = {}
    with path.open(encoding="utf-8-sig", newline="") as src:
        rows = csv.reader(src, strict=True, skipinitialspace=True)
        if next(rows, []) != HEADER:
            raise ValueError(f"{path}: expected {','.join(HEADER)}")
        for row in rows:
            if len(row) != 4:
                raise ValueError(f"{path}:{rows.line_num}: expected four fields")
            case, q1, q3, evidence = [x.strip() for x in row]
            allowed = {"T", "F", "U"}
            if case not in CASES or case in votes or not evidence:
                raise ValueError(f"{path}:{rows.line_num}: bad case, duplicate or missing evidence")
            if q1 not in allowed or q3 not in (allowed if q1 == "T" else {"-"}):
                raise ValueError(f"{path}:{rows.line_num}: invalid predicate or Q3 gate")
            votes[case] = (q1, q3)
    if set(votes) != set(CASES):
        raise ValueError(f"{path}: missing {sorted(set(CASES) - set(votes))}")
    return votes


def payout(vote):
    # Sensitivity illustration only. A and B have equal weight if both intervene.
    # Otherwise A and C share documentation. B and C always keep their roles.
    if vote[0] == "T" and vote[1] != "F":
        return (30000, 30000, 40000)
    return (20000, 60000, 20000)


def metrics(votes):
    pairs = list(combinations(votes, 2))
    q3 = [(a, b) for a, b in pairs if a[0] == b[0] == "T"]
    moved = [sum(abs(x-y) for x, y in zip(payout(a), payout(b))) // 2 for a, b in pairs]
    return (sum(a[0] != b[0] for a, b in pairs), len(pairs),
            sum(a[1] != b[1] for a, b in q3), len(q3),
            sum("U" in v for v in votes), len(votes),
            sum(x > 0 for x in moved), sum(moved))


def show(case, counts):
    a, n, b, m, u, v, d, sats = counts
    print(case, f"{a}/{n}", f"{b}/{m}" if m else "n/a", f"{u}/{v}", f"{d}/{n}", f"{sats/n:.1f}", sep="\t")


def main(paths):
    if len(paths) < 2 or len(set(paths)) != len(paths):
        raise ValueError("Provide at least two distinct ballot paths")
    ballots = [read_ballot(p) for p in paths]
    print("case\tQ1 split\tQ3 split\tU ballots\tpay split\tmean sats moved/pair")
    rows = []
    for case in CASES:
        row = metrics([b[case] for b in ballots])
        rows.append(row)
        show(case, row)
    show("all", [sum(col) for col in zip(*rows)])


if __name__ == "__main__":
    try:
        main([Path(p).resolve() for p in sys.argv[1:]])
    except (ValueError, OSError, csv.Error) as exc:
        sys.exit(str(exc))
