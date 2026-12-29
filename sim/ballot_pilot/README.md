# Independent arbitration pilot 01

This is a calibration exercise for §11.4 Q1 and Q3. The eight records are synthetic text descriptions, deliberately selected for difficult distinctions. Disagreement here cannot estimate a real-world overturn rate. There is no answer key.

1. Give [packet.md](packet.md) alone to each reviewer in a fresh context. Keep the underlying record and wording identical. Use a human and independent model sessions if available. The author of the cases should not be counted as a blind reviewer.
2. Collect and freeze each CSV privately before sharing any answers. Record the model/version or human reviewer code and date separately. Do not commit individual ballots. Never substitute repeated runs of one reviewer for independent people.
3. Run `python score.py A.csv B.csv C.csv D.csv` with the actual responses. Two or more work. The scorer rejects missing rows, duplicates, invalid codes and inconsistent Q3 gates.
4. For each disputed predicate, compare cited observations before discussing the ruling. Record whether the disagreement was about the evidence, the wording or applying the default. If testing an added camera, freeze the initial votes first and report the second round separately.

## Reading the results

Q1 split is unequal raw judgments across unordered pairs. Q3 split uses only pairs who both answered Q1 True. No eligible pairs displays as n/a. U ballots counts reviewers expressing uncertainty on either predicate. The overall row pools counts, so the Q3 denominator can differ from Q1. Pair comparisons share reviewers and are not independent statistical samples.

Pay split applies Q1 default False and Q3 default True. Assume Q2 True, no penalties and no contribution dispute. This illustration fixes a 60,000-sat intervention pool and a 40,000-sat documentation pool. B intervenes, C documents. A shares equally with B or C depending on classification. These amounts are experimental inputs, not a quoted protocol requirement. Only bounty is modeled. A changes by 10,000 sats across classifications. Across all three recipients, 30,000 sats move. The final column averages half the sum of absolute payout differences over all pairs, including agreements.

A high split is a reason to inspect the predicate. Agreement alone is not evidence that the finding is correct.
