"""Time and message-count benchmark. Run: python benchmark.py (writes results.csv and results.md)."""
import csv
import statistics
import time

import proactive_shamir as ps

REPEAT = 7
SESSIONS = 3
MS_KEYS = ["split_ms", "reconstruct_ms", "refresh_noverify_ms", "refresh_verify_ms", "recover_ms"]


def med(fn):
    ts = []
    out = fn()  # warm-up run, not timed
    for _ in range(REPEAT):
        t0 = time.perf_counter()
        out = fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return statistics.median(ts), out


def run(t, n):
    s = ps.rnd(1 << 256)
    shares, comm = ps.split(s, t, n)
    pts = [(i, shares[i]) for i in sorted(shares)[:t]]
    row = {"t": t, "n": n}
    row["split_ms"], _ = med(lambda: ps.split(s, t, n))
    row["reconstruct_ms"], _ = med(lambda: ps.reconstruct(pts))
    row["refresh_noverify_ms"], (_, _, i0) = med(lambda: ps.refresh(shares, t, comm, verify=False))
    row["refresh_verify_ms"], (_, _, i1) = med(lambda: ps.refresh(shares, t, comm, verify=True))
    helpers = sorted(shares)[: t]
    lost = sorted(shares)[-1]
    row["recover_ms"], (y, ri) = med(lambda: ps.recover_share(shares, t, lost, helpers, comm))
    assert y == shares[lost] and ri["verified"]
    row["refresh_msgs"] = i1["msgs"]
    row["recover_msgs"] = ri["msgs"]
    return row


def main():
    # Groups: A grows t and n together, B fixes t=3, C fixes n=13.
    configs = (
        [("A", t, n) for t, n in [(3, 5), (5, 9), (7, 13), (10, 19), (16, 31)]]
        + [("B", 3, n) for n in (5, 9, 13, 19, 31)]
        + [("C", t, 13) for t in (3, 5, 7, 10, 12)]
    )
    # The machine speed changes between runs, so every setting is measured in several sessions
    # and the reported time is the median over the sessions.
    sessions = []
    for s in range(SESSIONS):
        rows = []
        for grp, t, n in configs:
            r = run(t, n)
            r["grup"] = grp
            rows.append(r)
            print(s + 1, grp, t, n, {k: round(v, 2) for k, v in r.items() if k.endswith("_ms")}, flush=True)
        sessions.append(rows)

    rows = []
    for i, first in enumerate(sessions[0]):
        r = dict(first)
        for k in MS_KEYS:
            r[k] = statistics.median(sess[i][k] for sess in sessions)
        rows.append(r)

    cols = ["grup", "t", "n", "split_ms", "reconstruct_ms", "refresh_noverify_ms",
            "refresh_verify_ms", "recover_ms", "refresh_msgs", "recover_msgs"]
    with open("results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: (round(r[c], 3) if isinstance(r[c], float) else r[c]) for c in cols})

    titles = {"A": "A. t dan n naik bersama", "B": "B. t = 3 tetap, n naik", "C": "C. n = 13 tetap, t naik"}
    with open("results.md", "w") as f:
        f.write(f"Median dari {SESSIONS} sesi, tiap sesi memakai median {REPEAT} ulangan. "
                "Grup 1024-bit (Q 1023-bit). Satuan waktu: ms.\n\n")
        for g in "ABC":
            f.write(f"### {titles[g]}\n\n")
            f.write("| t | n | split | reconstruct | refresh (tanpa verifikasi) | refresh (Feldman) | recovery | pesan refresh | pesan recovery |\n")
            f.write("|---|---|---|---|---|---|---|---|---|\n")
            for r in rows:
                if r["grup"] == g:
                    f.write(f"| {r['t']} | {r['n']} | {r['split_ms']:.2f} | {r['reconstruct_ms']:.3f} | "
                            f"{r['refresh_noverify_ms']:.2f} | {r['refresh_verify_ms']:.1f} | {r['recover_ms']:.2f} | "
                            f"{r['refresh_msgs']} | {r['recover_msgs']} |\n")
            f.write("\n")


if __name__ == "__main__":
    main()
