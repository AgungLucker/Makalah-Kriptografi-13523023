"""Proactive Shamir secret sharing with Feldman verification.

Shares live in Z_Q. Commitments use the group P = 2Q + 1 with generator G = 2
(order Q). Everything runs in one process; holders are a dict {id: share}.
"""
import hashlib
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

P = int(
    "8948afb6e323ae7e859271e3498a8fd72db22bab8e934edf1e2a92f35a9e15b0"
    "0272aef3cae879f7127bf95572c485f5bc932c793cad1e44f21fa7ca486720b6"
    "d28a4944649d04a495f42dc955e08c5fb0b451091b38205286c7a0dc5b03fe43"
    "c0a6861a3625708e0216b39e96e49442b44e4627dfa4c0a2f368695e1086d95f",
    16,
)
Q = (P - 1) // 2
G = 2


def rnd(m):
    """Random integer in [0, m)."""
    return secrets.randbelow(m)


def poly_eval(coeffs, x, mod=Q):
    """Evaluate a polynomial at x mod `mod` (Horner)."""
    r = 0
    for c in reversed(coeffs):
        r = (r * x + c) % mod
    return r


def lagrange_at(points, x0, mod=Q):
    """Lagrange interpolation of `points`, evaluated at x0."""
    total = 0
    for k, (xk, yk) in enumerate(points):
        num = den = 1
        for i, (xi, _) in enumerate(points):
            if i != k:
                num = num * (x0 - xi) % mod
                den = den * (xk - xi) % mod
        total = (total + yk * num * pow(den, -1, mod)) % mod
    return total


def reconstruct(points, mod=Q):
    """Recover the secret f(0)."""
    return lagrange_at(points, 0, mod)


def commit(coeffs):
    """Feldman commitments g^a mod P for each coefficient."""
    return [pow(G, a, P) for a in coeffs]


def verify_share(x, y, comm):
    """Check g^y == prod C_j^(x^j) mod P."""
    lhs = pow(G, y % Q, P)
    rhs, xp = 1, 1
    for c in comm:
        rhs = rhs * pow(c, xp, P) % P
        xp = xp * x % Q
    return lhs == rhs


def split(secret, t, n, ids=None):
    """Split `secret` into n shares with threshold t. Returns ({id: share}, commitments)."""
    ids = list(ids) if ids is not None else list(range(1, n + 1))
    if not (2 <= t <= len(ids)):
        raise ValueError("harus 2 <= t <= n")
    if len(set(ids)) != len(ids) or any(i <= 0 for i in ids):
        raise ValueError("id pemegang harus unik dan > 0")
    if not (0 <= secret < Q):
        raise ValueError("rahasia harus di dalam [0, Q)")
    coeffs = [secret] + [rnd(Q) for _ in range(t - 1)]
    shares = {i: poly_eval(coeffs, i) for i in ids}
    return shares, commit(coeffs)


def refresh(shares, t, comm, verify=True, cheaters=None):
    """Re-randomize all shares without changing the secret.

    Each holder deals a random polynomial with zero constant term to every holder,
    and the dealt values are added to the shares. With verify=True, dealers whose
    commitments or sub-shares fail the Feldman check are excluded. With verify=False,
    no commitments are made or updated, and the returned commitments are `comm` unchanged.
    `cheaters` is a test hook that simulates misbehaving holders.
    """
    cheaters = cheaters or {}
    ids = sorted(shares)
    deals = {}
    for i in ids:
        const = 1 + rnd(Q - 1) if cheaters.get(i) == "nonzero_const" else 0
        coeffs = [const] + [rnd(Q) for _ in range(t - 1)]
        sub = {j: poly_eval(coeffs, j) for j in ids}
        if cheaters.get(i) == "bad_subshare":
            victim = next(j for j in ids if j != i)
            sub[victim] = (sub[victim] + 1) % Q
        deals[i] = (sub, commit(coeffs) if verify else None)

    qualified, rejected = [], []
    for i in ids:
        sub, D = deals[i]
        ok = True
        if verify:
            if D[0] != 1:
                ok = False
            else:
                for j in ids:
                    if j != i and not verify_share(j, sub[j], D):
                        ok = False
                        break
        (qualified if ok else rejected).append(i)

    new_shares = {
        j: (shares[j] + sum(deals[i][0][j] for i in qualified)) % Q for j in ids
    }
    new_comm = list(comm)
    if verify:
        for i in qualified:
            D = deals[i][1]
            new_comm = [new_comm[k] * D[k] % P for k in range(t)]
    n = len(ids)
    info = {
        "rejected": rejected,
        # one sub-share per pair, plus one commitment broadcast per holder when verifying
        "msgs": n * (n - 1) + (n if verify else 0),
    }
    return new_shares, new_comm, info


def recover_share(shares, t, lost_id, helpers, comm=None):
    """Rebuild the share of `lost_id` from t helpers without revealing their shares.

    Each helper's Lagrange-weighted share is split into random additive pieces,
    so the lost holder only receives masked sums. `info` also exposes the
    intermediate values for tests.
    """
    H = list(helpers)[:t]
    if len(H) < t or lost_id in H:
        raise ValueError("butuh t pembantu dan lost_id tidak boleh menjadi pembantu")
    lam = {}
    for h in H:
        num = den = 1
        for o in H:
            if o != h:
                num = num * (lost_id - o) % Q
                den = den * (h - o) % Q
        lam[h] = num * pow(den, -1, Q) % Q
    contrib = {h: lam[h] * shares[h] % Q for h in H}

    pieces = {}
    for h in H:
        parts = [rnd(Q) for _ in range(t - 1)]
        parts.append((contrib[h] - sum(parts)) % Q)
        pieces[h] = dict(zip(H, parts))
    totals = {j: sum(pieces[h][j] for h in H) % Q for j in H}
    new_share = sum(totals.values()) % Q

    info = {
        "msgs": t * (t - 1) + t,
        "verified": verify_share(lost_id, new_share, comm) if comm else None,
        "totals": totals,
        "pieces": pieces,
        "contrib": contrib,
    }
    return new_share, info


def rotate_holders(shares, t, comm, departed, new_ids, verify=True):
    """Remove `departed` holders and add `new_ids`, then refresh so old shares become invalid."""
    remaining = {i: y for i, y in shares.items() if i not in set(departed)}
    if len(remaining) < t:
        raise ValueError("pemegang tersisa kurang dari t")
    helpers = sorted(remaining)
    msgs = 0
    for nid in new_ids:
        if nid in shares:
            raise ValueError("id pemegang baru sudah dipakai")
        y, info = recover_share(remaining, t, nid, helpers, comm if verify else None)
        if verify and not info["verified"]:
            raise RuntimeError("share pemegang baru gagal diverifikasi")
        remaining[nid] = y
        msgs += info["msgs"]
    new_shares, new_comm, rinfo = refresh(remaining, t, comm, verify=verify)
    msgs += rinfo["msgs"]
    return new_shares, new_comm, {"msgs": msgs, "rejected": rinfo["rejected"]}


def secret_to_key(secret):
    """Derive an AES-256 key from the secret."""
    return hashlib.sha256(secret.to_bytes((Q.bit_length() + 7) // 8, "big")).digest()


def encrypt_archive(secret, plaintext):
    """AES-GCM encrypt. Output is nonce + ciphertext."""
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(secret_to_key(secret)).encrypt(nonce, plaintext, None)


def decrypt_archive(secret, blob):
    """Inverse of encrypt_archive."""
    return AESGCM(secret_to_key(secret)).decrypt(blob[:12], blob[12:], None)


if __name__ == "__main__":
    # Demo: 5 custodians, threshold 3; custodian 2 leaves, custodian 6 joins.
    secret = rnd(1 << 256)
    archive = encrypt_archive(secret, b"Organization financial archive 2026")
    shares, comm = split(secret, t=3, n=5)
    print("Step 1. Split the secret among 5 custodians (t = 3)")
    reconstructed = reconstruct([(i, shares[i]) for i in (1, 3, 5)])
    print("        Custodians 1, 3, 5 reconstruct the secret:", reconstructed == secret)

    new_shares, new_comm, info = rotate_holders(shares, 3, comm, departed=[2], new_ids=[6])
    print("Step 2. Rotation: custodian 2 leaves and custodian 6 joins")
    print("        Active custodians:", sorted(new_shares))
    print("        Messages exchanged:", info["msgs"])
    verified = all(verify_share(i, y, new_comm) for i, y in new_shares.items())
    print("        All new shares pass the Feldman check:", verified)

    key = reconstruct([(i, new_shares[i]) for i in (1, 4, 6)])
    print("Step 3. New shares of custodians 1, 4, 6 open the archive")
    print("        Decrypted content:", decrypt_archive(key, archive).decode())

    mixed = reconstruct([(2, shares[2]), (1, new_shares[1]), (4, new_shares[4])])
    print("Step 4. Old share of custodian 2 with 2 new shares")
    print("        Reconstruct the secret:", mixed == secret)
