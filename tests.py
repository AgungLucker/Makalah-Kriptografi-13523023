"""Functional and security tests. Run: python tests.py -v"""
import itertools
import unittest

from cryptography.exceptions import InvalidTag

import proactive_shamir as ps


def pts(shares, ids):
    return [(i, shares[i]) for i in ids]


class TestDasarShamir(unittest.TestCase):
    def test_contoh_slide_3_4(self):
        # Lecture example: S=1954, p=1973. Share 3 is (3, 218), not (3, 224) as on the slide.
        p = 1973
        coeffs = [1954, 43, 12]
        self.assertEqual([ps.poly_eval(coeffs, x, p) for x in (1, 2, 3, 4)], [36, 115, 218, 345])
        for ids in itertools.combinations((1, 2, 3, 4), 3):
            pt = [(x, ps.poly_eval(coeffs, x, p)) for x in ids]
            self.assertEqual(ps.reconstruct(pt, p), 1954)

    def test_semua_kombinasi_t_dari_n(self):
        for t, n in [(3, 5), (3, 6), (4, 7)]:
            s = ps.rnd(1 << 256)
            shares, _ = ps.split(s, t, n)
            for ids in itertools.combinations(sorted(shares), t):
                self.assertEqual(ps.reconstruct(pts(shares, ids)), s)

    def test_lebih_dari_t_share_tetap_benar(self):
        s = ps.rnd(1 << 256)
        shares, _ = ps.split(s, 3, 6)
        self.assertEqual(ps.reconstruct(pts(shares, [1, 2, 3, 4, 5])), s)

    def test_kurang_dari_t_tidak_membuka(self):
        s = ps.rnd(1 << 256)
        shares, _ = ps.split(s, 4, 7)
        for ids in itertools.combinations(sorted(shares), 3):
            self.assertNotEqual(ps.reconstruct(pts(shares, ids)), s)

    def test_validasi_parameter(self):
        with self.assertRaises(ValueError):
            ps.split(5, 6, 5)
        with self.assertRaises(ValueError):
            ps.split(5, 1, 5)


class TestFeldman(unittest.TestCase):
    def test_share_asli_lolos_share_diubah_gagal(self):
        s = ps.rnd(1 << 256)
        shares, comm = ps.split(s, 3, 5)
        for i, y in shares.items():
            self.assertTrue(ps.verify_share(i, y, comm))
            self.assertFalse(ps.verify_share(i, (y + 1) % ps.Q, comm))


class TestPembaruan(unittest.TestCase):
    def setUp(self):
        self.t, self.n = 3, 5
        self.s = ps.rnd(1 << 256)
        self.old, self.comm = ps.split(self.s, self.t, self.n)
        self.new, self.new_comm, self.info = ps.refresh(self.old, self.t, self.comm)

    def test_rahasia_tetap_dan_share_berubah(self):
        for ids in itertools.combinations(sorted(self.new), self.t):
            self.assertEqual(ps.reconstruct(pts(self.new, ids)), self.s)
        for i in self.old:
            self.assertNotEqual(self.old[i], self.new[i])
        self.assertEqual(self.info["rejected"], [])

    def test_campuran_lama_dan_baru_gagal(self):
        # Any mix of old and new shares must not reveal the secret.
        for ids in itertools.combinations(sorted(self.new), self.t):
            for labels in itertools.product("ob", repeat=self.t):
                if len(set(labels)) == 1:
                    continue
                p = [(i, (self.old if lb == "o" else self.new)[i]) for i, lb in zip(ids, labels)]
                self.assertNotEqual(ps.reconstruct(p), self.s)

    def test_share_lama_tidak_lolos_komitmen_baru(self):
        for i in self.old:
            self.assertTrue(ps.verify_share(i, self.new[i], self.new_comm))
            self.assertFalse(ps.verify_share(i, self.old[i], self.new_comm))

    def test_batas_t_share_lama_sebelum_pembaruan_masih_membuka(self):
        # Known limit: t old shares leaked before a refresh still reveal S.
        self.assertEqual(ps.reconstruct(pts(self.old, [1, 2, 3])), self.s)

    def test_pembaruan_berulang(self):
        sh, cm = self.new, self.new_comm
        for _ in range(3):
            sh, cm, _ = ps.refresh(sh, self.t, cm)
        self.assertEqual(ps.reconstruct(pts(sh, [2, 4, 5])), self.s)
        self.assertTrue(all(ps.verify_share(i, y, cm) for i, y in sh.items()))


class TestPemegangCurangSaatPembaruan(unittest.TestCase):
    def setUp(self):
        self.t = 3
        self.s = ps.rnd(1 << 256)
        self.old, self.comm = ps.split(self.s, self.t, 5)

    def test_subshare_rusak_terdeteksi_dan_pengirim_dikeluarkan(self):
        new, cm, info = ps.refresh(self.old, self.t, self.comm, cheaters={2: "bad_subshare"})
        self.assertEqual(info["rejected"], [2])
        self.assertEqual(ps.reconstruct(pts(new, [1, 3, 5])), self.s)
        self.assertTrue(all(ps.verify_share(i, y, cm) for i, y in new.items()))

    def test_konstanta_tidak_nol_terdeteksi(self):
        new, cm, info = ps.refresh(self.old, self.t, self.comm, cheaters={4: "nonzero_const"})
        self.assertEqual(info["rejected"], [4])
        self.assertEqual(ps.reconstruct(pts(new, [1, 2, 3])), self.s)

    def test_tanpa_verifikasi_rahasia_berubah_diam_diam(self):
        new, _, info = ps.refresh(self.old, self.t, self.comm, verify=False, cheaters={4: "nonzero_const"})
        self.assertEqual(info["rejected"], [])
        self.assertNotEqual(ps.reconstruct(pts(new, [1, 2, 3])), self.s)


class TestPemulihan(unittest.TestCase):
    def setUp(self):
        self.t = 3
        self.s = ps.rnd(1 << 256)
        self.sh, self.comm = ps.split(self.s, self.t, 6)

    def test_share_hilang_dibuat_ulang_sama_persis(self):
        for lost in self.sh:
            helpers = [i for i in self.sh if i != lost][: self.t]
            y, info = ps.recover_share(self.sh, self.t, lost, helpers, self.comm)
            self.assertEqual(y, self.sh[lost])
            self.assertTrue(info["verified"])

    def test_pemulihan_setelah_pembaruan(self):
        new, cm, _ = ps.refresh(self.sh, self.t, self.comm)
        y, info = ps.recover_share(new, self.t, 6, [1, 2, 3], cm)
        self.assertEqual(y, new[6])
        self.assertTrue(info["verified"])

    def test_pesan_ke_penerima_tidak_memuat_share_pembantu(self):
        _, info = ps.recover_share(self.sh, self.t, 6, [1, 2, 3], self.comm)
        raw = set(self.sh.values())
        for tot in info["totals"].values():
            self.assertNotIn(tot, raw)
        for h, c in info["contrib"].items():
            self.assertNotIn(c, info["totals"].values())

    def test_pembantu_curang_terdeteksi_verifikasi(self):
        bad = dict(self.sh)
        bad[2] = (bad[2] + 7) % ps.Q
        y, info = ps.recover_share(bad, self.t, 6, [1, 2, 3], self.comm)
        self.assertFalse(info["verified"])
        self.assertNotEqual(y, self.sh[6])


class TestPergantianPemegang(unittest.TestCase):
    def setUp(self):
        self.t = 3
        self.s = ps.rnd(1 << 256)
        self.old, self.comm = ps.split(self.s, self.t, 5)
        self.new, self.new_comm, self.info = ps.rotate_holders(
            self.old, self.t, self.comm, departed=[2], new_ids=[6]
        )

    def test_susunan_pemegang_dan_rahasia(self):
        self.assertEqual(sorted(self.new), [1, 3, 4, 5, 6])
        for ids in itertools.combinations(sorted(self.new), self.t):
            self.assertEqual(ps.reconstruct(pts(self.new, ids)), self.s)
        self.assertTrue(all(ps.verify_share(i, y, self.new_comm) for i, y in self.new.items()))

    def test_share_pemegang_keluar_tidak_berguna_bersama_share_baru(self):
        for others in itertools.combinations(sorted(self.new), self.t - 1):
            p = [(2, self.old[2])] + pts(self.new, others)
            self.assertNotEqual(ps.reconstruct(p), self.s)
        self.assertFalse(ps.verify_share(2, self.old[2], self.new_comm))

    def test_pemegang_baru_berfungsi(self):
        self.assertEqual(ps.reconstruct(pts(self.new, [6, 1, 3])), self.s)

    def test_kurang_dari_t_pemegang_tersisa_ditolak(self):
        with self.assertRaises(ValueError):
            ps.rotate_holders(self.old, 3, self.comm, departed=[1, 2, 3], new_ids=[6])


class TestArsip(unittest.TestCase):
    def test_arsip_terbuka_hanya_dengan_rahasia_yang_benar(self):
        s = ps.rnd(1 << 256)
        blob = ps.encrypt_archive(s, b"arsip rahasia")
        sh, comm = ps.split(s, 3, 5)
        new, _, _ = ps.rotate_holders(sh, 3, comm, departed=[1], new_ids=[6])
        rec = ps.reconstruct(pts(new, [3, 5, 6]))
        self.assertEqual(ps.decrypt_archive(rec, blob), b"arsip rahasia")
        salah = ps.reconstruct([(1, sh[1]), (3, new[3]), (5, new[5])])
        with self.assertRaises(InvalidTag):
            ps.decrypt_archive(salah, blob)


if __name__ == "__main__":
    unittest.main()
