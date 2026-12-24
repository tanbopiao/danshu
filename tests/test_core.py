"""丹书算子行为测试。"""

import unittest
from danshu.core import DanshuLedger, DanshuError


class TestDanshu(unittest.TestCase):
    def setUp(self):
        self.ledger = DanshuLedger(clock=lambda: 5.0)
        self.cid = self.ledger.create_contract(
            ["甲方", "乙方"], {"标的": "共修玉牒", "份额": "对半"})

    def test_create_requires_two_parties(self):
        with self.assertRaises(DanshuError):
            self.ledger.create_contract(["独夫"], {"条款": "无"})

    def test_sign_and_verify(self):
        keys = {"甲方": "key-a", "乙方": "key-b"}
        self.ledger.sign(self.cid, "甲方", keys["甲方"])
        self.ledger.sign(self.cid, "乙方", keys["乙方"])
        self.assertTrue(self.ledger.verify(self.cid, keys))

    def test_unsigned_not_effective(self):
        self.ledger.sign(self.cid, "甲方", "key-a")
        self.assertFalse(self.ledger.verify(self.cid, {"甲方": "key-a", "乙方": "key-b"}))

    def test_non_party_rejected(self):
        with self.assertRaises(DanshuError):
            self.ledger.sign(self.cid, "丙方", "key-c")

    def test_tamper_breaks_signature(self):
        keys = {"甲方": "key-a", "乙方": "key-b"}
        self.ledger.sign(self.cid, "甲方", keys["甲方"])
        self.ledger.sign(self.cid, "乙方", keys["乙方"])
        self.ledger.contracts[self.cid]["terms"]["份额"] = "独占"
        self.assertFalse(self.ledger.verify(self.cid, keys))

    def test_wrong_key_fails(self):
        self.ledger.sign(self.cid, "甲方", "key-a")
        self.ledger.sign(self.cid, "乙方", "key-b")
        self.assertFalse(self.ledger.verify(self.cid, {"甲方": "错钥", "乙方": "key-b"}))

    def test_supersede_chain(self):
        keys = {"甲方": "key-a", "乙方": "key-b"}
        self.ledger.sign(self.cid, "甲方", keys["甲方"])
        self.ledger.sign(self.cid, "乙方", keys["乙方"])
        new_id = self.ledger.supersede(self.cid, {"标的": "共修玉牒·修订"}, "条款更新")
        self.assertEqual(self.ledger.get_contract(self.cid)["status"], "superseded")
        self.assertEqual(self.ledger.get_contract(new_id)["supersedes"], self.cid)
        with self.assertRaises(DanshuError):
            self.ledger.sign(self.cid, "甲方", keys["甲方"])


if __name__ == "__main__":
    unittest.main()
