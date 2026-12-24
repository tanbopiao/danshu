"""丹书 —— 契约协议算子 v1

道统出处：《汉书·高帝纪》「与功臣剖符作誓，丹书铁券，金匮石室，藏之宗庙」。
丹书者，以丹砂书誓于铁券，誓约既成，铁证如山。

工程映射：体系契约协议层。契约创建、多方签署（HMAC 签名覆盖契约全文）、
验签、取代（旧约作废新约另立，只增不覆盖）。签署后改约即毁签。

铭文：丹书铁券，传于无穷。
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional


class DanshuError(Exception):
    """丹书算子业务异常。"""


def _canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class DanshuLedger:
    """契约登记与签署验签器。

    - 契约一经创建，条款内容即被内容指纹锚定；签署覆盖全文指纹。
    - 签署后条款有任何变动，验签即败（毁约现形）。
    - 取代不删旧约：旧约标记 superseded，新约另立并指向旧约。
    """

    def __init__(self, clock: Optional[Any] = None) -> None:
        self._clock = clock or (lambda: time.time())
        self.contracts: Dict[str, Dict[str, Any]] = {}
        self._seq = 0
        self.events: List[Dict[str, Any]] = []

    def _log(self, kind: str, detail: Dict[str, Any]) -> None:
        self.events.append({"ts": self._clock(), "kind": kind, "detail": detail})

    def _content_hash(self, contract_id: str, parties: List[str], terms: Dict[str, Any],
                      version: int) -> str:
        body = {"id": contract_id, "parties": sorted(parties), "terms": terms,
                "version": version}
        return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()

    def create_contract(self, parties: List[str], terms: Dict[str, Any]) -> str:
        """立约：缔约方至少两方，条款不可为空。返回契约编号。"""
        parties = [p.strip() for p in parties if p and p.strip()]
        if len(parties) < 2:
            raise DanshuError("丹书之约，缔约方不得少于两方")
        if not terms:
            raise DanshuError("契约条款不可为空")
        self._seq += 1
        contract_id = f"DS-{self._seq:04d}"
        self.contracts[contract_id] = {
            "id": contract_id,
            "parties": parties,
            "terms": copy.deepcopy(terms),
            "version": 1,
            "status": "draft",
            "signatures": {},
            "supersedes": None,
            "content_hash": self._content_hash(contract_id, parties, terms, 1),
            "created_at": self._clock(),
        }
        self._log("created", {"id": contract_id, "parties": parties})
        return contract_id

    def sign(self, contract_id: str, party: str, key: str) -> str:
        """缔约方签署：HMAC 覆盖契约全文指纹，非缔约方拒签。"""
        contract = self._get(contract_id)
        if party not in contract["parties"]:
            raise DanshuError(f"{party!r} 非缔约方，不得署押")
        if not key:
            raise DanshuError("签署密钥不可为空")
        if contract["status"] == "superseded":
            raise DanshuError("旧约已废，不得再签")
        sig = hmac.new(key.encode("utf-8"),
                       (contract["content_hash"] + party).encode("utf-8"),
                       hashlib.sha256).hexdigest()
        contract["signatures"][party] = sig
        if contract["status"] == "draft" and self._all_signed(contract):
            contract["status"] = "effective"
        self._log("signed", {"id": contract_id, "party": party})
        return sig

    def verify(self, contract_id: str, key_of: Dict[str, str]) -> bool:
        """验约：逐方重算签名比对；条款被改、缺签、错钥均判不成立。"""
        contract = self._get(contract_id)
        if contract["status"] != "effective":
            return False
        expect_hash = self._content_hash(contract_id, contract["parties"],
                                         contract["terms"], contract["version"])
        if expect_hash != contract["content_hash"]:
            return False
        for party in contract["parties"]:
            key = key_of.get(party)
            if not key:
                return False
            expect = hmac.new(key.encode("utf-8"),
                              (contract["content_hash"] + party).encode("utf-8"),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, contract["signatures"].get(party, "")):
                return False
        self._log("verified", {"id": contract_id})
        return True

    def supersede(self, contract_id: str, new_terms: Dict[str, Any],
                  reason: str) -> str:
        """废旧立新：旧约标记 superseded，新约另立并载明所废之约。"""
        old = self._get(contract_id)
        if old["status"] == "superseded":
            raise DanshuError("旧约已废，不得再废")
        if not reason.strip():
            raise DanshuError("废约须载明缘由")
        new_id = self.create_contract(old["parties"], new_terms)
        old["status"] = "superseded"
        self.contracts[new_id]["supersedes"] = contract_id
        self._log("superseded", {"old": contract_id, "new": new_id, "reason": reason})
        return new_id

    def _all_signed(self, contract: Dict[str, Any]) -> bool:
        return all(p in contract["signatures"] for p in contract["parties"])

    def _get(self, contract_id: str) -> Dict[str, Any]:
        if contract_id not in self.contracts:
            raise DanshuError(f"无此契约：{contract_id}")
        return self.contracts[contract_id]

    def get_contract(self, contract_id: str) -> Dict[str, Any]:
        """读取契约（只读深拷贝）。"""
        return copy.deepcopy(self._get(contract_id))

    def ledger(self) -> List[Dict[str, Any]]:
        """导出事件留痕（只读深拷贝）。"""
        return copy.deepcopy(self.events)
