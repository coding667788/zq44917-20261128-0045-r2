# -*- coding: utf-8 -*-
"""counterwindow 的独立测试（unittest）。

覆盖：共用边界同时记账、同一请求换作用域、分区各自合规但共享时点矛盾、
冻结后不能补填过期审批、重试别名计为一次、续期改变审批批次、
audit/verify/harden 全流程，以及微型案例上与参考枚举的对拍。
"""
import itertools
import json
import os
import random
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(ROOT, "fixtures")
OUT = os.path.join(ROOT, "out")
sys.path.insert(0, ROOT)

import counterwindow as cw  # noqa: E402


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


def make_case(requests, events, window=5, zone_limit=1, global_limit=2,
              order=None, frozen=None, receipts=None, focus=None,
              candidates=None):
    return {
        "case_id": "t",
        "policy": {"zones": ["A", "B"],
                   "purposes": {"export": {"window": window,
                                           "zone_limit": zone_limit,
                                           "global_limit": global_limit}}},
        "requests": requests,
        "events": events,
        "order": order or [],
        "frozen": frozen or {},
        "receipts": receipts or [],
        "focus": focus,
        "candidates": candidates or [],
    }


def req(qno, fee=1, lic="L1", purpose="export", scope="A", lease=9):
    return {"request_no": qno, "fee": fee, "license": lic,
            "purpose": purpose, "scope": scope, "lease": lease}


def ev(eid, qno, kind, lo, hi=None):
    return {"id": eid, "request": qno, "kind": kind,
            "lo": lo, "hi": lo if hi is None else hi}


def verdict(case_dict, focus):
    case = cw.parse_case(case_dict)
    return cw.audit_receipt(case, focus)["verdict"]


# ---------------------------------------------------------------------------
# 参考枚举：仅用于微型案例的对拍
# ---------------------------------------------------------------------------

def reference_verdict(case_dict, focus_eid):
    """在微型整数域上暴力枚举全部合法世界，独立给出判定。"""
    # 内容一致性（同请求号不同内容必须拒绝）
    bodies = {}
    for rec in case_dict["requests"]:
        q = rec["request_no"]
        body = (rec["fee"], rec["license"], rec["purpose"],
                rec["scope"], rec["lease"])
        if q in bodies and bodies[q] != body:
            return "CONTRADICTORY"
        bodies[q] = body
    reqs = {r["request_no"]: r for r in case_dict["requests"]}
    events = {e["id"]: e for e in case_dict["events"]}
    pol = case_dict["policy"]["purposes"]
    frozen_t = case_dict.get("frozen", {}).get("times", {})

    qev = {}
    for e in case_dict["events"]:
        qev.setdefault(e["request"], {}).setdefault(e["kind"], []).append(e["id"])

    edges = list(case_dict.get("order", []))
    for q, d in qev.items():
        ap = d.get("apply", [None])[0]
        ac = d.get("account", [None])[0]
        rc = d.get("receipt", [None])[0]
        if ap and ac:
            edges.append((ap, ac))
        if ap and rc:
            edges.append((ap, rc))
        if ac and rc:
            edges.append((ac, rc))
        for rn in d.get("renew", []):
            if ap:
                edges.append((ap, rn))

    receipted = {q for q, d in qev.items() if d.get("receipt")}
    for q in receipted:
        if not qev[q].get("account"):
            return "CONTRADICTORY"
    for q, d in qev.items():
        if d.get("account") and not d.get("apply"):
            return "CONTRADICTORY"

    eids = sorted(events)
    ranges = []
    for e in eids:
        lo, hi = events[e]["lo"], events[e]["hi"]
        if e in frozen_t:
            lo = hi = frozen_t[e]
        ranges.append(range(lo, hi + 1))

    post_vars = sorted(q for q in reqs
                       if qev.get(q, {}).get("account") and q not in receipted)

    def qno_of(eid):
        return events[eid]["request"]

    focus_q = events[focus_eid]["request"]
    fW = pol[reqs[focus_q]["purpose"]]["window"]
    flim_z = pol[reqs[focus_q]["purpose"]]["zone_limit"]
    flim_g = pol[reqs[focus_q]["purpose"]]["global_limit"]

    any_world = False
    any_compliant = False
    any_violating = False
    for times_tuple in itertools.product(*ranges):
        t = dict(zip(eids, times_tuple))
        if any(t[u] > t[v] for u, v in edges):
            continue
        for posts in itertools.product((False, True), repeat=len(post_vars)):
            posted = {q: True for q in receipted}
            posted.update(dict(zip(post_vars, posts)))
            ok = True
            for q, is_posted in posted.items():
                if not is_posted:
                    continue
                d = qev[q]
                ac = d["account"][0]
                starts = ([d["apply"][0]] if d.get("apply") else []) \
                    + d.get("renew", [])
                eff = max(t[s] for s in starts)
                W = pol[reqs[q]["purpose"]]["window"]
                if t[ac] > eff + reqs[q]["lease"]:
                    ok = False
                    break
                if t[ac] // W != eff // W:
                    ok = False
                    break
            if not ok:
                continue
            any_world = True
            # 重点回执合规性
            fac = qev[focus_q]["account"][0]
            tf = t[fac]
            lo_w = tf - fW + 1
            zc = gc = 0
            for q, is_posted in posted.items():
                if not is_posted or not qev.get(q, {}).get("account"):
                    continue
                rq = reqs[q]
                if rq["purpose"] != reqs[focus_q]["purpose"]:
                    continue
                tq = t[qev[q]["account"][0]]
                if lo_w <= tq <= tf:
                    gc += 1
                    if rq["scope"] == reqs[focus_q]["scope"]:
                        zc += 1
            if zc <= flim_z and gc <= flim_g:
                any_compliant = True
            else:
                any_violating = True
    if not any_world:
        return "CONTRADICTORY"
    if any_compliant and not any_violating:
        return "MUST_LEGAL"
    if any_violating and not any_compliant:
        return "MUST_VIOLATE"
    return "AMBIGUOUS"


# ---------------------------------------------------------------------------
# 测试
# ---------------------------------------------------------------------------

class TestAuditSemantics(unittest.TestCase):

    def test_shared_boundary_simultaneous_accounting(self):
        """共用边界同时记账：窗口 [t-W+1,t] 的边界与同时记账。"""
        base = load_fixture("case_boundary.json")
        # Q2 记账在 t=3，窗口 [4,8] 不含 3 -> 必合规
        self.assertEqual(verdict(base, "r1"), "MUST_LEGAL")
        # Q2 记账在 t=4（窗口左端点，计入）-> 必违规
        v2 = load_fixture("case_boundary.json")
        v2["events"][4] = ev("c2", "Q2", "account", 4)
        v2["frozen"]["times"]["c2"] = 4
        self.assertEqual(verdict(v2, "r1"), "MUST_VIOLATE")
        # 共用边界同时记账：两笔都落在 t=8 -> 超出区级额度 1
        v3 = load_fixture("case_boundary.json")
        v3["events"][3] = ev("a2", "Q2", "apply", 5, 8)
        v3["events"][4] = ev("c2", "Q2", "account", 8)
        v3["events"][5] = ev("r2", "Q2", "receipt", 8, 9)
        v3["frozen"]["times"]["c2"] = 8
        self.assertEqual(verdict(v3, "r1"), "MUST_VIOLATE")
        # 同样的同时记账，区级额度放宽到 2 -> 必合规
        v4 = load_fixture("case_boundary.json")
        v4["policy"]["purposes"]["export"]["zone_limit"] = 2
        v4["events"][3] = ev("a2", "Q2", "apply", 5, 8)
        v4["events"][4] = ev("c2", "Q2", "account", 8)
        v4["events"][5] = ev("r2", "Q2", "receipt", 8, 9)
        v4["frozen"]["times"]["c2"] = 8
        self.assertEqual(verdict(v4, "r1"), "MUST_LEGAL")

    def test_same_request_scope_change_rejected(self):
        """同一请求换作用域：同请求号不同内容必须拒绝。"""
        case = load_fixture("case_conflict_scope.json")
        self.assertEqual(verdict(case, "r1"), "CONTRADICTORY")
        parsed = cw.parse_case(case)
        self.assertIn("conflicting content", parsed["conflict"])

    def test_same_request_fee_change_rejected(self):
        case = make_case(
            [req("Q1", fee=3), req("Q1", fee=4)],
            [ev("a1", "Q1", "apply", 0, 2), ev("c1", "Q1", "account", 3),
             ev("r1", "Q1", "receipt", 3, 5)],
            receipts=["r1"], focus="r1")
        self.assertEqual(verdict(case, "r1"), "CONTRADICTORY")

    def test_retry_alias_counts_once(self):
        """重试别名（同请求号同正文）计为一次。"""
        case = make_case(
            [req("Q1"), req("Q1")],  # 完全一致的重复记录 = 别名
            [ev("a1", "Q1", "apply", 0, 2), ev("c1", "Q1", "account", 3),
             ev("r1", "Q1", "receipt", 3, 5)],
            zone_limit=1, global_limit=1,
            frozen={"times": {"c1": 3}}, receipts=["r1"], focus="r1")
        # 若别名被重复计数，窗口内计数为 2 必违规；正确语义计为 1
        self.assertEqual(verdict(case, "r1"), "MUST_LEGAL")

    def test_zone_and_global_limits_separate(self):
        """区级与全局总额分别生效。"""
        reqs = [req("Q1", scope="A"), req("Q2", scope="B"), req("Q3", scope="B")]
        events = [ev("a1", "Q1", "apply", 0, 2), ev("c1", "Q1", "account", 3),
                  ev("r1", "Q1", "receipt", 3, 5),
                  ev("a2", "Q2", "apply", 0, 2), ev("c2", "Q2", "account", 2),
                  ev("r2", "Q2", "receipt", 2, 4),
                  ev("a3", "Q3", "apply", 0, 2), ev("c3", "Q3", "account", 1),
                  ev("r3", "Q3", "receipt", 1, 3)]
        frozen = {"times": {"c1": 3, "c2": 2, "c3": 1}}
        # 全局额度 2：三区各自不超限，但全局 3 > 2 -> 必违规
        case = make_case(reqs, events, zone_limit=5, global_limit=2,
                         frozen=frozen, receipts=["r1"], focus="r1")
        self.assertEqual(verdict(case, "r1"), "MUST_VIOLATE")
        # 区级额度 1：Q2 换成 A 区 -> 区级 2 > 1 -> 必违规
        reqs2 = [req("Q1", scope="A"), req("Q2", scope="A"), req("Q3", scope="B")]
        case2 = make_case(reqs2, events, zone_limit=1, global_limit=5,
                          frozen=frozen, receipts=["r1"], focus="r1")
        self.assertEqual(verdict(case2, "r1"), "MUST_VIOLATE")

    def test_zones_ok_but_shared_time_contradiction(self):
        """分区各自合规但共享时点矛盾：跨区顺序链夹逼同一事件。"""
        reqs = [req("Q1", scope="A"), req("Q2", scope="B")]
        events = [ev("a1", "Q1", "apply", 5, 5),      # A 区：申请冻结在 5
                  ev("c1", "Q1", "account", 0, 9),
                  ev("r1", "Q1", "receipt", 0, 9),
                  ev("a2", "Q2", "apply", 0, 2),
                  ev("c2", "Q2", "account", 2, 2),    # B 区：记账冻结在 2
                  ev("r2", "Q2", "receipt", 2, 3)]
        # 共享时点 c1：A 区要求 c1 >= 5，B 区链路要求 c1 <= 2
        order = [["c1", "c2"]]
        case = make_case(reqs, events, order=order,
                         frozen={"times": {"a1": 5, "c2": 2}},
                         receipts=["r1"], focus="r1")
        self.assertEqual(verdict(case, "r1"), "CONTRADICTORY")

    def test_frozen_no_backfill_expired_approval(self):
        """冻结后不能补填过期审批：审批关闭后不得消耗下一批准批次额度。"""
        reqs = [req("Q1", lease=20), req("Q2", lease=20)]
        events = [ev("a1", "Q1", "apply", 0, 0),      # 申请时点已冻结为 0
                  ev("c1", "Q1", "account", 5, 9),    # 批次 [0,4] 已关闭
                  ev("a2", "Q2", "apply", 4, 6),
                  ev("c2", "Q2", "account", 8, 8),
                  ev("r2", "Q2", "receipt", 8, 9)]
        frozen = {"times": {"a1": 0, "c2": 8}}
        case = make_case(reqs, events, zone_limit=1, global_limit=5,
                         frozen=frozen, receipts=["r2"], focus="r2")
        # Q1 永远无法合法记账（批次已关闭）-> 重点回执必合规
        self.assertEqual(verdict(case, "r2"), "MUST_LEGAL")
        # 记账区间放宽到 [1,9]：t=4 仍属原批次可记账 -> 歧义
        events2 = [ev("a1", "Q1", "apply", 0, 0), ev("c1", "Q1", "account", 1, 9),
                   ev("a2", "Q2", "apply", 4, 6), ev("c2", "Q2", "account", 8, 8),
                   ev("r2", "Q2", "receipt", 8, 9)]
        case2 = make_case(reqs, events2, zone_limit=1, global_limit=5,
                          frozen=frozen, receipts=["r2"], focus="r2")
        self.assertEqual(verdict(case2, "r2"), "AMBIGUOUS")
        # 伪造一份把 Q1 补填进过期批次（t=7）的证书 -> verify 必须拒绝
        case3 = cw.parse_case(case)
        cert = {"focus": "r2", "verdict": "MUST_VIOLATE", "witnesses": {
            "violating": {
                "times": {"a1": 0, "c1": 7, "a2": 5, "c2": 8, "r2": 8},
                "ledger": {"Q1": True, "Q2": True},
                "licenses": {"Q1": "L1", "Q2": "L1"},
                "prefix": ["a1", "a2", "c1", "c2", "r2"],
                "windows": []}}}
        result = cw.verify_cert(case3, cert)
        self.assertFalse(result["ok"])
        self.assertTrue(any("approval batch" in e or "verdict mismatch" in e
                            for e in result["errors"]))

    def test_renewal_changes_approval_batch(self):
        """续期改变归属的审批批次。"""
        case = load_fixture("case_renewal.json")
        self.assertEqual(verdict(case, "r1"), "MUST_LEGAL")
        # 去掉续期事件：原批次 [0,4] 已关闭，记账落在 6..8 -> 矛盾
        no_renew = load_fixture("case_renewal.json")
        no_renew["events"] = [e for e in no_renew["events"] if e["id"] != "n1"]
        no_renew["frozen"]["times"].pop("n1")
        self.assertEqual(verdict(no_renew, "r1"), "CONTRADICTORY")

    def test_ambiguous_when_ledger_free(self):
        """只观察到回执：账本赋值自由时给出歧义。"""
        case = load_fixture("case_basic.json")
        self.assertEqual(verdict(case, "r1"), "AMBIGUOUS")


class TestVerify(unittest.TestCase):

    def _audit_cert(self, case_dict, focus):
        case = cw.parse_case(case_dict)
        return case, cw.audit_receipt(case, focus)

    def test_roundtrip_must_legal(self):
        case_dict = load_fixture("case_boundary.json")
        case, cert = self._audit_cert(case_dict, "r1")
        self.assertEqual(cert["verdict"], "MUST_LEGAL")
        result = cw.verify_cert(case, cert)
        self.assertTrue(result["ok"], result["errors"])

    def test_roundtrip_ambiguous(self):
        case_dict = load_fixture("case_basic.json")
        case, cert = self._audit_cert(case_dict, "r1")
        self.assertEqual(cert["verdict"], "AMBIGUOUS")
        result = cw.verify_cert(case, cert)
        self.assertTrue(result["ok"], result["errors"])

    def test_tamper_time(self):
        case_dict = load_fixture("case_boundary.json")
        case, cert = self._audit_cert(case_dict, "r1")
        bad = json.loads(json.dumps(cert))
        bad["witnesses"]["compliant"]["times"]["a1"] = 99
        result = cw.verify_cert(case, bad)
        self.assertFalse(result["ok"])
        self.assertTrue(any("outside" in e for e in result["errors"]))

    def test_tamper_prefix(self):
        case_dict = load_fixture("case_boundary.json")
        case, cert = self._audit_cert(case_dict, "r1")
        bad = json.loads(json.dumps(cert))
        bad["witnesses"]["compliant"]["prefix"] = \
            bad["witnesses"]["compliant"]["prefix"][:-1]
        result = cw.verify_cert(case, bad)
        self.assertFalse(result["ok"])
        self.assertTrue(any("prefix" in e for e in result["errors"]))

    def test_tamper_window_count(self):
        case_dict = load_fixture("case_boundary.json")
        case, cert = self._audit_cert(case_dict, "r1")
        bad = json.loads(json.dumps(cert))
        bad["witnesses"]["compliant"]["windows"][0]["count"] += 1
        result = cw.verify_cert(case, bad)
        self.assertFalse(result["ok"])
        self.assertTrue(any("window" in e for e in result["errors"]))

    def test_tamper_ledger(self):
        case_dict = load_fixture("case_basic.json")
        case, cert = self._audit_cert(case_dict, "r1")
        bad = json.loads(json.dumps(cert))
        wit = bad["witnesses"]["violating"]
        wit["ledger"]["Q2"] = False  # 破坏违规见证的账本
        result = cw.verify_cert(case, bad)
        self.assertFalse(result["ok"])

    def test_tamper_license(self):
        case_dict = load_fixture("case_boundary.json")
        case, cert = self._audit_cert(case_dict, "r1")
        bad = json.loads(json.dumps(cert))
        bad["witnesses"]["compliant"]["licenses"]["Q1"] = "L9"
        result = cw.verify_cert(case, bad)
        self.assertFalse(result["ok"])
        self.assertTrue(any("license" in e for e in result["errors"]))

    def test_contradictory_cert(self):
        case_dict = load_fixture("case_conflict_scope.json")
        case, cert = self._audit_cert(case_dict, "r1")
        self.assertEqual(cert["verdict"], "CONTRADICTORY")
        result = cw.verify_cert(case, cert)
        self.assertTrue(result["ok"], result["errors"])


class TestHarden(unittest.TestCase):

    def test_basic_min_fee_and_id_tiebreak(self):
        case = cw.parse_case(load_fixture("case_basic.json"))
        result = cw.harden_case(case)
        self.assertTrue(result["feasible"], result)
        # k1 与 k4 同费用同新增记账次数，按 id 选 k1
        self.assertEqual(result["selected"], ["k1"])
        self.assertEqual(result["total_fee"], 2)
        self.assertEqual(result["new_postings"], 0)

    def test_new_postings_tiebreak(self):
        reqs = [req("Q1"), req("Q6")]
        events = [ev("a1", "Q1", "apply", 0, 2), ev("c1", "Q1", "account", 3),
                  ev("r1", "Q1", "receipt", 3, 5),
                  ev("a6", "Q6", "apply", 0, 9), ev("c6", "Q6", "account", 0, 9)]
        candidates = [
            {"id": "kR", "type": "recheck", "request": "Q6",
             "posted": True, "fee": 0},
            {"id": "kT2", "type": "tighten", "event": "c6",
             "interval": [4, 9], "fee": 2},
        ]
        case = cw.parse_case(make_case(
            reqs, events, zone_limit=1, global_limit=5,
            frozen={"times": {"c1": 3}}, receipts=["r1"], focus="r1",
            candidates=candidates))
        result = cw.harden_case(case)
        self.assertTrue(result["feasible"], result)
        # {kR,kT2} 与 {kT2} 同费用；新增持久记账次数少者胜
        self.assertEqual(result["selected"], ["kT2"])
        self.assertEqual(result["new_postings"], 0)

    def test_preserves_frozen_verdict(self):
        case = cw.parse_case(load_fixture("case_harden_frozen.json"))
        result = cw.harden_case(case)
        self.assertTrue(result["feasible"], result)
        # kC(费用1)/kB(费用2) 都会翻转 r3 的冻结判定，必须选 kA
        self.assertEqual(result["selected"], ["kA"])
        self.assertEqual(result["total_fee"], 3)

    def test_dedup_witness(self):
        case_dict = load_fixture("case_dedup.json")
        self.assertEqual(verdict(case_dict, "r1"), "MUST_VIOLATE")
        case = cw.parse_case(case_dict)
        result = cw.harden_case(case)
        self.assertTrue(result["feasible"], result)
        self.assertEqual(result["selected"], ["kD"])
        self.assertEqual(result["total_fee"], 1)

    def test_infeasible(self):
        # 候选无法消除全部违规世界
        case_dict = load_fixture("case_basic.json")
        case_dict["candidates"] = [
            {"id": "k3", "type": "tighten", "event": "a2",
             "interval": [0, 1], "fee": 1}]
        case = cw.parse_case(case_dict)
        result = cw.harden_case(case)
        self.assertFalse(result["feasible"])


class TestReferenceCrossCheck(unittest.TestCase):
    """微型案例上与参考枚举对拍（参考枚举只用于微型案例）。"""

    def test_random_micro_cases(self):
        rng = random.Random(20261128)
        checked = 0
        attempts = 0
        while checked < 60 and attempts < 4000:
            attempts += 1
            W = rng.choice([2, 3])
            zl = rng.choice([1, 2])
            gl = rng.choice([1, 2, 3])
            lease = rng.choice([2, 3, 5])
            scopes = [rng.choice(["A", "B"]) for _ in range(2)]
            reqs = [req("Q1", scope=scopes[0], lease=lease),
                    req("Q2", scope=scopes[1], lease=lease)]

            def ri(a, b):
                lo = rng.randint(a, b)
                hi = min(b, lo + rng.randint(0, 3))
                return lo, hi

            a1 = ri(0, 3)
            c1 = ri(a1[0], min(6, a1[1] + 3))
            r1 = (c1[0], min(6, c1[1] + 2))
            events = [ev("a1", "Q1", "apply", *a1),
                      ev("c1", "Q1", "account", *c1),
                      ev("r1", "Q1", "receipt", *r1)]
            if rng.random() < 0.8:
                a2 = ri(0, 3)
                c2 = ri(a2[0], min(6, a2[1] + 3))
                events += [ev("a2", "Q2", "apply", *a2),
                           ev("c2", "Q2", "account", *c2)]
                if rng.random() < 0.4:
                    r2 = (c2[0], min(6, c2[1] + 2))
                    events.append(ev("r2", "Q2", "receipt", *r2))
                    reqs[1] = req("Q2", scope=scopes[1], lease=lease)
            order = []
            case_dict = make_case(reqs, events, window=W, zone_limit=zl,
                                  global_limit=gl, order=order,
                                  receipts=["r1"], focus="r1")
            got = verdict(case_dict, "r1")
            want = reference_verdict(case_dict, "r1")
            self.assertEqual(got, want,
                             "case=%s" % json.dumps(case_dict, sort_keys=True))
            checked += 1
        self.assertGreaterEqual(checked, 60)


class TestCli(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.makedirs(OUT, exist_ok=True)

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "counterwindow.py"), *args],
            capture_output=True, text=True, cwd=ROOT)

    def test_audit_verify_harden_cli(self):
        case_path = os.path.join(FIXTURES, "case_basic.json")
        audit_out = os.path.join(OUT, "audit_basic.json")
        r = self._run("audit", case_path, "--out", audit_out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(audit_out, encoding="utf-8") as fh:
            audit = json.load(fh)
        self.assertEqual(audit["results"]["r1"]["verdict"], "AMBIGUOUS")

        cert_path = os.path.join(OUT, "cert_r1.json")
        with open(cert_path, "w", encoding="utf-8") as fh:
            json.dump(audit["results"]["r1"], fh, ensure_ascii=False)
        r = self._run("verify", case_path, cert_path)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue(json.loads(r.stdout)["ok"])

        r = self._run("harden", case_path)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(json.loads(r.stdout)["selected"], ["k1"])

    def test_cli_contradictory(self):
        case_path = os.path.join(FIXTURES, "case_conflict_scope.json")
        r = self._run("audit", case_path)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["results"]["r1"]["verdict"], "CONTRADICTORY")


if __name__ == "__main__":
    unittest.main()
