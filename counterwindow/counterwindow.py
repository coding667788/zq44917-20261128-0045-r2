#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""counterwindow —— 离线演练评审工具。

两个完全虚拟的业务区共享数据释放额度。每条逻辑请求的申请、记账与对外回执
是三个独立事件。事件时点不精确已知，只给出允许区间与顺序约束；本工具在
所有合法世界（时点赋值 + 先后 + 账本赋值的组合）上评审指定回执的合规性。

子命令：
    audit   CASE.json                 评审 case 中列出的全部回执
    verify  CASE.json CERT.json       复核 audit 出具的证书
    harden  CASE.json                 选择最低总费用的约束集合使重点回执必合规

语义要点（详见 README.md）：
  * 滑动整数窗口 [t-W+1, t]，区级与全局两套总额，证明必须来自同一个全局
    合法赋值，分别可行的区级/总额度证明不能混用。
  * 审批批次为对齐窗口 [kW, kW+W-1]；审批关闭（批次结束）时未对外记账的
    申请不得消耗下一批准批次额度；续期把归属批次改为续期时点所在批次。
  * 重试别名（同请求号、同正文）计为一次；同请求号不同内容必须拒绝。
  * 公开旧结果（frozen）冻结当时的许可归属与时间解释约束。
"""
from __future__ import annotations

import itertools
import json
import sys

VERDICTS = ("MUST_LEGAL", "MUST_VIOLATE", "AMBIGUOUS", "CONTRADICTORY")

EVENT_KINDS = ("apply", "renew", "account", "receipt")

# 搜索节点上限（防御性；微型/小型用例远达不到）
NODE_LIMIT = 4_000_000


# ---------------------------------------------------------------------------
# 案例解析
# ---------------------------------------------------------------------------

def parse_case(data):
    """把输入 JSON 解析为内部 case 结构；内容矛盾记入 case["conflict"]。"""
    case = {
        "case_id": data.get("case_id", "case"),
        "zones": list(data.get("policy", {}).get("zones", ["A", "B"])),
        "purposes": {},
        "requests": {},          # qno -> {fee, license, purpose, scope, lease}
        "events": {},            # eid -> {qno, kind, lo, hi}
        "order": [],             # [(e1, e2)] 表示 t(e1) <= t(e2)
        "frozen_times": {},
        "frozen_intervals": {},
        "frozen_licenses": {},
        "frozen_verdicts": {},
        "receipts": [],
        "focus": data.get("focus"),
        "candidates": list(data.get("candidates", [])),
        "fixed_postings": {},    # qno -> bool（harden 的 recheck 施加）
        "merges": [],            # [(primary_qno, secondary_qno)]（dedup 施加）
        "conflict": None,
    }
    pol = data.get("policy", {})
    for p, pp in pol.get("purposes", {}).items():
        case["purposes"][p] = {
            "window": int(pp["window"]),
            "zone_limit": int(pp["zone_limit"]),
            "global_limit": int(pp["global_limit"]),
        }

    # ---- 请求记录：同请求号正文必须一致（重试别名计为一次；不同内容拒绝）
    # 内容冲突记入 conflict 但继续解析，以便逐条回执报告 CONTRADICTORY
    for rec in data.get("requests", []):
        qno = rec["request_no"]
        body = {
            "fee": int(rec["fee"]),
            "license": rec["license"],
            "purpose": rec["purpose"],
            "scope": rec["scope"],
            "lease": int(rec["lease"]),
        }
        if qno in case["requests"]:
            if case["requests"][qno] != body and case["conflict"] is None:
                case["conflict"] = (
                    "request_no %s: conflicting content (same request number "
                    "with different bodies must be rejected)" % qno)
            # 完全一致的重复记录 = 重试别名，计为一次
        else:
            case["requests"][qno] = body

    # ---- 事件
    for ev in data.get("events", []):
        eid = ev["id"]
        qno = ev["request"]
        kind = ev["kind"]
        if qno not in case["requests"]:
            case["conflict"] = "event %s: unknown request %s" % (eid, qno)
            return case
        if kind not in EVENT_KINDS:
            case["conflict"] = "event %s: bad kind %s" % (eid, kind)
            return case
        lo, hi = int(ev["lo"]), int(ev["hi"])
        if lo > hi:
            case["conflict"] = "event %s: empty interval" % eid
            return case
        if eid in case["events"]:
            case["conflict"] = "event %s: duplicate id" % eid
            return case
        case["events"][eid] = {"qno": qno, "kind": kind, "lo": lo, "hi": hi}

    # ---- 顺序约束（非严格：t(e1) <= t(e2)）
    for pair in data.get("order", []):
        e1, e2 = pair
        if e1 not in case["events"] or e2 not in case["events"]:
            case["conflict"] = "order references unknown event"
            return case
        case["order"].append((e1, e2))

    # ---- 冻结（公开旧结果）：时间解释与许可归属
    fr = data.get("frozen", {})
    case["frozen_times"] = {k: int(v) for k, v in fr.get("times", {}).items()}
    case["frozen_intervals"] = {k: [int(x) for x in v]
                                for k, v in fr.get("intervals", {}).items()}
    case["frozen_licenses"] = dict(fr.get("licenses", {}))
    case["frozen_verdicts"] = dict(fr.get("verdicts", {}))

    for eid, v in case["frozen_times"].items():
        ev = case["events"].get(eid)
        if ev is None or not (ev["lo"] <= v <= ev["hi"]):
            case["conflict"] = "frozen time of %s outside its interval" % eid
            return case
        ev["lo"] = ev["hi"] = v
    for eid, (a, b) in case["frozen_intervals"].items():
        ev = case["events"].get(eid)
        if ev is None:
            case["conflict"] = "frozen interval: unknown event %s" % eid
            return case
        ev["lo"], ev["hi"] = max(ev["lo"], a), min(ev["hi"], b)
        if ev["lo"] > ev["hi"]:
            case["conflict"] = "frozen interval empties event %s" % eid
            return case

    # ---- 结构校验
    seen = {}
    for eid, ev in case["events"].items():
        key = (ev["qno"], ev["kind"])
        if ev["kind"] in ("apply", "account", "receipt"):
            if key in seen:
                case["conflict"] = "request %s: duplicate %s event" % key
                return case
            seen[key] = eid
    for qno, req in case["requests"].items():
        if req["purpose"] not in case["purposes"]:
            case["conflict"] = "request %s: unknown purpose %s" % (qno, req["purpose"])
            return case
        if req["scope"] not in case["zones"]:
            case["conflict"] = "request %s: unknown scope %s" % (qno, req["scope"])
            return case
    for qno, lic in case["frozen_licenses"].items():
        if qno not in case["requests"]:
            case["conflict"] = "frozen license: unknown request %s" % qno
            return case
        if case["requests"][qno]["license"] != lic:
            case["conflict"] = (
                "request %s: license %s contradicts frozen license %s"
                % (qno, case["requests"][qno]["license"], lic))
            return case

    # 回执 => 必须有对应记账事件（否则该回执在任何世界都无法供证）
    qkinds = {}
    for eid, ev in case["events"].items():
        qkinds.setdefault(ev["qno"], set()).add(ev["kind"])
    for qno, kinds in qkinds.items():
        if "receipt" in kinds and "account" not in kinds:
            case["conflict"] = "request %s: receipt without accounting" % qno
            return case
        if "account" in kinds and "apply" not in kinds:
            case["conflict"] = "request %s: accounting without application" % qno
            return case

    # 观测到的回执
    if "receipts" in data:
        case["receipts"] = list(data["receipts"])
    else:
        case["receipts"] = sorted(
            eid for eid, ev in case["events"].items() if ev["kind"] == "receipt")
    for eid in case["receipts"]:
        ev = case["events"].get(eid)
        if ev is None or ev["kind"] != "receipt":
            case["conflict"] = "receipts: %s is not a receipt event" % eid
            return case
    return case


# ---------------------------------------------------------------------------
# 派生结构
# ---------------------------------------------------------------------------

def derive(case):
    """由 case 计算派生结构：请求事件索引、顺序边、去重分组等。"""
    der = {}
    q_events = {}
    for eid, ev in case["events"].items():
        d = q_events.setdefault(ev["qno"],
                                {"apply": None, "renew": [], "account": None,
                                 "receipt": None})
        if ev["kind"] == "renew":
            d["renew"].append(eid)
        else:
            d[ev["kind"]] = eid
    der["q_events"] = q_events

    # 去重分组（dedup 见证）：rep[qno] = 代表请求号
    rep = {q: q for q in case["requests"]}

    def find(x):
        while rep[x] != x:
            rep[x] = rep[rep[x]]
            x = rep[x]
        return x

    for primary, secondary in case["merges"]:
        rep[find(secondary)] = find(primary)
    der["rep"] = {q: find(q) for q in case["requests"]}

    # 顺序边 (u, v)：t(u) <= t(v)
    edges = list(case["order"])
    for qno, d in q_events.items():
        ap, ac, rc = d["apply"], d["account"], d["receipt"]
        if ap and ac:
            edges.append((ap, ac))
        if ap and rc:
            edges.append((ap, rc))
        if ac and rc:
            edges.append((ac, rc))
        for rn in d["renew"]:
            if ap:
                edges.append((ap, rn))   # 续期不早于原申请
    # dedup 合并：两请求的持久记账为同一次（时点相等）
    for primary, secondary in case["merges"]:
        d1, d2 = q_events.get(primary, {}), q_events.get(secondary, {})
        a1, a2 = d1.get("account"), d2.get("account")
        if a1 and a2:
            edges.append((a1, a2))
            edges.append((a2, a1))
    der["edges"] = edges

    # 每个代表请求的记账事件
    acct = {}
    for qno, d in q_events.items():
        root = der["rep"][qno]
        if d["account"] and root not in acct:
            acct[root] = d["account"]
    der["acct"] = acct

    # 观测到回执 => 必须已对外记账
    receipted = set()
    for qno, d in q_events.items():
        if d["receipt"]:
            receipted.add(der["rep"][qno])
    der["receipted"] = receipted
    return der


def _window_of(case, qno):
    return case["purposes"][case["requests"][qno]["purpose"]]["window"]


# ---------------------------------------------------------------------------
# 求解器：搜索合法世界（时点赋值 + 账本赋值）
# ---------------------------------------------------------------------------

def _candidate_values(case, der, eid):
    """事件的候选整数值集合。

    约束均为“界 + 顺序(<=) + 租期/批次/窗口成员”形状，极值见证只可能落在
    区间端点、批次边界、以及其他事件端点平移窗口/租期常数处。
    """
    ev = case["events"][eid]
    qno = ev["qno"]
    W = _window_of(case, qno)
    lease = case["requests"][qno]["lease"]
    lo, hi = ev["lo"], ev["hi"]
    vals = {lo, hi}
    # 批次边界
    for base in (lo, hi):
        k = base // W
        for kk in (k - 1, k, k + 1, k + 2):
            for v in (kk * W, kk * W - 1, kk * W + W - 1, kk * W + 1):
                if lo <= v <= hi:
                    vals.add(v)
    # 相对其他事件端点的平移
    deltas = {0, 1, -1, W - 1, 1 - W, W, -W,
              lease, lease + 1, lease - 1, -lease, -lease - 1, 1 - lease,
              lease + W - 1, lease - W + 1, lease + W, lease - W,
              -(lease + W - 1), -(lease - W + 1), -(lease + W), -(lease - W)}
    for e2, ev2 in case["events"].items():
        q2 = ev2["qno"]
        W2 = _window_of(case, q2)
        lease2 = case["requests"][q2]["lease"]
        deltas |= {W2 - 1, 1 - W2, W2, -W2, lease2, -lease2,
                   lease2 + W2 - 1, -(lease2 + W2 - 1)}
        for b in (ev2["lo"], ev2["hi"]):
            for d in deltas:
                v = b + d
                if lo <= v <= hi:
                    vals.add(v)
    return sorted(vals)


def _propagate(bounds, edges):
    """对 t(u) <= t(v) 边做界传播；返回是否仍可满足。"""
    changed = True
    while changed:
        changed = False
        for u, v in edges:
            if bounds[v][0] < bounds[u][0]:
                bounds[v][0] = bounds[u][0]
                changed = True
            if bounds[u][1] > bounds[v][1]:
                bounds[u][1] = bounds[v][1]
                changed = True
            if bounds[u][0] > bounds[u][1] or bounds[v][0] > bounds[v][1]:
                return False
    return True


def solve(case, focus_eid=None, mode="any"):
    """搜索一个合法世界。

    mode:
      "any"        —— 任意合法世界（时点 + 账本赋值满足全部硬约束）
      "compliant"  —— 且重点回执在该世界合规
      "violating"  —— 且重点回执在该世界违规

    返回 {"times": {eid: t}, "posted": {qno: bool}} 或 None。
    """
    der = derive(case)
    events = case["events"]
    acct = der["acct"]

    # ---- 账本变量（按代表请求）
    fixed = {}
    for root in der["receipted"]:
        fixed[root] = True
    for qno, v in case["fixed_postings"].items():
        root = der["rep"][qno]
        if root in fixed and fixed[root] != v:
            return None
        fixed[root] = v
    for root, v in fixed.items():
        if v and root not in acct:
            return None  # 要求记账但无记账事件
    post_free = sorted(r for r in acct if r not in fixed)

    # ---- 时点候选域
    doms = {}
    for eid in events:
        vals = _candidate_values(case, der, eid)
        if not vals:
            return None
        doms[eid] = vals

    base_bounds = {e: [ev["lo"], ev["hi"]] for e, ev in events.items()}
    if not _propagate(base_bounds, der["edges"]):
        return None

    # ---- 重点回执上下文
    fctx = None
    if focus_eid is not None:
        qf = case["events"][focus_eid]["qno"]
        rootf = der["rep"][qf]
        if rootf not in acct:
            return None
        req = case["requests"][qf]
        pol = case["purposes"][req["purpose"]]
        fctx = {
            "root": rootf, "acct": acct[rootf], "W": pol["window"],
            "zone_limit": pol["zone_limit"], "global_limit": pol["global_limit"],
            "purpose": req["purpose"], "scope": req["scope"],
        }

    # 每个代表请求的 apply/renew 事件（用于租期与批次）
    apply_events = {}
    for qno, d in der["q_events"].items():
        root = der["rep"][qno]
        if root == qno:
            lst = ([d["apply"]] if d["apply"] else []) + list(d["renew"])
            apply_events[root] = lst

    nodes = [0]

    def check_quota(bounds):
        """重点回执在完整赋值下是否合规（区级与全局总额同时检查）。"""
        tf = bounds[fctx["acct"]][0]
        lo_w = tf - fctx["W"] + 1
        zc = gc = 0
        for root, ea in acct.items():
            if not posted[root]:
                continue
            rq = case["requests"][root]
            if rq["purpose"] != fctx["purpose"]:
                continue
            t = bounds[ea][0]
            if lo_w <= t <= tf:
                gc += 1
                if rq["scope"] == fctx["scope"]:
                    zc += 1
        return zc <= fctx["zone_limit"] and gc <= fctx["global_limit"]

    def batch_lease_ok(root, bounds, partial):
        """已记账请求的租期与批次约束。partial 时只检查可判定部分。"""
        ea = acct[root]
        if bounds[ea][0] != bounds[ea][1]:
            return True  # 记账时点未定
        t = bounds[ea][0]
        W = _window_of(case, root)
        lease = case["requests"][root]["lease"]
        eff = None
        all_assigned = True
        for s in apply_events.get(root, []):
            if bounds[s][0] == bounds[s][1]:
                ts = bounds[s][0]
                if ts // W > t // W:
                    return False  # 申请/续期所在批次晚于记账批次
                eff = ts if eff is None else max(eff, ts)
            else:
                all_assigned = False
        if all_assigned and eff is not None:
            # 租期：记账不得晚于 生效申请时点 + 租期
            if t > eff + lease:
                return False
            # 批次：审批关闭后不得消耗下一批准批次额度
            if t // W != eff // W:
                return False
        return True

    def quota_partial_ok(bounds):
        """compliant 模式下的部分剪枝：已确定的窗口成员已超限则失败。"""
        if mode != "compliant" or fctx is None:
            return True
        fa = fctx["acct"]
        if bounds[fa][0] != bounds[fa][1]:
            return True
        tf = bounds[fa][0]
        lo_w = tf - fctx["W"] + 1
        zc = gc = 0
        for root, ea in acct.items():
            if not posted.get(root):
                continue
            if bounds[ea][0] != bounds[ea][1]:
                continue
            rq = case["requests"][root]
            if rq["purpose"] != fctx["purpose"]:
                continue
            t = bounds[ea][0]
            if lo_w <= t <= tf:
                gc += 1
                if rq["scope"] == fctx["scope"]:
                    zc += 1
        return zc <= fctx["zone_limit"] and gc <= fctx["global_limit"]

    posted = dict(fixed)

    def rec_post(i):
        if i == len(post_free):
            return rec_time_prepare()
        root = post_free[i]
        # compliant 优先不记账（降低窗口负载），violating 优先记账
        order = (False, True) if mode != "violating" else (True, False)
        for v in order:
            posted[root] = v
            r = rec_post(i + 1)
            if r is not None:
                return r
        posted.pop(root, None)
        return None

    time_vars = sorted(events, key=lambda e: len(doms[e]))

    def rec_time_prepare():
        bounds = {e: list(b) for e, b in base_bounds.items()}
        # 已确定记账的请求：用租期/批次静态收紧记账事件上界
        for root, ea in acct.items():
            if not posted.get(root):
                continue
            W = _window_of(case, root)
            lease = case["requests"][root]["lease"]
            ups = [bounds[s][1] for s in apply_events.get(root, [])]
            if not ups:
                return None
            m = max(ups)
            bounds[ea][1] = min(bounds[ea][1], m + lease,
                                (m // W + 1) * W - 1)
            if bounds[ea][0] > bounds[ea][1]:
                return None
        if not _propagate(bounds, der["edges"]):
            return None
        return rec_time(0, bounds)

    def rec_time(idx, bounds):
        nodes[0] += 1
        if nodes[0] > NODE_LIMIT:
            raise RuntimeError("search node limit exceeded")
        if idx == len(time_vars):
            for root in acct:
                if posted.get(root) and not batch_lease_ok(root, bounds, False):
                    return None
            if mode == "compliant" and not check_quota(bounds):
                return None
            if mode == "violating" and check_quota(bounds):
                return None
            times = {e: bounds[e][0] for e in events}
            ledger = {q: bool(posted.get(der["rep"][q], False))
                      for q in case["requests"]}
            return {"times": times, "posted": ledger}
        e = time_vars[idx]
        lo, hi = bounds[e]
        for v in doms[e]:
            if v < lo:
                continue
            if v > hi:
                break
            nb = {x: list(b) for x, b in bounds.items()}
            nb[e] = [v, v]
            if not _propagate(nb, der["edges"]):
                continue
            ok = True
            for root in acct:
                if posted.get(root) and not batch_lease_ok(root, nb, True):
                    ok = False
                    break
            if ok and not quota_partial_ok(nb):
                ok = False
            if not ok:
                continue
            r = rec_time(idx + 1, nb)
            if r is not None:
                return r
        return None

    return rec_post(0)


# ---------------------------------------------------------------------------
# 证书：正规最短前缀 + 逐窗口明细
# ---------------------------------------------------------------------------

def window_details(case, der, assign, focus_eid):
    """重点回执的逐窗口明细（区级与全局）。"""
    qf = case["events"][focus_eid]["qno"]
    rootf = der["rep"][qf]
    req = case["requests"][qf]
    pol = case["purposes"][req["purpose"]]
    W = pol["window"]
    tf = assign["times"][der["acct"][rootf]]
    lo_w = tf - W + 1
    zone_members, glob_members = [], []
    for root, ea in der["acct"].items():
        if not assign["posted"].get(root):
            continue
        rq = case["requests"][root]
        if rq["purpose"] != req["purpose"]:
            continue
        t = assign["times"][ea]
        if lo_w <= t <= tf:
            glob_members.append(root)
            if rq["scope"] == req["scope"]:
                zone_members.append(root)
    return [
        {"purpose": req["purpose"], "scope": req["scope"],
         "window_start": lo_w, "window_end": tf,
         "count": len(zone_members), "limit": pol["zone_limit"],
         "ok": len(zone_members) <= pol["zone_limit"],
         "members": sorted(zone_members)},
        {"purpose": req["purpose"], "scope": "GLOBAL",
         "window_start": lo_w, "window_end": tf,
         "count": len(glob_members), "limit": pol["global_limit"],
         "ok": len(glob_members) <= pol["global_limit"],
         "members": sorted(glob_members)},
    ]


def canonical_prefix(case, der, assign, focus_eid):
    """正规最短前缀。

    规范序 = (时点, 事件 id) 升序。相关事件 = 重点请求自身的全部事件，
    以及落在重点记账窗口内的同用途已记账事件的记账事件。前缀取到最后一个
    相关事件为止——再短就丢失判定所需事实，再长则与判定无关。
    """
    qf = case["events"][focus_eid]["qno"]
    rootf = der["rep"][qf]
    req = case["requests"][qf]
    W = _window_of(case, qf)
    tf = assign["times"][der["acct"][rootf]]
    lo_w = tf - W + 1
    relevant = set()
    for eid, ev in case["events"].items():
        if ev["qno"] == qf:
            relevant.add(eid)
    for root, ea in der["acct"].items():
        if not assign["posted"].get(root):
            continue
        if case["requests"][root]["purpose"] != req["purpose"]:
            continue
        t = assign["times"][ea]
        if lo_w <= t <= tf:
            relevant.add(ea)
    canon = sorted(case["events"], key=lambda e: (assign["times"][e], e))
    last = max(canon.index(e) for e in relevant)
    return canon[:last + 1]


def _witness_cert(case, der, assign, focus_eid):
    return {
        "times": assign["times"],
        "ledger": assign["posted"],
        "licenses": {q: r["license"] for q, r in case["requests"].items()},
        "prefix": canonical_prefix(case, der, assign, focus_eid),
        "windows": window_details(case, der, assign, focus_eid),
    }


def audit_receipt(case, focus_eid):
    """评审单条回执，返回证书 dict。"""
    cert = {"focus": focus_eid, "verdict": None, "conflict": None,
            "witnesses": {}}
    if case["conflict"]:
        cert["verdict"] = "CONTRADICTORY"
        cert["conflict"] = case["conflict"]
        return cert
    if solve(case, mode="any") is None:
        cert["verdict"] = "CONTRADICTORY"
        cert["conflict"] = "no legal world exists"
        return cert
    wc = solve(case, focus_eid, "compliant")
    wv = solve(case, focus_eid, "violating")
    der = derive(case)
    if wc is not None and wv is None:
        cert["verdict"] = "MUST_LEGAL"
        cert["witnesses"]["compliant"] = _witness_cert(case, der, wc, focus_eid)
    elif wv is not None and wc is None:
        cert["verdict"] = "MUST_VIOLATE"
        cert["witnesses"]["violating"] = _witness_cert(case, der, wv, focus_eid)
    elif wc is not None and wv is not None:
        cert["verdict"] = "AMBIGUOUS"
        cert["witnesses"]["compliant"] = _witness_cert(case, der, wc, focus_eid)
        cert["witnesses"]["violating"] = _witness_cert(case, der, wv, focus_eid)
    else:
        cert["verdict"] = "CONTRADICTORY"
        cert["conflict"] = "no legal world exists"
    return cert


def audit_case(case):
    results = {}
    for eid in case["receipts"]:
        results[eid] = audit_receipt(case, eid)
    return {"case_id": case["case_id"], "results": results}


# ---------------------------------------------------------------------------
# verify：复核证书
# ---------------------------------------------------------------------------

def _check_witness(case, der, focus_eid, wit, role, errors):
    events = case["events"]
    tag = "witness[%s]" % role
    times = wit.get("times", {})
    ledger = wit.get("ledger", {})

    # 1) 精确整数时点：覆盖全部事件、落在（冻结后的）允许区间内
    if set(times) != set(events):
        errors.append("%s: times must cover exactly the case events" % tag)
        return
    for eid, t in times.items():
        if not isinstance(t, int) or isinstance(t, bool):
            errors.append("%s: time of %s is not an exact integer" % (tag, eid))
            continue
        ev = events[eid]
        if not (ev["lo"] <= t <= ev["hi"]):
            errors.append("%s: time of %s=%d outside [%d,%d]"
                          % (tag, eid, t, ev["lo"], ev["hi"]))
    # 顺序与结构约束
    for u, v in der["edges"]:
        if times.get(u, 0) > times.get(v, 0):
            errors.append("%s: order violated: %s(%s) > %s(%s)"
                          % (tag, u, times.get(u), v, times.get(v)))

    # 2) 账本：回执 => 已记账；已记账 => 有记账事件且满足租期/批次
    for qno in case["requests"]:
        if qno not in ledger or not isinstance(ledger[qno], bool):
            errors.append("%s: ledger missing/bad entry for %s" % (tag, qno))
    for root in der["receipted"]:
        if not ledger.get(root):
            errors.append("%s: receipted request %s not accounted" % (tag, root))
    for qno, v in case["fixed_postings"].items():
        if ledger.get(qno) != v:
            errors.append("%s: ledger of %s contradicts recheck" % (tag, qno))
    for root, ea in der["acct"].items():
        if not ledger.get(root):
            continue
        W = _window_of(case, root)
        lease = case["requests"][root]["lease"]
        d = der["q_events"][root]
        starts = ([d["apply"]] if d["apply"] else []) + list(d["renew"])
        eff = max(times[s] for s in starts)
        t = times[ea]
        if t > eff + lease:
            errors.append("%s: accounting of %s beyond lease" % (tag, root))
        if t // W != eff // W:
            errors.append(
                "%s: accounting of %s consumes a later approval batch "
                "(approval closed before posting)" % (tag, root))

    # 3) 许可归属：与请求正文及冻结许可一致
    lic = wit.get("licenses", {})
    for qno, req in case["requests"].items():
        if lic.get(qno) != req["license"]:
            errors.append("%s: license attribution of %s mismatch" % (tag, qno))
    for qno, frozen_lic in case["frozen_licenses"].items():
        if lic.get(qno) != frozen_lic:
            errors.append("%s: license of %s contradicts frozen license"
                          % (tag, qno))

    # 4) 窗口成员与逐窗口明细
    assign = {"times": times, "posted": ledger}
    try:
        expect_windows = window_details(case, der, assign, focus_eid)
    except Exception as exc:  # noqa: BLE001
        errors.append("%s: cannot recompute windows: %s" % (tag, exc))
        return
    if wit.get("windows") != expect_windows:
        errors.append("%s: window details mismatch" % tag)

    # 5) 合规性角色
    ok_all = all(w["ok"] for w in expect_windows)
    if role == "compliant" and not ok_all:
        errors.append("%s: witness labeled compliant but quota exceeded" % tag)
    if role == "violating" and ok_all:
        errors.append("%s: witness labeled violating but quota holds" % tag)

    # 6) 正规最短前缀
    expect_prefix = canonical_prefix(case, der, assign, focus_eid)
    if wit.get("prefix") != expect_prefix:
        errors.append("%s: prefix is not the canonical minimal prefix" % tag)


def verify_cert(case, cert):
    errors = []
    if "case_id" in cert and cert["case_id"] != case["case_id"]:
        errors.append("cert case_id mismatch")
    focus = cert.get("focus")
    if focus not in case["events"] or \
            case["events"].get(focus, {}).get("kind") != "receipt":
        errors.append("cert focus is not a receipt event of the case")
        return {"ok": False, "errors": errors}
    verdict = cert.get("verdict")
    if verdict not in VERDICTS:
        errors.append("unknown verdict %r" % (verdict,))
        return {"ok": False, "errors": errors}

    # 重新独立判定
    recomputed = audit_receipt(case, focus)
    if recomputed["verdict"] != verdict:
        errors.append("verdict mismatch: cert=%s recomputed=%s"
                      % (verdict, recomputed["verdict"]))

    witnesses = cert.get("witnesses", {})
    if verdict == "CONTRADICTORY":
        if witnesses:
            errors.append("contradictory verdict must not carry witnesses")
        return {"ok": not errors, "errors": errors}

    expect_roles = {
        "MUST_LEGAL": {"compliant"},
        "MUST_VIOLATE": {"violating"},
        "AMBIGUOUS": {"compliant", "violating"},
    }[verdict]
    if set(witnesses) != expect_roles:
        errors.append("witness roles %s do not match verdict %s"
                      % (sorted(witnesses), verdict))
    der = derive(case)
    for role, wit in witnesses.items():
        if role not in ("compliant", "violating"):
            errors.append("unknown witness role %r" % role)
            continue
        if not isinstance(wit, dict):
            errors.append("witness %s malformed" % role)
            continue
        _check_witness(case, der, focus, wit, role, errors)
    return {"ok": not errors, "errors": errors}


# ---------------------------------------------------------------------------
# harden：选择最低总费用的约束集合
# ---------------------------------------------------------------------------

def apply_candidates(case, subset):
    """把候选约束施加到 case 上，返回新 case（深拷贝语义）。"""
    new = json.loads(json.dumps(case))
    new["candidates"] = []
    if new["conflict"]:
        return new
    for cand in subset:
        typ = cand["type"]
        if typ == "tighten":
            eid = cand["event"]
            ev = new["events"].get(eid)
            if ev is None:
                new["conflict"] = "tighten: unknown event %s" % eid
                return new
            a, b = int(cand["interval"][0]), int(cand["interval"][1])
            ev["lo"], ev["hi"] = max(ev["lo"], a), min(ev["hi"], b)
            if ev["lo"] > ev["hi"]:
                new["conflict"] = "tighten empties event %s" % eid
                return new
        elif typ == "recheck":
            qno = cand["request"]
            if qno not in new["requests"]:
                new["conflict"] = "recheck: unknown request %s" % qno
                return new
            new["fixed_postings"][qno] = bool(cand["posted"])
        elif typ == "dedup":
            p, s = cand["primary"], cand["secondary"]
            if p not in new["requests"] or s not in new["requests"]:
                new["conflict"] = "dedup: unknown request"
                return new
            if new["requests"][p] != new["requests"][s]:
                # 同请求（重试）不同内容必须拒绝
                new["conflict"] = (
                    "dedup: %s and %s have different content" % (p, s))
                return new
            new["merges"].append((p, s))
        else:
            new["conflict"] = "unknown candidate type %s" % typ
            return new
    # 固定记账与回执冲突
    der = derive(new)
    for qno, v in new["fixed_postings"].items():
        root = der["rep"][qno]
        if not v and root in der["receipted"]:
            new["conflict"] = "recheck contradicts observed receipt of %s" % qno
            return new
        if v and root not in der["acct"]:
            new["conflict"] = "recheck requires accounting for %s" % qno
            return new
    return new


def _new_postings(case, subset):
    """新增持久记账次数：recheck 强制记账且该请求本无回执的次数。"""
    der = derive(case)
    n = 0
    for cand in subset:
        if cand["type"] == "recheck" and cand.get("posted"):
            root = der["rep"][cand["request"]]
            if root not in der["receipted"]:
                n += 1
    return n


def harden_case(case):
    focus = case["focus"]
    if case["conflict"]:
        return {"case_id": case["case_id"], "focus": focus,
                "feasible": False, "error": case["conflict"]}
    if not focus or focus not in case["events"] or \
            case["events"][focus]["kind"] != "receipt":
        return {"case_id": case["case_id"], "focus": focus,
                "feasible": False, "error": "focus must be a receipt event"}
    cands = list(case["candidates"])
    if len(cands) > 18:
        return {"case_id": case["case_id"], "focus": focus,
                "feasible": False, "error": "at most 18 candidates allowed"}

    # 生成全部子集并按 (总费用, 新增持久记账次数, id 序列) 排序
    subsets = []
    for r in range(len(cands) + 1):
        for combo in itertools.combinations(cands, r):
            fee = sum(int(c.get("fee", 0)) for c in combo)
            ids = tuple(sorted(c["id"] for c in combo))
            subsets.append((fee, _new_postings(case, combo), ids, combo))
    subsets.sort(key=lambda x: (x[0], x[1], x[2]))

    cache = {}

    def feasible(combo):
        key = tuple(sorted(c["id"] for c in combo))
        if key in cache:
            return cache[key]
        mod = apply_candidates(case, combo)
        ok = False
        if not mod["conflict"] and solve(mod, mode="any") is not None:
            cert = audit_receipt(mod, focus)
            if cert["verdict"] == "MUST_LEGAL":
                ok = True
                # 原先冻结的判定必须保持
                for eid, want in case["frozen_verdicts"].items():
                    if eid == focus:
                        continue
                    if audit_receipt(mod, eid)["verdict"] != want:
                        ok = False
                        break
        cache[key] = ok
        return ok

    for fee, npost, ids, combo in subsets:
        if feasible(combo):
            return {"case_id": case["case_id"], "focus": focus,
                    "feasible": True, "selected": list(ids),
                    "total_fee": fee, "new_postings": npost,
                    "verdict_after": "MUST_LEGAL"}
    return {"case_id": case["case_id"], "focus": focus, "feasible": False}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_json(path):
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _emit(obj, out):
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    cmd = argv[1]
    args = argv[2:]
    out = None
    if "--out" in args:
        i = args.index("--out")
        out = args[i + 1]
        del args[i:i + 2]
    try:
        if cmd == "audit" and len(args) == 1:
            case = parse_case(_load_json(args[0]))
            _emit(audit_case(case), out)
            return 0
        if cmd == "verify" and len(args) == 2:
            case = parse_case(_load_json(args[0]))
            cert = _load_json(args[1])
            result = verify_cert(case, cert)
            _emit(result, out)
            return 0 if result["ok"] else 1
        if cmd == "harden" and len(args) == 1:
            case = parse_case(_load_json(args[0]))
            result = harden_case(case)
            _emit(result, out)
            return 0 if result.get("feasible") else 1
    except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
