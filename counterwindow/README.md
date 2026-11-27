# counterwindow —— 离线演练评审工具

两个完全虚拟的业务区（默认 `A`、`B`）共享数据释放额度。每条逻辑请求的
**申请（apply）**、**记账（account）** 与**对外回执（receipt）** 是三个独立
事件。事件时点不精确已知：只给出允许区间与顺序约束，不能假定全部时点准确。
本工具在全部**合法世界**（时点赋值 + 先后关系 + 账本赋值的组合）上评审指定
回执的合规性，出具可复核的证书，并支持通过追加约束把重点回执“加固”为必合规。

* 纯 Python 3.12 标准库，Windows 可用；UTF-8 JSON 命令行。
* 输入全部为本地合成数据；程序只在新建目录内写输出与测试夹具，不改动原有文件。

## 运行

```powershell
cd counterwindow
python counterwindow.py audit  fixtures\case_basic.json            # 评审全部指定回执
python counterwindow.py audit  fixtures\case_basic.json --out out\audit.json
python counterwindow.py verify fixtures\case_basic.json out\cert.json
python counterwindow.py harden fixtures\case_basic.json
python -m unittest discover -s tests -v                            # 运行测试
```

退出码：`audit` 恒为 0（矛盾以判定形式表达）；`verify` 复核通过为 0 否则 1；
`harden` 找到可行约束集为 0 否则 1；用法/输入错误为 2。

## 模型与语义

### 政策（policy）

每个用途（purpose）定义：

* `window` —— 滑动整数时间窗口长度 `W`，窗口为闭区间 **`[t-W+1, t]`**；
* `zone_limit` —— 任一窗口内、任一业务区、该用途的已记账请求数上限（区级总额）；
* `global_limit` —— 任一窗口内、两区合计的上限（全局总额）。

### 请求（requests）

每条记录带 `request_no`（请求号）、`fee`（费用）、`license`（许可类别）、
`purpose`（用途）、`scope`（作用域/业务区）、`lease`（租期）。

* **重试别名计为一次**：同请求号且正文完全一致的重复记录视为同一逻辑请求。
* **同请求号不同内容必须拒绝**：正文（费用/许可/用途/作用域/租期）不一致时，
  整个案例判为矛盾（CONTRADICTORY）。
* **续期**：请求带有 `renew` 事件即发生续期；续期把归属的审批批次改为
  续期时点所在批次（生效申请时点 = 原申请与各续期时点的最大值）。

### 事件与约束

每个事件有允许区间 `[lo, hi]`（整数时点，上限可达 1e9）。`order` 给出
非严格顺序约束 `t(e1) <= t(e2)`；结构约束自动成立：
`apply <= account <= receipt`、`apply <= renew`。

**审批批次**为对齐窗口 `[kW, (k+1)W-1]`。已记账请求必须满足：

* 租期：`t(account) <= 生效申请时点 + lease`；
* 批次：`t(account)` 与生效申请时点同批——**审批关闭（批次结束）时未对外
  记账的申请不得消耗下一批准批次额度**，冻结后也不能补填过期审批。

**账本赋值**：观测到回执 ⇒ 该请求必须已对外记账；无回执请求的记账与否属于
合法世界的自由度。只观察到回执时，供证必须给出**一个全局合法**的时点、
先后与账本赋值——分别可行的区级证明与总额度证明**不能混用**（本工具的见证
天然是单一全局赋值）。

**冻结（frozen）**：公开旧结果会冻结当时的时间解释（`times`/`intervals`）
与许可归属（`licenses`）；`verdicts` 记录原先冻结的判定，供 harden 保持。

### 判定（audit）

对每条指定回执，在所有合法世界上：

| 判定 | 含义 |
|---|---|
| `MUST_LEGAL`   | 必合法：所有合法世界中该回执均合规 |
| `MUST_VIOLATE` | 必违规：所有合法世界中该回执均违规 |
| `AMBIGUOUS`    | 歧义：既有合规世界也有违规世界 |
| `CONTRADICTORY`| 矛盾：内容冲突或不存在任何合法世界 |

合规 = 该请求已记账，且其记账窗口内区级计数 `<= zone_limit`、全局计数
`<= global_limit`（去重后按代表请求计数）。

`audit CASE` 对每条回执输出证书：

* `verdict` 与（矛盾的）`conflict` 原因；
* 各可行结论的见证 `witnesses.compliant` / `witnesses.violating`，含：
  * `times`：全部事件的精确整数时点；
  * `ledger`：账本赋值（是否持久记账）；
  * `licenses`：许可归属；
  * `prefix`：**正规最短前缀**——按规范序 `(时点, 事件id)` 排列事件，
    相关事件（重点请求自身事件 + 落在重点窗口内的同用途已记账事件的记账
    事件）中最后一个之前的全部事件。再短即丢失判定所需事实；
  * `windows`：**实际逐窗口明细**（区级与 GLOBAL 各一条：窗口端点、计数、
    限额、是否达标、成员请求号）。

### 复核（verify）

`verify CASE CERT` 独立复核证书：

1. 精确整数时点：覆盖全部事件、落在（冻结后的）允许区间内；
2. 顺序与结构约束、请求正文（账本条目、同请求号内容一致）；
3. 许可归属与冻结许可一致；
4. 已记账请求的租期与批次（过期审批不得补填）；
5. 前缀最短性：与重新计算的正规最短前缀完全一致；
6. 窗口成员与逐窗口明细重新计算一致；
7. 见证角色（合规/违规）与重新计算的额度结果一致；
8. 判定与独立重跑的 audit 判定一致。

输出 `{"ok": bool, "errors": [...]}`。

### 加固（harden）

`harden CASE` 从至多 **18** 个候选约束中选择子集：

* `tighten`：收紧某事件的允许区间（时间收紧）；
* `recheck`：独立复核，固定某请求的账本取值（`posted` true/false）；
* `dedup`：去重见证，把 `secondary` 请求号并入 `primary`（正文必须一致，
  否则该组合矛盾）；合并后两请求的持久记账为同一次。

目标：使 `focus` 回执在**所有余下合法世界**中合规（MUST_LEGAL），同时

* 至少保有一个合法世界；
* 原先冻结的判定（`frozen.verdicts`）全部保持。

选择顺序：总费用最小 → 新增持久记账次数最少（recheck 强制记账且该请求本无
回执的次数）→ 排序后的候选 id 序列字典序最小。输出选中的 id、总费用、
新增记账次数与加固后判定。

## 输入 JSON 模式

```json
{
  "case_id": "demo",
  "policy": {"zones": ["A", "B"],
             "purposes": {"export": {"window": 5, "zone_limit": 1, "global_limit": 2}}},
  "requests": [{"request_no": "Q1", "fee": 3, "license": "L1",
                "purpose": "export", "scope": "A", "lease": 9}],
  "events":   [{"id": "a1", "request": "Q1", "kind": "apply", "lo": 0, "hi": 2}],
  "order":    [["a1", "c1"]],
  "frozen":   {"times": {"c1": 3}, "intervals": {"a1": [0, 1]},
               "licenses": {"Q1": "L1"}, "verdicts": {"r3": "AMBIGUOUS"}},
  "receipts": ["r1"],
  "focus": "r1",
  "candidates": [{"id": "k1", "type": "tighten", "event": "c2",
                  "interval": [4, 9], "fee": 2}]
}
```

事件 `kind` ∈ `apply | renew | account | receipt`；`receipts` 缺省时评审
全部回执事件。规模假设：至多 26 条结果、整数时点上限 1e9、候选约束至多 18 个。

## 实现说明与复杂度

求解器把“是否存在满足条件的合法世界”编码为有限域约束搜索：事件时点候选
值取自区间端点、批次边界及其他事件端点平移窗口/租期常数（差约束系统的
极值见证性质），配合顺序边的界传播、租期/批次的增量检查与窗口计数剪枝；
账本变量在至多 26 个结果上枚举。参考枚举（对全部时点与账本的暴力枚举）
只用于微型案例，在 `tests` 中与主求解器对拍。harden 对 2^18 个子集按
`(总费用, 新增记账次数, id 序列)` 排序扫描，首个可行子集即最优。

## 目录结构

```
counterwindow/
  counterwindow.py        # 模型、求解器、audit/verify/harden、CLI
  README.md
  fixtures/               # 测试夹具（合成案例）
  tests/                  # unittest 测试（含参考枚举对拍）
  out/                    # 测试产生的输出（运行时生成）
```

独立测试覆盖：共用边界同时记账（窗口 `[t-W+1,t]` 两端点与同时记账）、
同一请求换作用域（拒绝）、分区各自合规但共享时点矛盾、冻结后不能补填过期
审批、重试别名计为一次、续期改变审批批次、证书复核与篡改检测、harden 的
费用/新增记账/id 三级平局裁决与冻结判定保持。
