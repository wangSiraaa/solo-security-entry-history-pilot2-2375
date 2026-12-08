# 交班例：替补门查不到原入场历史（已修复）

## 现象

`known_issues/history.py` 是随仓的交班例：原门 `gate-morning` 完成一次普通
accepted 入场后，把 `first.history()` 交给替补门 `gate-relief` 的
`seed_history(...)`。

修复前运行：

```
Control: ordinary entry recorded and one occupied seat restored.
AssertionError: OLD_HISTORY_MISSING: the accepted entry is absent from the
replacement history.
```

即：`replacement.admitted_count() == 1`（占座/席位表恢复成功），但
`replacement.history()` 为空，按原编号查不到那条已接受的入场记录。

## 根因

`festival/door.py` 的旧 `seed_history` 只把 accepted entry 写进
`_admitted` / `_seat_owner` / `_next_seat` 三张席位表，**没有把交接记录
重建进 `self.log`**，也没有重放 `_inside` 与序号。于是“占座成功”和
“历史可查”走的是两条互不相干的路径：席位计数回来了，日志仍是空的；
此外旧种子不会恢复在馆集合，导致原门入场、替补门离场的跨门 exit 会被
误判为 “exit without a matching entry”。

## 修复

`DoorTerminal.seed_history` 现在：

1. 把每条交接字典重建为 `ScanRecord` 并按 `seq` 排序追加进 `self.log`
   （含新增的 `at` 时间戳与 `terminal_id` 来源终端字段）；
2. 按序重放 entry/exit：恢复 `_admitted`、`_seat_owner`、`_next_seat`，
   并用 accepted exit 移除 `_inside`；
3. 把 `_seq` 推进到交接记录的最大序号，替补门后续扫描不与旧记录撞号。

`history()` 同时输出 `at` 与 `terminal_id`，使夜场通知岗能按真实检票
时间配对出入场区间，并区分记录来自原门还是替补门。

## 对照工作树复现

在初始提交 `9ef5d9f` 上挂了一个 detached 对照工作树
（`.contrast-original/`，已在 `.gitignore` 忽略）：

```bash
git worktree add --detach /workspace/.contrast-original HEAD

# 原始代码（对照树）——复现 OLD_HISTORY_MISSING，退出码 1
python3 /workspace/.contrast-original/known_issues/history.py

# 修复后的主工作树——通过，退出码 0
python3 /workspace/known_issues/history.py
```

实测对照：

| 工作树 | 结果 | 退出码 |
|---|---|---|
| `.contrast-original`（9ef5d9f 原始代码） | `OLD_HISTORY_MISSING` 断言失败 | 1 |
| `/workspace`（修复后） | `Control: ordinary entry recorded and one occupied seat restored.` | 0 |

回归：`python3 -m unittest discover -s tests` 共 77 个测试全部通过
（原 60 + `tests/test_recall.py` 新增 17，其中
`HandoverHistoryFixTest.test_shipped_handover_example_passes` 直接调用本
交班例，防止问题复发）。

夜场通知场景 `python3 -m festival.night_recall` 把同一交班过程放大到
8 名观众：原门 4 条入场（含 1 条原门离场）→ 20:00 交班 → 替补门续扫
3 条入场与全部跨门/本场离场，门岗从替补门重建后的完整历史生成最小
告知范围。
