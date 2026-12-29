# log-sentinel

[English](README.md) · **简体中文**

[![CI](https://github.com/lq1364889784/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/lq1364889784/log-sentinel/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Code style: Ruff](https://img.shields.io/badge/lint-ruff-261230.svg)](https://github.com/astral-sh/ruff)

`log-sentinel` 是一个面向**日志威胁检测**的 Python 命令行工具。它解析 Linux 认证日志以及 Nginx/Apache 访问日志，执行受 Sigma 启发的 YAML 规则，并输出带严重级别和 MITRE ATT&CK 技术编号的告警。

适用场景包括：主机疑似入侵后的快速分诊、SSH 口令猜测排查、Web 攻击探测复核，以及将结果导出为 JSON、CSV 或可离线打开的 HTML 报告。

## 功能

- **认证日志解析**：支持 `/var/log/auth.log` 与 `/var/log/secure`，覆盖 SSH 失败/成功登录、无效用户、断开连接，以及 sudo 命令与认证失败。同时识别传统 syslog 时间戳和 ISO-8601 时间戳。
- **Web 访问日志解析**：支持 Nginx/Apache combined 与 common 格式，并对 URL 做解码，避免编码后的目录穿越和注入探测漏报。
- **可插拔解析器**：实现 `Parser` 并注册后，即可接入新的日志格式，无需改动检测引擎。
- **YAML 检测规则**：字段修饰符（`contains`、`startswith`、`endswith`、`re`）、滑动时间窗口阈值、去重计数，以及“多次失败后成功登录”的时序条件。
- **内置规则集**：SSH 暴力破解、失败后成功登录、无效用户枚举、root SSH 登录、可疑 sudo、sudo 密码失败、SQL 注入、XSS、路径穿越、命令注入、扫描器 User-Agent、目录爆破、高频 4xx。
- **告警元数据**：每条规则和告警都带有严重级别（`informational` … `critical`）和 MITRE ATT&CK 编号。
- **多种输出**：彩色终端摘要、攻击源 IP 排行、JSON、CSV，以及离线 HTML 报告。
- **Follow 模式**：跟踪实时日志，在新行到达时产生告警。
- **示例日志**：[`samples/`](samples/) 目录可在无生产数据的情况下直接演示。

## 安装

需要 Python 3.9 或更高版本。

```bash
git clone https://github.com/lq1364889784/log-sentinel.git
cd log-sentinel
python3 -m pip install -e .
```

开发环境（测试与静态检查）：

```bash
python3 -m pip install -e ".[dev]"
```

安装后可使用 `log-sentinel` 命令，也可以运行 `python -m log_sentinel`。

## 快速开始

在仓库根目录执行：

```bash
log-sentinel demo --no-color
```

也可以显式扫描示例文件，并同时写出全部导出格式：

```bash
log-sentinel scan samples/ --year 2026 --no-color \
  --json alerts.json \
  --csv alerts.csv \
  --html report.html
```

`scan` 在没有告警时退出码为 `0`，产生至少一条告警时为 `1`，便于放入 cron 或检查脚本。用法错误时退出码为 `2`。

### 示例输出

示例日志使用 RFC 5737 文档地址和合成攻击流量。当前 demo 运行结果如下：

```text
log-sentinel 0.1.0  ·  4 file(s)  ·  135 events  ·  19 alert(s)
unparsed lines: 1

SEVERITY
  critical       2
  high           10
  medium         6
  low            1
  informational  0

TOP SOURCES
  IP                   events   alerts
  203.0.113.50             19        4
  192.0.2.77               35        3
  198.51.100.99             4        3
  198.51.100.23            20        2
  192.0.2.10                2        2
  203.0.113.77             10        1
  203.0.113.88              8        1
  198.51.100.2              1        1

ALERTS
[CRITICAL] Successful SSH login after repeated failures
  rule=ssh-success-after-failures  mitre=T1110.001, T1078  count=8  src_ip=203.0.113.88
  2026-12-28 03:22:06 → 2026-12-28 03:22:47  (41s)
  A source address accumulated several failed SSH logins and then authenticated successfully. This pattern is consistent with a guessed or stuffed password.

    | Dec 28 03:22:06 web01 sshd[2236]: Failed password for deploy from 203.0.113.88 port 54000 ssh2
    | Dec 28 03:22:12 web01 sshd[2237]: Failed password for deploy from 203.0.113.88 port 54001 ssh2
    | Dec 28 03:22:18 web01 sshd[2238]: Failed password for deploy from 203.0.113.88 port 54002 ssh2

[CRITICAL] Command injection pattern in HTTP request
  rule=web-command-injection  mitre=T1059.004, T1190  count=2  src_ip=198.51.100.99
  ...
```

查看内置规则或解析器：

```bash
log-sentinel rules list
log-sentinel rules show ssh-bruteforce
log-sentinel parsers
```

跟踪实时认证日志（`--from-start` 会先处理已有内容）：

```bash
sudo log-sentinel follow /var/log/auth.log --from-start
```

## 命令一览

| 命令 | 作用 |
| --- | --- |
| `log-sentinel scan PATH...` | 解析文件或目录并打印摘要 |
| `log-sentinel demo` | 以 2026 年为时间基准扫描 `samples/` |
| `log-sentinel follow PATH...` | 轮询文件并对新事件告警 |
| `log-sentinel rules list` | 列出已加载规则 |
| `log-sentinel rules show ID` | 查看单条规则 |
| `log-sentinel parsers` | 列出已注册解析器 |

常用 `scan` 参数：`--json`、`--csv`、`--html`、`--format {terminal,json,csv}`、`--rules PATH`、`--no-builtin`、`--parser {auth,web}`、`--year`、`--min-severity`、`--no-color`、`-v`。

类似 `Dec 28 03:18:08` 的 syslog 行不含年份。扫描历史文件时请传入 `--year`；否则默认使用当前年份，并带有跨年回退启发式。

## 规则格式

规则是 YAML 文档。模式受 Sigma 启发，但足够精简，无需完整 Sigma 后端即可求值。

```yaml
id: ssh-bruteforce
title: SSH brute force
description: Multiple failed SSH authentications from one source address.
severity: high
status: stable
mitre_attack:
  - id: T1110.001
    name: Password Guessing
logsource:
  category: auth
  product: linux
  service: sshd
detection:
  selection:
    event_type: ssh_failed
  timeframe: 5m
  condition: selection | count() by src_ip >= 8
falsepositives:
  - Users mistyping a password
tags:
  - attack.credential_access
  - attack.t1110.001
```

### 选择器（selection）

每个 selection 是字段到取值的映射。字段之间为 AND，同一字段的列表为 OR。支持的修饰符：

| 修饰符 | 含义 |
| --- | --- |
| *（无）* | 相等比较；字符串默认忽略大小写 |
| `contains` | 子串匹配 |
| `startswith` / `endswith` | 前缀 / 后缀匹配 |
| `re` | 正则搜索 |
| `cased` | 区分大小写的字符串比较 |
| `all` | 列表中的每个值都必须匹配 |

解析后的事件字段包括 `event_type`、`src_ip`、`user`、`process`、`command`、`path`、`url`、`status`、`user_agent`、`invalid_user`。

### 条件（condition）

| 条件 | 类型 |
| --- | --- |
| `selection` | 匹配；告警按 `src_ip` 聚合 |
| `selection and not filter` | 带排除选择器的匹配 |
| `selection \| count() by src_ip >= 8` | 滑动窗口阈值（必须提供 `timeframe`） |
| `selection \| count_distinct(user) by src_ip >= 5` | 去重计数阈值 |
| `failures \| count() by src_ip >= 5 then success` | 时序：先达到阈值，再出现同一分组键上的后续选择 |

加载额外规则文件或目录：

```bash
log-sentinel scan /var/log/auth.log --rules ./my-rules --rules ./local.yml
```

## 架构

```text
 日志文件 ──► ingest（识别解析器，支持 .gz）
                 │
                 ▼
             parsers  ── auth（sshd/sudo）· web（combined/common）
                 │         registry：新增 Parser 不必改引擎
                 ▼
             LogEvent 事件流
                 │
                 ▼
        YAML 规则 ──► matching（选择器）──► engine
                 │         match · threshold · sequence
                 ▼
               Alert[]  ──► 终端 · JSON · CSV · HTML
```

1. **Ingest** 遍历文件或目录，根据文件名提示和解析器置信度识别格式，并跳过空行。
2. **Parsers** 将每一行转换为带时间戳、`event_type` 和规范化字段的 `LogEvent`。无法解析的行只计数，不会中断扫描。
3. **规则加载器** 校验 YAML、编译正则，并拒绝未知修饰符或悬空的条件名称。
4. **引擎** 对事件排序、逐条应用规则，并把一次暴力破解收敛为一条带证据行的告警。
5. **报告器** 将同一份 `ScanResult` 渲染为终端摘要、工单附件（JSON/CSV）或 HTML 报告。

Follow 模式在内存中保留有界的近期事件窗口，每次轮询后重新评估规则，适合主机侧值守，无需数据库。

## 示例数据

[`samples/`](samples/) 包含：

| 文件 | 内容 |
| --- | --- |
| `auth.log` | Debian/Ubuntu 风格的 sshd 与 sudo 记录，含暴力破解、用户枚举、失败后成功登录 |
| `secure` | RHEL 风格文件，含一条 ISO-8601 记录和另一处 SSH 暴力破解源 |
| `nginx-access.log` | combined 日志，含 sqlmap/Nikto 流量、注入、XSS、穿越和 404 风暴 |
| `apache-access.log` | combined 日志、一条 common 格式记录，以及 Nmap NSE User-Agent |

可用 `python samples/generate_samples.py` 重新生成。地址均来自 TEST-NET-1/2/3。

## 开发

```bash
python3 -m pip install -e ".[dev]"
ruff check src tests
pytest
```

CI 会在 Python 3.9 至 3.13 上运行相同的 lint 与测试命令。解析器和规则的贡献说明见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 路线图

- Journald（`journalctl -o short-iso`）与 Windows Event Log XML 解析器
- 已知扫描器 IP 与应急账号的允许列表
- 导入文档化子集内的 Sigma 规则
- 可选的源地址 GeoIP / ASN  enrichment 信息
- 面向 SIEM 接入的 SARIF 或 ECS JSON 输出
- 发布到 PyPI

## 许可证

MIT，见 [LICENSE](LICENSE)。
