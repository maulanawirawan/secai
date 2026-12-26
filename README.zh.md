# secai

**安全检查要么拿出证据，要么保持沉默。**

[![CI](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml/badge.svg)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/maulanawirawan/secai)](https://github.com/maulanawirawan/secai/releases)
[![coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/maulanawirawan/secai/gh-pages/coverage-badge.json)](https://github.com/maulanawirawan/secai/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B%20%C2%B7%20no%20dependencies-3776AB)](https://github.com/maulanawirawan/secai/blob/main/pyproject.toml)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/maulanawirawan/secai/blob/main/LICENSE)

[English](https://github.com/maulanawirawan/secai/blob/main/README.md) · **中文** · [Español](https://github.com/maulanawirawan/secai/blob/main/README.es.md) <sub>（以英文版为准）</sub>

![“secai demo” 的输出：两处已证明的暴露；一个候选因为随机路径给出同样的回答而被放弃；四条 Sigma 规则在一份 Windows 事件日志中命中](https://raw.githubusercontent.com/maulanawirawan/secai/main/assets/media/demo.svg)

直接在 Windows 事件日志上运行 Sigma 规则，检查一台 Web 主机，或者排查云、身份、供应链方面的导出数据。一条命令，纯 Python，不需要安装别的东西。可以在终端里用，在 CI 里用，也可以让 AI agent 通过 MCP 调用。以 Apache 2.0 开源，工作和业余都可以用。

## 试一试

```bash
uvx secai-cli demo
```

软件包叫 `secai-cli`，命令叫 `secai`。想长期保留，用 `pipx install secai-cli` 安装。演示只需要一秒，只在你自己的电脑上运行，上面的图片就是它的输出。

在克隆下来的仓库里，命令是 `python secai.py`：

<!-- example:readme-quickstart -->
```bash
python secai.py demo   # expect: PROVEN | expect: DROPPED
python secai.py hunt --log assets/demo/fake-captcha.evtx --rules assets/demo/rules   # -> exit 1 | expect: 4 findings
python secai.py check --self-test   # expect: every sample behaves as declared
python secai.py list saml   # expect: saml_response_audit
```
<!-- /example -->

## 能做什么

| 任务 | 命令 |
|---|---|
| **在 Windows 日志中狩猎。** 你的 Sigma 规则直接用在 `.evtx` 文件上，在任何系统上都可以 | `secai hunt --log Security.evtx --rules sigma/rules/windows` |
| **检查一台 Web 主机。** 63 项自有检查；每一项都会再请求一个随机路径，如果随机路径也匹配，就放弃自己的结果 | `secai check --url https://your-host` |
| **发现账号被接管。** Entra 或 Okta 登录记录中的不可能旅行、MFA 疲劳攻击、设备代码、密码喷洒 | `secai run idp_signin_triage --log signins.json` |
| **还原运行过的程序。** Prefetch、UserAssist、“运行”对话框、ShimCache、AmCache，最后合成一条时间线 | `secai run win_exec_artifacts --hive NTUSER.DAT` |
| **审计你的流水线。** 共享缓存、外来构件、OIDC 信任；从九种锁文件格式生成 SBOM | `secai run ci_trust_audit --dir .github/workflows` |
| **加载之前先看一眼。** AI 模型文件里的代码；容器镜像里的机密和旧层 | `secai run container_image_scan --image app.tar` |
| **把线索变成证明**，在实验环境中，或者有书面授权时：SSRF 过滤器、CSRF、文件上传、缓存键、JWT | `LAB=1 secai run ssrf_filter_matrix --url ...` |

其余的用 `secai list 关键词` 查找：`skills/` 里有 122 个注册检测技能，`tools/` 里有 270 个离线工具，其中大多数从不接触网络。每一个都有自己的 `--help`，写明它检查什么、不检查什么，以及每个退出码的含义。

## 为什么可以相信一条发现

每个结果都在证据阶梯上有一个位置。只有能够运行的证明才可以写进报告。

| 级别 | 含义 | 可以报告 |
|---|---|---|
| `L-x` | 已否决：证实为误报 | 否 |
| `L0` | 已检查，没有发现 | 否 |
| `L1`、`L2` | 线索；`L2` 可以复现 | 否 |
| `L3` | 已证明，附有请求和响应，或者可运行的示例 | **是** |
| `L4`、`L5` | 已展示影响，或者由他人确认 | **是** |

- **没有证据，就不下结论。** 输入无法读取、为空或者缺失时，以退出码 2 结束，绝不会以“正常”结束。
- **每项检查都有一个必须保持沉默的对照**，并且有对应的测试。如果某个检查文件自带的样本没有通过，引擎会拒绝运行它。
- **没有看过的部分会说出来。** 跳过的规则、无法读取的记录和缺失的日志都会列在报告里。

各个解析器都和真实数据比对过，而不只是用自己的测试文件：

| 部分 | 比对对象 | 结果 |
|---|---|---|
| `.evtx` 解析器 | Windows 自己生成的 XML，公开的样本日志 | 509 个事件，509 个一致 |
| Sigma 引擎 | 公开 Sigma 规则库中的规则，用在它们自带的样本日志上 | 474 条规则，474 条命中 |
| Sigma 转 KQL | 3,164 条公开规则 | 全部完成转换；没有在真实工作区中运行这些查询 |
| 驱动映像哈希 | 290 个 Windows 驱动签名里的摘要 | 290 个，290 个一致 |
| YAML 解析器 | 一个参考解析器，10,560 个真实文件 | 10,558 个一致 |

如何重复这些比对，以及它们不能说明什么：[docs/VERIFICATION.md](https://github.com/maulanawirawan/secai/blob/main/docs/VERIFICATION.md)。

## 给 AI agent 使用

`secai mcp` 把被动技能提供给 Claude Code、Cursor 或任何其他 MCP 客户端。会主动探测、使用凭据或者改变状态的技能从不提供；每个结果都先经过校验，agent 才会看到。

```bash
pipx install "secai-cli[mcp]"
claude mcp add secai -- secai mcp
```

[SKILL.md](https://github.com/maulanawirawan/secai/blob/main/SKILL.md) 和 [AGENTS.md](https://github.com/maulanawirawan/secai/blob/main/AGENTS.md) 是写给 agent 的手册。

## GitHub Action

在每个 pull request 上检查你的工作流，并标出相关的行：

```yaml
- uses: maulanawirawan/secai@v0.5.1
  with:
    fail-on: high   # high | medium | none
```

同一项检查标出了 [GHSA-p8r7-xv6q-xg48](https://github.com/L3MON4D3/LuaSnip/security/advisories/GHSA-p8r7-xv6q-xg48)（High，CVSS 8.8）背后的工作流，之后由人工证明并上报。工具完成的那一部分，你可以自己重复：

```bash
curl -sO https://raw.githubusercontent.com/L3MON4D3/LuaSnip/4714785287f47c4eb21243c455a765dff68a47e7/.github/workflows/push.yaml
secai run gha_workflow_audit --file push.yaml   # 2 pr-target-checkout-head (high)
```

## 局限

- 它不附带规则库，也不附带漏洞利用代码。Sigma 规则请自备。
- 63 项 Web 检查只是起点，不能代替大型的模板扫描器。
- Python 比编译型的狩猎工具慢：读取时每秒约 8,000 个事件，用上几千条规则时更慢。适合一台主机或一次事件，不适合数据湖。
- 项目还年轻，用户也不多。告诉我们哪里不好用，帮助最大。

## 安全

只用于你自己的系统、本地实验环境，或者已经给你授权的目标。

- 默认扫描是被动的，并且有请求预算。
- 没有环境变量 `LAB=1`，证明类技能就拒绝运行；目标不是你自己的电脑时，还需要 `LAB_REMOTE_ACK=<书面理由>`。没有任何选项可以代替这两者。
- 拒绝服务、持久化、蠕虫、勒索软件模拟和大规模数据窃取都不提供，传什么参数都一样。
- `python tools/lab_target.py` 会在 `127.0.0.1:8777` 启动一个故意留有漏洞的站点，供你练习。

secai 自身的安全问题：[SECURITY.md](https://github.com/maulanawirawan/secai/blob/main/.github/SECURITY.md)。

## 参与贡献

最容易的开始是新增一项 Web 检查：一个 JSON 文件，不用写 Python。

```json
{
  "id": "my-service-open", "name": "My service without a login", "severity": "high",
  "description": "What it means.", "recommendation": "What to do.",
  "request": {"path": "/api/status"},
  "match": {"all": [{"status": [200]}, {"json": {"path": "service", "equals": "my"}}]},
  "tests": {"match": [{"status": 200, "body": "{\"service\": \"my\"}"}],
            "no_match": [{"status": 200, "body": "{}"}]}
}
```

把它放到 `assets/checks/my-service-open.json`，然后运行 `python secai.py check --self-test`。其他的请看 [CONTRIBUTING.md](https://github.com/maulanawirawan/secai/blob/main/CONTRIBUTING.md)、[技能路线图](https://github.com/maulanawirawan/secai/blob/main/docs/SKILL-ROADMAP.md)和[开放的 issue](https://github.com/maulanawirawan/secai/issues)。
[更多经过测试的示例](https://github.com/maulanawirawan/secai/blob/main/docs/QUICKSTART.md) · [安装方式](https://github.com/maulanawirawan/secai/blob/main/docs/INSTALL.md) · [更新日志](https://github.com/maulanawirawan/secai/blob/main/CHANGELOG.md)

## 致谢与许可证

范围、规划和报告工具的概念来自 [Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter)（MIT）；其他部分根据公开安全资料中的思路重新实现，没有复制代码。数据来源：[THIRD-PARTY-NOTICES.md](https://github.com/maulanawirawan/secai/blob/main/THIRD-PARTY-NOTICES.md)。

[Apache License 2.0](https://github.com/maulanawirawan/secai/blob/main/LICENSE)：可以使用、修改和分享，工作中也可以。v0.4.0 及更早的版本以 PolyForm Noncommercial 发布，并继续适用该许可证。
