# Fuse-Box 运行模式对比与 cc-desk-tunnel 架构对照

本文汇总两部分对比，方便按使用场景选择沙箱驱动或远程执行方案：

1. `fuse-box` 自身支持的沙箱驱动（`kiri`、`docker`、`podman`、`namespace`、`firecracker`）的工作原理、适用场景与局限。
2. `fuse-box` 与 [`sun168567/cc-desk-tunnel`](https://github.com/sun168567/cc-desk-tunnel) 的整体定位、功能矩阵，以及**每一类命令从模型发出到宿主机执行的完整调用链路**对照。

---

## 一、`fuse-box` 沙箱驱动原理与局限对比

### 1.1 共同的外置边界原理

无论选择哪种驱动，`fuse-box` 都遵守同一条核心安全不变量：**WebSocket 隧道客户端、`FUSEBOX_TOKEN` 与 `fusebox-fused` 守护进程永远运行在沙箱外部**（宿主机 VPS/WSL 上）。沙箱内部只暴露以下最小视图：

- `/workspace`：宿主机挂载好的 FUSE 挂载点（所有文件读写先到沙箱外 `fusebox-fused`，再走单条长连 WebSocket 到用户 PC 的 `fusebox-agent`）。
- `/opt/fusebox/shims`（`:ro`）：放于 `PATH` 最前的 `proxy-bash` 及常用工具软链（`bash`、`sh`、`git`、`rg`、`python3`、`node`、`go`、`cargo` 等）。
- `/opt/fusebox/run/ctrl.sock`（目录 `:ro`）：`proxy-bash` 与外部 `fusebox-fused` 通信的本地 Unix Domain Socket。
- `/opt/fusebox/agents/*`（`:ro`，默认 `--mount-host-agents=true`）：自动发现并只读挂载的宿主机已安装 AI Agent 版本目录（如 `~/.local/share/claude`、`~/.local/share/cursor-agent`、`~/.bun` 及 JS Agent 所需的 Node 运行时），并在会话私有 `/home/sandbox/.local/bin` 建立符号链接。**绝不挂载宿主机 `$HOME`，绝不实时共享宿主机 `~/.claude`**。
- `/home/sandbox`（每会话独立可写）：会话私有家目录，通过 `--claude-dir` 按白名单单次同步配置（自动剔除 `CLAUDE_CODE_USE_POWERSHELL_TOOL` 等 Windows 专属项，排除 `.credentials.json`/`sessions/`）。
- 虚拟 `/proc/{cpuinfo,meminfo,uptime,loadavg}`：将用户 PC 的 `HostMetrics` 映射进沙箱。

### 1.2 驱动定位与默认探测顺序

- **实际日常/生产部署**：优先使用 **OCI 容器驱动（`kiri`、`docker`、`podman`）** 或 **`firecracker`**；它们具备独立的镜像文件系统、cgroups 资源硬配额以及灵活的网络模式（如 `--oci-network bridge` 连接外部 AI API，或后续配合白名单代理使用 `--oci-network none`）。
- **`namespace` 驱动定位**：**主要用于无容器引擎环境下的自动化测试、CI 与本地离线回归**（零镜像依赖、强制 `CLONE_NEWNET` 零外网便于验证隔离与 `SCM_RIGHTS` 端口转发）；不作为日常连接外部 AI API 的首选运行时。

`fusebox-sandbox` 的 `--driver` 默认值为 `auto`（[orchestrator.go](../internal/sandbox/orchestrator.go) 的 `SelectDriverWithSocket`）：

```text
namespace   # Linux 上只要 namespace 驱动可用就选用它（即使本机装了 Docker / Kiri / Podman）
```

OCI 运行时与 Firecracker 必须显式指定：`--driver kiri`、`--driver docker`、`--driver podman`、`--driver firecracker`。非 Linux 主机上 `auto` 才会回退到已安装的 OCI 运行时。

### 1.3 各驱动原理与局限对照表

| 维度 | `kiri`（[oci.go](../internal/sandbox/oci.go)） | `docker`（[oci.go](../internal/sandbox/oci.go)） | `podman`（[oci.go](../internal/sandbox/oci.go)） | `namespace`（[namespace_linux.go](../internal/sandbox/namespace_linux.go)） | `firecracker`（[firecracker.go](../internal/sandbox/firecracker.go)） |
|---|---|---|---|---|---|
| **定位** | 日常/生产推荐（强隔离容器） | 日常/生产推荐（已有 Docker 零成本复用） | 日常/生产推荐（rootless OCI） | **主要用于自动化测试 / CI / 无容器引擎回退** | 高安全生产（独立内核微虚拟机） |
| **隔离载体与内核边界** | OCI 容器接口 + Kiri 运行时隔离（偏向微虚拟机/强容器边界） | 标准 Linux 容器（namespace + cgroups + seccomp，**共享宿主机内核**） | 无守护进程/rootless OCI 容器（**共享宿主机内核**） | 无容器引擎依赖；`fusebox-sandbox` 自举会话级 `ns-daemon` + `pivot_root` + BPF seccomp（**共享宿主机内核**） | KVM 硬件虚拟化微虚拟机（独立 Linux guest 内核，经 `jailer` 启动，零 NIC） |
| **启动与执行机制** | `kiri run -d`（或连接 `~/.kiri/run/docker.sock`）起常驻容器，每次任务 `kiri exec` 进入 | `docker run -d` 起常驻容器，每次任务 `docker exec` 进入 | `podman run -d` 起常驻容器，每次任务 `podman exec` 进入 | 会话内常驻 `CLONE_NEWNET \| CLONE_NEWCGROUP`（非 root 加 `CLONE_NEWUSER`）守护进程；每次 `Exec` 建 `mnt/pid/uts/ipc` 命名空间，只读 bind `/usr /bin /lib /etc`，`pivot_root` 后 `exec` | `jailer` 隔离启动 `firecracker`（只读 `rootfs.ext4` + 临时可写 `scratch.ext4`）；宿主机与 guest 仅经 `AF_VSOCK`（5000 exec / 5001 ctrl / 5002 tunnel）及可选 `virtiofsd` 通信 |
| **默认 `--userns`** | `--userns host`（Kiri 0.2.2 拒绝 `private`/`keep-id`） | **默认省略 `--userns`**（标准 Docker Engine 拒绝 `--userns private`；若宿主机配置了 `userns-remap` 仍自动生效） | `--userns keep-id`（保持宿主机 UID 映射） | 非 root 时自动启用 `CLONE_NEWUSER` 映射当前 UID | 独立 VM 内核，无宿主 userns 问题 |
| **FUSE `allow_other`** | 需要（`orchestrator` 自动开 `AllowOther: true`，需 `/etc/fuse.conf` 开启 `user_allow_other`） | 需要（同左） | 需要（同左） | **不需要**（与挂载者同用户/同内核视图） | 由 `virtiofsd` 或 guest 内 `fusebox-fused` 经 vsock 承载 |
| **宿主机 Agent 二进制复用** | `-v <ver-dir>:/opt/fusebox/agents/<name>:ro` + `/home/sandbox/.local/bin` 软链 | 同左；不同 `--oci-user` 或 `userns-remap` 下需 `chmod -R a+rX` | 同左 | 通过 `ExtraBinds`（`MS_BIND \| MS_REC` + 只读重挂）直接复用宿主机 `/usr /lib` 与版本目录 | 需打进 rootfs 镜像或经 `virtiofsd` 暴露 |
| **端口转发 (`--forward`)** | 监听在宿主机 `127.0.0.1`；`--oci-network none` 下容器内访问不到宿主 loopback | 同左；容器内访问模型 API 或宿主端口需调整 `--oci-network`（如 `bridge`） | 同左 | **支持 `SandboxNetListener`**：经 `SCM_RIGHTS` 直接把监听 FD 建在隔离 `CLONE_NEWNET` 内，零外网也可把 `127.0.0.1:PORT` 穿透到宿主 | 通过 vsock 隧道桥转接 |
| **资源配额 (CPU/内存/PIDs)** | `--memory`、`--cpus`、`--pids-limit` 均生效 | 均生效 | 均生效 | 仅隔离 PID/NET/MNT 命名空间，**暂无 cgroups 内存/CPU 硬配额** | VM 级 vCPU 与内存硬隔离 |
| **主要局限** | 需单独安装 Kiri、拉镜像、配置 `user_allow_other`；`--oci-network none` 暂不支持 netns 内 `--forward` | 共享宿主机内核；需 rootful `dockerd` + `user_allow_other`；`--oci-network none` 暂不支持 netns 内 `--forward` | 共享宿主机内核；部分系统需配置 subuid/subgid 与 `user_allow_other` | 共享宿主机内核与 `/usr /lib`（无独立镜像依赖隔离）；WSL2 下非 root 只读重挂可能受限（测试需 `wsl -u root`）；无内存/CPU 配额 | 需 `/dev/kvm`（WSL2/普通无嵌套虚拟化 VPS 不可用），需构建内核与 rootfs 镜像 |

---

## 二、`fuse-box` 与 `cc-desk-tunnel` 架构及功能对比

以下对 [`sun168567/cc-desk-tunnel`](https://github.com/sun168567/cc-desk-tunnel) 的描述基于其源码实现（`docs/architecture.md`、`apps/server/src/session-prompt.ts`、`apps/server/src/device-terms.ts`、`apps/server/src/tunnel.ts`、`apps/server/src/claude.ts`）。

### 2.1 设计哲学差异

- **`cc-desk-tunnel`**：定位为**个人自用的完整多端 Claude Code 远程工作台**（Electron 桌面端 + 浏览器 Web 端 + `ccdt` 终端客户端 + Linux 服务端）。设计原则是**提示词优先 + 零自定义执行协议 + 复用官方 Agent SDK 与 OpenSSH**：
  - 不替换或禁用 Claude Code 的原生工具，而是通过官方 `systemPrompt.append` / `--append-system-prompt` 明确告知 Claude“项目在用户电脑上，不要用服务端原生 Read/Edit/Glob/Grep，所有项目读写与命令请用 Bash 调 `ssh device-pwsh` / `ssh device-bash` / `scp` / `sftp`”。
  - 传输层由本地客户端**主动向公网服务端发起 WSS 反向连接**（无需公网 IP 或防火墙入站端口），按需为每条 SSH 连接建立一条独立 WSS 通道对接本地临时回环 `sshd`。
  - 明确声明面向“个人自用、可信高能力模型”，**不做强沙箱、不做项目目录强禁闭、不防御模型越权**。
- **`fuse-box`**：定位为**Agent 无关（Claude Code / Codex / Cursor Agent / Agy 通用）的透明文件映射与安全下放执行基础设施层**：
  - 通过沙箱外置 FUSE（`/workspace`）+ `proxy-bash` 垫片，让**所有原生工具（`Read`/`Edit`/`Write`/`Glob`/`Grep`/`Bash`）对模型完全透明**——模型像操作本机项目一样直接读写 `/workspace`、直接运行 `git`/`pytest`/`npm test`，不需要学习 `ssh device-pwsh` 语法，也不存在“偶尔忘记加 `ssh` 误改服务端本地”的问题。
  - 强调**默认安全与防御纵深**：强路径禁闭（`PathRules` + 防符号链接越界）、会话级隔离宿主 `HOME`/`USERPROFILE`、防全局包污染（`PIP_REQUIRE_VIRTUALENV=1` + `pip --user`/`npm -g` 拦截）、硬件烧录人工审批、脱敏 SQLite 审计与单条 WebSocket 多路复用。

### 2.2 功能矩阵对比

| 维度 | `fuse-box` | `cc-desk-tunnel` |
|---|---|---|
| **核心定位** | 跨 OS 透明 FUSE + 进程下放 + 强沙箱隔离基础设施 | 个人自用多端 Claude Code 产品（桌面 + Web + 终端 `ccdt` + 反向 SSH 隧道） |
| **用户界面 / 客户端** | CLI 工具集（`fusebox-agent`、`fusebox-sandbox`、`fusebox-fused`、`proxy-bash`），可嵌入任意上层平台 | 开箱即用的 Electron 桌面客户端、可选浏览器 Web 工作台、`ccdt` 终端 CLI |
| **支持的 AI Agent** | 任意 CLI Agent（Claude Code、Codex、Cursor Agent、Agy 等，无需接入私有 SDK） | 深度集成官方 Claude Code（`@anthropic-ai/claude-agent-sdk` + 未修改官方 CLI），也可经提示词远程调其他本机 CLI |
| **连接方向与 NAT 穿透** | 当前为 `fusebox-sandbox` 主动拨号连接 `fusebox-agent`（`ws://`/`wss://`，通常配合 Tailscale/WireGuard/`ssh -R` 或公网中继） | 本地桌面/CLI 客户端**主动发起 WSS 反向隧道**到 Linux 服务端，天然穿透家庭 NAT/Windows 防火墙，单端口完成控制与执行 |
| **传输复用方式** | **单条长连 WebSocket** 多路复用 `fs.*`、`exec.*`、`net.*`、`audit.report` 与双向 `fs.watch_event` | 一条控制 WSS + **每条 SSH 连接按需新建一条独立 WSS**（用完即关，转发层不解析 SSH 协议字节）；文件面板另开一条 WSS 走 SFTP |
| **原生 Read/Edit/Glob/Grep** | **完全透明直通**：经内核 VFS -> FUSE 直接映射到用户 PC 项目目录，无需改提示词 | **实际作用于 Linux 服务端**；靠系统提示词禁止模型对项目文件使用服务端原生 Read/Edit/Glob/Grep，要求改走 `Bash` + `ssh` |
| **路径禁闭与目录边界** | 强制禁闭在 `--root`（`/workspace`），支持 `rw`/`ro`/`deny` 规则（如屏蔽 `.env`/`secrets`）、防 `..` 与符号链接逃逸，且审计与 Hook 中宿主绝对路径归一化为 `/workspace` | 用户电脑整机对 SSH 可见（以本机当前普通用户权限运行），不做项目目录禁闭；仅服务端容器内 `sftp-server` 使用 Landlock 挡住服务端凭据 |
| **宿主环境与 `HOME` 隔离** | 下放命令默认使用**会话级隔离 `HOME`/`USERPROFILE`/`TMP`**，仅透传精简只读 toolchain 键，并拦截 `pip --user`、`npm -g` | 继承用户 PC 当前用户的真实 shell 环境、`$HOME`/`%USERPROFILE%` 与全量本机工具链 |
| **安全策略与人工审批** | 宿主侧三层策略（路径/端口规则、命令模板与危险参数解析、fail-closed 外部插件 Hook）+ 硬件烧录 `RequireApproval`（`tty`/`webhook`/`command`/`desktop`） | 审批完全交给 Claude Code 原生权限接口，由代理转给桌面/Web 界面确认（支持自动、手动、计划、接受编辑模式） |
| **多电脑 / 多会话管理** | 单会话绑定单 `fusebox-agent` 实例；多会话通过独立 `--session` 与隔离沙箱实现 | 内置单服务多设备在线管理（`devices` 命令列出各台在线电脑别名如 `device-laptop-pwsh`），一个会话可跨电脑操作并支持定时提示词 |
| **Windows 进程生命周期** | 每个下放进程挂入独立 Win32 **Job Object**（`KILL_ON_JOB_CLOSE`），终止或 agent 崩溃时整树回收，且非 PTY 管道 500ms 有界排空避免孤儿进程卡死 | 随包临时 OpenSSH `sshd` 归属 Job Object（客户端退出时回收）；但文档明确提示单条 SSH 中断不保证 Windows 子进程全部结束 |
| **跨平台与二进制形态** | Go `CGO_ENABLED=0` 静态单二进制（外加可选 Rust Track B 极小内存 guest 守护进程） | Node.js 24 + TypeScript + Electron，Windows 随包携带便携 OpenSSH 与 PowerShell 7 |
| **审计与可观测性** | 宿主侧实时 WAL SQLite 审计库（记录 `fs`/`exec`/`net`/`sys` 元数据，自动脱敏凭据与宿主根路径）+ DuckDB JSONL 导出 | 服务端 SQLite 镜像保存会话界面事件与用量统计，不做底层逐文件/逐 RPC 审计 |

---

## 三、逐条命令对比：每类操作是怎么调用的？

下表与分步链路对比同一项开发任务中，**模型发出工具调用后，两端分别是如何把每一条命令送达用户 PC 并取回结果的**。

### 3.1 总览速查

| 操作类型 | `fuse-box` 中模型如何调用 | `fuse-box` 实际执行路径 | `cc-desk-tunnel` 中模型如何调用 | `cc-desk-tunnel` 实际执行路径 |
|---|---|---|---|---|
| **读代码文件** | 原生 `Read("/workspace/src/a.py")` | VFS -> `fusebox-fused` -> 缓存或单 RTT `fs.open_read` -> `fusebox-agent` 读盘 | `Bash("ssh device-pwsh <<'PS'\nGet-Content ...\nPS")` | `session-ssh/bin/ssh` 垫片 -> 宿主回环端口 -> 新建 WSS -> 本机 `sshd` -> PowerShell 7 |
| **修改/保存代码** | 原生 `Edit` / `Write("/workspace/src/a.py")` | VFS -> `writeBufHandle` -> 乐观锁 `fs.write_all`（>256 KiB 分块）-> 临时文件+`fsync`+原子重命名 | `Bash("ssh device-pwsh <<'PS'\n...\nPS")` 或 `ssh device-bash` | 新建 SSH + WSS 通道 -> 在本机 PowerShell / Git Bash 中写盘 |
| **搜索文件名/内容** | 原生 `Glob`/`Grep` 或 `Bash("rg foo")` | 原生走 `fs.batch_stat` + 负缓存；`rg`/`find` 经 `proxy-bash` 推为 `exec.start(shell="none")` 在本机直跑 | `Bash("ssh device-bash <<'SH'\ncd '/d/proj'\nrg foo\nSH")` | 新建 SSH + WSS 通道 -> 本机 Git Bash / PowerShell 运行 `rg` / `Get-ChildItem` |
| **跑构建/测试/Git** | `Bash("git diff")` / `Bash("python3 -m unittest")` | `/opt/fusebox/shims/bash` -> `ClassifyVenue=Host` -> 单 WS `exec.start`（直传 `argv` 或 bash/pwsh）-> 本机隔离 `HOME` 执行 -> 刷新 FUSE 缓存 | `Bash("ssh device-pwsh <<'PS'\nSet-Location ...\ndotnet build\nPS")` | 新建 SSH + WSS 通道 -> 本机 `sshd` 启 PowerShell 7 / Git Bash -> 真实本机环境执行 |
| **跑 `cmd.exe` 单行命令** | `Bash("pwsh -c ...")` 或 `Bash("cmd /c ...")` | `proxy-bash` 识别 PowerShell/Windows 工具推到宿主执行 | `Bash("ssh device <command>")` | 走无 shell 后缀的别名 `device`，由 Windows `sshd` 交给 `cmd.exe` 解析 |
| **查看图片/截图** | 原生 `Read("/workspace/shot.png")` | 直接走 FUSE 读取（>1 MiB 触发 `EFBIG` 保护） | `Bash("scp device:/C:/proj/shot.png /tmp/s.png")` -> 原生 `Read("/tmp/s.png")` -> 删除 | 经 `session-ssh/bin/scp` 垫片拉到 Linux 服务端临时文件，再由服务端原生 `Read` 打开 |
| **装容器内工具 / 读 `/tmp`** | `Bash("apt-get ...")` / `Bash("cp /tmp/a /workspace/a")` | `ClassifyVenue=Container` -> 剥离 shim 后在沙箱本地执行（通用文件工具经 FUSE 互通；下放工具混用 `/tmp` 报 `exit 126` 提示用 `/workspace/.fusebox-tmp`） | 直接调不带 `ssh` 的 `Bash(...)` 或原生 `Read/Edit` | 直接在 Linux 服务端容器本地执行（不经 SSH） |
| **系统信息 / 查杀进程** | `Bash("uname -a")` / `Bash("ps aux")` / `Bash("kill 2001")` | `proxy-bash` 走 `ctrl.sock` 返回虚拟宿主信息与本会话 `vPID`；`kill` 发 `exec.signal(tree=true)` 整树终止 | `Bash("ssh device-pwsh <<'PS'\nGet-Process / Stop-Process\nPS")` | 需显式连到本机 PowerShell 查杀（服务端本地 `ps` 只看得到 Linux 服务端；Git Bash `ps` 只看得到自身子进程） |
| **访问本机 Web Dev Server / 调试端口** | `fusebox-sandbox --forward 5173:5173`，沙箱内访问 `http://127.0.0.1:5173` | 复用同一条 WS 的 `net.open`/`net.data`/`net.close` 中继到本机 loopback（默认允许来自 LAN/WireGuard/ZeroTier 的对端；非空 `allowed_ports` 才是白名单；公网源默认拒绝） | 通过本机浏览器直接访问，或模型经 `ssh device-pwsh` 在本机 `curl`/`Invoke-WebRequest` | 不做反向本地端口映射给云端容器，默认由本机内部脚本探测 |

---

### 3.2 典型命令的完整端到端调用链路拆解

#### 场景 A：修改 `calc.py` 并运行 `python3 -m unittest test_calc.py` + `git diff`

**在 `fuse-box` 中的实际调用链路：**

1. **读与改（原生 VFS 路径）**
   ```text
   Claude 原生 Read("/workspace/calc.py")
     -> Linux VFS open()/read() -> 沙箱外 fusebox-fused
     -> JSON-RPC fs.open_read (单 RTT, 复用长连 WS) -> fusebox-agent
     -> PathRules 校验 + 读宿主机 <root>/calc.py -> 返回内容与 mtime_ns（记录乐观锁）

   Claude 原生 Edit("/workspace/calc.py", ...)
     -> Linux VFS open(O_TRUNC)/write()/flush() -> fusebox-fused writeBufHandle
     -> JSON-RPC fs.write_all(expected_mtime_ns=...) -> fusebox-agent
     -> Policy.CheckWrite -> 写 .fusebox.tmp.<uuid> -> fsync -> 原子 os.Rename
     -> 写脱敏审计记录，刷新 guest 缓存
   ```
2. **执行单测与 Git（透明 `proxy-bash` 下放路径）**
   ```text
   Claude 原生 Bash("python3 -m unittest test_calc.py")
     -> 容器内执行 /opt/fusebox/shims/bash -c "python3 -m unittest test_calc.py"
     -> proxy-bash::ClassifyVenue:
        phase=task，无 shell 元字符、非容器专属工具、无 /tmp 混用
        => VenueHost, UseDirectArgv=true, Shell="none", Argv=["python3","-m","unittest","test_calc.py"]
     -> 过滤 guest 环境变量（丢弃 FUSEBOX_*/ANTHROPIC_*/LD_* 等，仅保留白名单与 /workspace 目标路径变量）
     -> 经 ctrl.sock 发给 fusebox-fused -> 复用同一条 WS 发 exec.start（带 idempotency_key）
     -> fusebox-agent:
        1. NormalizeHostPaths + 三层 Policy.CheckExec + checkPkgInstallGuard
        2. translateGuestWorkspaceRefs（/workspace -> 宿主根，Windows .venv/bin -> .venv\Scripts）
        3. assembleExecEnv（隔离会话 HOME/USERPROFILE/TMP + PIP_REQUIRE_VIRTUALENV=1）
        4. 在 Job Object / 独立 PGID 中直接 exec("python3", ...)（无需起额外 shell）
        5. stdout/stderr 经路径归一化与脱敏后按 exec.output 流式回传
        6. 退出后回传 exec.exit -> fusebox-fused 立即失效 cwd 子树缓存 -> 写 SQLite 审计
   ```
   `git diff` 同理直接命中 `proxy-bash` 下放到宿主机执行，`.git` 目录全程不产生 FUSE 元数据风暴。

**在 `cc-desk-tunnel` 中的实际调用链路：**

1. **读文件（经 Bash + SSH 垫片）**
   ```text
   Claude 根据 systemPrompt.append 放弃服务端原生 Read，改调：
   Claude 原生 Bash:
     ssh device-pwsh <<'PS'
     Set-Location -LiteralPath 'D:\proj'
     Get-Content -Raw calc.py
     PS
     -> 服务端 Claude CLI 在 PATH 最前端命中 session-ssh/<sessionId>/bin/ssh 垫片：
        #!/bin/sh
        exec /usr/bin/ssh -F /data/session-ssh/<sessionId>/config "$@"
     -> config 经 Include 指向该设备的固定回环端口（127.0.0.1:<doorPort>）与临时私钥
     -> ssh 发起 TCP 连接 -> 服务端 Door 接收后经控制 WSS 发 tunnel.open(channelId)
     -> Windows 桌面端新开一条校验同证书的 WSS，首帧送 (channelId + 通道密钥)，再 TCP 连本机回环 sshd
     -> 服务端将 ssh TCP 与该 WSS 逐字节桥接 -> 本机 sshd 验证临时密钥 -> 启动 PowerShell 7 执行 stdin 脚本
     -> stdout 经 SSH -> WSS -> 服务端 -> Bash 工具返回 Claude；命令结束，该条 WSS 通道关闭
   ```
2. **改文件、跑单测、跑 Git**
   ```text
   Claude 再次通过 Bash 发出新一条 ssh device-pwsh <<'PS' ... PS 或 ssh device-bash <<'SH' ... SH：
     - 用 PowerShell Set-Content / Python / Git Bash 脚本改写 D:\proj\calc.py
     - 运行 python -m unittest test_calc.py 与 git diff
     - 每一条 ssh 命令都会按需建立一条新的 SSH 会话 + 独立 WSS 通道，在本机当前用户真实环境下执行并返回退出码与文本输出
   ```

#### 场景 B：容器自身工具与宿主机工具混用

- **`fuse-box`**：
  - `claude --version`、`apt-get update`、`ls /home/sandbox/.claude`、`cat /etc/os-release`：由 `ClassifyVenue` 自动识别为 `VenueContainer`，直接留在容器本地执行，模型无须区分。
  - `cp /tmp/patch.diff /workspace/patch.diff`：识别为混合 `/tmp` + `/workspace` 的通用文件工具，留在容器内经 FUSE 完成复制。
  - `git apply /tmp/patch.diff`：宿主机看不到容器私有 `/tmp`，`proxy-bash` 立即返回 `exit 126` 并提示把临时文件放到 `/workspace/.fusebox-tmp`。
- **`cc-desk-tunnel`**：
  - 不带 `ssh` 的 `Bash` / `Read` / `Edit` 天然跑在 Linux 服务端容器内；带 `ssh device-*` 的跑在用户电脑上。
  - 若需把服务端文件送给本机（或反过来），由模型显式调用 `scp device:/C:/... /tmp/...` 或 `scp /tmp/... device:/C:/...`（经 `session-ssh/<id>/bin/scp` 垫片走同一条 SSH 隧道机制）。

---

## 四、选型建议与互补关系

- **优先选 `cc-desk-tunnel`**：个人自用、希望开箱即用 Electron 桌面端 / 手机浏览器 / `ccdt` 多端同步控制 Claude Code、本机在家庭 NAT / 防火墙后不想折腾组网，且可以信任模型按提示词操作整台电脑。
- **优先选 `fuse-box`**：
  - 希望 **Claude Code、Codex、Cursor Agent、Agy 等多种 Agent 原生工具（Read/Edit/Write/Glob/Grep/Bash）完全透明工作**，零提示词负担、杜绝误操作云端本地；
  - 需要**工作区目录硬禁闭**（屏蔽 `.env`/凭据、防符号链接越界）、**会话级隔离宿主 `HOME`**、**防全局包污染**、**硬件烧录/删除人工审批**或 **SQLite/DuckDB 全量审计**；
  - 希望把 Agent 运行在 `kiri` / `docker` / `podman` / `namespace` / `firecracker` 等可插拔强隔离边界中，同时复用 VPS 宿主机只读安装的 Agent 二进制。
- **二者互补**：`fuse-box` 协议层（[protocol-v1.md](protocol-v1.md)）本身是与传输载体解耦的 JSON-RPC over WebSocket，可运行在 Tailscale/WireGuard 内网、反向 SSH 隧道，或未来直接承载于类似 `cc-desk-tunnel` 的反向 WSS 通道与上层桌面/Web UI 之下。
