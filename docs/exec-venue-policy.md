# Exec venue 策略设计与实现状态（2026-11-29）

本文记录 fuse-box 执行位置（container vs host push-down vs fail-fast reject）、四档路径模型、环境变量四分法、stage 切换与 argv/shell 改写策略。相关策略现已在 Go 实现及 Rust guest 端完成核心落地（以仓库代码与测试为准）。

相关背景见 [architecture-design.md](architecture-design.md) 和 [fuse-remote-exec-design.md](fuse-remote-exec-design.md)。

## 术语

- **容器**（fuse sandbox）：AI agent 进程所在的 sandbox，例如 OCI 或 Kiri。容器里始终是 Linux，命令按 bash 语义构造。
- **fuse agent**：运行 `fusebox-agent` 的机器。不要称它为开发机。它可能是 Linux、Windows 或 WSL。用户的默认 shell 可能是 bash 或 PowerShell。`fusebox-agent` 进程实际跑在哪一层（Windows 原生或 WSL 内部），决定它看见的路径形式和硬件设备。
- **工作区**：fuse agent 上的工作区根目录（`--root` 或 `FUSEMountDir`）。在容器里挂载为 `/workspace`。
- **下放**：proxy-bash 把命令放到 fuse agent 上原生执行，而不是留在容器里。
- **会话 home**：容器里的 `/home/sandbox`。若存在 `SessionStateDir/home`，则是对该目录的普通 bind；否则是 64MB tmpfs。
- **AI agent 前缀**：Claude Code 及其他已登记编码 agent 的安装目录和配置目录，例如 `~/.claude` 和 Claude 自身的安装前缀。名单可配置，不写死只有 Claude。
- **主机本地资源**：既不在工作区、也不在 AI agent 前缀里，但只存在于 fuse agent 那台机器上的工具、设备和路径。例如 Vivado、OpenOCD、JTAG、串口、本机许可服务。

## 要解决的问题

只有已经映射出去的路径才会到 fuse agent。进程留在容器里时，对 `/workspace` 的读写走 FUSE。进程下放到 fuse agent 后，不再经过容器的 FUSE 挂载，必须使用 fuse agent 上的真实工作区路径，以及那台机器上的主机本地路径。两端都是 Linux 时也是如此，文件操作不会因为操作系统相同就变成容器本地访问。

当前 push-down 策略按工具名切分，和目标拆分不一致。例如 `python3` 在 `alwaysPushDownTools` 中，但不在 `DefaultShimNames` 中，直接 exec 会留在容器里。`runShimTool` 忽略路径，始终下放，Claude 自己在 `~/.claude` 里的 `npm install` 会被送到 fuse agent。`bun` 不在这两份名单里。下放时 argv 中的 `/workspace` 会翻译，环境变量里的往往不会。fuse agent 侧还会把本机的 `HOME`、`CARGO_HOME`、`PATH` 一类键合进执行环境。

同一个项目环境的创建和运行必须在同一侧。容器里建的 venv，shebang 和符号链接会指向容器里的解释器，拿到 fuse agent 上会断。反过来也一样。

容器始终按 Linux bash 构造命令，fuse agent 却不一定是 Linux bash。下放时不能假定路径形式、路径分隔符和 shell 语法与容器相同。

## 路径分档

`/workspace` 是项目区。它是 FUSE 挂载。读写经 agent 协议落到 fuse agent 上的工作区。符号链接、权限、硬链接和大量小文件的性能都还在这条路上。

`/home/sandbox` 是会话私有的 agent 区，不是 FUSE。有会话目录时，写入会落到 fuse agent 上的 `sessions/<id>/home`，不是用户平时的家目录。没有会话 home 时，它是 64MB tmpfs，容器结束即丢失。Claude 的 `~/.claude` 和 agent 自己的包可以落在会话目录，但不进用户家目录。

镜像根和容器 `/tmp` 才是一次性 sandbox。OCI 会话默认是 `--read-only` 根。`/tmp` 是 `noexec,nosuid,size=256m` 的 tmpfs。`ExtraBinds` 是普通内核 bind，读写取决于挂载参数，和 FUSE 不是同一条路。

主机本地资源是第四档。这些路径不在 `/workspace` 里，也不在 AI agent 前缀里，容器镜像通常也没有对应工具。任务阶段应下放到 fuse agent 执行，否则 Vivado 调 FPGA、OpenOCD 连 JTAG 这类操作无法做到。这类路径的形式取决于 fuse agent：Linux 上可能是 `/opt/Xilinx` 或 `/dev/ttyUSB0`，Windows 上可能是 `C:\Xilinx\Vivado` 或 `COM3`。它们仍受 fuse agent 既有的 PathRules 和命令策略约束，不是任意写整台机器。

全局装包看目标路径，不看命令名。装到容器 `/usr` 或 `/usr/local` 会失败，因为根只读。`pip install --user` 进入 `/home/sandbox/.local`：有会话 home 时写在 fuse agent 的会话目录，不经过 FUSE，也碰不到用户的 `~/.local`；home 是 tmpfs 时才是纯 sandbox，而且容易写满 64MB。`pip install` 进入 `/workspace/.venv` 才走 FUSE。`npm install -g` 和 `cargo` 的 `~/.cargo` 同理。全局和缓存往往在 `$HOME`，项目的 `node_modules` 和 `target/` 才在 `/workspace`。

从容器 home 里的 pip 缓存硬链接到 `/workspace` 的 venv 会遇到 `EXDEV`，只能拷贝。这和 FUSE 缺少 `NodeLinker` 是两件事。协议目前没有 `fs.link`。

## 阶段

用显式阶段，不靠猜测「现在是不是还在装 Claude」，也不按「父进程是不是 Claude」给所有子进程归类。调用栈只用来确认某个前缀是不是 AI agent 自己的安装目录。

配置阶段用 `FUSEBOX_PHASE=setup`，或等价的会话 flag。安装、升级和配置 AI agent 的操作全部留在容器里。包括安装 Claude、写全局配置，以及 Claude 自己的 `bun` 或 `npm`。

任务阶段用 `FUSEBOX_PHASE=task`。除了 AI agent 自己的工作，一律下放到 fuse agent。这包括项目侧的 `python3`、`node`、`cargo`、`pip`、`git`，也包括既不在工作区、又不在 AI agent 目录里的主机本地操作，例如用 Vivado 调试 FPGA。AI agent 自己的工作仍留在容器里，包括安装和升级、`~/.claude`、agent 自己的 `bun` 或 `npm`，以及目标环境变量指向 AI agent 前缀的命令。

## 执行位置规则

按目标路径、工具和阶段共同决定，而不是按「是不是 Claude 拉起的进程」。

留在容器：

- 配置阶段的全部命令
- 任务阶段里 AI agent 自己的安装、升级和配置
- 目标路径落在已登记 AI agent 前缀，或落在 `/home/sandbox` 下的 agent 配置区
- 目标明显只指向容器镜像内部的命令，例如只读容器里的 `/etc`、或只调用镜像里才有且与主机工具链无关的包管理器

下放到 fuse agent：

- 任务阶段、目标在 `/workspace` 的项目工具和项目包安装
- `git` 等明确的工作区操作
- 任务阶段的主机本地资源，例如 Vivado、OpenOCD、串口、JTAG，以及 fuse agent 上工作区之外的本机工具路径
- 任务阶段无法归入 AI agent 前缀、也无法认定只属于容器镜像的命令，缺省也走 fuse agent

`/home/sandbox` 只在容器内使用。可以落到会话目录，但不映射、也不下放到 fuse agent 的用户环境。

项目包管理仍不得写入用户家目录或用户全局环境。主机工具链可以访问其安装目录和设备节点，但必须经过 fuse agent 的 PathRules 和命令策略，不能因此放开对用户全局 `pip` 或 `npm` 的写入。

## 环境变量选择透传

bash-proxy 决定是否下放之前就要检查环境变量。下放时组装执行环境，和容器里 `export`、`env VAR=value cmd`、以及 agent 给子进程配置的环境，走同一套规则。先分类，再决定翻译、改写或丢掉。

只把「目标路径」类变量当作执行位置的信号。不能把 `HOME` 当作信号。容器里几乎每个进程的 `HOME` 都是 `/home/sandbox`，按它判断会把所有命令当成 agent 自己的。容器 `PATH` 里的 shim 前缀也只是背景，不是这次操作的目标。

变量分成四类。

1. **翻译后透传**：`VIRTUAL_ENV`、`PYTHONPATH`、`PYTHONUSERBASE`、`PIP_TARGET`、`PIP_CACHE_DIR`、`npm_config_prefix`、`BUN_INSTALL`、`CARGO_HOME`、`GOPATH`。值在 `/workspace` 下时，改成 fuse agent 上对应的工作区路径再透传。路径形式和多路径分隔符要按 fuse agent 实际环境改写：Linux 或 WSL 用冒号，Windows 原生用分号。
2. **改写，不能原样透传**：`HOME`、`USER`、`SHELL`。下放时换成受限的会话 `HOME`，不能使用 fuse agent 用户的真实家目录。在 Windows 原生环境下还要处理 `USERPROFILE` 和 `HOMEDRIVE` 这类对应变量，不能让进程回落到用户 profile。
3. **一律不透传**：guest 的 `PATH`（带 shim）、`LD_*`、`NODE_OPTIONS`、`PYTHONHOME`，以及 AI agent 自己的配置和密钥，例如 `CLAUDE_*`、`CLAUDE_CONFIG_DIR`、`ANTHROPIC_*`。这些留在容器里。
4. **值落在 agent 区则不透传**：值落在 `/home/sandbox` 或已登记的 AI agent 前缀上，这条变量不透传。如果它还是这条命令的目标路径，命令本身也不下放。

选择透传以容器侧已有的变量为准，按规则翻译。缺的键不要用 fuse agent 用户环境去填，但主机工具链查找二进制是例外：下放 Vivado 这类命令时，要用 fuse agent 自己的 `PATH`（Windows 上是 `Path`）来解析可执行文件。项目解释器仍必须使用工作区里声明的 `.venv` 或版本文件，不能改走系统 Python。

任务阶段的包管理只允许落到翻译后的 `/workspace` 路径。缓存若跟着下放，只能进工作区或受限会话目录，不能进用户家目录。任务里的 `pip` 和 `npm` 只允许写到 `/workspace` 下的项目环境，例如 `.venv`。不允许 `--user` 或全局装到会话 home，更不允许装到用户环境。

底层 filesystem map 也不要把 AI agent 前缀映射到 fuse agent 用户的家目录。

## argv 改写

argv 能不能改，取决于进程跑在哪一侧。FUSE 只转发还在容器里的进程对已挂载路径的文件操作。它不改写参数字符串，也不作用在已经下放到 fuse agent 上的进程。

容器里执行时，argv 保持 `/workspace/...`。这时 FUSE 会把文件操作送到 fuse agent。改成 fuse agent 上的真实路径反而错了。

下放到 fuse agent 时，必须改写 argv 里落在映射前缀下的绝对路径。容器里的 `/workspace/foo.py` 在 fuse agent 上通常不存在，要改成工作区根目录下的对应路径，并且改成那一侧的原生形式。Linux 上是 POSIX 路径。Windows 原生可能是盘符、UNC 或 `\\?\` 前缀。若 `fusebox-agent` 跑在 WSL 里，则是 WSL 路径，例如 `/mnt/c/...`。相对路径可以不改字面量，但前提是 cwd 也一起改到 fuse agent 的对应目录。

不要用「文件在 sandbox 里是否存在」作为改写条件。输出文件、`mkdir`、`touch`、重定向目标和 `gcc -o` 在执行前常常还不存在，不存在也必须改写。存在也不能说明这个参数是文件路径，碰巧同名的普通字符串会被误伤。存在性检查只可当作日志或辅助提示。

相对路径且不是 AI agent 自己的，并不等于就是工作区文件。cwd 若在容器 `/tmp`、镜像路径或 `/home/sandbox`，相对文件只在容器里，fuse agent 工作区未必有。相对路径解析后离开工作区，也不再按工作区文件处理。若它属于主机本地资源，应下放到 fuse agent，并按主机路径规则处理，同时接受 PathRules 约束。

更严格的判定以「解析后的绝对路径是否落在已映射前缀下，或是否指向主机本地资源」为准，而不是先猜参数是不是文件。

约定规则如下。

- 整段 argv 是 `/workspace/...`，或 `--flag=/workspace/...`，或 `KEY=/workspace/...`，不论文件在不在都改写。匹配必须按路径边界，避免把 `/workspacefoo` 当成 `/workspace`。
- 相对路径一律不改字面量，只翻译 cwd。
- argv[0] 单独判断。`/workspace/.venv/bin/python` 该改成 fuse agent 上的工作区路径。`/usr/bin/python3` 不能改成 fuse agent 上另一个解释器。项目解释器要么留在容器，要么已经在用同一侧的 venv。主机工具的 argv[0] 是 `vivado` 或主机安装路径时，应在 fuse agent 上解析。Windows 原生还可能需要 `.exe` 或 `.bat` 后缀。
- `/dev/null`、`/proc/...` 和 `-` 不是工作区路径。留在容器时保持原样。下放到 Windows 原生进程时，`/dev/null` 需要改成 `NUL`。下放到 Linux、WSL 或 Git Bash 时保持 `/dev/null`。`/proc/...` 在 Windows 原生侧没有对应物，不能按字面下放。
- 一条命令里的路径可能是混的。`cp /workspace/a /tmp/b` 中，容器的 `/tmp` 是 tmpfs，和 fuse agent 的临时目录不是同一处。会话 home 和 `ExtraBinds` 也是另一套映射，不能只处理 `/workspace`。
- `PYTHONPATH=a:b` 和 `-I` 这类多路径参数，要逐段判断。下放到 Windows 原生时，分隔符要从冒号改成分号。
- 符号链接若指向映射区外，按解析后的目标判断，不要只看字面。
- shebang 里的绝对路径是文件内容，不是 argv。Windows 原生通常不按 shebang 启动。所以 venv 必须在同一侧创建和运行。
- glob 在哪一侧展开，两边结果可能不同，也受 shell 种类影响。

## 跨 OS 和 shell

容器里始终是 Linux bash。fuse agent 可能是 Linux、Windows 或 WSL，用户默认 shell 可能是 bash 或 PowerShell。下放时不能把容器里的命令字符串原样交给 fuse agent 的默认 shell。

优先用 argv 数组直接 exec，不要再套一层本机登录 shell。只有出现重定向、glob、`bash -c`、`python -c` 这类必须经 shell 的构造时，才在 fuse agent 上启动 shell。这时应使用 bash：Linux 上的 bash、WSL 的 bash，或 Windows 上的 Git Bash。不要把 bash 语法交给 PowerShell。只有命令本身就是 PowerShell 脚本，或该主机工具明确要求 PowerShell 时，才用 PowerShell。

若命令依赖 bash 语法，而 fuse agent 上又没有可用的 bash，应失败或留在容器，不能改用 PowerShell 硬跑。`bash -c`、重定向 `> /workspace/out`、以及字符串里的路径，属于整段命令翻译，不是普通 argv 词法替换。翻译时不能把提交说明或 grep 模式里碰巧出现的 `/workspace` 也替换掉。

Vivado 这类主机工具还取决于 `fusebox-agent` 跑在哪一层。进程若在 WSL 里，可能看不见 Windows 侧的 USB 或 JTAG。进程若在 Windows 原生侧，路径和设备节点都是 Windows 形式。策略要按 agent 进程的实际环境翻译路径和查找设备，而不是按「这台电脑装了 Windows」一刀切。

## 硬边界

- 默认不许写容器镜像里的 `/usr` 或 `/usr/local`。
- 项目包管理不得写入 fuse agent 用户的真实家目录，也不得写入用户的全局 site-packages 或全局包目录。
- 下放时必须同时翻译命令和环境变量里的 `/workspace`，并提供受限的 `HOME`。Windows 原生侧同样不能回落到用户 profile。
- 项目 Python 必须使用工作区里声明的 `.venv` 或版本文件，不能默认使用 fuse agent 的系统 Python。
- 主机本地工具可以访问其安装目录和设备，但必须经过 PathRules 和命令策略。
- 任务阶段里，既不是 AI agent 自己的、又不是「只属于容器镜像」的命令，缺省走 fuse agent。

## 已落地实现与关键决策（2026-11-29）

以下各项已对照前文规则与边界完成实现与单元测试/集成测试：

1. **统一 `DefaultShimNames` 与默认规则 (`internal/bashproxy/shims.go`, `venue.go`, `rust/crates/proxy-bash/src/venue.rs`)**：
   - `DefaultShimNames` 已覆盖 `bash`、`sh`、`git`、`rg`、`find`、`dotnet`、`npm`、`pnpm`、`yarn`、`bun`、`node`、`npx`、`python`、`python3`、`pip`、`pip3`、`pytest`、`cargo`、`rustc`、`go`、`prettier`、`eslint`、`clang-format`、`openocd`、`xsdb`、`vivado`、`dfu-util`、`pyocd`、`esptool`、`esptool.py`、`pwsh`、`powershell` 及 sysvirt 工具。
   - `proxy-bash` 在未设置 `FUSEBOX_CONTROL_SOCK` 时默认 fail-closed（`exit 126`），仅在显式 `FUSEBOX_ALLOW_LOCAL_FALLBACK=1` 时退回本地执行。
2. **`ClassifyVenue` 三路分流与混合 `/tmp` 处理**：
   - `phase == "setup"`（通过 `fusebox-sandbox --phase setup`、env `FUSEBOX_PHASE=setup` 或 `ctrl.sock` `set_venue_config` 切换）时全部留在容器内执行；`task` 阶段缺省下放到 `fusebox-agent`。
   - **容器专属保留**：target-path env vars 指向 `/home/sandbox` 或 `--agent-prefix`、AI agent CLI/前缀、`apt*`/`dpkg*`/`systemctl`/`claude`/`codex`/`agy`/`cursor-agent`、以及显式容器路径可执行文件（如 `/usr/bin/python3`）或纯 `/tmp`、`/etc`、`/usr`、`/var`、`/proc`、`/sys` 操作。
   - **混合 `/workspace` + `/tmp`**：若整条命令仅使用 `cp`/`mv`/`cat`/`diff`/`sed`/`grep`/`find` 等通用文件工具，留在容器内通过 FUSE + 本地 `/tmp` 直接完成；若主体下放工具或主机本地工具显式引用容器 `/tmp/...`，立即在 guest 端失败（`exit 126`）并提示迁移到 `/workspace/.fusebox-tmp`。
   - **direct `argv` vs `shell`**：无 shell 元字符且不含前导 `VAR=val` / builtin / `env` 时，下放使用 `Shell: "none"` 与 direct `Argv`；`VAR=val cmd` 及含 shell 语法的命令使用 `PreferredShell: "bash"`；PowerShell 命令使用 `pwsh`。Windows 宿主缺少 Git Bash 时 `shell="bash"` 返回 `ENOTSUP`，禁止回落到 PowerShell。
3. **环境变量四分法与会话级隔离 `HOME` (`internal/agent/agent.go`, `exec_handlers.go`, `internal/policy/engine.go`)**：
   - `fusebox-agent` 缺省对每个会话启用隔离 `HOME` / `USERPROFILE` / `APPDATA` / `LOCALAPPDATA` / `TMPDIR` / `TEMP` / `TMP` 与 `XDG_*`（可通过 `--disable-session-home-isolation` 关闭），并默认透传精简后的只读 toolchain 定位键（`PATH`/`Path`, `PATHEXT`, `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PROGRAMFILES`, `PROGRAMFILES(X86)`, `GOROOT`, `RUSTUP_HOME`, `DOTNET_ROOT`, `LANG`, `LC_ALL`, `TZ`）。
   - task 阶段无 workspace `.venv` / workspace `PIP_TARGET` 时自动注入 `PIP_REQUIRE_VIRTUALENV=1`，且 `checkPkgInstallGuard` 拦截 `pip install --user` 与全局 `npm/pnpm/yarn/bun install -g`（可通过 `--disable-pkg-guard` 关闭）。
   - `translateHostEnv` 与 `translateGuestWorkspaceRefs` 同时完成 `/workspace` 边界改写、Windows `.venv/bin/<tool>` -> `.venv\Scripts\<tool>.exe` 回退、`/dev/null` -> `NUL`、`/proc/*` -> `ENOTSUP`，并按目标操作系统使用 `:` 或 `;` 拼接多段路径环境变量。
4. **FUSE 硬链接与双端完整性**：
   - 协议新增 `fs.link` (`LinkRequest`)；Go `fusefs` 实现 `fs.NodeLinker` (`remoteNode.Link`)；`fusebox-agent` 实现 `handleFSLink`（受 `PathRules` 与 workspace root confinement 约束）。
   - Rust `fusebox-fused` 与 `fusebox-protocol` 已补齐 `fs.symlink`、`fs.link`、`fs.set_mode`、`WriteBuf` inode 路径跟踪（rename 后仍刷写到新路径）、超过 `max_chunk_bytes` 的分块 `commit`、原子 `fs.create`（消除 `O_EXCL` TOCTOU）、`O_TRUNC` mtime/mode 预填充以及 `O_APPEND` 透传。
5. **缺省复用宿主机已安装 AI Agent 二进制（`internal/sandbox/host_agents.go`）**：
   - `fusebox-sandbox` 默认开启 `--mount-host-agents=true`：自动发现 VPS/WSL 宿主机已安装的 `claude`、`cursor-agent`、`codex`、`agy` 及其窄版本目录（如 `~/.local/share/claude`、`~/.local/share/cursor-agent`、`~/.bun`，以及 JS 入口所需的 Node 运行时），以只读可执行方式挂到 `/opt/fusebox/agents/<name>`，并在会话私有的 `/home/sandbox/.local/bin` 建立符号链接。
   - `/opt/fusebox/agents` 已加入 Go/Rust 默认 `AIAgentPrefixes`；严禁绑定整个宿主机 `$HOME`、严禁实时共享宿主 `~/.claude`、严禁挂载到 `noexec` 的 `/tmp`，并自动校验宿主机 `ST_NOEXEC` 与 userns / `--oci-user` 可执行权限（缺权限时给出 `chmod -R a+rX` 提示）。

## 尚未完全对称 / 后续可按需增强的点

- **跨 WSL2 NAT 联调**：当前 `fusebox-sandbox` 主动拨号 `--server ws://...`；跨 Windows 防火墙（WSL2 NAT）直连宿主 `172.19.0.1` 需用户放行对应端口或启用 WSL2 mirrored networking / SSH 反向转发。
