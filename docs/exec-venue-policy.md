# Exec venue 策略讨论汇总（2026-11-29）

本文汇总 2026-11-29 对 fuse-box 执行位置、路径分档、环境变量透传和 argv 改写的讨论。文中的策略是约定，尚未实现。对照实现时，以当时代码为准，不要把本文当成已落地行为。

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

## 当前实现中的缺口

这些是讨论时对照代码和 VNA 会话看到的现状，供实现时核对。

- `internal/bashproxy/proxy.go` 的 `alwaysPushDownTools` 包含 `git`、`rg`、`npm`、`pnpm`、`yarn`、`cargo`、`rustc`、`go`、`python`、`python3`、`pytest`、`node`、`npx` 和一批格式化工具，但不包含 `bun`。
- `internal/bashproxy/shims.go` 的 `DefaultShimNames` 包含 `bash`、`sh`、`git`、`rg`、`npm`、`pnpm`、`yarn`、格式化工具和 sysvirt 工具，但不包含 `python`、`python3`、`node`、`bun`、`cargo`、`go`、`rustc`。没有 shim 的工具可以直接在容器里 exec，从而绕过 push-down 策略。
- `runShimTool` 忽略路径，始终下放。
- `bash -c` 在 cwd 位于 `/workspace`、命令文本包含工作区挂载路径、或首个工具属于 `alwaysPushDownTools` 时下放。
- `translateGuestWorkspaceRefs` 会改写命令和 argv 里的 `/workspace`，不一定改写环境变量的值。现有翻译需要覆盖 Windows 盘符、UNC、`\\?\` 和 WSL 路径形式，但不能把容器里的 bash 字符串交给 PowerShell。
- `assembleExecEnv` 先合并 `PassHostEnvKeys`（包括 `PATH`、`HOME`、`CARGO_HOME`、`GOPATH` 等），再经过 `FilterEnv`，最后加 `FixedEnv`。`FilterEnv` 会丢掉 guest 的 `PATH`、`LD_*`、`NODE_OPTIONS`。`HOME` 和 `VIRTUAL_ENV` 可以穿过。
- FUSE 层实现了 `NodeSymlinker`，没有 `NodeLinker`。协议有 `fs.symlink`，没有 `fs.link`。

## 讨论中已倾向、但实现前仍可再确认的点

- `/home/sandbox` 单独作为会话私有的 agent 区，采用会话目录 bind，而不是每次都用纯 tmpfs 再重新注入 Claude 配置。
- 任务阶段缺省下放到 fuse agent。例外是 AI agent 自己的工作，以及目标明显只属于容器镜像的命令。
- 下放优先用 argv 直接 exec。需要 shell 时用 bash，不用 PowerShell，除非命令本身要求 PowerShell。
- 阶段用显式会话 flag 或 `FUSEBOX_PHASE` 切换。
- AI agent 前缀做成可配置名单。
- 如何认定「只属于容器镜像」仍要收紧，避免把 `apt` 一类命令误放到 Windows 主机上，也避免把 `vivado` 留在容器里。

本文只定需求和边界，不包含实现计划或补丁。
