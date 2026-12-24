# Windows 11 原生测试虚拟机

[客户端运行与选路模型](../clients/client-runtime-model.md) ·
[Windows 客户端](../../clients/windows/README.md)

这台虚拟机只承担 Loom Windows 客户端的**原生执行与验收**。源码、Git 历史、平台
签名能力、服务端凭据和发布判断全部留在 Linux 工作树；虚拟机只接收本次测试所需的
已编译制品和脚本，并回传脱敏证据。它不是第二个开发环境、控制面节点、发布源或
Windows 状态权威。

## 固定边界

- Guest 是 Windows 11 Pro x64，使用 QEMU/KVM、Q35、OVMF Secure Boot、swtpm 2.0
  和 qcow2；默认 4 vCPU、4 GiB 来宾内存和 100 GiB 稀疏磁盘。systemd 对 QEMU、图形
  缓冲和设备模拟的总内存设 7 GiB 上限，避免安装高峰触顶，同时给宿主保留余量。
- QEMU 直接使用 user-mode NAT，不创建 libvirt bridge，不修改现有 Docker、WireGuard
  或 nftables 网络。管理网卡只承载宿主转发，数据网卡才允许 Loom 和故障注入使用。
- SSH、RDP 和 VNC 只监听宿主 `127.0.0.1`。跨机器查看桌面时由操作者建立 SSH
  转发，不把这些 listener 暴露到局域网或公网。
- 宿主 `loomvm` 是无登录 shell 的 system user，只能访问 KVM 和 VM 状态目录；QEMU
  的 systemd unit 没有宿主 root 权限，也不能读取工作树或 root home。
- Guest `loomtest` 是专用本地管理员。OpenSSH 只接受服务器上的专用 Ed25519 公钥，
  只监听管理网卡，禁用密码登录并钉住 guest host key。RDP 也只允许管理网卡入站；其
  密码只存在于宿主 root-only 私有文件。
- Guest 的 Loom Device 私钥仍由 Windows DPAPI 产生和保存，绝不复制回宿主。平台
  签名私钥也绝不进入 guest。

Windows 虚拟机能验收 Win32 GUI、DPAPI、CNG、SCM Service、MSI、Wintun/TUN、路由
清理、重启恢复和升级/卸载。它不能替代 ARM64 实机、真实 Wi-Fi/有线切换、睡眠唤醒、
多显示器/DPI 组合或长期桌面行为的最终验收。

## 介质与首次准备

只接受操作者提供的合法 Windows ISO，或从
[微软 Windows 11 正式下载页](https://www.microsoft.com/software-download/windows11)
取得的 x64 多版本 ISO。当前 provisioning 选择简体中文 `Windows 11 Pro` image；脚本
在创建磁盘前验证微软公布的 SHA-256，并用镜像内不随显示语言变化的
`EditionID=Professional` 找到唯一 image index，找不到或不唯一时失败，不能退回 Home
或猜 index。

provisioning 不保存或注入产品密钥；Windows 授权由操作者用其合法 Pro 许可独立完成，
激活状态既不是 Loom 配置，也不能作为客户端功能通过的证据。

宿主依赖是 QEMU/KVM、OVMF、swtpm、wimlib、dosfstools、mtools、socat、AppArmor tools
和 OpenSSH client；当前服务器已经安装。官方 ISO 固定放到 provisioning 报错所示的
`media/` 文件名后再运行 setup。setup 会幂等创建 `loomvm` system user、KVM 补充组、
宿主专用 Ed25519 密钥和随机 Guest 口令；不会复用仓库或操作者的日常 SSH 身份。它还
只允许 `swtpm` 访问该 VM 的 `tpm/` 和 `runtime/*.sock`，若本机已有不同的 site-local
AppArmor 规则则拒绝覆盖，要求操作者显式合并。

SSH 只是管理和测试传输通道，不是 Loom 产品依赖。setup 从微软维护的
[PowerShell/Win32-OpenSSH 发布页](https://github.com/PowerShell/Win32-OpenSSH/releases)
取得固定版本的 x64 MSI，宿主校验固定 SHA-256，Guest
再次校验 SHA-256 和 Authenticode 签名后只安装 Server feature。包通过一次性 seed 离线
进入 Guest，避免首次安装依赖 Windows Update/CDN 是否可达；升级版本必须同时显式更新
固定 URL 和摘要，不能静默跟随 latest。

setup 还会从宿主当前网络保存一个可达 IPv4 DNS 和可选 HTTP(S) 出站代理，专供 Guest
首次安装 Windows 可选组件。它们存放在 root-only `secrets/`，注入一次性 seed，并作为
Guest 的机器级网络设置；真实地址不进入 Git、命令输出或验收证据。若宿主网络变化，
可在首次安装前由 root 更新相应私有文件并重新运行 setup。带用户名或密码的代理 URI
会被拒绝，避免把可复用凭据写入 Guest。

宿主私有状态固定在 `/var/lib/loom/windows-test-vm/`，不进入 Git：

| 内容 | 位置 | 权限与生命周期 |
|---|---|---|
| Windows ISO、固定 OpenSSH MSI、一次性 USB/FAT seed | `media/` | QEMU 可读；安装成功后销毁含口令的 seed |
| 活动磁盘与 UEFI vars | `disk/` | 仅 `loomvm` 可读写 |
| TPM 状态 | `tpm/` | 与磁盘和 Device 身份共同保留 |
| SSH host-key pin、RDP 本地口令、出站 DNS/代理输入 | `secrets/` | 仅宿主 root 可读 |
| monitor socket、临时截图 | `runtime/` | VM 生命周期内可再生 |

初次准备由 root 执行：

```bash
sudo ./scripts/setup-windows-test-vm.sh
sudo ./scripts/windows-test-vm.sh start
sudo ./scripts/windows-test-vm.sh wait-ready
sudo ./scripts/windows-test-vm.sh finalize-install
sudo ./scripts/windows-test-vm.sh verify
```

`setup-windows-test-vm.sh` 是一次性 provisioning 入口；已经完成 `finalize-install` 后会拒绝
重新生成含口令的安装介质。重装意味着销毁现有 Windows/TPM 身份，必须作为单独的显式
操作处理，不能用重复运行 setup 暗中重置。

`finalize-install` 只有在 guest 回读为 Windows 11 Pro、bootstrap marker 正确、SSH 会话
拥有管理员能力、TPM 2.0 与 Secure Boot 可用、公钥 SSH/SFTP 使用限定的绝对路径、双网卡
和管理面防火墙符合约束且一次性 AutoLogon 口令已清除时才成功。随后它正常关闭 Windows，
销毁包含本地初始口令的 seed，
以无安装介质的模式重启并再次执行同一验证。systemd unit 默认不随宿主开机启动，
避免生产宿主无意长期占用内存；需要时显式 `start`。

## 日常使用

```bash
sudo ./scripts/windows-test-vm.sh status
sudo ./scripts/windows-test-vm.sh start
sudo ./scripts/windows-test-vm.sh verify
sudo ./scripts/windows-test-vm.sh ssh
sudo ./scripts/windows-test-vm.sh screenshot out/demo-windows-screen.ppm
sudo ./scripts/windows-test-vm.sh stop
```

`endpoints` 显示当前三个 loopback endpoint，供本机工具或经 SSH 转发的 RDP/VNC viewer
使用。不得把显示出的端口改绑到非 loopback 地址。

本测试环境由开发代理维护，正常登录不是用户必须接手的步骤。代理应先核对已有本机客户端、
受保护凭据引用和当前会话；通过正常 RDP 或受限本机控制台登录原测试账号，再调用既有交互
执行器。凭据由专用输入适配器消费，不进入模型、命令行、截图或日志；不开启长期自动登录，
不为连接成功放宽 NLA、证书或防火墙要求。

账号密码到期时，通过 Windows 的
[旧密码验证变更接口](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netuserchangepassword)
正常续期，并原子更新原受保护引用；保留原账号 SID 和已有 DPAPI 数据。禁止用管理员强制重置
代替该流程；[Microsoft 的 DPAPI 说明](https://learn.microsoft.com/en-us/windows/win32/seccrypto/example-c-program-using-cryptprotectdata)
明确区分两者对既有受保护数据的影响。测试结束后回读实际结果，并恢复由代理启动的临时环境。

每次测试使用受限 run ID 和独立目录。Linux 先完成源码修改、交叉构建、签名/哈希验证，
再只传入本轮文件：

```bash
sudo ./scripts/windows-test-vm.sh stage demo-native-run \
  out/demo-client.exe out/demo-client.test.exe out/run.ps1
sudo ./scripts/windows-test-vm.sh run demo-native-run
sudo ./scripts/windows-test-vm.sh collect demo-native-run
```

需要真实桌面会话的 Win32 测试使用 `run-interactive`。它只触发预建的
`LoomInteractiveTest` 任务，从该 run 目录读取 `run.ps1`；账户未登录时失败，不会静默
改在 Session 0 执行。GUI、UAC 或路由测试结束后必须回读实际窗口/运行时状态，不能以
进程启动或测试脚本退出零代替产品结果。

run 脚本只把允许回传的日志、截图和结构化结果写入其 `evidence/` 子目录。`collect` 只
取回这个目录，保存到被 Git 忽略的 `deploy/evidence/windows-vm/`；Device 私钥、DPAPI
vault、二维码原文、节点证书和未脱敏配置不得进入 evidence。

数据网卡可由宿主独立断开和恢复：

```bash
sudo ./scripts/windows-test-vm.sh data-down
sudo ./scripts/windows-test-vm.sh data-up
```

这只形成虚拟以太网故障，不得描述成真实 Wi-Fi、蜂窝或公网质量证据。

## 应用资源成本采集

`scripts/windows-test-vm/capture-resource-cost.ps1` 只读取显式指定的进程，不启动或调整
Loom、服务、路由、测量预算或 GC。输入是本次原生执行器生成的 JSON 数组，每项包含
`label`、`process_id` 和 `start_utc_ticks`；PID 与启动时间必须同时匹配，窗口内退出即失败，
不能将另一个运行代拼接进原序列。输出文件必须不存在，按单调时钟记录原始 JSONL。

GUI、broker／服务和数据面分别计量，采集器自身另列。CPU 使用进程累计时间的差量：
除以实际窗口长度得到单核等价占用，再除以逻辑处理器数量得到整机归一化百分比。
`PROCESS_MEMORY_COUNTERS_EX2` 分别提供 Working Set、Private Working Set 和 Private Usage；
共享 Working Set 不直接相加，Private Usage 是提交量，不是物理驻留。线程、句柄及 I/O
同样保留原始累计值。来宾系统 CPU、DPC／中断原始计数与宿主 QEMU cgroup 必须单独解释，
不能从 GUI 一行推导内核驱动或整个 VM 的成本。

实际验收先声明窗口、采集间隔、当前制品及进程来源、UI 状态、Peer、路由覆盖、MTU 和
普通业务负载；连接态窗前后均需正常业务及真实签报回读。窗口期间不混入安装、重启或
高干扰剖析。官方 WireGuardNT 对照使用独立测试 Peer，按实际捕获前缀匹配范围；DNS、
MTU、协议处理及其他条件的差异须保留，不将一次顺序短窗当作稳定比例或实体机结论。
真实指标与私有配置仅进入受保护证据，不写入本文。

对照试验预先保存相同制品的 A/A 顺序与新旧制品的 A/B、B/A 顺序，固定每窗时长及预热。
以同一对内的进程总 CPU 核秒／分钟差作为分析单位。等字节 HTTPS 传输另核对目标端连接、
完整长度和摘要后计算 CPU 核秒／GiB。短时间的 WPR CPU、FileIO、Power 跟踪单独运行，
用于检查配置文件打开、线程切换和软件栈。

宿主提供 RAPL 时，用 `scripts/windows-test-vm/capture-host-energy.py` 定时读 CPU package
累计微焦耳、计数范围、宿主忙碌时间与该 VM 的 cgroup CPU。用来宾窗前后的时钟探针对齐，
保留往返时间。将 `schedule.json`、固定制品和工作负载的 `measurement-coordinates.json`、
按顺序声明的 `measurement-runs.json`、各窗的来宾和中控
回读以及 `host-energy.jsonl` 放在同一私有证据目录。对该目录运行
`python3 scripts/windows-test-vm/compare-resource-cost.py <证据目录>` 可重算配对中位差、
区间及缺失窗口。来宾启动身份取 System 日志里的 Kernel-General 启动事件记录号。
早期采样可用覆盖窗前、窗后时刻的 `guest-boot-events.json` 核对同一启动记录。
虚拟机重启会中断当前配对。保存中断样本和启动事件，在相同系统构建与修订号上从该对开头
重测。`measurement-boot-changes.json` 记录新时段的首个组与配对、前后启动事件号和
系统回读文件。每一对独立核对启动身份，同时输出各开机时段的比较结果。
区间以独立配对为单位。宿主 package 焦耳包含其他工作负载，
须同时查看 QEMU 和其余宿主 CPU 时间。客户端自身瓦数及整机续航需要实体机测量。

`schedule.json` 中的 `aa`、`ab` 各按执行顺序列出版本对，`window_seconds` 给出每个状态
的采样时长。`measurement-runs.json` 数组中每项的 `kind`、`block`、`slot`、`version`
对应计划中的组、配对序号、组内顺序和版本，`label` 指向该次采样目录。各目录的
`clock-before.json` 与 `clock-after.json` 保存最短往返探针的 `host_mid_ns`、
`guest_ns` 和 `rtt_ns`。文件中保留原始样本，分析时按相邻宿主计数器读数对时间边界插值。

固定出口的等量 HTTPS 传输可另行声明 `bulk-plan.json`，记录版本对的执行顺序、请求数、
每次请求的字节数、预热时长与负载程序摘要。`bulk-fixture.json` 固定目标内容摘要、Service、
Policy、最终出口和两条测试资源。安装版从受保护配置核对获授 Policy 的 Service 和最终出口，
以实际选择对应的策略通过双路传输验收后，将其选择范围与 View 摘要记录在 `bulk-binding.json`。
各次采样保存 `bulk-cost.json`、来宾工作负载输出
`equal-https.json`、目标记录 `target-connections.jsonl` 和窗前后时钟。分析脚本同时核对
目标实际接受的独立连接、客户端校验的字节数、传输中的双路活动和窗前后的运行状态，
计算 CPU 核秒／GiB 与宿主封装焦耳／GiB。目标在接受 TCP 时连续编号，在响应结束时写日志。
两次前置 HTTPS 探针的连接编号将本轮传输与上轮延后落盘的记录区分开。超时的尝试计入该版
的完成率，保留实际消耗和目标已完成的响应数。每 GiB 的配对成本只用两版都完成等量校验的配对。
同机运行隔离接收端时，其成本也计入宿主读数。

## 指定 Service 的 Edge 视频验收

用 Installed 客户端的受限交互任务运行 `TestWindowsScopedBrowserVideoLive`。从正常界面
启用本次获授的 Internet Service，选择指定 Policy，连接后核对中控已收到当前签报。
通过 `LOOM_ACCEPT_WINDOWS_SCOPED_VIDEO` 指定本次私有 JSON 文件。文件包含来宾
`ProfileRoot`、`DeviceID`、`ServiceID`、`PolicyID`、`FinalExit`、`VideoURL`、
`MediaSuffix`、`Width`、`Height` 和 `Mode`。正式 YouTube 测试填写已核对的观看 URL、
媒体后缀及固定出口，使用同一段足够长的视频和同一分辨率比较 A/B。邀请和凭据继续由
各自的受保护入口处理，浏览器证据只保存汇总计数。
真实视频可将 `UsePlayerQualityMenu` 设为 `true`，由测试通过播放器设置固定分辨率，并以实际解码尺寸校验。
匿名验收使用新的 Edge 用户目录。普通播放保留播放器原有行为，诊断轮可设置
`Diagnostics` 采集媒体流水线的错误码、解码器和缓冲事件。浏览器分别观察页面和其 worker
上的网络请求，只将范围匹配、来自网络、有正文且已完成的成功媒体响应计入有效负载。
观看页返回成功、播放器要求登录、媒体请求遭拒和中途停止分别记录。仅在两版都完整播放
相同负载时比较播放能耗。普通 Edge 的界面复测可使用独立用户目录，避开调试器的观测开销。

- `playback` 从独立 Edge 配置经本地 Mixed 入口播放五分钟。开始前校验已认证 View、
  当前选择、最终出口和观看域名的实际范围匹配。采集起播时间、播放位置、总帧、丢帧、
  停顿样本及归属同一范围的未缓存媒体响应。播放进展要求时间和实际呈现的帧数
  （总帧减丢帧）同时增加。A/B 的资源采样使用相同的浏览器和视频设置。
- `denied` 从界面关闭指定 Service，在运行态确认观看域名无可用范围和兜底。重新打开
  一份空白 Edge 配置，校验浏览器隧道请求被拒绝且没有可播放的视频。
- `failover` 先完成五分钟播放，随后在 `browser-fault-ready.json` 记录当前候选。
  执行器按签报与可用路径核对精确首跳，将其绑定到该 VM 数据网卡、数据面实例及远端地址端口，
  写入 `fault-plan.json`，安装并回读临时规则后创建 `fault-applied`。
  播放器跳到未缓冲位置。记录原 Service、Policy 和最终出口的新候选时间、各首跳流量计数、
  新媒体响应与恢复播放的时间。故障窗口从实际施加规则起算，验收检查候选切换和连续播放两项结果。
  执行器恢复首跳并回读中控接受的报告。若故障前未能起播，则保留该轮起播失败记录。
  单独复测首跳故障时可通过 `FaultWarmupSeconds` 指定故障前的播放窗口，连续五分钟实播仍由独立样本验收。

## 固定出口的单连接与多连接验收

将测试 VM 连接到隔离签发环境中的固定出口 Service 和 Policy，核对该设备自己的运行状态与签报。
运行 `TestWindowsFixedExitConnectionsLive`，通过 `LOOM_ACCEPT_WINDOWS_FIXED_EXIT` 指定私有 JSON。
输入包含 `ProfileRoot`、`DeviceID`、`ServiceID`、`PolicyID`、`FinalExit`、两个不同首跳的
`Resources`、隔离 HTTPS `Target` 与目标内容的 `TargetSHA`。同目录的 `demo-tls.pem` 只信任
该测试目标。目标使用独立端口上的 `demo-fixed-exit.example`，从服务器接受 TCP 时给连接编号。

- `/single` 返回已知摘要的 28 MiB 内容。用一个 HTTP/1.1 连接读完，核对目标接受一次连接，
  从两路空闲、近期下载量均为零起测，确认两个获授权首跳在同一观测时刻各有一个活动连接及实际下载字节。
  数据面返回最近几个时间桶内的字节，旧桶到期后该数值可下降。
- `/warm` 返回同样内容。在该连接活跃期间，使用两个独立 HTTP 客户端访问 `/flow-a` 与
  `/flow-b`，响应正文分别为 `demo-fixed-exit-flow-a` 和 `demo-fixed-exit-flow-b`。
  在目标日志确认两个请求使用不同的 TCP 连接。同速时核对原下载的两条承载和两个新连接同时存在，
  新连接不强制均分。另将两条线路分别限速 20 和 2 Mbps，再调换限速重测。非对称试验在私有测试
  输入的 `FastResource` 填入快线资源，它只用于断言，不传入客户端。确认两路同时交付后再等两个
  完整采样窗口，核对两个新连接和原下载都使用较快首跳。原下载试用的慢路可以因无收益释放。
  保留 `evidence/fixed-exit-single.json`、`evidence/fixed-exit-multiple.json` 与目标接受日志。

独立 Linux 隔离环境的 `TestOfficialLinuxNativeFixedExitGoodputWireGuard`、
`TestOfficialLinuxNativeFixedExitGoodputHy2`、`TestOfficialLinuxNativeFixedExitGoodputCombined`
分别测算相同逐路限速下的有效吞吐。`TestOfficialLinuxNativeFixedExitAddsCarrierToExistingTCP`
在传输中切断一个实际承载通道，检查原目标 TCP 连接交付剩余内容。
`TestOfficialLinuxNativeFixedExitFastWireGuard` 和 `TestOfficialLinuxNativeFixedExitFastHy2`
覆盖快慢对调。单轮核对业务摘要、目标连接数、客户端承载回读及中控签名回读。
重组微基准只反映固定字节量的分配和 CPU 开销。比较实体设备续航时分别记录长时熄屏掉电，
以及同一网络、出口、视频、清晰度、编解码器、亮度和时长下的电量、有效字节和停顿。
分别列出新旧客户端和各对照客户端。缺少同条件测量的场景保留未验状态。

## 身份、快照与恢复

干净基线只能建立在 Windows、SSH 和测试权限准备完成而**尚未 Enrollment**的状态。
Enrollment 后，磁盘、OVMF vars 和 TPM 状态构成同一个不可拆分的本机身份；不能只回滚
qcow2，也不能复制 VM 后让两个实例同时运行同一 Device。恢复干净基线后必须在控制面
创建新的测试 Device；替换旧测试身份时，按
[重新添加流程](../core/enrollment-endpoint-model.md#二维码的使用场景)先删除旧身份，再为新 ID
签发邀请。二维码只适用于纯 access，不能复用已消费的码或恢复旧身份；目标流程尚未接入时
不能用旧 Rejoin 入口绕过这些要求。

不要把生产身份或现网私有材料放入这台 VM。测试 TUN 前先保留管理通道并设置有界超时；
若 guest 无法正常关闭，`force-stop` 只停止 QEMU，不代表路由清理、stale 或恢复验收成功。
