# 客户端性能与功耗验收

[工作顺序](../../AGENTS.md#客户端性能与功耗工作顺序) · [运行模型](../clients/client-runtime-model.md) · [Windows 测试机](windows-test-vm.md) · [宿主网络边界](../incidents/2026-09-21-host-network-takeover.md)

本页只维护验收方法。当前结果和证据索引统一写在工作站的 `deploy/evidence/client-efficiency/README.md`。
先按用户遇到的现象找到最近的可比结果和失败反例。只有需要重建、追查差异或复现实验时，才查对应历史原件。

| 要做的事 | 从这里开始 |
|---|---|
| 判断用户看到的问题有无改善 | [完整客户端对照](#先测完整客户端) |
| 确认某项优化或功能是否还在 | [版本与生效范围](#核对版本和生效范围) |
| 定位开销 | [播放与功耗](#播放和功耗)、[节点内存](#节点内存管理验收)、[转发组件](#复跑转发对照) |
| 复原旧实验或核对签发条件 | [归档与复跑](#实验源码的归档和复跑)、[制品检查](#客户端制品的继承检查) |

## 先测完整客户端

1. 固定入口、规则集、客户端、中控、接收端、出口、内容及有效字节。先重复基线估计噪声，再正反序交错比较。
   单列预热、采样开销、背景负载、原值、中位数、尾部等待、错误和失败。归因时一次只改变一个因素。
2. 用独立 AVD 和专用 ADB，先核对序列及模拟器标志，禁止默认设备。Windows 在同机受限 VM 的真实账户下执行。
   从独立应用经实际客户端请求，核对接收端、真实承载路径和正确正文。隔离 Linux 可补充定位共享问题。
3. 能在虚拟环境复现的回归先在原环境解决。候选固定后，按授权集中验证物理睡眠、真实网络、显示和整机电量。
   复用可比基线，匹配亮度、供电、画质、编码、缓存及负载。结果不佳就回到模拟器或虚拟机复测，不逐版覆盖日用设备。

| 业务场景 | 关键对照与判据 |
|---|---|
| 启动和首个请求 | 分开冷进程、已打开页面和 VPN 刚接管时的请求。逐次记录打开应用、点击、VPN、权限、首次合法选择、界面、DNS、首字节、完整正文及失败次数。缺测阶段留空，不能提前显示成功 |
| 配置、撤权及升级 | 小表和大表分别核对同内容、仅改名、规则变化及成员增删。对齐配置到达、应用、选择、签报和界面。已撤请求被拒，无关连接持续交付。分别核对切网、重启和覆盖安装后的身份及偏好 |
| 传输和播放 | 同字节数分别测限速和不限速。核对吞吐、包数、调度、分配、缩略图正文与解码、首帧、连续播放、暂停续播、掉帧及末段。区分来源分批、虚拟网卡、客户端和播放器开销 |
| 故障恢复 | 分开持续积压、仍有进展的丢包、单路静默和全路受损。交换快慢线路，对照单路、备路及自主加路。主路完全中断且同出口有健康备路时，从故障到原会话收到正确正文以十秒内为目标。核对目标连接数，禁止重放 |
| 空闲及熄屏入站 | 对照未接入、亮屏、自然息屏、深度空闲、唤醒首笔业务。对齐探测、保活、重拨、配置、签报和唤醒。入站开关两种取值都要验证新请求、既有流、撤权、亮屏恢复和停止 |

比较加路时保持需求和发送时间一致，分别覆盖容量充足、持续不足、短突发和需求回落。
按路径核对发出、重传、重组、应用取走和按时播放的数量。记录试用、握手、回收和暂停后的质量反转。
注入提前通知或主动移除原路只用于定位。核对丢包时匹配授权范围内的同一流，排除抓包遗漏、重复、窗口及
时钟误差。应用字节差不等于链路丢包率。

## 核对版本和生效范围

Loom 只有一个环境。Android 的版本统一取自 `defaultConfig`，所有构建共用，不加后缀。
界面和日常汇报只显示 `versionName`。Android 用内部整数 `versionCode` 判断升级顺序。
按 APK 摘要核对实际验收的文件。已发布版本以下载目录的签名清单为准。

分别固定源码树、制品摘要、实际安装、运行进程和下载目录。Android 记录版本码、AAR 和两个 ABI 的包内库，
Windows 分开记录应用与数据面。未发布实验也需可重建。用真实入口说明保留了什么行为、代价和反例。

```bash
python3 scripts/client-cost/lineage.py demo-baseline demo-candidate --since demo-start --control demo-control --receiver demo-receiver
```

`--since` 指向首项变化之前的提交，默认从共同祖先开始。线性升级回查已合并变化时显式指定。
只填实际核实的中控与接收端来源。可用 `--retained` 比对仓库相对路径和 SHA-256 清单。
逐提交回放得到源码差异、冲突或无新增差异。再按业务行为核实当前实现。涉及配置协商时，分别验证新旧端、
及时交付、未变确认、取消和静默失效，记录参与端点和实际间隔。

### Android 完整应用的对照包

在独立测试工作树的 `clients/android` 下执行。核对测试签名、总长度和 AAR 与 APK 内的两份原生库。
同样内容出现明显体积差异时检查 ZIP 条目间空隙，重建独立调试输出，保留签名原件。

```bash
./gradlew --offline --no-daemon -PloomSourceCommit="$SOURCE_COMMIT" -PloomAarSha256="$AAR_SHA256" \
  :app:clean :app:assembleDebug :app:assembleDebugAndroidTest
```

## 播放和功耗

按用户操作、连接及请求序号对齐分段时间、帧展示时间戳、首帧、暂停、缓冲耗尽和备路首次交付。
以帧在文件中的结束位置定位承载分段。区分实播与合成流量，核对画质、编码和连接复用。
即使没有等待回调，也要检查掉帧和播放时限。

- Android 按返回的数值类型读取 MediaPlayer 计数。必要时用 [playback.py](../../scripts/client-cost/playback.py)
  匹配同一 UID、片长、分辨率和播放结束时间的 NuPlayer 记录。使用设备时钟，窗口左闭右开且不重叠。
  无唯一有效记录时保留业务样本，帧数标为未知。
- Windows 每轮使用独立浏览器目录。按本轮作业对象或专用目录核实所有子进程退出，再清理该目录。
  受残留影响的窗口单列，不按名称批量终止进程。

```bash
python3 scripts/client-cost/playback.py out/demo-player.log \
  --uid "$PLAYER_UID" --finished "$FINISHED_ISO" --until "$UNTIL_ISO" \
  --width "$WIDTH" --height "$HEIGHT" --duration-ms "$DURATION_MS"
```

Android 按 UID 和进程核对系统统计与 Perfetto。Windows 按摘要、路径、启动时间和 PID
分开计量界面、后台和转发进程。用 `powercfg /srumutil` 或 ETW 核实采样粒度和归属，及时清除全量临时导出。
重型采样与低干扰对照分开。按有效 GiB 或分钟报告 CPU、包数、I/O、定时器、调度及质量。
分开经过时间、线程与进程 CPU，跨线程恢复后舍弃线程差值。嵌套区间去重，长等待期间的进程 CPU
不能全算给等待调用。调度次数、物理唤醒、宿主能耗和设备续航分别记录。

## 节点内存管理验收

逐服务固定节点、角色、制品、配置、主进程及子进程身份。生产只经独立管理通道只读抽样。
在隔离环境重复相同负载，分开启动、验签、规则装载、建连、并发、故障恢复、配置替换、关闭及静置。

```bash
umask 077
python3 scripts/client-cost/node_memory.py sample loom-client.service > "$evidence/before.json"
# 各个负载阶段另存样本，待连接释放并静置后复测。
python3 scripts/client-cost/node_memory.py sample loom-client.service > "$evidence/settled.json"
python3 scripts/client-cost/node_memory.py compare "$evidence/before.json" "$evidence/settled.json"
```

核对正文、并发、连接、重试和停止。记录主机可用内存、Swap、服务用量、上限、内存事件和 cgroup 峰值。
进程按 KiB、服务按字节记录。区分 PSS、RSS、匿名页、文件映射、私有脏页、线程、套接字和 FD。
用 `memory.stat` 区分文件、内核等占用，避免重复计入共享页。分别比较当前值、窗口最大值与生命周期峰值。
进程重启或成员变化后另开窗口。缺测单列，保留退出和 OOM 前后内核、服务及负载时间线，不能用重启掩盖增长。

## 复跑转发对照

用各版准备好的 sing-box 源码和同一份[工作负载](../../scripts/client-cost/testdata/cost_test.go)覆盖编译。
Android 的 CC 使用 NDK x86_64 clang，Windows 生成 x64 测试程序。每版独立输出，核对来宾文件摘要。

```bash
python3 scripts/client-cost/build.py android "$ANDROID_SOURCE" out/demo-android.test
python3 scripts/client-cost/build.py windows "$WINDOWS_SOURCE" out/demo-windows.exe
python3 scripts/client-cost/compare.py --baseline demo-a1.log demo-a2.log --candidate demo-b1.log demo-b2.log
```

通过专用 ADB 或 Windows 执行器在来宾运行。设 `GOMAXPROCS=2`，传入
`-test.v -test.run=^TestVirtualCost$ -test.timeout=160s`。基线预热两次，再运行 AB、BA、BA、AB。
每次用新进程，四项子测试、正文、顺序和退出码均须正确。示例只列两组，完整比较按顺序追加各组日志。
TCP writes 是载体写调用，UDP writes 是应用数据报数，control 为反向反馈。ns 和 cpu 包含收发两端，
alloc 是累计分配。预先挂接双路不能验证自主加路。UDP 下载无上行请求，双向劣化另验。

使用 `--timing` 另行编译[试路用例](../../scripts/client-cost/testdata/timing/datagram_timing_test.go)，
在支持 `testing/synctest` 的工具链上运行 `-test.v -test.run=^TestDatagramTrialTiming$`。
比较缺失、迟到、短暂停顿和慢启动时的交付数、试路次数与时机。虚拟时钟和无可用备路的回调仅用于验证时序。

## 实验源码的归档和复跑

从仓库根运行 `scripts/client-cost/experiments.py`。归档目录须为新建的私有目录。第一步列出工作树编号。
记录归档最后打印的清单 SHA-256，并将它和工具版本与归档分开保管。

```bash
umask 077
tool=scripts/client-cost/experiments.py
archive=deploy/evidence/demo-source
python3 "$tool" preview
python3 "$tool" archive "$archive"
python3 "$tool" verify "$archive" --sha256 "$digest"
python3 "$tool" restore "$archive" --sha256 "$digest" --tree "$index" --dest out/demo-recovered
python3 "$tool" rerun "$archive" --sha256 "$digest" --tree "$index" --dest out/demo-retest --command go test ./internal/clientadapter
```

独立 bundle 包含引用和本地对象库中所有提交。每棵树分别记录暂存补丁、工作区补丁、非忽略未跟踪原件、
实际文件摘要、索引条目和状态。校验在独立对象库还原每棵树。恢复与复跑只写新目录。
Git 忽略的部署材料、测量、签名包和构建输入须另行原位保全。只复跑已审查的命令。

逐项检查脚本引用、依赖和使用情况后，`clean "$archive" --sha256 "$digest" --tree "$index"`
会重做整批恢复验证，只移除指定的、未锁定且源码完全相符的干净 out 工作树。存在忽略文件、
未提交修改或进程使用时保留，分支需另行核对。工作站保留归档、原始证据与复跑依赖，不清空共享缓存。

## 客户端制品的继承检查

[history.json](../../scripts/client-cost/history.json) 记录变更来源。复查时先按业务行为归并，在每个受影响的平台
核对入口、源码、用例和实测。同一行为可关联多次提交，共享证据须说明具体覆盖范围。
历史条目数、未验证的场景数和实际缺陷数分别统计，不按提交数安排实验。

[verify.py](../../scripts/client-cost/verify.py) 按名称检查真实执行。Go 日志需有包开始、用例运行、
用例通过及包通过。遗漏、跳过、重复、失败或日志截断均不能计入通过。

| 入口 | 必查证据 |
|---|---|
| 中控选择整表或差量 | 比较两条规则与大表互换、只改一条时的实际响应。用 `go test ./internal/control -run ^$ -bench ^BenchmarkRangeDelivery120K$ -benchmem` 核对选择差量的额外耗时与分配。另测同一客户端从写入到首次签报、选路确认及正确正文的时间。 |
| 规则表下载 | 核对整表摘要、差量基准与结果。拒绝标记歧义、缺少基准和多余字节，保留原表。缺件时已认证的撤权在重启后仍须生效。用 `go test -run '^$' -bench '^BenchmarkInternetRangeDownloadAndReadback$' -benchmem ./internal/deviceclient` 单列 12 万条合成规则超出解码缓存时，接收、落盘和回读的合计成本。客户端更新另测首个正确正文 |
| 规则索引 | 核对精确域名、端口、最长后缀、冲突归属与兜底。调用方丢弃原表后，在同一索引上切换可用服务，结果仍须符合当前授权。用 `go test -run '^$' -bench '^BenchmarkInternetRangeDomainIndex$' -benchmem ./protocol` 分别记录小表与 12 万条规则的构造、命中和未命中。另测客户端的首次连接、在线换表与内存峰值 |
| 选路与签报 | 用 Android 实际首跳测量结果构造报告。仅预留报告序号时复用静态选路输入，不重发测量。更换认证视图或偏好后重新计算，继续拒绝损坏输入。只读确认要逐一读取当前范围，校验执行版本及所有选择字段，取消后不能继续确认 |
| 首跳解析和选路 | 核对 Hy2 的并行解析预算、UDP 超长应答拒绝、截断后转 TCP、取消和指定解析器。核对固定出口的一跳与中继比较、故障接替及 Android 局域网 TCP 的嗅探边界。系统报告 VPN 后的业务首问另用模拟器逐包验证 |
| LAN 与节点端口 | 共享检查要求本机网络重叠时保留签名映射，暂停冲突的捕获和 DNS，缺少网络回读时拒绝捕获。节点端口授权须覆盖材料迟到、重放、失败和角色投影。Android 单独核实 LAN 策略和报告 |
| Android 原生 | 对本版 AAR 所用的补丁后源码运行 `clients/android/scripts/test-mobile-native.sh`。验证真实 Box 构造、接管前关闭、平台拒绝、熄屏入站和 TUN 读者退出。Android UDP 经合成地址映射与流量统计后，核对首包和后续整包、地址与端口、计数、头尾空间以及小包分配 |
| Android 设备 | 经正式入口加入隔离测试网络，启用至少两个范围，其中一个服务有两条可选策略。正常停止并保留身份，安装同源调试包和测试 APK。按下方名单核对原始输出 |
| Windows | 同机 VM 真实账户下核对安装版和便携 Mixed、TUN 各自重新打开受保护偏好后的报告，另测通知、管道取消、配置替换、状态复用和界面刷新 |
| 原生传输 | 同一构建的传输、QUIC、拥塞控制和 WireGuard 设备日志，普通和竞态分别汇总。两组都验证 UDP 整包边界、迟到或乱序分片、短缓冲区拒绝与固定出口回包。两组都验证最后一条业务释放后 WG 对端归零、再次借用和旧清理迟到。配置写入占用期间发起关闭，晚到的启动操作不得卡住或重开设备。锁忙只等到首份可读计数，错误值立即失败 |
| Linux 隔离业务 | 运行 `bash scripts/client-cost/linux-mixed.sh "$binary" "$sha256"`。逐项核对源码、制品、启动及通过。每项使用独立用户、网络和挂载命名空间。覆盖监听变化、范围撤权、原连接接替、两跳和 WG、Hy2 单发送方换口。原址与转换后的 LAN 映射分别验证冲突时拒绝、恢复后 IP 与域名访问以及撤权。节点服务分别经 WG 与 Hy2 实测 TCP、UDP 增删端口及未撤权流量。静默在接收端注入，发送端拒绝另列 |

手机宽度运行 `SelectorOperationInstrumentedTest`、`EncryptedWaitReadInstrumentedTest` 和
`ConnectionLayoutInstrumentedTest` 的手机及通用用例。平板运行 `INSTRUMENTED` 中所有以 `tablet` 开头的用例。
连接耗时分别点击窄屏按钮和宽屏配置行的开关。宽屏从松手计时，等待开关实际选中且目标行显示当前连接。
另在隔离来宾中暂存并移开一份已验明的合成规则原文，保持认证配置不变。分开记录点击、补领落盘、
VPN 建立、开关确认和正确正文。核对补回的原文字节、当前授权、报告序列和实际选择，验证取消和换代。
这组恢复样本单列，不计入文件完整时的启动对照。
等待时核对开关未选中、提示可取消、点击确实取消。用相同显示尺寸和渲染后端交错复测，另记帧数与进程 CPU。
按 `INSTRUMENTED` 名单保留并拼接各次 `am instrument -w -r` 完整输出，用
`python3 scripts/client-cost/verify.py instrumented "$log"` 核对。写入后只丢失一个范围的回读时，
该范围暂不签报，其他范围保持确认，成功重读后恢复完整报告。
切网后挂起新网络的首次选择读取，在旧请求还未返回时完成资源更新。核对旧请求取消、
新配置独立完成选路和回读、旧网络和旧配置均不能确认连接。再用真实开关断网重连，
核对等待状态可以取消，已接管的 VPN 接口保留，恢复后新请求能收到完整正文。

### Android 刚接管时的首个请求

在双栈隔离模拟器中，以系统首次报告 VPN 为请求起点。独立应用立即解析测试域名并请求正文。
轮询发现 VPN 后立即发请求，独立记录默认网络回调。禁止为了等回调而推迟解析。先固定正文和界面计时，
再限时收集迟到的回调。按应用 UID、查询时间窗和网络编号核对系统实际选择的 DNS 网络，
再用链路属性中的接口逐包对照 A、AAAA 及业务端口的 TCP 建连。系统选中 VPN 时首包仍可能走错接口。
系统重试 DNS 时，应用层也可能只有一次请求。分开记录系统解析、应用尝试和源站交付次数。

计时应用记录开机毫秒，系统日志和包记录使用同一时基的微秒。采集须从点击前覆盖到完整正文，
按本次采集进程结束，硬上限 35 秒。缺开始或结束记录、超时、丢包、截断时不能确认首问经过哪个接口。
原始记录留在私有证据目录，缺测与实际重试分别报告。

核对 Hy2 首跳准备时，按实际回读的首跳限定外层数据报采集范围，只记时间、方向和长度。
分别报告首次外层发包相对业务 SYN 的提前量、SYN 到建连应答、HTTP 请求到响应头、点击到首个正文字节。
另跑无业务启动，按应用 UID 和已选端口核对套接字峰值与释放。测试改选、撤权、停止、切网和
业务接手与到期释放同时发生的情况，确认没有额外业务流、无请求时持续保活或误关已接手连接。

每种规则规模分别在原始实验目录运行
`python3 scripts/client-cost/verify.py android-early "$run" --candidate "$label"`。
目录中保留 `<label>.apk.sha`、`series/origin-requests.log` 和从一开始连续编号的
`series/first<序号>-<label>-{timer.stdout,ungated.json,accepted.json,timeline,system}`。先用工作负载核实正文与实际运行的签名报告。
检查器复核至少四次候选请求、安装包摘要、首发查询和配对回答、首次建连及源站单次交付。
缺包、重试或经过其他接口时保留失败。即使只有一次查询和一次交付，从提前请求开始到 DNS
完成达到五秒也拦截。分别核对应用尝试、系统首次选网、查询实包和源站交付，逐项保留失败原因。
系统首次选错网络时，只有捕获到对应首包才能判定其出接口。缺少该包时不能用后续重试的接口补填。
另核对基线和候选的正反序、同场条件及全部计时。此检查不判定启动速度。

签发检查另外确认启动入口确实调用了 Hy2 首跳准备。大小表各至少有一次使用已选定的单一
Hy2 首跳，在点击后、业务首个 SYN 前能看到发往该发送端的外层数据报。采集器按首跳端口
过滤，回读须包含传输和资源。历史记录用随原件固定的检查器复算，缺少完整观测的旧记录不能计入新候选。
这个时序只能证明开始准备，
首个请求只有在上述检查全部通过后才能标为通过。未解决的现象保留失败原件并在 Issue 跟踪。

### 签发前检查

从仓库根按提交和目标生成审核表，Windows 将示例中的 `android` 换成 `windows`。只在首次建表时运行生成步骤。

```bash
review=deploy/evidence/client-efficiency/$(git rev-parse HEAD)
mkdir -p -m 0700 "$review"
(umask 077; set -C; python3 scripts/client-cost/release.py plan android > "$review/android.json")
```

Windows 使用 `python3 scripts/client-cost/release.py check windows`。

Android 构建和签发从同一处取得原生库标识。CI 对本轮 APK 和原始 AAR 执行
`TestAndroidNativeArchiveBinding`，用发布校验器核对来源，再逐字节比较两种架构的原生库。
把通过 `verify.py android-archive` 的 Go 测试日志纳入审核。正式包仍须独立验签并核实升级。

Android 的 `startup` 用同一测试 APK 分别核对已打开页面、同进程重连和冷进程。
在同一台模拟器、同一身份和出口上，只增删不命中测试请求的规则。先等签报确认换表生效，
再正常断开。重新打开宽屏页面后点击配置行开关，核对正确正文，然后在同一进程断开再连。
这两组都从计时程序的原始输出核对 `tabletSwitch` 和实际触点。手机按钮单列对照。
按大表先、小表先、小表先、大表先的顺序做至少四对。冷进程另测两种规模，单列打开页面耗时。

```bash
(umask 077; set -C; python3 scripts/client-cost/release.py startup android \
    --candidate "$label" --runs "$paired" "$cold_large" "$cold_small" > "$review/startup.json")
sha256sum "$review/startup.json"
```

将路径和摘要写到 `startup.evidence`。列入全部复测目录。每个目录保留原始 APK 摘要、
`series/large-demo-range.json` 与源站请求日志。成对换表的样本为 `volume<序号>-large` 和
`volume<序号>-small`，重连加前缀 `warm`。保留规则数、内容摘要、选择核对和进程连续性记录。
冷进程用 `coldTap<序号>-<label>`。签发前重新读取设备的计时、已安装 APK 摘要、原始样本与
验收结果，检查正反序、应用重试和源站交付次数。启动与提前请求的 APK 必须一致。
审核记录的 `click_ms` 逐次保留从松手到 VPN、界面、请求启动、解析完成、HTTP 开始、
响应头、正文首字节及完整正文的时间。比较时分别计算各组中位数、最长等待和同场逐对差值。
只在签名相同、身份和业务保持一致的安装包间配对。原签名正式包在同规格的独立来宾单列。
任一场景同一规模内过半样本点击至界面超过三秒时，拦截该轮。单次长尾、正文变慢和其他未解释的
回归仍须逐项核对并保留 `pending`。服务端索引速度和单次查表耗时不能替代手机连接测试。

Android 的 `early-request` 还要绑定原始记录。用相同的测试 APK 在两条业务规则的小表和
补齐至至少 119964 条的合成大表上分别实测，保留各次 `series/large-demo-range.json`
内的实际规则数。要确认提前请求通过，大小表需各测至少 20 次。将同一制品的全部复测目录一并传入，含失败轮次。示例中的目录变量指向
`deploy/evidence/` 下各自独立的实验目录。

```bash
(umask 077; set -C; python3 scripts/client-cost/release.py early android \
    --candidate "$label" --runs "$large" "$small" "$repeat" > "$review/early.json")
sha256sum "$review/early.json"
```

把清单的相对路径和摘要写到 `early-request.evidence`。建清单时核对设备原始计时、
未筛选记录和已安装 APK。交错安装以覆盖安装后的摘要为准，安装前的摘要仅作对照。
清单仍须包含失败与重试。填报 `passed` 后，
签发检查会核对提交、测试 APK、规则规模、每份计时和抓包、源站记录的摘要，再逐轮执行
`android-early`。同一计时文件不能重复计入。审核者仍要核对清单与试验全量记录、测试 APK
与源码的对应关系，以及基线可比性。

- 历史来源逐行注明已继承 `retained`、重新实现 `reimplemented`、淘汰 `retired` 或不影响本制品 `unaffected` 的依据。
  业务场景取得实测证据后才填 `passed`。缺证据或回归未解释时保留 `pending`，写清缺哪项结果。
- `evidence` 和日志用相对 `deploy/evidence/` 的 `path` 与完整 `sha256`。Android 单测用 `directory` 和
  `reports` 列出每份 JUnit XML 及摘要。设备用 `instrumented`，原生普通与竞态用两份独立的 `native`、`native-race`。

Android 将性能验收与签发分开。已决定延期的优化和已知问题集中记录在 Issue，对应条目用 `issue` 填写本仓库的 Issue 链接，
保留 `pending`、具体原因及原始证据。签发时不把这些条目计为通过，也不要求为了发布而改写测试结论。
标为通过的启动和提前请求仍要能从原件复算。构建、指定回归用例、制品与源码对应、版本递增、
原签名和保数据升级仍要逐项验证。Windows 继续按原有要求独立检查。

Android 分两次检查同一份审核表。应用签名产生供升级验证的本地 APK，发布清单签名使它可进入下载目录。

1. 先核对历史 APK 签名、设备报告和下载清单。`upgrade.evidence` 指向含 `baselines` 和 `upgrades`
   两个数组的私有 JSON 文件。前者逐包记录 `version_name`、整数 `version_code` 和完整 `sha256`，
   包含 0.5.76、两份不同的 0.5.77、0.5.78 和后续已交付版本。同号包按摘要区分。
   新包必须使用新的版本名和更高版本码。此时 `upgrades` 为空，`upgrade` 必须为 `pending`，写明原因。
2. `clients/android/scripts/build-release.sh` 调用 `python3 scripts/client-cost/release.py preflight android`。
   核对测试结果、历史基线和当前源码后生成唯一签名候选。APK 和 AAR 保存在
   `$review/candidate/`。该目录已有候选时不覆盖。签发失败保留已有文件并核对原因。
3. 从各旧包逐一正常升级到这份 APK，核对原身份、配置与安装后摘要。每次的私有结果保留
   `before_sha256`、`after_sha256`、`identity_preserved`、`configuration_preserved` 和原始核对依据。
   `upgrades` 列出这些文件各自的 `path` 和 `sha256`。更新审核表的证据摘要，实际全部通过才能把
   `upgrade` 填为 `passed`。`python3 scripts/client-cost/release.py check android` 复查全部项目。
4. [正式打包入口](configuration-model.md#本地签名交付审查与私有下载)执行相同的完整检查，
   对照实际 APK 的源码、版本名、版本码和整包摘要。通过后才签发发布清单，不重建 APK。

## 可直接交接的提示词

> Loom 只有一个环境。沿 `main` 继续，按现有流程发布。测试不另设环境、不另编号、不加版本后缀。
> 从总记录中选一个仍影响用户的问题，用最近的失败样本做对照。把结果、代价、失败和证据写回原记录。
> Android 连接优先看页面已打开时点开关到确认和正确正文。另测 VPN 接管即发请求，分别核对系统选网、首包实际接口、重试和完整交付，不能等网络回调才发首问。
> 每次只改一个因素。反序复测没有稳定收益就撤掉该实验改动，保留失败结果。
> 已决定留待后续的优化统一记入 Issue，保留失败和缺测事实。按正常签发流程验签、验证保数据升级并回读正式入口。
> 历史计划和当时的授权只供回查。
> 对外只写应用版本号，不附内部版本码、提交号或摘要。说清用户能下载哪个版本、实际改善和剩余问题，未发布时说明原因。
