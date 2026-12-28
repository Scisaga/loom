# Loom Linux 客户端安装

本文面向 `linux/amd64` 的原生安装与 `linux/arm64` 的制品核验。Linux 与 Android 复用
[客户端运行时最小模型](../clients/client-runtime-model.md)：当前选择一条互联网 Policy，Service 随之确定，
在该策略内持续选路。旧 Preference.services 与按服务 CLI 是待迁移实现；不能把它们当成目标要求。
新偏好及逐跳执行的字段级替换尚未完成，以下既有命令不能代替新模型已接线、运行或验收的证据。

> **执行边界：** access TUN 只在专用 network namespace 中运行。默认开发入口仍为 Mixed。
> installer 显式接收 `--capture mixed` 或 `--capture tun`；后者由同一 agent 创建隔离数据面，应用须从
> `sudo loom client exec -- <command>` 启动。宿主的管理、DNS、代理与普通流量不因此进入 TUN。
> 当前生产验收状态见[实施状态](../progress.md)，不能把源码支持或包生成等同于部署完成。
> unit 使用 `Restart=no`；清理失败保持 failed/inactive，初始 netns 的 TUN worker 始终拒绝。
> 事故背景见[宿主网络记录](../incidents/2026-09-21-host-network-takeover.md)。

## 下载与验证

控制面 Releases 页面只提供经过平台签名验证的通用公开制品。通过另一条可信通道取得平台 Ed25519 公钥，
再核验下载的 archive、checksum 和 detached signature：

```bash
loom client verify \
  -archive loom-client-linux-amd64.tar.gz \
  -pubkey /path/from/trusted/channel/platform-signing.pub \
  -arch amd64
```

发布者先运行 `bash scripts/build-dataplane.sh`，再从干净提交运行 `scripts/build-linux-client.sh <generation>`。
generation 是显式选择的非零发布代，不从时钟推导。默认一次生成并签名 amd64、arm64 两份 archive；
amd64 必须完成原生 service 和业务验收，arm64 只做交叉构建、ELF/build-info 检查和签名往返，不把交叉结果
写成原生验收。

包内 manifest 使用[唯一 schema 3 字段](../core/current-contract.md#linux-客户端-manifest-的规范字段)，
逐项签名覆盖程序、源码证据、安装脚本和 unit；数据面必须匹配审核的源码修正版。下载附件 `.sig` 是与包内
manifest.sig 相同的原始 Ed25519 签名；旧 JSON 签名封装拒绝。构建入口只生成并验证制品，不再调用已删除的
旧 catalog 写入器；它不改变现有发布 floor、`current` 或运行服务。

已签包可经[本地 catalog 审查入口](configuration-model.md#本地签名交付审查与私有下载)接入私有 Releases
页面。页面下载同时固定 catalog 与 archive 摘要，附件保持原 manifest 签名字节；下载后的正式核验仍使用
上述独立公钥命令。目录更新不会绕过 installer 已接受的组件代，也不自动激活服务。

## 已批准现程序的接管与自动更新

[前向切换](release-forward-cutover.md) 已获用户明确批准。一次性接管使用完整原签名包及
owner-only 的 `-accept-current` 绑定文件，正式执行仍在原安装锁内核对每个节点的原 floor、
Device、公钥、现程序、unit 和执行输入。原 floor 保持原位原字节，现行接受前沿仍只有
内容目录/current；不读取旧格式，不对新旧对象的代数作数值比较。

新程序正常安装后生成与相同 state、resource-inputs、capture 对应的更新 service/timer。
`loom client update -capture mixed` 是同一个有界一次性入口，timer 两分钟后开始、每五分钟检查。
它只读已接受 LKG，经私有 device tunnel 取得管理员期望引用的原签名材料；公开下载目录变化
不会自行授予升级。无期望、暂时不可达、错签名或未请求的组件变化均拒绝本次更新，保留现程序。
失败/失活的 runtime 不由 timer 自动重新激活；须沿正常 installer 检查并恢复。
生产切换、业务与恢复证据仍见实施状态，源码接线和测试不单独构成完成。

## 私有 Enrollment 与安装

### 正式安装入口

安装入口复用 CLI/runtime 的显式 capture、同事务加入和按 generation 清理，不新增安装状态机、receipt 或第二身份 store。
`install.sh` 保留为正常入口，由包内同一 Loom 程序完成严格验签、目录核验与安装，避免 shell 另写规范
manifest/floor 的解码。脚本入口和直接 CLI 使用同一流程。

激活必须显式选择 `--capture mixed` 或 `--capture tun`，邀请来源恰好为 `--invite-file` 或 `--invite-stdin`；升级使用 `--upgrade`，
只缓存已验证制品使用 `--no-enroll`。TUN 安装生成同一监督入口，不因安装进程偶然
位于某个 namespace 就允许数据面留在 PID 1 namespace。stdin 不写 argv、环境或日志；原加入事务可
恢复，已有身份不重建。capture、state 与可选 resource-inputs 只用于生成同一 unit 的实际 argv 和受保护读写
范围，不改变认证授权。路径生成须正确处理 systemd 的引用、百分号和变量转义。

签名 manifest 的 generation 与内容 ID 是已有发布坐标，不增加权威实体。缓存 release 不推进接受代；唯一
`current` 指向已接受的规范 manifest 及原始签名，安装时以系统级排他文件锁串行核对。低代、同代异值和旧
格式拒绝；同代同值允许继续。现有签名、程序和 unit 先回读，新 View/floor 保留。停止旧 service 并确认本
generation 清理成功后，才安装新 unit 和原子推进 current；新服务启动失败保持 failed/inactive，保留已接受的
新包与设备认证状态，不把旧指针或旧授权恢复为运行路径。尚无现行包记录的旧部署须沿已批准的前向切换处理，
不能以“第一次安装”绕过旧发布 floor。首次信任公钥来自操作者的带外输入，既有信任不由包内公钥覆盖。

领域到实现的对应只有：已签 Manifest → 规范原始字节及签名 → 内容目录/current → 精确进程文件；
DeviceIdentity/LKG/Preference → 既有 deviceclient 文件 → 同一 runtime → CLI 与私有签名报告。
unit、status 和安装输出只是输入或回读投影。正常链为受保护管理入口交付邀请 → stdin/file 加入 → 原子持久
身份和 LKG → 显式 capture/service 应用 → CLI 与控制端报告回读 → 停止/异常退出/重启后的同身份恢复。
最小验证覆盖实际 systemd 安装与业务、同事务重试、升级代比较、损坏制品与失败后的身份/floor 保留，以及
初始 namespace TUN 拒绝及隔离应用树清理；正式包生成、缓存安装或单次 status 成功均不抵扣这条链。

有效 control 在私有控制面按职责签发 Invite，签发即批准；平台由目标识别并在首次 claim 绑定，
不预先把邀请写成 Linux 专用。纯 access 使用二维码媒介，其同一邀请文件也可交给 CLI 导入；
组合职责使用 SSH 或 sh。设备在本机生成私钥，经签发者处理首次 claim。
其 `DeviceView` 必须包含成员表证明、事实前沿及按稳定 ID 排序的授权候选；access 另有一份规范
`sing_box` RuntimeProfile，纯服务节点消费自身资源与入站授权。Invite 只用于受限 bootstrap tunnel，
不进入公开站点、进程参数、环境变量或日志。
以下文件导入方式不把 Invite 正文写入命令。Web 的一次粘贴脚本由节点管理员在目标机器的 root shell 中执行，按
[Enrollment 交付契约](../core/enrollment-endpoint-model.md)先核验安装器摘要，再经标准输入传入 Invite；
操作者已明确接受该完整命令可能被终端历史保存的风险，页面须在复制入口说明。

配置了已验证的通用脚本和可读 HTTPS 分发根时，私有 sh 邀请页现在显示完整命令，Copy command 与可见
文本逐字一致。下载命令关闭跟踪、禁止 curl 读取用户配置、只允许 HTTPS，并先比较固定脚本摘要；通用
脚本在 Linux 目标识别架构、比较固定 archive 摘要，再将 stdin 原样交给包内同一 installer。临时包目录固定在
root 保护的 `/var/lib` 磁盘目录下创建并按原归属清理，不从 TMPDIR 继承共享目录祖先，不创建身份或安装状态。
临时目录只供
操作者访问，失败退出清理；完成、取消或到期后页面不再提供命令。Linux 安装需要 root shell、curl、
sha256sum、tar、mktemp、uname、id 及既定 systemd 运行条件。缺少发布材料或实际分发回读时页面明确不可用。
该链已在同机独立来宾验证；生产分发和自动 SSH 执行的状态另见[实施状态](../progress.md)。

```bash
tar -xzf loom-client-linux-amd64.tar.gz
cd loom-client-linux-amd64
sudo ./install.sh --capture mixed --pubkey /path/from/trusted/channel/platform-signing.pub \
  --invite-file ../client.loom-invite
```

installer 依次完成：

1. 核对 archive 内所有文件摘要，并把 Loom 与 sing-box 写入内容标识的 release 目录；已有相同内容 ID 的
   目录须逐项核对程序与 manifest 的字节、所有者、权限及普通单链接文件属性。仅 manifest 相同不能证明
   已安装程序正确；损坏或链接替换拒绝，不覆盖现场内容，也不继续激活或改变设备身份；
2. 通过 `loom client enroll` 在本机生成 Ed25519 身份，经私有 tunnel claim/resume，原子保存完整认证 LKG；
3. 用精确 release 中的 sing-box 对 LKG RuntimeProfile 做 preflight；
4. 将显式 state 与可选 resource-inputs 投影到唯一正式 unit；包内 unit 是模板，不直接复制为运行配置；
5. 原子推进 `/usr/local/lib/loom-client/current`，启动 `loom-client.service`，确认精确程序与当前认证 View 的运行回读；
6. 接受新版本后的失败保留其 current、身份与认证 floor，停止并禁用 service，不恢复旧程序或旧授权；
7. 新运行时回读通过后，按旧签名清单和实际所有权核对，删除同平台较低代的 Loom 与 sing-box 可执行文件，保留旧签名与源码证据。
   接受后失败再重试仍使用这些已有清单识别退役程序，不增设旧指针或安装 receipt；未来代缓存不受影响。
   不自动清理未知目录、旧权威 store 或身份密钥。

`loom client install -inspect -package-root <已验签目录> -pubkey <带外公钥> -capture mixed`
只读检查这个精确候选在目标机器上的安装条件，并以规范 JSON 回读平台、公开身份、已验证的接受代及
可安装性/失败原因。它不创建安装锁文件、信任文件、缓存、身份或 unit，不启动和停止服务，不改变网络。
已有安装的 unit、程序、信任及代比较与正式 installer 共用检查代码；正式执行在原排他锁内重读，不能
拿一次检查结果跳过安装门禁。控制端先核验通用引导脚本，目标核验平台包，再使用包内这个只读入口；
因此尚无 current 的部分安装也可检查。缺少或损坏的身份信息返回错误，不能降格为空目标。

`loom client inspect -identity` 从唯一受保护设备文件读取公开身份坐标，即使尚无 LKG，也返回原网络锚、
DeviceID、Invite/事务 ID、claim request ID、平台与设备公钥；不返回邀请能力、私钥或运行凭据。
它是一次只读投影，不另存安装状态，`joined` 仅表示本机已经保存认证 View，不能替代 control 当前授权或
运行报告。默认 inspect 同样能显示尚未加入身份的 DeviceID。文件不存在、不可验证或权限错误必须报错，
调用方不能把错误或缺少正式程序入口当作“没有身份”：installer 可能已保存密钥但尚未激活 current。
SSH 前置检查据此与原 Invite、签发者已接受的绑定及当前授权逐项比较，再决定新安装、同事务继续或进入
现有设备管理。确认这些坐标不需要把远端私钥文件取回控制机。

claim 尚未由签发者接受时，installer 不启用 service。使用同一 Invite 重跑会 resume 同一事务，不生成第二身份。
`--no-enroll` 只安装已验证 release，不创建身份也不启动 service。已 Enrollment
的机器升级时使用 `sudo ./install.sh --capture mixed --upgrade`；它复用现有 owner-only 身份与完整
LKG，已有身份的升级先以认证 DNS 解析 WG 主机名并预检候选，通过后才停止原服务；预检失败不接受新发布代且保留原业务。接受后启动失败则保留新包和失活状态。
installer 在激活前拒绝尚存的旧权威路径、迁移 overlay、旧 unit 和事故 quarantine drop-in；
这些材料与启动项只能由经批准的前向切换处理，不由安装器自动搬走。既有平台信任公钥不匹配时同样拒绝覆盖。

## 旧迁移 overlay 与现行切换的边界

旧 `--server-migration-source`、`stage-server-migration` 和 `finalize-server-migration` 已从当前命令和运行路径删除。
它们曾从旧公网 listener 提取用户、`auth_user` ACL 及相关出站，保存到
`/var/lib/loom-device/migration-overlay.json`，参与运行时合并并报告 `exact=false`。
这里仅记录须保全并在获准切换后归档的历史路径，不把它作为 schema 3 的安装步骤或授权来源；
`exact=false` 也不授权继续把旧用户/ACL 加入现行运行投影。删除命令源码不等于完成身份、授权、floor
的前向迁移，也不表示已部署的旧 unit、配置和原始字节已经移除。

目标切换必须遵守[唯一现行契约](../core/current-contract.md#现网字节与生产切换)，按以下顺序收口：

1. 在受保护证据中核对旧身份、密钥引用、实际授权范围、原始材料、floor/latch 及部署坐标；
   由操作者批准并验证它们到当前认证对象的前向对应。无法证明权限及不可回退约束保全时停止切换。
2. 新运行时只消费通过当前契约验证的完整 DeviceView。检测到旧 overlay 或需要依赖旧 ACL 的
   切换计划时，在激活 schema 3 前拒绝；保留原文件及受保护的最后可验证运行状态，不自动删除、
   重签旧用户或把 overlay 改名成另一份 store。本规则不允许恢复被隔离的宿主 access runtime。
3. 前向切换获准后，沿正式入口完成安装、认证授权、listener/ACL/链路与真实业务回读，重启后仍只
   使用现行配置。确认不再依赖旧入口后，按批准清单及精确源路径/摘要将旧配置、overlay 和已替代
   store 原始字节归档；清理不移走仍被当前身份引用的密钥文件，也不重置 floor/latch。
4. 仅移除经所有权核实的旧 `loom-client-v2.service`、`loom-client-v2-agent.service`、
   `loom-client-v2-sing-box.service` 和 `loom-client-v2-report.service` unit 文件，刷新并回读
   systemd：四个旧 unit 不再运行、启用或可加载，旧源路径和 overlay 不再是正常入口。
   唯一正式 unit 不引用这些路径；再次重启并回读纯认证运行配置、真实业务和签名报告。

installer 不自动处理上述旧部署；历史人工指定精确制品的替换按当次证据记录归档、删旧及回读，不代表本轮文档任务获准再次执行。
归档失败、摘要不符、旧入口仍可加载
或新路径尚不能承担原业务时，保留证据并报告具体阻碍，不以 `exact=true` 单项结果宣称完成。
清理不 flush 共享 route/rule/firewall，也不重新启用初始 namespace access TUN。
旧隔离 unit 的归档不改变初始 namespace TUN 拒绝门禁。

## 正式运行与回读

以下描述正式运行的回读要求。历史已验收的 Mixed/service 方式及精确制品以受保护证据为准，当前部署状态须重新读回。

开发 CLI 默认 Mixed，也可显式选择 `loom client preflight -capture mixed` 和 `loom client run -capture mixed`。
数据面子进程异常退出后，由运行中的 Loom 完成精确清理及
[同身份恢复](../clients/client-runtime-model.md#linux-数据面退出后的恢复)。
有 access 职责时，该入口把唯一受管 TUN 输入派生为回环 HTTP/SOCKS listener，保留原输入
标签、路由匹配、selector 与候选身份。Mixed capture 本身不创建 TUN、路由或 DNS 接管；
节点另有认证 WG 中继资源时，共享用户态 endpoint 按当前权限与有限工作集消费 peer 和来源绑定，
不从业务资源创建宿主接口、地址、管理返回路由或任意宿主管理权限。hybrid 可同时消费 Hy2 与 WG 资源，
纯服务节点不启动这份 access listener。业务请求必须显式使用本机代理，普通宿主流量
不进入它。access 的完整路径校准使用当前 Policy 下的候选诊断入口；出口网址测量由本节点
worker 经[受信本机物理 I/O](../core/current-contract.md#本机出口测量的物理-io)执行，保留认证
DNS 和平台 underlay 绑定。两者均受节点统一预算限制，不能由探测样本缩减普通互联网权限。
端口占用时不得停止其他进程来完成验证。该方式不抵扣隔离 TUN 或自动安装包验收；正式部署仍逐项验证宿主不变量。

需要定位传输入口或 Policy 准入回显时，可仅对该次 `loom client run` 加 `-trace-probes`。
它开启原生 Debug，并只将回显白名单字段和原生关联 ID 交给现有日志输出；普通业务的 Debug/Info
目标不进入该输出，既有警告和错误继续保留。`echo_id` 是本次随机回显 nonce 的摘要，用于关联发送、
接收、认证、准入和响应阶段，不改变执行帧、权限、重试或持久模型。默认关闭，重载保持同一日志投影，
不会仅因开启诊断而替换内核。日志投递仍同步；慢日志消费者会延迟调用返回，但不能延后该次观测的
完成时间、有效期或测量时长。仅开启诊断、取得回显或收到本机 CONNECT 响应均不证明实际业务成功。

承载一跳 Hy2 的节点额外传入 `-resource-inputs /path/to/demo-resource-inputs.json`，文件形状与
TLS 引用见[本机配置模型](configuration-model.md)。普通 `resource.put` 与 Service/Policy 事实经私有
配置通道投影出 listener 和入站用户；本机文件只能定位材料，不能增加资源、用户或目标权限。
`client status` 的 resources 以及私有签名报告回读实际 UDP 归属、TLS 身份、认证和当前 ACL 摘要。
删除最后一个自有资源后，纯服务节点保持配置/报告通道，数据面报告 stopped。纯 control 节点同样保持该通道，不创建数据面进程，报告 stopped；成员 daemon 的实际签发与同步须另经正式业务读回，不能由 control 职责声明推断运行成功。配置收窄先关闭旧进程
与全部已认证会话；父进程异常退出也由内核终止其数据面子进程。失败保留新 LKG，不能复活旧 ACL。
资源主机名沿认证 resolver 接线解析，业务 DNS 与 TLS 名称保持各自身份；不使用主机 resolver
为该 underlay 拨号补值。hybrid 的 server listener 留在宿主 underlay，access TUN 在单独受监督的 namespace。

包内模板按显式 capture 投影，安装 preflight 与正式 unit 使用相同输入。隔离 TUN 的 unit 额外获得
`CAP_SYS_ADMIN` 与 `/dev/net/tun` 访问，Mixed unit 不获得这两项权限。监督进程保留原网络；
TUN worker 克隆新的网络空间并再次核对隔离，出站 socket 通过继承的原 namespace 引用创建。
TUN unit 使用 systemd 253 起提供的 `OpenFile` 传入初始 namespace 引用用于核对；
无需授予跨进程调试能力，也不跳过原门禁。描述符的数量、名称、接收 PID 与 nsfs 类型逐项核对。
不创建宿主 veth、route/rule 或 firewall，不把宿主流量默认导入。

```bash
sudo ./install.sh --capture tun --upgrade
sudo loom client exec -- curl --fail https://demo-service.example/
```

有已认证网站入口时，隔离 namespace 另提供回环 Mixed 代理。`control.loom` 返回真实 underlay IP，
不会分配业务 fakeIP，也不进入 TUN；该 namespace 没有物理出口，管理浏览器应配置其中的显式代理。
例如 `sudo loom client exec -- curl --socks5-hostname 127.0.0.1:1080 https://control.loom:8443/`；
示例端口须换成 DNS 页面回读的实际端口，TLS 仍需安装网站公开根和管理员客户端证书。
普通业务继续通过原 TUN 入口，不需要改变宿主 DNS、路由或代理设置。

`exec` 核对服务端的 UID 与精确 Loom 制品；服务端核对调用 UID 及其持有的独立应用树。应用使用单独 PID/mount namespace，
仅在其中设置 DNS，并在执行前清空 capability。正常停止、数据面崩溃、agent 或 exec 退出都会
终止所拥有的应用树；原应用不跨 generation 自动重启。完整权限确认后，单纯发送资源和 forward 图变化在同实例内应用，不为此结束整个应用树；
真实捕获设施变化确需更换 generation 时，先完成旧应用与旧数据面的精确停止。
失败保留已接受身份、授权和发布 floor。数据面停止后 agent 可保留认证修复通道，不能报告 running。
`config.json.resolv.conf` 是可删除重建的本代 DNS 投影，清理只移除 inode 核对一致的文件；
它不是宿主 resolver 或新的配置权威。systemd 使用既有 RuntimeDirectory 清理崩溃后的临时文件。

现行 WG 业务投影不创建宿主 TUN 或管理路由；原身份、固定私钥、本机监听端口与 peer 来源
校验继续成立。已有 underlay SSH／WG／LAN、认证 Endpoint、DNS 与代理不得因新增或撤下
业务资源被改写。历史 `config.json.wg-ownership` 仅保存旧 generation 的清理凭据；
正常退出与 `client cleanup` 仍按名称、ifindex、alias、peer 和精确路由 compare-and-delete。
缺少所有权、对象已被替换或清理失败时保持 failed/inactive，不重启反复施加。SIGKILL 后由
systemd 终止同 cgroup 的子进程，再执行相同精确清理；未知接口、共享 route/rule 和宿主
resolver 不在清理范围。历史接口初始化、改名与地址恢复事故记录不作为当前业务启动步骤。

`loom-client.service` 每次启动都从安装时指定的 state（默认 `/var/lib/loom-device/state.json`）重新验证成员证明、事实前沿与完整 LKG，
再将 RuntimeProfile 投影到
`/run/loom-client/config.json` 并启动同一 release 内的 sing-box。控制面暂时离线时继续使用 LKG；
不存在公开 config、旧 pull 或 v1 fallback。

当前目标是选择一条互联网 Policy，并由它确定 Service。现有 client policy list 可用于只读
核对旧实现的可选集合与偏好；旧的 client policy select <ServiceID> <PolicyID> 是待替换写入口，
不能继续把其参数结构当作新模型要求，也不在这里提供它作为新模型的操作示例。
新选择入口、偏好 wire 和前向替换未完成前，不能宣称当前目标已由 CLI 接通。
运行在同一 Policy 内先使用可用路径，再持续测量和优化；没有固定一次失败后只试一次的业务预算。

实际 Selection、当前网络代和有限 Observation 从正常入口回读：

```bash
sudo loom client status
sudo loom client inspect
```

`client status` 同时返回产生该 status 的 daemon 进程测量计数及其固定 epoch；它不是
本次 CLI 读取进程的计数。显式增加 `-native-config <当前运行配置>` 时，沿既有认证回环
resources GET 读取原生诊断拨号计数；读取不发测，缺失或失败明确保持未知。原生拨号与 Go
flight 是不同层级，不能相加。计数仅供解释成本，不参与路径、权限或报告判定；重启后的
不同 epoch 不能直接作差，详见[测量成本统计](../clients/client-runtime-model.md#测量执行成本的只读统计)。

`status` 来自 `/run`，service 未运行时不能用上次期望值冒充当前路径。签名报告经私有 device tunnel 提交，
控制 Web/API 的 Devices 与 Live paths 页面从同一观测投影回读结果。

### 已有全局偏好的显式前向迁移

先核对该设备的原本机偏好。经正式 `device.put` 重申其原授权、推进认证事实前沿后，
使用 `loom control export-device-view -device demo-device -out /absolute/demo-view.json`
取得当前签名 View。停止正式客户端，再由精确的新程序执行一次：

```bash
loom client migrate-policy-selection -state /absolute/demo-identity.json \
  -runtime-state /absolute/demo-runtime.json -view /absolute/demo-view.json \
  -evidence /absolute/protected/demo-original.json -unit loom-client.service
```

命令验证原签名、身份、认证进度及新 View，保全原身份和偏好字节后写入当前表达；服务保持停止，
等精确制品激活再启动并回读。失败可以重试，已完成重试保留之后的用户选择。旧 Auto 仅对原单策略
服务保留选择；Direct/固定出口必须证明完整规则等价，否则写入待选。启动、sync 和正常解码不执行迁移。

## 撤权与恢复边界

设备撤权后，新的私有 device tunnel、配置读取和报告在服务端立即拒绝，Web 不再显示其授权路径。已经离线
保存的历史 LKG 不会被远程改写；客户端获知新认证状态前可能仍具有旧数据面能力，这一边界必须如实展示，
不能宣称服务端删除等于离线设备即时清除。新 LKG 一旦移除候选，该候选立即停止承接新连接。

runtime 重启会从同一 schema 3 身份、逐键已见前沿、不可回退 latch 和完整 LKG 恢复；底层网络代未变且 Observation 仍有效时不重复
采样。可删除的 Observation 缓存还必须绑定相同认证 View 摘要；旧缓存缺少绑定或 View 改变时清空结果，
保留唯一 Preference。这个摘要只验证缓存适用范围，不构成第二份配置权威。网络代变化使旧 Observation
回到 unknown，但不阻塞合法候选启动。

已认证的新 View 先按同一原子保存规则接受，再应用运行配置；应用失败不恢复旧授权。
旧运行部分必须能证明仍符合当前已接受的 View，否则停止相关流量并保留修复配置的认证入口。

## 按职责安装与离线证书批次

在 Add device 选择职责后填写“控制服务入口”和“业务传输入口”。纯 access 仍使用二维码；服务器职责
使用 SSH 或 sh，二者消费同一个签名 node_setup 意图。SSH 登录地址与业务可达地址分别核对，不能把
SSH 连接参数当成 NAT 映射。高级映射只填写操作者已经提供的外部/本机对应关系。

WG 输入可用 UDP 范围，允许 `40000-40019,40100`；初次选择可用的最小公开端口，本机对应端口必须
可绑定，并避开 Hy2。其余端口保留在受保护 resource-inputs.json 的 ingress 中，由原 WG 恢复算法
消费。Hy2 默认 UDP 443，可修改；control 的 TCP 网站端口使用网络现值，无现值时为 443。TCP 与
UDP 可以同号。control.loom 固定，不要求每个节点拥有公网域名。只有 WG 的节点不需要 TLS 签回。

SSH 先核对主机指纹、control 公钥登录、权限、既有设备身份和端口，再签发一次原邀请。sh 使用页面
给出的完整安装块。安装在目标生成并保留设备身份；control 加入仍等待现有成员正式多数证书。随后
目标准备全部 CSR，结束 SSH 任务并保持认证连接；等待离线签署不占用长 SSH 会话。

原事务页下载公开请求包。包中只有 CSR、节点绑定和成员批准，不能携带邀请能力、RuntimeKey 或私钥。
离线环境使用独立核对的网络 ID、genesis 摘要，以及各用途的 CA 文件引用，不能从请求包自选信任锚。
首次没有合格网站根时，在离线介质准备专用根；以下均为示例路径：

```bash
loom certificates init-root -purpose website -directory /media/demo-offline/website
loom certificates prepare-inputs \
  -network-id demo-network \
  -genesis-digest sha256:1111111111111111111111111111111111111111111111111111111111111111 \
  -member-ca /media/demo-offline/member/root.crt \
  -member-key /media/demo-offline/member/root.key \
  -hysteria2-ca /media/demo-offline/transport/root.crt \
  -hysteria2-key /media/demo-offline/transport/root.key \
  -website-ca /media/demo-offline/website/root.crt \
  -website-key /media/demo-offline/website/root.key \
  -o /media/demo-offline/issuers.json
loom certificates sign-batch \
  -requests /media/demo-offline/requests.json \
  -issuers /media/demo-offline/issuers.json \
  -o /media/demo-offline/certificates.json
loom certificates verify-batch \
  -requests /media/demo-offline/requests.json \
  -issuers /media/demo-offline/issuers.json \
  -o /media/demo-offline/certificates.json
```

member 与 Hy2 可按网络已选信任根引用同一个签发者，也可分别引用。网站根必须满足既有 .loom 名称
约束。签发密钥留在离线介质，只返回 certificates.json；在原事务页导入后，目标自动核对当前资格、
CSR 公钥、名称、用途、信任链和有效期，再登记资源、启用服务并签报。网站根公开证书会通过正式事实
导入，管理员从 Administration 导出并在浏览器完成一次信任安装；保留既有管理员证书和 SSH 调试入口。

多节点请求可以先运行 `loom certificates merge-requests -o /media/demo-offline/requests.json
/media/demo-offline/demo-a.json /media/demo-offline/demo-b.json`，再一次签回。相同结果重复导入复用原件；
同一 CSR 的异值结果拒绝。重启、断线或邀请初始期限结束后，已绑定节点仍使用原身份继续；撤权或冲突停止。

后续续签在目标运行 `sudo loom client node-setup renew`，一次准备本节点各用途的新 CSR，
仍从原事务导出和批量签回；已有待签请求时不重建。
成员身份密钥保留，旧公开证书按 CSR 摘要保持不可变，新输入与控制入口代只沿正式路径前向切换。
替换了安装器所管理的 TLS 输入后，自动续签会拒绝覆盖，由当前合法配置的操作者继续管理。

页面分别回读加入、待签证书、入口发布、当前签名运行报告和实测链路；serving、监听端口或进程启动
都不能代替实际 WG/Hy2 业务和 control.loom 管理认证。节点仍使用原安装更新机制，新 control 通过
原设备认证通道取得平台签名公开原件并独立验签，不复制整个部署目录，不引入在线 CA、ACME 或 DNS provider。
