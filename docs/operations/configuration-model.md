# 本机部署配置模型

[设计入口](../README.md) · [白名单](../migration-whitelist.md)

仓库根 `.env` 保留，用来描述**这台管理工作站如何找到并部署现有节点**，并保留操作者明确要求的
Gandi provider token。它是本机私有输入，
不是控制面 SSOT、认证状态、daemon 运行状态、发布历史、验收证据或临时操作记录。节点稳定身份与职责的
认证绑定、`ControlConfig` 成员关系、`EndpointGeneration`、`TransportResource`
及其授权来自已验证的签名事实所确定的 `Projection`；本机监听与私钥由节点受保护的运行输入提供。
`.env` 不能创建或修改这些事实。

本文分别定义根 .env 及其部署 YAML 引用，并说明相关专用运行输入与发布流程；这些输入各有消费者，
不能合并为第二份业务权威。下文历史部署结果不构成当前任务授权；没有现场读回时不宣称当前生效。
节点上的 systemd environment 和 Android 签名文件各有独立消费者与权限边界，
不得合并进根文件。`GANDI_PAT_TOKEN` 是唯一允许直接保存的 provider secret；已有值继续保留，
未配置时可省略，当前核心服务不会读取或使用它。
网站根私钥由操作者在与所有 control 隔离的离线签发介质保管；它不属于 `LocalDeploymentConfig.signing_key`
（发布签名私钥），也不进入根 `.env`。网站叶私钥由承载 control 在本机受保护输入中生成并保管，
操作者只取 CSR、手工签回证书链；续签不新增根 `.env` 配置键。

## 一个领域实体与两个文件

本模型只有一个领域实体 `LocalDeploymentConfig`。用户已确认 `.env` 指向 YAML 是正式输入；
把节点、签名引用和发布目标重新塞回六个 dotenv 变量是实现漂移，必须删除，不能作为兼容入口保留。

```text
LocalDeploymentConfig {
  deploy_hosts set<NodeAlias>
  local_node optional<NodeAlias>
  nodes list<NodeNetwork>
  ssh_config AnchoredPath
  signing_key SecretRef
  publish_outputs set<PublishTarget>
  gandi_pat_token optional<SecretValue>
}
.env --LOOM_DEPLOY_CONFIG--> 唯一部署 YAML
```

`NodeNetwork`、`IngressMapping`、`PortRange` 和文件引用只是该配置的值，不增加独立 inventory、
状态机或网络权限。删除 nodes 会丢失操作者已经提供且不能从控制面推导的宿主地址与公网端口映射。
节点别名仍由 `.ssh_config` 解析实际 SSH 连接；YAML 中的 management_host/management_port 是
操作者给定的基础设施坐标，用于核对，不能覆写 SSH 解析结果或制造设备身份。存在差异须明确回读。

## 唯一 dotenv 白名单

| 键 | 类型 | 必填 | 含义 |
|---|---|---:|---|
| `GANDI_PAT_TOKEN` | opaque secret | 否 | 有值才写入；不得向普通部署子进程透传 |
| `LOOM_DEPLOY_CONFIG` | path | 是 | 单引号包围的 YAML 文件引用，相对 `.env` 所在目录定位 |

`.env` 是数据，不执行 shell、变量展开、命令替换或转义拼接。规范编码先写可选的 token，
再写唯一文件引用，末尾 LF；未知键、重复键、空值、非规范编码和 shell 表达式拒绝。
省略 token 不影响核心部署。旧六键 reader 和把配置迁回六键的命令都删除。

## YAML 字段与基础设施映射

本机 YAML 延续已部署文件的 `schema: 1`；这是用户确认保留的本机输入格式，不是签名控制协议版本。
它不进入 schema 3 Authority，也不因软件发布而改号。唯一字段如下：

| 字段 | 表达与约束 |
|---|---|
| `schema` | 固定 1 |
| `deploy_hosts` | 非空、唯一、按别名排序的部署目标集合 |
| `local_node` | 可选且属于 deploy_hosts；对应管理地址为 loopback 或 localhost |
| `nodes` | 按 id 排序，节点集合与 deploy_hosts 完全相同 |
| `ssh_config` | SSH 配置文件引用；相对 YAML 所在目录定位 |
| `signing_key` | 发布签名能力的文件/不透明引用，不保存秘密正文 |
| `publish_outputs` | 唯一、排序的 local/SSH 发布目标 |

每个 nodes 项固定为 `id,management_host,management_port,host_addresses,ingress`。
`host_addresses` 是唯一、排序的规范 IP 集合。ingress 是显式数组，项固定为
`purpose,protocol,public_host,public_ports,host_address,host_ports`；两组端口各有 first/last，
范围为 1～65535，前后数量相同，protocol 只允许 tcp/udp，host_address 必须属于本节点。
相同协议及公网主机的映射范围不能重叠。按 protocol、public_host、public_ports.first、purpose 排序。
这些值只消费操作者已有的映射，不授权登录或修改 NAT、路由器、防火墙，也不赋予 Loom 职责或服务权限。
操作者明确确认映射已经配置时，该操作史是已知事实；尚待核实的是映射读回、资源 owner、
access_enabled/link_only、监听、认证材料和实测可达性。不得因旧实现标签或某个资源未开放首跳，
倒推出操作者没有配置映射，也不能用端口映射本身替代节点职责、授权及真实接入验证。

ingress 须保留操作者确认的完整可用范围；当前监听端口只是运行时消费结果，不能代替可用范围。
已有文件只剩单个监听端口时，须按操作者确认的范围修复遗漏，不能仅因它未包含某个占用端口
便认定配置正确。操作者确认已供其他程序使用的端口，须从对应节点供 Loom 使用的 ingress
中排除：端口位于区间边界时缩短区间，位于内部时拆成两段；公网和本机端口仍按原偏移一一
对应，其他节点的映射保持。这些修订使用原字段，不新增配置实体。
真实节点、端口、操作者确认与现场回读保存在受保护证据中；单次未见 socket 或端口恢复的
一周避让届满，均不能撤销操作者确认的其他程序用途。

`control serve -deployment-env` 的现有执行器也消费这些映射执行
[WG 持续失败后的端口恢复](../core/control-model.md#wg-持续失败后的端口恢复)。只有 `local_node`
与实际 control 节点一致、共享 listener 及独立 SSH 管理身份回读成立时才可执行。只选择同公开主机的
显式 UDP 映射，按 `host_ports.first + public_port - public_ports.first` 计算本机端口；公网拨号端口
与本机监听端口分别核对占用，不能要求二者相等。它不修改 YAML、不推测外部映射、不增加 `.env` 键。
签名资源仍只改变公开拨号坐标；接收节点沿既有部署执行器、受保护 resource-inputs 和正式客户端入口
应用对应本机监听。本机端口变化沿既有 reload/check 和原生接收 API 热重绑 WG UDP，
保留 WG Device/TUN、Hy2 和其他业务连接。
未知结果清除执行确认和资源证明，沿原检查重读/重试；保留身份与认证进度，不回写旧授权。
共享中继参与节点的认证 View 经 SSH 与正式客户端同步入口交付，普通 access 继续沿已有私有配置刷新。
服务的既有权限必须允许其执行正式入口；
本机节点的设备状态目录须作为精确的可写路径，不因此放宽宿主其他目录或网络权限。
失败端口只从原签名操作派生一周避让，届满重新参与候选；尝试冷却、每小时预算与实测验证按核心模型执行。

YAML 只接受一个文档、规定字段与字符串/整数值；未知/重复键、anchor、alias、自定义 tag、
空值、重复节点、非法端口及非规范排序拒绝。规范编码使用固定字段顺序、四空格缩进、LF；
读取后编码须还原相同字节，不能静默丢掉字段。相对引用以各自文件为锚点，进程 cwd/environment 不覆盖它。

两个文件均须为 owner-only 普通文件。读取有大小上限并核对打开前后的文件身份；不打印秘密或路径值。
部署结果只进入受保护证据，不回写输入；失败不删除节点、不改变映射，也不把节点永久标为离线。

Linux 节点从认证 `NetworkIntent` 内的 `TransportResource` 投影 WG、Hy2 或现有私有
TLS tunnel 的共享传输资源；中继图从有效节点职责和资源自动派生，不配置节点对。
Service/Policy 限定业务路径，实时测量决定当前选择；派生 Link 不承担每个设备的首跳或管理连接。
资源 ID、公开端点和允许的下一跳是认证数据，不是本机 `.env` 值。
本机仅保存资源执行所需的私钥、已有证书和启动成员验证所需的受保护定位输入。
定位输入不授予成员资格或业务权限，必须在建立资源后同认证节点身份核对，也不能倒写 Projection。

WG 收发由同一原生数据面进程执行，固定私钥仍来自 root 持有、0600 的
`/etc/wireguard/node.key`，即使没有接收资源也按节点已登记公钥核对发送身份；接收资源存在时
其公钥也须一致。既有派生身份保持原算法，不能因资源删除改用它覆盖固定身份。普通接入 peer 和业务地址仅在用户态路由器中，
不添加宿主路由或防火墙。普通 WG 资源、自动派生的 relay Link 和本机监听输入均不隐式
提供任意宿主管理访问，也不投影 `system/name/host_sources/stack_address`、宿主接口名、
管理地址或返回路由。新增发送资源由同一用户态 WG 实例及本机按需资源池消费，不因业务
邻接增加而改写宿主网络。

正式 bootstrap、配置与报告使用认证 Endpoint 和认证 DNS，`control.loom` 使用精确 website
underlay；原有 SSH、WG、LAN、宿主 DNS 和代理路径保持。历史执行器的临时 TUN、改名、
地址恢复和管理返回路由事故按原义保留，见[宿主接口与历史清理边界](../core/current-contract.md#linux-wg-的宿主接口名)。
其旧 generation 所有权记录仅供严格 compare-and-delete 清理，不能据旧资源或公钥恢复运行
fallback、接管未知对象或放宽宿主安全门禁。清理失败保持 failed/inactive，原身份、密钥、
认证 high_water/floor、latch 与报告序列保留。

Hy2 资源由节点的受保护本机证书、私钥与连接凭据引用执行，与 Gandi provider token 无关；
认证 `TransportResource` 只携带
可公开验证的节点身份和资源参数，不携带私钥路径、私钥正文或口令。现有 Linux 转发/出网数据面
适配器默认从 `/etc/loom/tls/node.crt` 与 `/etc/loom/tls/node.key` 读取 TLS 材料；该默认位置
不成为新资源的规范字段或所有节点的固定路径。对端按认证节点 ID、证书身份和该用途的授权校验；
按 access/policy 派生的业务用户密码不能充当 control 成员身份。现有私有 TLS tunnel 的
本机成员 TLS leaf/key 的文件引用保存在受保护的 `node.json`，其成员身份仍由 `ControlConfig` 验证。
这些都是适配器的本机执行输入，不进入根 `.env`、公开 Artifact 或 Web，也不形成资源权威。

Linux WG 与 Hy2 执行以 `loom client run -resource-inputs <file>` 定位同一份 owner-only 规范
schema 3 本机输入：`{"schema":3,"listeners":[...]}`，listeners 按 resource_id 排序。
按职责安装的新节点可带 `ingress`，复用上文完整映射值及验证边界，保存 WG 可用范围和 Hy2/control
实际映射；该值是本机执行输入，不是另一份节点职责或资源权威。未带字段的既存规范字节保持。
原 Invite 的 node_setup 只提供初次输入；重试核对当前本机输入及签名后继，不用初始值覆盖现行配置。
关闭全部接收入口时，本机可选 ingress 省略以规范表达空映射；重试和本机回读均按空映射处理，不恢复邀请初值。
新节点经已固定的直接 SSH 管理身份读取映射并消费原 WG 恢复算法，不要求写入部署 YAML 或别名清单。
控制服务的静态 unit 在验签安装中准备，证书签回后才启动；运行中的客户端保留原文件系统只读沙箱。
新 control 的发布读取使用本机安装时固定的平台公钥、认证通道交付的公开签名原件和可删除缓存；完整
公开制品按需验签名摘要下载，不新增发布者、业务状态或部署节点清单。
WG 项恰为 `resource_id,listen_port`，本机 UDP 端口为 1～65535 的整数；不得含 listen 或 TLS 引用。
Hy2 项仍为 `resource_id,listen,certificate_file,key_file`，listen 为规范 IP:port，TLS 文件引用为规范绝对路径；
不得含 WG 的 listen_port。类型与 owner 只从认证 View 取得，本机不另存 kind、角色或授权。
保留的未引用项不启动 listener 或授予权限；消费者按当前资源种类严格校验，不接受旧 WG listen 形式的运行 fallback。

WG 使用原生标准共享双栈 UDP，同一个本机端口、同一 Device；不可用地址族只接受真实 EAFNOSUPPORT，
端口被占用必须失败，不能降级另一族、隐式改随机端口或新增每 peer 的连接 socket/保活池。
WG 端口与任何本节点 Hy2 同端口冲突，不因 Hy2 的 IP 或地址族不同而忽略；真实宿主占用仍须现场回读。
本机监听不限制已授权的发送地址族。纯发送 WG 不要求 listener 输入，继续使用原节点身份及原生发送方式。
WG 固定私钥仍来自原节点密钥输入，不复用 Hy2 key_file，也不更换身份。

`TransportResource.dial_host/dial_port` 始终是其他节点的拨号坐标，WG 的 listen_port 与 Hy2 的 listen
是本机受保护执行输入；`LocalDeploymentConfig.ingress` 只描述操作者已有的两端映射。
三者职责分开，不增加权威对象或第二份网络配置。预检、实际启动、本机 socket 所有权与报告消费同一已验证输入；
报告 listen 仍为实际持有的 socket IP:port，不能写公网端口充数，也不改变报告 schema。
只改变公开拨号坐标不改变本机 socket/接口。本机输入摘要并入既有运行检查，端口变化先用完整 CAS
确认新权限/peers，再以相同权限热重绑 WG UDP，保留 Device／内部用户态栈、Hy2 与其他业务连接。
后一步失败或不确定时清除运行确认、报告 unknown，由原检查重读/重试；不宣称旧 listener 仍在运行，
不为重放权限而隐式恢复旧端口。完整投影 hash 与真实未连接 wildcard socket 都须成立才能确认执行；
hash 尚在而 socket 已丢失时仍要重新 Apply 明确的期望端口。不增加 watcher、store 或持久阶段。
公开 CA 和校验名仍只来自 Hy2 resource.authentication，不从本机 trust 文件补权。
现存 Hy2 输入保持原规范字节；已有 WG 接收节点在切换前按真实 socket 与已提供映射一次性补齐 listen_port。
不修改签名原件、资源身份、节点密钥、认证 high_water/floor、latch 或报告序列。缺失输入失败关闭，
不能以默认复用公开端口或旧运行 fallback 代替前向登记。
正式启动校验证书/私钥匹配、CA、校验名、用途与有效期；资源报告再从真实 listener 的 QUIC/TLS 与认证回读。
纯服务节点不启动 access capture；hybrid 的 server listener 留在原 underlay，显式隔离 TUN 的 access
进程另行监督，两者消费同一认证 View。安装与部署结果见[实施状态](../progress.md)。该输入不增加根 `.env` 键。
资源删除后未引用的本机输入仍可保留；接收资源删除只撤掉相应 listener。数据面是否仍需运行由当前 access、forward 及出口测量职责决定，不能以“没有接收资源”停止仍需发送或测量的共享实例。
旧 generation 的进程退出须已回读后才可启动替代配置；父进程异常退出由 Linux 父死亡信号终止子进程，
创建线程保持到子进程退出，以免 Go 线程生命周期造成误杀或遗留。Mixed capture 与 Hy2 listener 不拥有宿主
route/rule 对象；普通 WG 资源同样不创建宿主接口路由，不取得默认路由、策略规则或其他 underlay 的所有权。

正常停止可能与配置刷新并发：停止信号已经关闭数据面和它持有的 TUN 时，刷新中的运行回读
可以发现原接口消失。退出结果先完成同 generation 的精确清理；只有清理成功且调用方已取消，
才将这种运行期所有权回读归入 stopped。持久化错误、清理失败或仍存的未知替代对象仍须
保持 failed/inactive；不能用停止信号跳过清理，也不能在未取消的运行中吞掉所有权错误。
此处只修正运行退出的判断顺序，不改变任何领域、wire、持久值、网络权限或 UI 状态种类。

Linux 合成名称缓存从唯一设备状态文件推导路径，保存在相同受保护状态目录，不能放在随 service
停止被删除的 `/run` 目录。隔离 capture 与管理接收器各使用固定后缀；正式身份仍只有一份。
缓存不赋权，但正常停止、异常退出和重启必须保留已有合成地址到原名称的对应，避免远端缓存地址
在重启后被重新分配给另一名称。配置、PID、监听与所有权回执仍是可清理的进程投影。

共享 WG 的首次替换会改变接收端合成目标池。部署先从旧运行配置读回缓存的精确路径并核对
其属于当前设备状态根，停止旧 owner 后保全原缓存字节、权限与摘要，再替换 LKG 和建立新池。
普通 access 的 TUN 名称池没有改变，不随此迁移删除。不能扫描目录猜测缓存、覆写原件，或在
数据面仍持有数据库时删除文件；旧池仅为受保护证据，不成为运行 fallback。新进程失败仍保留
原身份和前进后的认证状态，清理只处理本次精确拥有的运行对象。

`.env` 必须是普通文件、权限不宽于 `0600`，且不得指向工作区外未经操作者明确选择的软链接。
它可以随受保护备份保存，但不能进入 Git、日志、证据正文、Web 响应或子进程的完整环境。

## 同构边界

### 私有入口的节点执行输入

control 根目录的 `node.json` 是唯一规范 schema 3 本机身份输入，固定字段为
`schema,network_id,control_id,node_id,genesis_id,signing_key_file`，可选 `browser_tls,peer_tls`
各引用证书、私钥和根证书文件。genesis_id 固定网络初始签名材料的摘要，私钥文件必须为受保护的
PKCS8 Ed25519 材料；不把密钥正文、第二份 Projection 或旧认证 floor 写入这个值。
`loom control init` 只接受显式提供且验签成立的初始材料和空目录，并同时建立空的 schema 3
`observations.db`。已有 node 或报告锁而报告库缺失时必须拒绝重新初始化，不能丢失设备报告序列高水位。
原 schema 3 JSON 集合仅由显式 `loom control migrate-reports` 在停服后逐条校验、保全和迁移；
启动不读双容器或自动重建，见[报告原件的事务持久化](../core/current-contract.md#报告原件的事务持久化)。
control daemon 独占报告数据库句柄，设备与成员报告都经现有私有入口提交；其他进程不能同时
打开它作为第二个 writer。报告库首次使用派生索引时在本库事务中构建，原 schema 3 报告字节不变；
后续启动复用事务维护的索引，缓存删除重建须停服。数据库文件的离线复制、核对及迁移须在 owner
关闭后进行；在线业务回读使用正常管理 API，不另开活数据库句柄。较大既存库可在停服后执行 `loom control prepare-report-index -state-dir ...`，
需要时明确指定实际 `-admin-socket`；命令取得同一监听锁、报告锁与数据库独占锁，只对既存库
执行相同派生索引初始化，缺原库失败，中断事务回滚。它不启动 runtime、不更改身份、附注或原件。
此项不增加部署配置键。命令同时补齐缺失的 WG 小字段投影；互斥的 `--verify` 只读检查原件与该投影，
`--rebuild` 在完整原件/历史身份验签通过后原子替换该投影，失败或取消保留原件与旧派生数据。
两种操作均须停服并取得同一独占门禁，不宣称修复其他定位或接收时间索引；历史键来源及读取信任边界见
[报告原件的事务持久化](../core/current-contract.md#报告原件的事务持久化)。

大库的一次性维护可在受保护离线副本上执行。先停止并确认原 owner 退出，保全完整原库及其
文件身份、完整摘要、权限、附注和原失败证据；Authority 副本只包含已接受的 `node.json`、
`materials` 和存在时的 `control-certificates`，逐文件核对原字节与附注，不追随私钥引用或
复制签名秘密。使用同一精确程序执行正式 `--rebuild`、随后 `--verify`，完整核验原件与历史身份。
除且仅除 `report-index/wg-counters` 子桶外，原库和新库的全部 bucket 路径、sequence、空桶和
键值须按稳定顺序、带长度前缀的编码计算结构化 SHA-256 并比较；这不表示物理数据库文件逐字相同。

替换前重新确认旧执行器与维护 owner 全部退出，沿原监听锁、报告锁、数据库与 Authority 排他
门禁核对精确程序、原 unit、私有输入、旧库文件系统/inode/大小/完整摘要及已接受 Authority。
新库先完整解压并验摘要，owner/group/mode 保持；本次只接受空 xattrs，非空或读取不明均拒绝。
全部身份与本组新库验证完成后，按既有依赖分组保留管理入口、独立目标并行替换。保留原 inode，
比较替换并同步状态目录及暂存目录，再沿原 service 启动一次，正常回读身份、floor、latch、
客户端、管理和基础网络。前提变化或完成未知时保留现场，不自动重做替换或回退认证进度。
原库与本次临时对象完整归档、核对并耐久保存后，才按原文件身份与摘要 compare-and-delete
自己拥有的对象；已完成的替换和启动不得因归档接续而重做。副本与证明仅为本次受保护执行输入，
不增加常驻配置、第二份 Authority、报告 store 或启动时维护流程。

旧权威目录或部分初始化不能被自动覆盖；原字节保留，等待验证前向映射。

control 的服务内存限额须同时考虑 Go 匿名内存、报告数据库映射和签名制品读取所需的文件缓存；
Go 的软内存目标不等于整个服务的占用。部署时核对该节点的可用内存、实际 cgroup 上限事件和 I/O
等待，再调整有明确所有权的服务限额并持久回读，保留宿主与其他服务的余量。不能把限额引起的
反复回收误判为节点网络故障，也不能用删报告、跳过验签或扩大 API 超时代替处理。该限额是本机
服务执行参数，不进入签名业务模型或新增根 `.env` 键；前后实测结果只保存在受保护证据中。

计划成员换键先用 `loom control prepare-key -state-dir ... -node-config ...` 提供下一份同格式
NodeConfig。它必须保留 network/genesis/control/node 身份和浏览器入口，引用已准备的新 Ed25519
私钥及与该公钥、ControlID 匹配、由既有成员传输根签发的 TLS 叶证书。准备命令不生成 CA、不改变
成员资格、不停止旧键；输入缺失或不匹配时换键请求必须在封笔前拒绝。规范输入暂存为本机
`node-next.json`，只是待消费的执行文件，不是第二份成员权威或运行 fallback。

成员证书决定该新键后，下次 `control serve` 启动先验证原证书链及仍有效的新成员键，保全原 node.json
到 control-retired 内，再原子替换 node.json、删除已消费的暂存文件；仍使用原事实、报告与承诺目录。
中途失败可从原证书和同一准备输入继续，旧键封笔不可取消，新键未取得多数资格前不能激活。旧私钥与
原证书保留为受保护证据。新增操作成本为准备已有传输根签发的新叶和重启该 control；不会因仅写入
公钥便把新成员传输或实际服务报告为可用。

`EndpointGeneration` 只声明公开坐标、证书与 SPKI 摘要、模式和签名阶段。本机通过
`loom control endpoint-inputs` 提供 `listen,certificate_file,key_file` 三个精确字段；文件引用必须为
规范绝对路径，私钥与输入文件受 owner-only 权限保护。命令验证证书 DER、SPKI、名称、用途、有效期与
私钥匹配，再按 `SHA256(C({id,generation}))` 定位 control 根目录内的 `endpoint-inputs/<hex>.json`。
相同代只能写入相同字节；更新证书使用新代。它只定位执行材料，不改变入口阶段或授权。
daemon 从已验证的入口事实读取这些输入，无法匹配时本代失败关闭。新 prepared 代绑定失败或与旧代
监听冲突时，保留旧 serving listener；只有正式入口 TLS 预检成立，管理操作才可推进 serving。
draining 停止新会话，到签名截止期关闭剩余会话；运行时不按时钟签发阶段事实。
操作者提供的公网映射只作为已存在的拨号坐标消费，不修改路由器或 NAT。
当现有映射终止在单独 edge 节点时，`loom control edge -listen <address> -target <private-address>`
只转发 TCP 密文字节；目标必须是既有私有地址。坐标是本次 adapter 的显式执行输入，不生成
certified head、edge plan 或新的完成状态，edge 不持有设备及 control 签名密钥。

复用已经提供的网站 TCP 映射时，同一 edge 的可选 `-website-target` 与 `-member-target` 只定位
原网站及成员 mTLS 的私有 TCP listener。它按[私有入口与运行时](../core/enrollment-endpoint-model.md#私有入口与运行时)
规定的有界 ClientHello ALPN 透明分流，全部已读字节原样重放，不接受任意目标、HTTP 路径反代或
从 peer 请求传来的坐标。未给 website target 时仍是原单目标转发。部署先保存精确 unit/网站
listener 与原公开入口证据，保持独立管理，在同机按依赖顺序切换；失败只前向恢复本次明确拥有的
监听配置。原 Nginx 继续仅提供 fake website 与公开制品，不承载私有 HTTP handler。

私有成员传输的本机输入固定为 `schema=3,node,listen,peers`；listen 是排序的私有 IP:port 集合，
peers 是按稳定 node 排序的 `{node,addresses}` 集合，每组地址同样排序。peer 拨号值也可为操作者
已经提供的规范公网单播 IP:port 或 DNS host:port；listener 仍仅允许原私有或 loopback 地址。公网坐标不授予权限，
必须经同一目标成员 mTLS 验证；拒绝非规范 IP、zone、未指定和多播坐标。这些坐标只用于尝试连接，
TLS 之后仍须按当前成员表验证目标 control 身份与公钥；输入不能产生成员资格。它不从旧 report 配置导入。
当前成员承载中继时，外层 TLS 同样验证该中继成员的 CA、ControlID 与当前公钥，内层 TLS 验证最终
目标成员；公网 IP 只是拨号坐标，不要求它出现在私网叶的 SAN。独立非成员中继仍使用既有名称校验，
不能因输入了一条 peer 地址就取得成员资格或放宽认证。
原 Invite.node_setup 声明的 control 共享入口，由当前成员拥有的已签名 serving
bootstrap/device EndpointGeneration 单向投影为成员拨号候选；普通 device-only 历史入口不推定
具有成员 ALPN 接收能力。
这些候选与显式 peers 合并、稳定排序和去重；不持久化另一份成员地址表。prepared、draining、retired、
删除、冲突、仅网站用途及不再属于当前成员的入口不提供这些候选。共享 TCP edge 按成员 ALPN
转发后仍须完成当前成员身份的 mTLS 校验；地址可达本身不证明成员可用。这样新增 control 后，
既有成员无需修改静态配置即可同步及收集后续多数签名。
域名保留原始规范名称，禁止将一次 DNS 结果固化成长期输入。每次直接成员拨号及中继目标拨号，均从
当前 Authority 中与本机 node 精确对应的 DeviceAuthorization 读取认证 `DNSServers`，按同一受限解析
规则取得本次临时地址；不读客户端运行状态，不消费发布集合，不用 hosts、宿主 resolver 或代理兜底。
授权缺失、歧义或未提供 DNS 时仅该域名候选失败，Unix 管理及字面 IP 候选仍可使用；无 Authority 的
独立中继同样拒绝域名候选。解析位于每条连接尝试内部，与原请求共用期限，不能串行预解析而阻塞字面
IP 路径。内外层 TLS 仍验证原名称或当前成员身份，不以解析出的 IP 替换身份。

本机 Authority、报告库及受保护 Unix 管理入口的启动不依赖客户端 running、WG 地址存在或所有网络
listener 成功。control 的 unit 不以 client status 成功作为启动前提。严格的本机身份、规范输入与权威
原件校验仍是前提；网络执行材料只影响对应的可删除运行投影。browser 与 member TLS 分别验证、分别
失败关闭；一个用途缺材料不授予另一用途权限，也不阻断本机管理。每个已配置地址独立绑定，失败
按固定有界间隔重试，已有成功 listener 继续服务；禁止 freebind、临时宿主路由或放宽认证。停止时
取消并等待重新绑定、监听及连接退出，只清理本进程明确持有的对象。

正常链为原身份打开权威、本机管理可读写、各网络用途独立验证并监听、地址恢复后重新绑定、真实
成员/管理员认证回读。最小验证覆盖一个地址缺失或占用、一个 TLS 用途无效时本机管理仍可用，另一
有效用途仍严格认证，地址恢复、停止/重开及未授权拒绝。运行中能管理不能抵扣此冷启动验收。

设领域配置为 D，规范 dotenv 引用值为 E，规范部署 YAML 为 Y，各自目录为锚点：

```text
decode_env(encode_env(E)) = E
encode_env(decode_env(E)) = E
decode_yaml(encode_yaml(D)) = D
encode_yaml(decode_yaml(Y)) = Y
Load(.env) = decode_env(.env) + decode_yaml(LOOM_DEPLOY_CONFIG)
```

token 只来自 dotenv，部署字段只来自 YAML，不双写。typed config 可在命令结束后丢弃重建。

| 层 | 唯一表达 | 关系 |
|---|---|---|
| domain | LocalDeploymentConfig 与基础设施值 | 无派生运行状态 |
| wire / persistent | `.env` 的秘密及文件引用、YAML 部署值 | 两个分工明确的文件，规范往返 |
| typed config | 经过验证的 Config | 可逆，不形成第二份配置 |
| runtime | 本次部署动作及逐节点结果 | 单向投影，不能倒写配置 |
| UI / CLI | 脱敏数量和执行结果 | 不暴露秘密或文件引用 |

## 节点信息与权威状态的连接

### Linux 本机管理入口的异常退出恢复

目标是在原身份、事实、报告和高水位保留的情况下，沿原 `loom control serve` 入口恢复本机管理服务。
现有正常退出会移除 Unix socket，但进程被强制终止后可能遗留 socket 文件，使再次启动因地址占用失败。
最小变化只接管同一受保护本机入口，不重建身份、不迁移权威，也不改变 systemd 的 `Restart=no`。

socket 与其固定 `.listen.lock` 文件属于 runtime 的本机互斥和监听资源，均从既有 `admin-socket` 路径派生；
默认路径仍由 control 根目录确定。锁文件内容为空，不保存 PID、阶段、完成状态或业务值；内核锁随进程
退出释放，文件本身不在运行中删除。domain、签名 wire 和权威 persistent 值完全不变；UI/CLI 只消费
原管理请求及回读，不出现新配置、新 store 或重启完成标记，也不增加 `.env` 键。

启动先核对规范路径、目录类型、当前用户归属及 owner-only 权限，再取得该 socket 的排他文件锁，监听
存在期间保持锁。锁获取有有限等待且可取消；失败不能触碰现有入口。路径已存在时只接受当前用户拥有的
owner-only Unix socket；普通文件、链接、其他用户对象均拒绝。连接成功说明仍有监听者，保留原入口并
拒绝本次启动；只有明确的连接拒绝才能继续。超时、权限问题及其他不确定错误均不能作为删除依据。
删除前再次比较文件身份，仅移除刚刚确认失效的同一 socket，然后绑定同一路径并设为 owner-only。
正常关闭先关闭监听，再 compare-and-delete 自己创建的 socket，最后释放锁；路径被替换则保留替代物并
报告清理失败。强制终止由内核释放锁，下一次显式启动重复上述核对，不依赖上次进程留下的成功标记。

反例是另一个仍在运行的 control 或并发启动者：不能因连接慢或旧文件存在就删除它的入口。原实现留下的
活 socket 即使没有锁文件，也必须通过真实连接被识别并保留。最小验证覆盖真实服务强制退出后的同身份
恢复及正式管理读写、并发/仍存活监听者拒绝、普通文件/链接/错误归属拒绝，以及关闭时的替代物保全。
生产完成须核对精确运行制品、原始权威字节、报告高水位、正式认证访问和真实业务；孤立绑定成功不算完成。

### 部署节点与认证身份

正常部署前执行一次严格 join：

```text
LocalDeploymentConfig.deploy_hosts
  ├─ 每个远端别名必须能由 .ssh_config 精确解析
  ├─ local_node 只允许命中当前机器且不走 SSH
  └─ 每个别名必须命中本次有效成员表与签名事实所确定的 Projection 中允许部署的同一节点
```

`.env` 表示“这台工作站准备操作哪些节点”，Projection 表示“当前权威允许哪些节点接受什么配置”。
两者不一致时整次计划失败，不取交集、不自动补节点，也不改变 control membership。`reverse_only`、
公网 ingress 声明和客户端路径观测均不能推导 SSH 可达性；SSH 失败也不能改变这些认证事实。

## 正常加载与执行链

1. 操作者为命令显式选择 `.env`；工具检查文件类型、owner 和权限。
2. strict parser 读取唯一文件引用和可选 token，再严格读取该 YAML，生成 `LocalDeploymentConfig`；进程环境不覆盖文件值，也不把 token 注入普通子进程。
3. resolver 读取所指 `.ssh_config`，只解析本次节点别名，不复制连接信息到领域状态。
4. 工具通过私有认证入口验证当前成员表链、相关签名事实与 `Projection`，并完成节点 join。
5. 操作者为本次命令显式提供精确 commit、制品和操作理由；工具验证 release 与签名引用。
6. planner 产生一个可脱敏回读的 `DeployPlan`；只有获得本次发布授权后才执行。
7. executor 发布同一制品并记录每个目标的真实结果；证据、LKG 和 UI 从结果投影，不回写 `.env`。

Linux client 与 control 可复用同一已验证程序；control 的本机 Authority 与 Unix 管理入口独立于 client
运行状态，unit 不以 client 状态检查作为启动前提。
只修改 control 页面或成员间可重建的差量交换、派生索引，且没有改变设备客户端的协议、持久或临时格式时，可沿原服务入口将 control 的
ExecStart 精确指向另一个已验签、验摘要的不可变程序，仅重启 control。client 的程序指针、实际
进程、期望组件和公开客户端目录保持；不能把独立 control 部署伪报为客户端已更新。程序仍放在
原内容地址发布目录，service 的原 ExecStart 就是执行引用，不增加配置键、发布权威或长期 fallback。
后续共同升级必须读取并更新各服务的实际执行引用，不能只改变 client 指针便推断 control 已更新。
切换前保留原 unit 与身份、认证进度和宿主基线，按独立成员并行、保留管理入口的顺序执行；
切换后核对真实进程摘要、正常认证页面和原事实恢复。失败仅停止本次 control 服务，原身份与
认证进度不回退；删除旧程序前仍须确认没有 client、配套进程或 unit 引用。
该检查覆盖运行进程的实际 executable 文件身份与全部受管已安装/已加载 unit 的 Exec* 执行引用，
包括 inactive/disabled unit 及符号链接的真实目标；不能仅按 MainPID 或当前客户端指针推断无引用。
先完整核对本次所有候选，再删除确证无引用的程序；仍引用则保留，读取失败、未知属性、无法解释的
动态执行路径均保留并明确报告清理未完成。检查只有可重建的本次执行输入，不保存第二份引用库。
没有 executable 的内核线程须由内核导出的线程标志证明，不能凭进程名或父进程推断；内核未导出
status 中的专用字段时，仍可核对同一进程 stat 的内核线程位。用户线程组的主线程已退出不代表
其余线程没有程序引用；僵尸或死亡主线程仍有其他线程，或线程组证据不完整时，继续保留程序。
已签客户端 unit 的精确 `ExecReload=/bin/kill -HUP $MAINPID` 只给既定程序传递 systemd 确定的 PID，
可以按这一完整模板核对；同一变量出现在其他执行属性、程序或参数组合中仍不能证明程序引用。
新运行已接受或激活后，清理未完成不能回退 current、身份或认证进度。最小验证覆盖进程文件身份、
停服 unit 的链接引用、无引用删除与未知读取不删，原 manifest/signature 始终保留。
无变化更新检查在验明当前包与执行指针后重新核对旧程序引用，清理后来已无引用的旧程序，不重装或重启服务。
若本次修订改变了 `/run` 下可删除状态投影的字段，须先沿正常 service 入口启动同制品 client，
由它从原身份和 LKG 重建当前状态，再启动 control。不能让新检查器读取仍由旧进程写入的临时格式，
也不能手改临时状态、放宽 decoder 或增加旧格式 fallback 使检查通过。此顺序不迁移认证原件、
floor 或身份；只重启 control 时，仍运行 client 的 WG 对象继续由该 client 拥有和维护。

读取配置、生成 plan 或显示 readiness 都不构成生产发布授权。配置陈旧只会让下一次命令失败，不能改变
已经运行的 daemon。

私有控制面的 SSH 添加直接消费原 Invite 的规范 `ssh_connection`，不从本机部署清单生成候选。
control state 根确定性定位 owner-only PKCS8 Ed25519 `ssh-install.key`，由本机正式
`loom control prepare-ssh-key -state-dir <root>` 显式准备；重试核验并保留原键，GET 不创建或更换键。
公钥和指纹只由对应私钥推导并投影，私钥不进入 Web、邀请、目标机器或日志；不新增 .env 或 NodeConfig 字段。
读取与使用均核对保护权限和文件身份，不跟随链接。缺失或损坏明确失败，不使用其他用途的密钥。

`control serve -deployment-env <path>` 继续只为原部署维护及 WG 端口恢复定位严格 .env/YAML/SSHConfig；
其 deploy_hosts、local_node、本机执行和既有 SSH 凭据不能成为添加新设备的前提或执行旁路。新添加按填写的
IP/端口/账号及精确主机键进行真实 SSH 认证，不读取 SSH 别名解析，也不修改全局 known_hosts、sshd、路由器、
NAT、DNS 或防火墙。控制端已有本机认证 DNS 输入时，通用制品下载复用成员私有通道的同一 underlay 解析及 HTTPS 名称校验，
不改变宿主解析器；目标加入前的下载仍消费目标机器的 underlay。安装继续复用已验签通用制品、原 Invite/claim 和显式 Mixed，遵守
[SSH 同事务执行](../core/enrollment-endpoint-model.md#ssh-目标只读检查与同事务执行)与宿主网络门禁。

正式签名与分发命令使用同一个严格 loader：stage 只从 `LocalDeploymentConfig` 取得 signing key 引用，
publish 只从它取得 publish targets 与 SSH config；不能再同时传 `-key`、`-target` 或 `-ssh-config`
形成第二份部署输入。读取验证 URL 不来自 `.env`，而从当前认证的
`DeviceAuthorization.distribution_urls` 投影；相关授权改变时本次分发停止并重新读取。旧 publisher
与 systemd unit 中手写的 URL 不恢复为发布事实；本轮没有增加常驻循环发布或自动安装。

### 签名发布记录到实际运行的闭环

#### 本地签名交付审查与私有下载

`loom release stage -env .env -pubkey <带外公钥> -generation <显式代> -o <本地审查目录> <已签包...>`
严格读取同一 YAML 的 signing_key，核对其与独立公钥一致，验证每份原包，再生成
[唯一 schema 3 catalog](../core/current-contract.md#签名-catalog-与安装包运行文件的对应)。更新已有审查目录
还须 `-expected-current <计划读取的摘要>`；排他锁内比较旧指针，拒绝陈旧计划、降代和同代异值。
同 catalog 重试幂等，已有不可变摘要路径不覆盖异值；文件和目录耐久写入、完整回读后才更新本地 current。
`loom release verify -root <目录> -pubkey <公钥>` 在独立进程重新验证指针、签名、原 manifest 和整包字节。
stage 不执行 YAML 的 publish_outputs，不写设备期望事实，不改变生产安装代；它不是生产 publish 命令。
输入包含 Linux 包时，同次确定性生成一个通用 bootstrap 脚本及其独立签名 manifest，并引用同一 catalog
的精确 Linux 包。脚本不包含邀请，生成和读取均不改写那些原包的签名字节；未提供的平台在目标端明确拒绝。

Android 应用先使用 `loom release package-android -env .env -pubkey <带外公钥> -apk <正式 APK>
-aar <原始 AAR> -sdk <本机 SDK 绝对目录> -generation <应用代> -o <新输出目录>`。
它沿同一 YAML 定位发布签名能力，固定 SDK 验证 APK 签名及实际包身份，共享读取器核对编入版本、
源码提交、AAR 和两种原生库，再生成 APK 旁的规范 `.manifest.json` 与 `.sig`；不重新签 APK、安装或改变身份。
将输出的 `loom-android.apk` 传入同一 stage，严格读取同名两个附件并验签；缺少附件拒绝，不猜测版本。
应用目录只定位本次文件，不成为第二发布 store。节点验签和下载不依赖 SDK，SDK 仅用于工作站签发前审查。

Windows 使用 `loom release package-windows -env .env -pubkey <带外公钥> -artifact <原 MSI 或 ZIP>
-edition <installed|portable-tun|portable-mixed> -arch <amd64|arm64> -generation <应用代> -o <新输出目录>`。
Installed 还须 `-bundle <构建该 MSI 的原 Installed ZIP>`，工作站需安装 msitools 与 bubblewrap；
只读检查 MSI，并在隔离临时文件系统提取后与原 ZIP 逐字节比较。便携版直接核对原 ZIP。工具读取实际
源码、PE 架构及原数据面签名，产生同名 `.manifest.json` 和 `.sig`；输出原文件传入同一 stage。
Installed ZIP 只是构建输入，不作为安装版下载。节点读取和公开下载无需安装检查工具。此发布签名不替代
Windows Authenticode，现有 preview 标记及真实 MSI 版本不改变，也不修改本机 DPAPI、身份或安装代。

单个分发目标使用 `loom release import -source <临时上传目录> -catalog <精确摘要> -root <目标目录>
-pubkey <独立公钥> [-expected-current <旧摘要>]` 验证并接受已经签署的同一目录。上传只携带公开制品和
原签名字节，发布私钥不离开工作站；source 的 current 不用于选择版本。import 与 stage 共用目标端排他锁、
耐久写入和旧指针比较，完成后沿 verify 重新回读。root 由正式部署调用方从 YAML publish_outputs 解析，
source、catalog 和 expected-current 只是本次执行参数，不形成另一份节点配置。单目标 import 不代替全部
目标分发/HTTPS 回读的总体结果，也不授权消费节点改变已有发布 floor 或应用运行制品。

### 全目标签名分发的正式执行入口

目标是一次发布覆盖 YAML 中的全部 publish_outputs：之前的单目标 import 已能验证原包并比较旧指针，
跨目标次序及实际 HTTPS 回读却仍由仓库外的临时脚本执行。最小变化是将这些操作接到
`loom release publish -env .env -source <审查目录> -catalog <精确摘要> -pubkey <带外公钥>
-control-socket <私有管理 socket> -reason <本次理由>`；不增加常驻配置、发布事务或完成记录。
source 和 catalog 固定本次已经签署的原始内容，发布命令不读取 source/current 选择版本，也不重新签包。
操作者的新增成本仅为提供本次精确 catalog 和理由；节点、目标和 SSH 坐标继续来自原 YAML。

独立节点必须并行发布。原 executor 的逐节点循环使独立 SSH、上传和 HTTPS 等待累加；最小修正是
每轮最多同时执行八个节点，同一节点的多个发布根按 YAML 顺序处理。身份核对、原指针读取、缺失文件
准备、认证 HTTPS 正文验证、条件切换及最终回读各轮之间保留依赖；全部身份和原指针核对通过才上传，
全部准备与 HTTPS 校验通过才允许任何 current 推进。HTTPS 按独立分发根并行，同根内逐制品核验，
避免同一入口被重复大文件下载占满。节点安装的独立分发也须并行；共享 control 重启仍保持管理入口可用。

制品增加新的已审查数据面摘要时，先将识别该原始源码和二进制的校验程序部署到发布目标，再调用
其 import/target 入口。旧校验程序会拒绝新摘要；先上传全部包再发现这一点不能通过放宽审查解决。
报告增加现行模型允许的可选字段时，全部 control 必须先升级并回读原事实，再启动产生该字段的客户端。
这两个消费顺序分别核对，不能只升级工作站发布 CLI。程序暂存、命令行指针和已运行服务是不同结果；
切换期间按实际进程摘要回读，保留原身份、签名字节、floor 和 latch，不重签原包或新增部署配置键。
经已授权管理通道交付、独立验签并完成目标摘要回读的运行程序，可以在全部消费者就绪后与公开下载
核验并行部署；公开 catalog 指针仍须等待本次规定的全部 HTTPS 验证。组件期望及实际运行结果另行从正式入口
提交和回读，任一条未完成都不能认定整项交付完成。

并发只改变本次执行调度，不增加配置键、权威实体或持久任务。每轮收集已启动操作的结果并等待退出；
失败不进入下一轮，同节点失败不再执行该轮后续根，其他节点的真实结果仍记录。取消遵守原有超时及
条件写入规则；SSH 中断仍是远端结果未确认，不能推断没有写入。重试重新读取全部实际指针。配置与
授权读取回调、CLI 输出分别串行保护，节点 I/O 保持并发。CLI 每条事件携带本次调用的单调累计毫秒数，
并报告实际发送与复用量；这些只是诊断投影，不用于授权或完成判定。操作者无需增加参数。
操作者明确分批部署时，可用本次命令的 `-nodes demo-a,demo-b` 固定身份核对范围；集合须按别名排序、
无重复且属于原 deploy_hosts，并覆盖全部配置的 publish_outputs 所属节点。省略仍核对全部部署节点。
这允许把没有分发目录的离线消费节点留到以后安装；不删改原 `.env`、YAML、节点身份或授权，不自动跳过失败，
也不缩减任何分发目录和认证 HTTPS 验证。范围内任一身份失败仍在上传前停止本次发布。
该集合只是本次执行输入，不持久化为节点状态；不支持以此隐去一个配置的分发目标。
本次工作站执行器的源码及精确摘要另存受保护证据；调度修订仅需构建并调用该 CLI。目标端仍消费原有
验签 import/target 入口，未改动的客户端程序不因此重新构建、发布或重启。

一次 import 已在源目录深度验签和解析各包，随后目标写入又对完全相同输入重复深解析；实际调用计数
证实每个包被解析两次。最小修正是在同一次调用内延续现有 Store 的可丢弃解析缓存，不增加持久回执、
信任字段或操作者参数。domain、wire、persistent 仍为原 catalog、包、manifest、签名和 current；
runtime 只复用按原包摘要与 manifest 摘要索引的解析结果，CLI 仍输出同一实际写入和回读结果。
每次写入前仍重新核对完整包长度与摘要；只有 catalog entry、manifest 原文和签名原文均与缓存精确相同，
才可省去重复解压和规范重压缩。缓存来自本次同一独立公钥的真实验证，不接受调用者提交的“已验证”值。
目标原件完整回读、独立重开、排他锁、旧指针比较、失败与重试语义均保持；公开 HTTPS 校验范围见下文。
输入或目标发生变化时不能靠缓存接受；进程退出或缓存丢弃后从原件重建，不形成跨调用验证承诺。
最小验证使用真实签名包，覆盖冷/热输入等价、输入正文/长度/manifest/签名变化、目标原件损坏、旧指针
竞争、prepare 不切换及独立重开；另记录重复解析次数和耗时，不能用摘要缓存免除原文件读取。

同一次 publish 已完整接受源目录，却在每个目标的 tar 写入时重建源 Store，丢弃同次解析缓存。
分发因此复用本次已绑定独立公钥的同一个 Store；各目标仍重新读原 catalog、manifest、签名和全部
制品字节，发送前再核对精确字节，仅省去相同包的重复解包解析。缓存互斥只保护验证阶段，不持有到
网络发送结束，独立目标继续并行。没有持久回执或信任标记，进程退出即丢弃；新字节及缓存缺失仍
完整验证。最小验证为真实签名目录的并发 tar 写入、原指针不入包、同调用缓存保留、源字节变化拒绝
及删除缓存后重建；受保护原件不被测试修改。

| 层 | 对应关系 |
|---|---|
| domain / wire / persistent | 原 schema 3 Catalog、manifest、制品及目标 current；字段和签名字节不变 |
| 本机执行输入 | 原 LocalDeploymentConfig；source、catalog、公钥和理由仅为本次命令参数 |
| daemon 回读 | 私有管理员接口从当前 Authority 单向投影网络锚、有效节点公钥和认证 distribution_urls；不含 RuntimeKey |
| runtime | 本次进程中的目标列表、原指针和逐项执行结果；失败后重新读实际文件与 Authority，不恢复任务状态 |
| UI / CLI | 保留 Releases 精确下载；发布命令输出节点/目标/分发根序号、验证结果、操作、耗时及实际传输量，不输出秘密或私有坐标 |

正常执行先独立验证 source 的精确 catalog 与全部包。YAML deploy_hosts 中每个节点都须经本机或原 SSH
通道回读唯一设备身份，网络锚、NodeID 和公钥与 daemon 的有效授权严格相等；publish_outputs 的别名须
属于该集合，本地目标只属于 local_node。SSH 解析坐标差异明确回读，不能由 YAML 覆盖。任一 join 不成立
即在上传前整次失败。公开地址只取同一 Authority 的有效设备授权中 distribution_urls 的规范去重集合。

随后读取各目标现有指针并独立验签，作为本次条件写入的 expected-current。完整目录不要求重复上传全部文件：
发布器从本次已验签目录派生唯一的相对路径、长度和摘要清单，沿原管理通道逐目标只读核对已有普通文件，
只上传缺失条目。相同路径上的异值、非普通文件或逃出发布根目录的链接拒绝，不自动覆盖或清理。
复用清单只存在于本次调用中，不保存同步数据库，也不从旧指针推测文件存在。上传前重新核对复用内容；
目标使用既有 GNU tar 在本次私有临时目录组合收到的文件与已核对的本地文件，然后仍交给同一完整 tar
接收器和单目标 import 验签。源文件变化、复用文件变化、缺项和额外条目均不能绕过完整验证。
只有完整目录通过现有排他锁和不可变写入，以 prepare-only 保留原指针；全部落盘回读后，
从每个认证 HTTPS 根完整下载新增或变化的公开制品，比较长度和摘要。已经存在于全部目标原 current
所指认证目录、且 Artifact 全部字段相同的制品，只作 HEAD 路径、状态和长度检查；CLI 分别输出正文
与元数据检查，不能把后者称为本次完整下载。公开站点必须已经提供此明确公开的制品路径，
本命令不修改 Nginx、网络或认证配置；路由缺失即失败并保留原指针。站点预置的静态路径仅映射
受保护 release root 下 `bin/<64 位小写十六进制摘要>` 的普通文件；该目录只由验签并核对 public 受众
的发布入口写入，不映射整个 release root、catalog、manifest、current 或设备目录。首次替换旧的逐文件
location 时，须逐一核对已有 bin 均来自已验证公开 catalog；未知文件不能因通用路径而暴露。后续发布
仍先验签落盘再做以上 HTTPS 检查，无需为每次内容摘要修改网站配置。

目标是让一次小更新只支付其必要的公开正文传输，而不是重复下载未变的其他平台安装包。上述复用范围
只由本次实际目标指针和本机独立验签的原 catalog/manifest 求交集；任一目标为空，或任一旧目录无法认证，
本次不复用该范围，全部正文仍下载。它不是对网站正文永久正确的承诺：source 和各目标的实际文件仍完整
验字节，消费者每次真实下载仍核对签名绑定的长度与摘要，既有包的 HEAD 不替代消费校验。
公开 URL 仍由当前授权读取，不从历史验证回执取值；没有新 store、持久字段、配置键或操作步骤。
domain、wire 与 persistent 原件不变，runtime 只有本次可丢弃的校验集合，UI/CLI 区分实际正文读取量。
最小验证覆盖首次完整下载、相同目录只读元数据、混合更新只下载变化项、元数据/新正文错误拒绝、
旧目录缺失或损坏时完整检查，以及原条件写入和独立入口并行。

公开 HTTPS 的正文校验允许低速但持续前进的整包下载。原整请求四分钟期限会截断仍在传输的
大制品；工作站发布器改为每次底层读取开始时重置同样的四分钟等待期限，建连、TLS 和响应头
仍分别有界，取消命令仍终止读取。正文长度、摘要和全部入口通过的门禁不变，失败另记录已读
字节数及中断原因；开始和完成每件校验时输出本次目录中的制品序号、耗时及已验证正文长度。
此处只修订本次执行器的等待方式和诊断投影，不增加配置、发布状态或协议；已准备
文件重试时按实际摘要复用。最小测试覆盖持续正文跨过原总期限、停滞超时和显式取消。

公开制品的连接也可能在正文尚未完整时结束。发布器在同一次校验中最多重连两次，只续取当前
不可变摘要 URL 的剩余字节；此前收到的字节和 SHA-256 计算仅保存在本次内存中，不产生持久回执。
续取的 `206` 必须精确声明起点、终点、总长度及剩余正文长度；服务器返回完整 `200` 时丢弃前缀、
从零计算该完整正文。错误状态、压缩、错误范围、摘要不符、取消及次数耗尽均拒绝，不能推进指针。
最终仍须取得完整长度、核对完整正文摘要，其他入口已在本次通过的校验无需重复。命令重启不复用
这些内存结果，也不增加 `.env` 键、发布权威或新的完成状态。必要测试覆盖真实 HTTPS 截断后的续取、
完整响应重新计算、错误范围/摘要拒绝、有界失败及取消。

只有以上全部通过且 daemon 的相关授权投影仍相同时，才在独立节点并行推进 current；同节点保持 YAML 顺序，每次仍在
目标端锁内比较计划固定的旧值，已是同一 catalog 时幂等回读。推进后再验签读取完整 catalog 与包。中途
失败明确输出已推进及未确认目标，退出非零；不倒退已推进的指针，不把 SSH 断线解释为远端未写入。
重试从全部真实 current 重建条件输入，低代与同代异值继续拒绝。上传使用仅本次命令拥有的临时目录，
不传私钥、provider token、设备配置或运行 floor；退出清理临时目录，异常遗留不能成为发布权威。

反例：目标一已推进而目标二被另一发布者改变时，本次不能覆盖目标二，也不能把目标一倒退；重新执行
相同 catalog 可验证目标一并按目标二的新事实决定接受或拒绝。缺少必需 HTTPS 正文或既有路径元数据、授权变动、错误密钥、
同摘要异字节或任一身份不匹配均不能产生整体成功。没有已认证 HTTPS 根时也不能称全目标分发完成。
本入口仅发布下载内容，不签发期望组件、不安装客户端、不推进任何既有运行 floor。
域、签名 wire 和持久值仍是原 Catalog、manifest、制品与 current；相对文件清单和复用集合是可删除的
传输投影。CLI 仅增加本次实际发送/复用的文件数与发送正文长度，不能用复用命中代替目录验证。
反例是同目录重试时文件已被截断：清单核对必须拒绝，不能因上次成功就省略后续验证。最小测试覆盖空目标、
部分复用、全复用、复用后发生变化、异常路径/条目拒绝，以及原指针保留和正式入口的实际少传结果。
旧 SSOT 发布构建、常驻循环、镜像写入、旧 release/pin/history 写入和无签名 current fallback 同项删除。
旧 signed-current 与 snapshot 仅保留离线验签、原始备份完整性检查；运行入口不能调用历史签发或分发器。

最小测试覆盖：prepare 不改 current 与重启回读；混合本机/SSH 的独立节点重叠执行、同节点顺序、失败等待及全局前提；目标身份与
认证 URL 的来源、配置/权限变化、条件推进冲突及同 catalog 重试；真实正式 CLI、全部 YAML 目标落盘、
公开 HTTPS 与私有 Releases 下载回读。测试不把“current 可读”解释为运行制品已应用。

`loom control serve` 可成对传入 `-release-root <绝对路径>` 和 `-release-pubkey <带外公钥文件>`，作为该
control 的受保护只读安装输入；它们不进入 `.env` 或网络权威。私有 Releases 页面从验证结果投影 Linux
archive、Windows 数据面 ZIP 和 Android 正式 APK，下载走既有管理员认证服务，原有页面与交互保留。
Windows 数据面与六款正式应用各自使用现行 manifest，应用交付为 Installed MSI、Portable TUN/Mixed ZIP；
不把数据面包当作完整应用。通用 bootstrap 供邀请交付
入口使用，不作为另一款客户端卡片。sh 交付从当前设备授权中的 HTTPS distribution_urls 读回同一脚本，
成功才在私有页面显示一次粘贴块。块中携带交付时仍获授权且读回通过的地址集合，目标机器按规范顺序
分别尝试脚本和程序包，每次下载均核对固定摘要；全部失败时停止，不能重新创建加入事务。缺少有效入口时
显示不可用，复制与刷新复用原邀请。页面中的整包摘要与真实运行文件摘要分开，下载成功不制造部署成功。
现有公开 HTTPS 分发及正式私有下载已部署验收，见[实施状态](../progress.md)；六 Linux 节点的精确期望自动消费及旧 floor 前向接管已完成，见
[已批准切换](release-forward-cutover.md)；公开 current 本身仍不授予安装权限。

私有 Releases 的整包下载必须允许低速但持续前进的传输。实际浏览器已取得正确响应和部分 APK，
但整响应的固定写入期限会在正文尚未完成时截断连接；端口可达和公开分发成功不能抵扣此失败。
文件下载因此在每次写入前重新设置原两分钟写入等待期限，停止接收的连接仍有界退出；不按包大小
假定最低带宽，不增加配置项，也不改变其他 API 的总超时。正常入口仍为原下载链接。
domain、签名 manifest/catalog、原文件与持久目录保持；这里只改变 runtime 写入期限，UI 及下载
坐标不变。额外成本仅为每块正文更新连接期限。最小验证为真实 HTTP 持续传输跨过原总期限后
逐字节一致、停止接收时写入失败退出，以及已发布 APK 的实际私有浏览器下载和摘要回读。

私有页面和设备期望投影每次独立验证原签名 catalog、被引用 manifest 及其坐标绑定，不读取
安装包正文，不占用正文解析缓存的互斥锁，详见[签名发布对应](../core/current-contract.md#签名-catalog-与安装包运行文件的对应)。
这条无状态投影只回答发布坐标，不证明包此刻可下载或实际运行成功。发布、下载和安装仍核对
实际字节；已有内容地址缓存只复用解析，命中时仍用固定缓冲流式校验完整长度和摘要，首次
解析仍检查完整包。不能凭文件大小、mtime 或 inode 省略正文校验。文件损坏或短读使实际消费
失败；签名元数据损坏也使普通投影失败，没有新增缓存权威、运行配置或完成判定。

#### 生产发布与实际消费

独立节点的服务应用也按实际依赖有界并行。提供发布器实时认证的 control 在发布完成前保持运行，
其余独立成员可同时重启；每个成员仍依次完成本机安装、重启、认证就绪和原事实回读。全部前组成员
回读通过后，才重启保留的管理成员。任一失败须等已启动操作退出、保留逐节点证据并停止后续组，
不能因需要保留管理入口而把所有 control 默认串行，也不能同时停止全部可用管理入口。
这只约束发布调度，不新增运行模型、成员状态或完成凭据；中断后按实际进程和已完成回读续做，
不得为调整并行顺序重复重启本轮已经完成的成员。

2026-10-04 的正式替换按用户明确授权直接安装精确制品，见
[现网字节与生产切换](../core/current-contract.md#现网字节与生产切换)。它保留旧发布 floor，退出旧发布入口，
不使用 schema 3 catalog 作为激活依据，也不声称已完成下面的自动签名发布链。

以下是现行操作顺序。用户已批准并实际完成六节点的[一次性前向接管](release-forward-cutover.md)，
旧 floor 原位原字节保全，以对应现程序的原 Manifest/current 建立接受起点；正式期望及私有
消费随后推进现行安装代。公开 `current` 不成为激活权限，原 floor 不重置、不进入新 decoder。

1. 操作者沿同一正式发布入口提供本次精确 commit、制品、目标和理由。planner 从严格 `.env`、
   受保护安装信任输入中的发布验签公钥及当前认证 `Projection` 生成计划，核对签发密钥对应公钥、
   受众、组件/平台、generation、制品摘要、长度及媒体类型；计划只给出脱敏结果，
   不改变 `current` 或期望事实。
2. publisher 用 YAML 的 `signing_key` 引用签署不可变 manifest 与 catalog。executor 先把同一内容
   摘要的制品和签名记录写入全部获准目标，再从认证分发地址读回字节，逐项验签和验摘要；相同
   摘要已存在时必须逐字节一致。公开分发端只可取得签名标为通用公开受众的制品。
3. 全部目标的 catalog 与引用制品读回通过后，才逐目标把可变 `current` 指向该 catalog。
   每次推进须由目标端以原子条件更新，或在覆盖所有发布者的独占锁内比较计划读取的旧指针并
   原子替换；单独“先读再写”不能防并发覆盖。条件不成立或目标端没有这种门禁时停止推进，
   重新读取、重新计划。单目标 import 已实现并验收此条件更新；统一全目标 executor 使用上面的正式 publish 入口。
   推进后再次读回指针、签名 catalog 和实际制品；消费方仍须依经批准的单调发布规则验收，
   不能因指针可读而跳过验签、摘要或反重放检查。部分指针推进失败时逐目标记录结果，
   不把整体写成已激活，也不把已推进的指针倒退到较旧 generation。
4. 全部目标的发布读回成立后，管理员再经私有认证控制写入入口，为需更新的节点签发“期望组件”
   普通事实，只引用已核验 catalog 所绑定原 manifest 中对应运行组件/平台的精确程序摘要，不能使用 ZIP、
   archive 或 MSI 的整包摘要代替。control 本地接受、持久化和同步后，
   `Projection` 才改变期望；发布者、`.env` 或 `current` 都不能自动写入该事实。
   正式 Web 入口为节点详情的 Expected components；CLI 继续使用 `loom control write` 提交
   [expected_component.put/delete](../core/current-contract.md#节点期望组件的精确发布引用)，
   `loom control inspect` 可回读原引用，程序坐标和报告比较由私有节点详情回读。
5. 已接管 Linux 节点由 `client update` 从已接受 LKG 的精确期望经 device tunnel 拉取原签名包，
   复用唯一安装器及生成的更新 service/timer；显式安装继续使用同一入口。升级预检在停服前完成，
   按职责完成运行时应用及重启回读；节点和设备
   从实际进程与文件报告组件、平台、制品摘要及版本。控制面分别显示签名发布、认证期望、实际运行
   和报告是否新鲜；只有实际摘要与期望相符且必要运行回读成功才显示“已应用”。

任一步失败都保留不可变记录和逐目标结果供同一输入重试；重启后从签名 release store、当前认证
事实和节点实际回读重建状态，不从缓存、指针或上次 plan 猜测完成。部分目标已推进时须逐一展示
真实状态，不以一次总开关掩盖差异。上述流程仍受[唯一现行契约的生产切换门禁](../core/current-contract.md#往返与拒绝)
限制；实施进度与证据见[实施状态](../progress.md)。

## Linux 更新的有界工作集

远端磁盘维护先按同一部署输入和当前授权核对节点身份，独立节点有界并行。只清理已确认无运行引用的
可再生文件及已完整保全的旧日志；设备身份、密钥、认证进度、原报告、签名事实与不可回退值不作按龄删除。
旧系统日志先轮转，逐文件记录身份、长度和摘要，压缩传回工作站受保护证据并逐件解压核对，耐久保存后
才 compare-and-delete 同一远端原件。后续 journal 使用本机容量和保留期限限制，不增加根 `.env` 键，
不因此重启 Loom 或网络服务。临时上传只有逐件证明与保留的正式制品字节一致且无运行引用后才删除；
旧程序沿既有安装器的全进程及受管 unit 引用检查清理。未知文件、未完成归档及不可达节点明确保留。

目标是检查或安装已授权的精确包时，持续运行的业务和管理通道不因包正文的多份内存副本失去资源。
现行入口仍为 `client update` 与同一安装器；无变化检查先独立验证已接受的原 manifest、私有交付
catalog/manifest、当前 View 与期望绑定，以及包接受代。只有精确 manifest 内容 ID 相同才视为无变化，
组件坐标相同不能跳过另一 manifest。私有材料不可达时，本次在处理整包正文前失败，保留原运行。

程序、脚本、源码、下载 archive 和解包正文属于受保护磁盘文件，不需要长期保存在 `[]byte` 或正文 map。
校验、复制和耐久回读使用固定工作缓冲；内存只保留有界 manifest/签名、文件元数据和本次打开的句柄。
已接受目录每次仍完整核对文件集合、owner/type/mode/link、长度和摘要及规范 checksums。真实新包另须
验证原 archive 长度/摘要、签名、架构和来源、完整成员集合，以及规范 tar/gzip 重编码逐字等于原件和 EOF。
重编码可流式比较，不免除这条等式；ELF 来源读取使用同一文件的 ReaderAt。暂存须在磁盘文件系统，
不能用 `/run` 的 tmpfs 把正文驻留改名为文件。验证与安装消费固定同一对象，复制及落盘后再核对精确字节，
不能先验证路径再打开已被替换的输入。取消、磁盘不足、读取中变化和任何拒绝均不提前停止旧业务。

control 私有下载只验证所请求的精确包，不为一次 Linux 下载解码全部平台的制品。Linux archive 的深校验
与输出使用本次受保护磁盘副本；control 暂存目录由已有 state 根确定性派生，可写范围仍限于该根。
发布检查工具使用已有可写目录，均不增加 `.env` 键。其他平台仍保持各自原 archive 验证契约；可删除
重建的解析缓存只存小元数据，每次下载仍完整验实际字节，不能凭缓存输出已被修改的原件。

domain/wire/persistent 仍为原 schema 3 Manifest/Catalog、DeviceView、身份及唯一包接受引用；这些句柄、
暂存文件、流式摘要和比较器仅属于本次执行，不形成新 store、接受回执或旧格式 fallback。UI/CLI 分别
显示认证期望、实际组件与本次操作结果，不能由缓存、包存在或无变化检查推断应用成功。

资源预算先测无变化及真实升级的整个工作集，再作为现有本机 service 的执行参数提供。Go 软目标、
cgroup anonymous/file/kernel、子进程及磁盘暂存的页缓存分别计量，不能相加重复项，也不把累计分配或
虚拟映射大小当常驻需求。预算须保留管理、kernel 与持续业务余量；保护限额不代替消除正文复制。
低于真实工作集的预算必须使本次更新有界失败，不能为通过检查停止现业务或提高全机上限。

更新 unit/timer 是已接受 Loom 程序按原 state/resource/capture 输入生成的纯执行投影，不直接来自
manifest.files。改变生成模板时，正式安装器须先用原已接受程序/源码与本次精确输入证明旧投影，核对
两个旧 unit 的实际字节、owner/type/mode、FragmentPath 和空 DropInPaths，然后在原安装锁内前向替换并
耐久回读新投影。未知输入或归属拒绝；本次证明不成为长期旧模板运行分支，也不回退 current、身份或 floor。

显式 `client install -upgrade -update-unit-migration <file>` 消费本次 owner-only 规范证明，绑定原接受
manifest、current 路径、原程序摘要/源码、state/resource/capture 输入及两个旧 unit 摘要。
它不是控制事实或安装接受记录，不由自动更新长期消费；仅支持经已认证原源码明确核实的这次投影，
未知字节仍拒绝。失败重试继续核对实际旧投影；已完成替换的重试只接受当前生成投影，不重施旧模板。

操作者也可在本次 `client update -update-unit-migration <file>` 显式提供相同证明，沿原私有认证入口
下载并安装精确期望包，同时保留安装锁内当前 View 的认证绑定。自动生成的更新 unit 不包含该参数，
不会自行猜测或重建旧投影；完成迁移后恢复普通无参数检查，并删除本次临时证明。

最小验证覆盖精确同 manifest、同组件异 manifest、不可达交付、新包升级；损坏/缺项/额外文件/链接/权限/
读取中变化及错误签名拒绝；原规范重编码、取消和磁盘失败；受限更新不拖停原业务；旧 unit 精确替换与
未知归属拒绝。正式私有消费、实际程序、持续报告与正常/异常停止及重启回读另行成立，才算完成。

## 失败语义

- 配置文件缺失、权限过宽、未知/重复键或非法值：在读取其他私有材料前失败；
- 节点别名缺少 SSH 映射、与 Projection 不符或本机别名错误：整次计划失败，不做部分发布；
- signing key ref 无法解析：失败关闭，不提示或回显秘密正文，不尝试把字符串当命令执行；
- Gandi token 缺失不阻塞核心重建；独立 DNS executor 被显式调用时若缺失则失败关闭，且不得回显；
- 分发目标重复、不可解析或缺少可验证的本地目标：计划失败，旧 signed current 保持不变；
- 尚未实现的能力出现配置键：报告该阶段未激活并拒绝，不能先永久保留“以后可能用到”的变量；
- 运行中单节点失败：保留逐节点结果并停止宣称整体激活，但不删除节点、不改 authority、不循环探测全网。

## 阶段输入不是常驻配置

首次 bootstrap、恢复 custody、一次性 request ID、传输资源的本机密钥、listener 端口和
WG 地址都不进入长期 `.env`：

- bundle、custody/key ref 和一次性 request ID 由对应命令参数或受保护输入文件提供；事务开始后写入其
  正式 store，resume 读取同一事务；
- control 成员资格与验证键只来自有效 `ControlConfig`；`TransportResource` 提供可复用的数据及私有服务承载，
  中继 Link 仅由有效节点职责及资源自动派生，业务许可来自 Service/Policy。control 差量同步、成员管理、设备配置与报告使用各自端到端身份认证，
  可复用现有传输，不以创建 `NetworkLink` 为前提，也不各自维护邻居或新开公网端口。本机 listener 与引导定位
  由节点受保护的安装输入提供，不能由旧 report 配置或根 `.env` 反推成员和链路权威；
- 首次受限 bootstrap 使用认证 `EndpointGeneration` 的地址、TLS/SPKI 和 capability 边界，
  不依赖设备尚未取得的共享资源；事务完成后的设备认证入口使用同一 generation 的设备认证模式，
  不重复消费 capability。数据入口失效时，设备仍可在端到端认证的私有服务上领取由当前签名事实和
  `DeviceAuthorization` 确定的修复 `DeviceView`、报告 unknown；它不接受旧协议或形成第二份权威。
  设备配置与报告可在获授权的共享传输上承载，无需人工中继配置。
  `EndpointGeneration` 仍决定对应私有服务入口的身份和生命周期，而非各配一套端口；
- 公网 DNS provider 与 ACME 自动签发/续期不属于当前核心范围；`.loom` 精确 overlay DNS 记录来自认证网络意图。
  `GANDI_PAT_TOKEN` 只为保留既有操作者配置而常驻；以后启用时仅由获授权的
  隔离 executor 按需读取。它的存在不授权调用 DNS provider、DNS-01 或 ACME 自动签发/续期；
  网站叶证书的操作者离线手工续签使用独立网站根，与该 token 无关；
- 某阶段尚未实现时，其 parser 和 key 都不存在。实现、正常入口和清理规则一起交付后才激活该输入。

这保证“按阶段启用”不是把未来字段长期堆在根文件中。

## 最小必要测试

1. 含 token 与不含 token 的 `.env` 分别往返；YAML 完成值和规范字节往返，路径分别由两层文件目录定位。
2. 正式 `loom config check -env` 加载完整节点、端口映射和发布输入，输入文件摘要保持不变；六键格式拒绝。
3. 未知/重复字段、shell 表达式、YAML anchor/tag、多文档、非法端口、映射重叠和不匹配节点集合拒绝。
4. 两层任一文件权限过宽、软链接或打开身份变化拒绝；错误不包含原始秘密或私有输入值。
5. 正常执行保留全部基础设施信息，token 不进入执行参数/环境/输出；运行失败不改配置。

## 禁止恢复

- 把 `.env` 当 shell 脚本 source，或允许 process environment 静默覆盖正式值；
- 除明确保留的 `GANDI_PAT_TOKEN` 外，在根文件中保存其他 token、私钥、口令、证书正文、命令字符串或脚本片段；
- 为每个目录、端口、prefix、阶段坐标和 receipt 新增变量；
- 用 `.env` 的节点列表代替 `ControlConfig`、设备职责或当前可用性；
- 把发布结果、在线状态、探测样本、认证事实前沿、floor、latch 或验收结论回写 `.env`；
- 为兼容旧变量保留永久 alias、双 parser 或第二份 typed config；
- 在 Web UI 展示 secret/path/ref，或让 UI 编辑并回写整个 `.env`。

## 加密解析配置的发布顺序

解析器仍沿普通 Invite／device.put 和签名 View 交付，不增加本机配置键。先升级全部 control
读取者及本次目标客户端，再签 DoH 值；未升级设备保持原显式配置原义，不借同名字段改变明文语义。
新邀请草稿的预设由制品提供并在签发时成为认证值，现有设备不自动换服务商。
平台解析、资源地址和运行投影共用同一解析器契约；独立数据面已支持 DoH 时复用原制品，Android
因共享 Go 核心变化仍须重新生成 AAR。实例升级必须保留原应用签名、profile、密钥和认证进度。
加密配置失败不恢复旧授权或改写宿主 resolver，修复仍从唯一新 LKG 继续。验收分别核对控制连接、
实际 Service 请求、真实报告和同身份重启；不可达节点或缺少实体回读保持未完成。
