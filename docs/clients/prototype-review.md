# 目标原型与实现对照

[设计入口](../README.md) · [客户端视觉审查](client-ui-visual-review.md) · [Web 投影](web-ui-projection.md)

Web 章节记录按明确需求和现行模型制定的目标原型。Android 以 Compose 界面为底稿，
合入已确认的扫码添加、配置选择和逐 Service 策略。Windows 原型以已审查的 Win32 布局为底稿。
已有实现和原生截图用于核对布局与差距。
互联网 Service 详情展示可分页的路由范围和独立 Probe URLs。客户端独立启用范围及全网兜底，
每个启用项选择一条获授 Policy。
实现完成由正式业务入口和运行回读验证，原生截图负责视觉验证。
SVG 是可编辑的界面沟通稿，不读取 wire 或持久状态，也不参与客户端或 control 的运行判断：

```text
用户明确要求 + 现行模型 → 三端目标原型 → 正式实现 → 业务回读 / 原生视觉验收
已有实现 + 原生截图 + 历史验收 → 有效能力与差距对照
```

domain、wire、persistent 的可逆性仍由各自核心模型规定；SVG 只是有损展示，不存在从 SVG 反推授权、
观测或部署完成的操作。已有有效交互和视觉尽量保留；场景增删或纠错按需求说明覆盖变化，允许目标稿
暂无原生截图。原生 PNG 仍由生产 UI 渲染，不随 SVG 改稿更新。历史检查记录见
[实施状态](../progress.md#文档与原型审查记录)。
生成器内部使用 `demo-*` 合成身份；按已确认的界面要求，Web 画面使用
`control-a`、`relay-west`、`media` 等显示别名，去掉 `Prototype`、`sample data` 和 `demo-*` 水印或占位名称。
这些别名仍然不是现网身份；地址与域名继续使用 RFC 5737 和 `example`。

## 客户端原型配色

两端的页面使用暖白或略带蓝调的石墨灰。浅色模式的主操作和焦点使用蓝紫色 `#6061B6`，深色模式取同色相的浅蓝紫。选中行用蓝紫底色，六瓣编织结使用品牌紫。[Loom 图标](../../assets/loom-logo-v4.svg)

| 用途 | 浅色 | 深色 |
|---|---|---|
| 页面 / 卡片 | 暖白 `#FAF7F3` / 白 `#FFFFFF` | 石墨灰 `#20232A` / `#2B2E35` |
| 正文 / 次要文字 | `#242527` / `#62646B` | `#F1F2F5` / `#BDC0C8` |
| 主操作底色 / 文字 | 蓝紫 `#6061B6` / 白 | 浅蓝紫 `#AFB0F0` / `#20213B` |
| 选中底色 | `#EBEBF6` | `#3B3D5C` |

待连接时，「连接」用实心按钮。连接建立后，同一位置的「断开」改用中性描边，勾号和「已连接」标明运行状态。
例如，手机上浏览 Loom B 时，选择框以蓝紫底显示 B，下方仍显示「✓ 已连接 · Loom A」。
各服务的「可用」「测量未知」只按各自的业务观测显示。失败保留红色提示，选中的策略用勾号标记。

后续更新两端原型时，各保留一组可直接打开的深色示例。深浅稿共用同一场景和布局，由
[深色示例生成器](../../scripts/generate_client_dark_prototypes.py)从浅色 SVG 生成。已发布客户端的配色以各自原生截图为准。

## 固定出口的当前路径

连接页按服务显示固定出口、活跃路径数与逐路的有效下行和上行。Android 平板和 Windows 使用业务观测的浅底圆角条目，
小号线框图标和短箭头显示节点顺序，上下行并排分列。Windows 通过「详细信息」在同一面板展开逐路连接数和补发字节。
Android 手机将直达或所经中继、首跳协议放在左侧，上下行流量在右侧分两行。固定出口在服务名下显示一次。
「流量详情」显示完整节点链、逐路连接数、有效流量、补发字节和该服务的选择与业务回读时间。
路径文字使用常规字重，蓝紫色标出活跃路径数、上下行读数和流量详情入口。路径较多时沿列表继续展示，
活跃路径在前，行内顺序按稳定的路径身份排列。默认候选有自己的选择回读时间，按网址取得的 HTTPS 探测结果列在业务观测区。

示例中四条路径均到 `demo-intl-exit`，分别显示直达与经三个不同中继的实际流量。有效回读没有活跃业务时显示「暂无活跃业务」，
缺失或过期的回读显示「路径状态未知」。[多路径会话回读](../core/current-contract.md#固定受管出口的多路径会话)

[Android 手机 PNG](../../clients/android/app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/connectionFixedPaths_connection-fixed-paths_19522f27_0.png) ·
[Android 平板 PNG](../../clients/android/app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/connectionFixedPathsTablet_connection-fixed-paths-tablet_be5ea333_0.png) ·
[Windows PNG](../../clients/windows/testdata/ui-golden/connected.png) · [Windows 展开详情 PNG](../../clients/windows/testdata/ui-golden/path-expanded.png)

## Windows 原生界面与原型对照

第 191 代 Windows 应用源码为 `cabf5675`。下表的九张原生参考由 Windows 11 x64 VM 的 Win32 渲染器生成，画面为 96 DPI 的 `876×614 DIP` 客户区。连接页、固定 TUN 和展开详情三个场景使用同一组示例路径。

SVG 由 [Windows 原型生成器](../../scripts/generate_windows_prototypes.py) 读取固定示例和项目标志生成。九个原生基准场景和服务策略展开态均有浅色稿。首次添加配置、已连接、路径详情、策略菜单、导入失败和重命名另有深色稿。

| 场景 | 已批准的原生基准 | 当前 SVG | 画面与操作 |
|---|---|---|---|
| `profiles-empty` | [PNG](../../clients/windows/testdata/ui-golden/profiles-empty.png) | [浅色](../../assets/client/windows/profiles-empty.svg) · [深色](../../assets/client/windows/profiles-empty-dark.svg) | 首次列表为空。侧栏加号和主体的「添加连接配置」均打开加入表单。 |
| `join-draft` | [PNG](../../clients/windows/testdata/ui-golden/join-draft.png) | [SVG](../../assets/client/windows/join-draft.svg) | 填写名称并选择邀请文件或粘贴二维码。邀请就绪后可「加入并保存」，提交成功后新配置进入列表并保持断开。 |
| `join-empty` | [PNG](../../clients/windows/testdata/ui-golden/join-empty.png) | [SVG](../../assets/client/windows/join-empty.svg) | 已存在的条目缺加入身份或完整配置。主按钮选择邀请文件，另一份已连接配置继续运行。 |
| `join-error` | [PNG](../../clients/windows/testdata/ui-golden/join-error.png) | [浅色](../../assets/client/windows/join-error.svg) · [深色](../../assets/client/windows/join-error-dark.svg) | 所选行及主体显示「导入失败」，主按钮为「重新选择…」，另可粘贴二维码。 |
| `connected` | [PNG](../../clients/windows/testdata/ui-golden/connected.png) | [浅色](../../assets/client/windows/connected.svg) · [深色](../../assets/client/windows/connected-dark.svg) | 显示连接操作和服务策略。当前路径逐行显示同一固定出口的实际路径。 |
| `service-policy-picker` | — | [浅色](../../assets/client/windows/service-policy-picker.svg) · [深色](../../assets/client/windows/service-policy-picker-dark.svg) | 展开列表覆盖「当前路径」上方区域。点击连接页 SVG 中的下拉控件可在同一配色内展开和收起。 |
| `fixed-tun` | [PNG](../../clients/windows/testdata/ui-golden/fixed-tun.png) | [SVG](../../assets/client/windows/fixed-tun.svg) | 显示固定出口策略、同出口的多条业务路径，以及 TUN 和本地代理提示。 |
| `path-expanded` | [PNG](../../clients/windows/testdata/ui-golden/path-expanded.png) | [浅色](../../assets/client/windows/path-expanded.svg) · [深色](../../assets/client/windows/path-expanded-dark.svg) | 「详细信息」展开逐路的有效字节、补发和连接数。默认候选及独立的探测证据位于其下。 |
| `profile-rename` | [PNG](../../clients/windows/testdata/ui-golden/profile-rename.png) | [浅色](../../assets/client/windows/profile-rename.svg) · [深色](../../assets/client/windows/profile-rename-dark.svg) | 双击配置名在侧栏原位编辑，窗口标题继续显示已连接的配置名。 |
| `viewport-bottom` | [PNG](../../clients/windows/testdata/ui-golden/viewport-bottom.png) | [SVG](../../assets/client/windows/viewport-bottom.svg) | 主区滚动到底时显示第 3 项的下半部分及完整的第 4 至 7 项，侧栏和标题栏固定。 |

### 服务策略交互

选中已加入的配置后，「服务策略」位于设备标识下方和「当前路径」上方。收起时显示一个策略选项，展开后列出「服务 / 策略」选项，键入可筛选。列表覆盖下方区域，路径面板保持原位置。
下拉框使用面板底色与中性灰描边，右端单列显示 12 DIP 宽的箭头。焦点描边使用蓝紫色，展开时箭头朝上。
选择一项只更新它所属服务，已启用的服务在菜单中提供「停用」。停用后保留已保存的策略，其他服务的选择和启用状态继续生效。
获授相应策略时，国内和国际服务可以在同一连接启用，并可同时启用一个空范围全网兜底。路径区根据客户端的实际选择和观测展示各服务结果。
[Win32 选择器](../../clients/windows/misaka_route_windows.go) · [服务选项实现](../../clients/windows/route_windows.go) · [客户端偏好模型](client-runtime-model.md#preference-与-selection)

### 目标布局与线条

客户区使用 36 DIP 标题栏、176 DIP 固定侧栏和 24 DIP 正文边距。面板圆角为 12 DIP，面板内边距为 16 DIP。
侧栏行高为 64 DIP，行间距为 8 DIP。蓝紫底标出正在查看的配置，勾号标出正在运行的配置。添加按钮为 32 DIP 的中性灰底加号，标题旁的删除按钮高 28 DIP。
侧栏原位重命名框高 24 DIP，圆角半径为 4 DIP，左内边距为 8 DIP。输入文字沿配置名称行垂直居中，各配置的状态文字以距本行顶部 46 DIP 处为中心。
正文按钮和输入框高 32 DIP，固定 TUN 说明增加 24 DIP，后续策略和选路区随内容顺延。

同一服务的活跃路径在一个固定出口下逐行显示。每行使用 34 DIP 高的浅底圆角条目，小号线框图标和短箭头放在路径列内，逐路详情在同一面板内分列展开。
右侧滚动视口自标题栏下方裁切内容，末尾 24 DIP 随面板一起滚动。系统滚动条、外框与阴影随 Windows 桌面呈现。

### 原生验收边界

SVG 是可编辑的当前界面对照。原生基准仍由 `portableGUI` 和 `WM_PRINT` 产生，外框、阴影、真实 DPI 与物理显示行为由桌面合成画面独立核对。
既有发布、真实业务、原生基准批准和 RDP 外框结果见[交付对账](../delivery-audit.md)与[历史视觉记录](../progress.md#既有-windows-视觉记录)。

## Android 原型

[打开原型索引](../../assets/client/android/index.html)。浅色稿涵盖手机和横屏平板，使用 Loom A、Loom B 示例配置。
[深色模式](../../assets/client/android/index.html#dark)收录待连接、手机和平板连接页、手机流量详情、配置选择、查看另一份配置、服务策略和横屏平板诊断。
手机图通常为 412×915，服务策略图在同一屏内展示纵排策略组及下方的签名配置。平板连接图以 1280×1065
画布展示超出 800dp 视口的完整内容，平板诊断图为 1280×800。
新增配置按扫码优先流程绘制。索引保留主要画面和状态，读取、绑定、拉取、自动重试和断开清理等短暂进度归入对应流程。
已加入时，「检查更新」和「导入签名配置」所在面板位于「服务策略」下方。
窄窗口有多份配置时，连接卡首行为全宽配置选择入口，下方依次显示运行状态和主操作。状态文字与配置名左对齐，选择入口与主操作同宽。

| 流程 | 关键画面 |
|---|---|
| 创建与加入 | [首次打开](../../assets/client/android/connection-empty.svg) → [扫码添加配置](../../assets/client/android/profile-add.svg)或导入加入文件 → 校验后创建新配置并显示[加入进度](../../assets/client/android/configuration-joining.svg) → [已加入](../../assets/client/android/configuration-joined.svg) |
| 继续加入 | [已有配置待加入](../../assets/client/android/configuration-not-joined.svg)可在所选配置下扫码或导入邀请。 |
| 处理错误 | [待加入事务](../../assets/client/android/configuration-join-error.svg)支持安全重试或确认放弃；[配置更新错误](../../assets/client/android/configuration-update-error.svg)提供重新检查和签名配置导入 |
| 建立连接 | [多配置待连接](../../assets/client/android/connection-ready.svg)、[单配置连接中](../../assets/client/android/connection-single-starting.svg)和[已连接及路径](../../assets/client/android/connection-connected-auto.svg)。另有[策略待选](../../assets/client/android/connection-connected-waiting.svg)与[连接失败](../../assets/client/android/connection-error.svg) |
| 手机流量详情 | [浅色](../../assets/client/android/connection-connected-auto.svg#path-flow-details) · [深色](../../assets/client/android/connection-connected-auto-dark.svg#path-flow-details)。从固定出口右侧打开详情，返回当前路径。 |
| 平板路径 | [浅色](../../assets/client/android/connection-connected-tablet.svg) · [深色](../../assets/client/android/connection-connected-tablet-dark.svg)。左栏按配置提供连接开关，右栏按服务展开固定出口、实际路径和默认候选，随后显示业务观测。收起操作排在最后一条观测之后。 |
| 选择与管理配置 | [选择配置](../../assets/client/android/profile-picker.svg)与 VPN 当前连接独立；[浏览另一份配置](../../assets/client/android/connection-profile-viewed.svg)后可发起切换；[更多操作](../../assets/client/android/profile-menu.svg)提供重命名和删除 |
| 服务策略 | [浅色](../../assets/client/android/configuration-policy-selected.svg) · [深色](../../assets/client/android/configuration-policy-selected-dark.svg)。服务名与带图标的操作同一行，右侧显示「停用」「重建」或「启用」。下方直接排列该服务的策略选项。 |
| 手机诊断 | [手机诊断](../../assets/client/android/diagnostics-connected.svg)逐网址显示观测，同日的采样与有效期共用 UTC 日期，TCP 建连和信任边界依次排列。 |
| 平板诊断 | [横屏平板](../../assets/client/android/diagnostics-connected-tablet.svg)在诊断卡顶部显示配置、设备和签名上报，左侧按目标对照业务观测并显示本机 TCP 建连情况，右侧显示组件版本、测量统计和原生拨号。 |

同一服务的可见策略按原顺序纵向排列，每项占满组宽。相邻按钮直接相接，长标签可以换行，策略组随配置页滚动。
实心、描边及带底色的图标按钮统一使用 12dp 圆角。策略组外框采用相同圆角，组内相邻边为直线。

第 171 代目录中的 Android 0.5.32 已接入扫码和文件添加、窄窗口配置选择、宽窗口逐行开关及服务策略下方的签名配置面板。
连接页可用宽度达到 1044dp 时使用双栏，左栏直接操作各配置，右栏填满剩余区域并显示当前连接的路径和业务观测。
平板左栏交互参考 [WireGuard Android 的列表开关](https://github.com/WireGuard/wireguard-android/blob/master/ui/src/main/res/layout/tunnel_list_item.xml)。

Compose 连接页在详情中依次展示服务路径。平板右栏随连接页滚动，两栏分隔线贯穿各自卡片。
配置页将「停用」「重建」或「启用」放在服务名所在行的右侧，省去策略组下方的两行连接说明。纵向单选按钮和策略组外框共用 12dp 圆角。

诊断页在卡片可容纳完整观测表和信任边界时并排显示两栏，其余宽度纵向排列。诊断优先回读当前运行配置。
进程测量从现有本机回读取得，原生拨号对应当前运行实例。缺少样本和原生计数时显示未知。

第 170 代目录所载 Android 0.5.31（`2a37b731`）使用命名弹窗创建本机配置，再从所选配置扫码或导入。
0.5.32 以原证书签名，在 API 35 模拟器通过覆盖升级后读回原名称、设备身份及认证配置。
[配置模型](android-profile-model.md) · [Compose 页面](../../clients/android/app/src/main/java/io/github/scisaga/loom/HomeScreen.kt) · [回调与状态](../../clients/android/app/src/main/java/io/github/scisaga/loom/MainActivity.kt)

导入加入文件和导入签名配置分别打开系统文件选择器。相机、VPN 和通知权限由系统管理。
原生回归图由正式 Compose 组件生成并保存在 [Android 截图目录](../../clients/android/app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/)。

## Web：目标页面与当前实现差距

Web 原型统一存放于 [`assets/control-center/`](../../assets/control-center/)。页面 SVG 由
[`scripts/generate_control_center_prototypes.py`](../../scripts/generate_control_center_prototypes.py)
确定性生成，使用固定英文文案和合成数据。
Overview 与 Topology 共用的[地球交互原型](../../assets/control-center/03-topology-globe.html)
直接维护，只保留这一份最新 HTML；陆地、城市示例坐标、点阵和带完整许可声明的 D3 均已内嵌，可离线打开。
示例节点全部使用 `demo-*` 身份，不查询现网或地理服务；陆地及 D3 来源见
[嵌入资源说明](../../internal/control/static-earth-sources.md)，城市示例取自 Natural Earth 1:110m populated places。
截图、参考素材和临时检查结果留在被忽略的 `out/`，不作为原型源文件。
现有浏览器场景截图在被忽略的 `out/ui-review/web/current/`，由真实 Web handler 和 Chrome fixture 生成；
该 fixture 仍带旧业务语义，所以不能作为目标原型的内容依据。
目标原型保留控制中心原有的紧凑顶栏、分层信息布局、可辨识的筛选与编辑控件，以及有明确数据来源的图表；
签名事实、实际观测与应用回读仍按现行模型分别呈现。示例图表不得用缺失数据补造健康或部署结果。

Overview 与 Topology 的概览采用已确认的一体点阵地球：真实陆地、四角悬浮信息、滚轮缩放、
拖动旋转，无独立 header/footer 和缩放按钮。位置使用公开入口 IP 的城市级估计，缺失时保留
位置未知的节点，不带入原型示例城市。同址数量保持中性，所有设备身份与键盘入口保留。
每对节点共用一条弧线。颜色表达探测失败，线型表达确认方向，报告选中的 Service 首跳加粗原线。
节点标记只读取当前运行报告。
Topology 继续保留 Service 筛选、链路选择、右侧双向详情与共享计数及下方完整连接列表；
全网方向统计仍在页头，桌面图与详情接近等宽、共同高度，小屏顺序阅读。
页级搜索、Service 与所选路径开关同排，协议选项在交互地球内。Service 菜单锚定在控件下缘，
覆盖下面的图和详情，展开和收起保持布局位置。[查看 Service 菜单](../../assets/control-center/03-topology.svg#topology-service)
静态 Overview 和 Topology SVG 使用同一份 Natural Earth 点阵，包含同一节点对的 WG 双向成功与
Hy2 单向失败示例。该对画琥珀实线，原方向观测在详情独立展示。
图内入口可打开地球交互原型。具体映射见[拓扑的可读布局](web-ui-projection.md#拓扑的可读布局)。
原中继记录与各方向观测继续分别保留，WG 与 hy2 的观测独立展示。

### 文件命名与导航分组

文件沿用两位资源组号 `01` 至 `09`：主页面用 `<组号>-<导航名>.svg`，
子页面和状态稿用 `<组号>-<导航名>-<场景>.svg`。本轮访问配置相关原型的顶栏将 Services、Policies 合并为
Access configuration，内部保留 Services、Policies、Private DNS 三个视图；旧 Probe 页面退出目标，网址归 Service；
保留 `05`、`06` 文件名以维持已有原型链接。无管理导航的私有入口仍为 `10-entry-guest.svg`。
正式界面沿同一访问配置分组实现，保留 `/services`、`/policies` URL 和既有权威对象；
部署及实际入口回读仍以实施状态为准。

正式 Web 沿用各稿的页头、分区、紧凑列表和选中态。节点与策略选择器展开在控件下缘，覆盖下方内容。
设备权限保存结果展示实际新增和移除的策略，以及本机接受、其他控制接收和设备应用各自的回读。
未提供有效管理员证书时，私有 HTTPS 入口直接显示证书获取和导入步骤。

| 一级导航 | 文件名 | 覆盖场景 |
|---|---|---|
| Overview | `01-overview.svg`、`03-topology-globe.html` | 页面基线；共用地球交互 |
| Nodes | `02-nodes.svg`、`02-nodes-*.svg` | 设备列表；三种添加草稿；`add-ssh-result`、`add-script-delivery`、`add-qr-delivery`；统一 `detail` 内的待加入、成员签名及完成状态；`access-edit` / `access-result`；`rejoin`、`lan-mapping` |
| Topology | `03-topology.svg`、`03-topology-globe.html` | 页面基线；共用地球交互 |
| Live paths | `04-live-paths.svg`、`04-live-paths-detail.svg` | 两层：左侧服务与右侧设备同页 → 设备路径详情；服务切换和设备筛选均不离开主页面 |
| Access configuration | `05-services.svg`、`05-services-lan.svg`、`06-policies.svg`、`06-policies-new.svg`、`06-policies-lan.svg`、`05-services-dns.svg` | 服务、访问策略、私有 DNS 三个同级视图 |
| Releases | `07-releases-*.svg` | Linux、Android、Windows 与部署回读 |
| Events | `08-events.svg` | 事件 |
| Administration | `09-administration.svg`、`09-administration-administrators.svg`、`09-administration-certificates.svg`、`09-administration-configuration.svg` | 同级的控制节点、管理员、网站证书、当前配置；操作与结果都在原视图展开 |
| 无管理导航的私有入口 | `10-entry-guest.svg` | 未提供 admin 证书的入口 |

### 业务入口与职责

按用户确认的关系，Service 定义互联网网址/地址范围或某节点共享的 LAN；Policy 固定属于一个
Service，定义访问许可及路径规则。同一 Service 可以有多条策略，设备为每个已启用的 Service 选择一条获授策略。
策略里的“不限”表示所有合格节点，未选策略则没有该服务权限。创建、复制和共享编辑都进入 Policies；
节点添加/权限编辑/重新添加仅用策略多选标签和只读摘要，不再套服务页签或规则编辑器。
Services 展示所属策略，Policies 展示所属服务和引用节点，避免操作者在两处重复绑定。
Probe URLs 在所属 Service 的详情中编辑，实际观测进入 Live paths 的设备、服务和候选详情。
`02-nodes-access-result.svg` 仍为指定设备的保存反馈，不是通用 operation 台。

添加设备先多选职责，纯 access 仅二维码，含其他职责仅 SSH/sh。角色可修改，平台由目标执行识别并在
claim 绑定。access 选择策略时标签同时显示服务；没有 access 不显示该区域。互联网策略先呈现与服务范围相容的出口选择，
受管路径再展示入口和中继。各节点范围并列展示“不限 / 指定节点 / 不允许”，限定节点时用可搜索的
tag selector，清空限定标签不是自动不限。
`06-policies-lan.svg` 展示入口改为指定节点的未保存草稿。复选菜单贴着选择框下沿，浮在后续控件上方。
原型点选择框右侧箭头可切换菜单，两种状态共用一套表单布局。
[展开菜单](../../assets/control-center/06-policies-lan.svg#entry-nodes-expanded) ·
[收起菜单](../../assets/control-center/06-policies-lan.svg#entry-nodes-collapsed)
LAN 策略终点只读固定为服务网关，不显示互联网出口或 Direct。
二维码和重新添加仍遵循[二维码场景](../core/enrollment-endpoint-model.md#二维码的使用场景)。

当前 `app.js` 消费认证 enrollment options，并按职责提供已接通的 QR/SSH/sh 正式加入入口；
旧 `createExistingNodeRejoin` 不再存在。加入、同事务恢复及重新授权的较新业务证据见
[交付对账](../delivery-audit.md)，不能沿用本页早期“旧模型未接通”的判断。
原型最小检查为生成器重复生成一致、逐图 XML/浏览器渲染、文字边界及
设备/服务/策略引用人工核对，不以伪造的扫码 payload 或旧 handler 测试宣称流程可用。

### 图表与数值的对照

原有 SVG 与当前 [`app.js`](../../internal/control/static/app.js) 的 Overview、Topology 和设备详情均有
流量展示，目标保留这些能力。计数口径遵循[共享 WG 计数](../core/current-contract.md#共享-wg-的原始计数与流量派生)：来自有效报告的同端点、同接口、同 epoch
相邻计数器增量；排除计数下降、epoch 变化和超过三分钟的间隔。已变更规范且只有旧范围报告的链路不填入
新的流量序列，旧实现其他模型语义不随图表移入原型。

| 页面 | 目标图表/数值 | 范围与缺失展示 |
|---|---|---|
| Overview | 24 小时 WireGuard TX 柱状图、已观测总量、逐设备 RX／TX | 逐发送端累加，重复的对端 RX 不再计入总量；未知设备显示 `unknown` |
| Nodes | 每行当前状态、24 小时状态采样条、RX／TX 小柱图及总量 | 状态样本与流量分别取值；未知留空，明确失败才显示红色；流量柱按设备分别缩放 |
| Topology | 无底框连线度量；表格合并展示 RTT、速率、波动，并列 24 小时状态条和传输小柱图；右侧两端 TX 分组图 | 历史条使用链路自身观测，逐链路流量与右侧同源；WG 与 hy2 独立；当前状态与历史分开 |
| Live paths | 汇总设备数与路径分布；详情保留完整业务耗时、24 小时响应时间柱及业务状态条、各段独立测量 | 汇总不合并设备度量；详情限定设备、Service、目标和候选，成功、失败、未知分别表达 |
| Device detail | 当前设备的 RX／TX 分组柱状图和分项总量 | 仅统计该设备接口；RX 与 TX 分列，不合并成网络总量 |

图中纵轴为 GiB／小时，横轴为最近 24 小时；空心虚线列表示没有有效增量的时段，不能解释为零流量。
固定输入包含 22 个有有效增量的小时及两个未知小时。该覆盖数不承诺每分钟或所有端点都有报告，数值是
已观测部分的累计。生成器从同一组固定序列计算图形、总量和列表，历史观测不会让缺失的当前运行报告变绿。
三个正式 control 的四页 WG 数据回读与实际多节点拓扑布局已完成，范围见
[交付对账](../delivery-audit.md)。该次已完成的旧布局验收包含长名称、分行文字和近旁引线；
它不替代本次地球概览的实现与部署检查，也不抵扣客户端或其他页面的视觉场景。

随后操作者发现已删除和已终结的验收记录仍进入默认列表与拓扑。既有长名称布局验收只证明文字
与交互，不能证明当前节点集合正确。`d3b0c1dc` 已为 Nodes、Overview 及 Topology 接入同一当前
设备投影；三个正式认证入口已回读原真实节点与连线，历史测试记录退出，证据见交付对账。
当前历史查询未输出足以在 UI 中细分每个空档成因的元数据，所以原型不把空档直接标成计数器重置。

设备状态采样条每小时只表达最后一条有效 runtime 样本，不表示整小时持续在线。场景覆盖历史明确失败、
运行报告过期但仍有历史流量，以及手机业务可用而 runtime／流量未知。RX／TX 小柱图与 Overview、
设备详情复用同一计数序列，不另填一组装饰性数值。

链路测量恢复原有的延迟、带宽与波动展示。WG 的带宽是指定发送端五分钟内有效增量的实际平均速率，
hy2 则是该传输自己的实测探测吞吐；都不是容量承诺。波动为 15 分钟成功 RTT 样本的 P95−P50，
不能写成逐包 jitter。统计口径由[链路测量](web-ui-projection.md#页面和状态)定义；旧存储、聚合键或协议不因此恢复。
原型分别覆盖缺失、过期、规范改变、只有一个 RTT 样本和有效零速率。选中 WG 的连线标签、右侧和
列表由同一固定输入生成；未知 hy2 不借用 WG 指标。方向、时间窗口、覆盖时长和样本数保留在详情或提示中。
链路历史条每小时取当前规范范围内最后一条有效链路观测，沿用设备列表的图形样式，但不复制设备状态。
场景覆盖明确失败后恢复、当前报告过期仍有有效历史、从未观测及规范改变后无匹配历史。九条 LinkID
均保留状态与流量的小时位置；逐链路 TX 总量及覆盖小时从同一流量序列计算。

当前源码已按原签名 WG 计数接通网络 TX、所选 Link 双端 TX、设备 RX/TX、固定小时空槽和覆盖速率；
隔离环境的正式 CLI、私有报告、mTLS 浏览器与重启验证已完成，精确发行与生产程序已激活；
后续查询取消与所选 Link 刷新已修复并部署，最新回读范围见[交付对账](../delivery-audit.md)；
陈旧副本不重新制造已修复的软件欠账。
计数包含共享 peer 的管理、接入、中继和 WG 封装开销，不是每个 Service 或有向 Link 的独占流量。
WG DNS RTT 与波动已接入既有真实探测、原签名报告和页面，在隔离环境完成 CLI、实际业务、浏览器与
重启验证；精确发行已激活，本机 control 回读通过，较新所选 Link 刷新与原报告回读按[交付对账](../delivery-audit.md)判断，仍存在的迟到或回程阻断单列。SVG 不作为这些能力或生产流量的验收证据。

下表只核对展示所需输入与当前差距，不从合成图表反推报告字段或补造采样；计算规则仍由
[Web 投影](web-ui-projection.md#页面和状态)定义。

| 指标 | 必要输入与范围 | 缺失时显示 | 当前实现差距 |
|---|---|---|---|
| 24 小时 RX／TX | 同端点、接口、epoch 的有效相邻计数器及时间；网络/链路按发送端 TX 聚合 | 无有效增量的小时留空，零值须有有效样本 | 源码、三端软件业务、精确发行和生产激活已有结果；最新范围见产品交付对账，陈旧副本单列 |
| runtime／链路状态采样 | 每小时对应设备运行或 LinkID 范围内最后有效样本及时间 | 无样本为空心，明确失败才为失败色 | runtime 与精确 LinkID 状态条已正式部署，并经全部 control 浏览器及重启回读；不能用流量或业务成功填充 |
| 当前 transport RTT | 精确方向、LinkID、传输、规范摘要、网络代的最新有效 RTT | 缺失或过期为 unknown | WG 已接入连接建立后的 DNS 往返原值并明确标名，精确发行已激活；局部页面通过，最新范围见产品交付对账，陈旧副本单列 |
| WG 五分钟实测速率 | 同一发送端有效字节增量、实际覆盖秒数及五分钟窗口 | 无有效时间覆盖为 unknown | 源码已从相邻原报告独立计算五分钟 TX 与实际覆盖时间；最新范围见产品交付对账，陈旧副本单列 |
| Hy2 探测吞吐 | 该传输真实单跳动作的字节、耗时及对应观测范围 | 无本传输结果为 unknown | WG 偏向的当前报告不能供给 Hy2 结果，不能借用 WG 数值 |
| 十五分钟 RTT 波动 | 同范围成功 RTT 原始样本、时间与样本数 | 少于两个有效样本为 unknown | WG 已从同网络代的去重原样本计算 P50/P95 与差值，精确发行已激活；局部页面通过，最新范围见产品交付对账，陈旧副本单列 |
| 业务结果与 HTTPS 耗时 | 设备、Service、候选、实际目标、网络代、规范摘要、结果、采样/有效期 | 无有效结果为 unknown；失败没有成功耗时 | 逐设备/Service/实际目标结果与小时历史已接通并按实施状态验收；缺指标不能推导性能排名 |
| 事件分桶 | 同查询窗口内的去重事件身份、类型、本 control 接收时间及保留覆盖 | 未覆盖留空；完整覆盖且无事件才为零 | 完整查询、连续加载、分桶与同过滤 CSV 已接入并正式部署，三 control 原管理员浏览器与重启回读通过；旧时间未知区间保持未覆盖 |

### 页面场景

主页面使用同一组示例：`demo-work` 在 Services、Overview、Events 和 Configuration state 中
一致显示冲突暂停，没有有效 matcher 或候选；`demo-phone-f` 的 `demo-video` 业务结果可用，但其设备
运行报告仍为 `unknown`。Windows 发布稿没有已入网目标，因此期望与应用阶段均不能标为已完成。
补充的局域网创建稿明确表示创建前草稿，不与主页面已存在的映射混作同一时刻。
添加设备的三张图是不同目标的未提交草稿。SSH 的 workstation 使用示例 IP、端口和用户，显示执行 control 的安装公钥。
目标检查已确认 Linux 和适用职责，未检出旧身份。草稿选择 access + forward 及已有 media-access 与 office-lan。
脚本的 new-relay 为 forward + internet_egress，没有访问策略。二维码 new-phone 仅 access，
选择已有 direct-access，平台等待首次 claim 识别。
服务分别由策略推导。media-access 固定使用 internet-exit，入口与中间
转发不限；office-lan 允许到固定网关 relay-west 的合格路径。不限只枚举现有合格资源，不制造可达性。
图中已有选择是场景输入，不是表单自动授权。原 SSH 的 LAN Tab 状态已移除，LAN 规则在策略页独立展示。
三种添加结果分别复用各自草稿的名字、职责与策略选择。QR 对应 `demo-invite-qr` / `demo-access-g`，
脚本对应 `demo-invite-script` / `demo-relay-g`；交付时均为 open，尚未收到 claim，“尚未授权”是已知状态。
脚本稿提供一条带 HTTPS URL 的完整命令和“复制命令”，可在目标机器的 root shell 中一次粘贴；无需先下载或传送脚本文件。
完整多行块从通用不可变 HTTPS URL 下载到私有临时目录，以受信发布清单中的精确摘要核验成功后才执行；
quoted heredoc 将 Invite 经标准输入传入安装器，不放进其进程参数、环境变量或 URL。下载或校验失败均不执行，
退出时只清理本次临时目录。显示与复制保留相同完整换行，不以省略号代替可执行内容。
一次粘贴可能把 Invite 保存到终端历史；这是操作者已明确接受的取舍，复制入口同时提示该风险，不再要求第二次粘贴。
示例的 `download.example` URL、固定合成摘要和 `demo-invite-payload` 都是不可用的占位值，不是已发布制品或规范 Invite，
不能据此宣称 schema 3 安装器已实现。QR 图标同样不含可用 capability。两者后续都链接同一 DeviceID 的详情。
SSH 对应 `demo-invite-ssh` / `demo-laptop`，默认稿展示实际执行成功且加入已完成、运行未报告；同文件还保留
执行失败、连接中断未取得结果的独立场景。后两种不能靠重新签发重试，须先检查目标并继续原邀请。
这些独立场景不增加主页面六台设备的数量，签发后的待加入记录也不算已授权设备。

原独立 enrollment 两张稿已合并进唯一节点详情。QR 随后 completed 时，new-phone 绑定并获授
media/direct-access，平台由 claim 确定为 Android / arm64，运行与业务仍 unknown。脚本完成后的示例
展示加入完成、已收到配置，但真实设备报告 runtime 启动失败；这不倒退加入，也不能反推缺失的安装日志。
control-c 的脚本加入在多数证书前仅为 bound，forward + control 均未生效；完整证书及其引用事实经本机验证后的场景在同一
DeviceID 显示已加入、runtime unknown。设备尚未收到证明不撤销已经成立的资格，交付和本机运行分别回读。
原型不会把不同设备拼到同一可见页面，也不靠点击推进业务状态。

`02-nodes-access-edit` 展示 relay-west 将 media 的 media-access 替换为已有 direct-access；
`02-nodes-access-result` 区分既有策略与已本地接受的设备授权，其他 control、配置、runtime 和业务
仍 unknown。`02-nodes-detail` 展示同一设备保存后的 direct-access。此组是主页面之后的独立操作场景，
不创建策略、不改变手机使用 media-access 的关系，不填造新业务观测。
`02-nodes-rejoin` 是丢失身份后的替换确认草稿，尚未删除旧设备或签发新邀请。

`02-nodes-detail.svg` 是唯一设备详情稿，按
[设备详情的职责组合](web-ui-projection.md#管理页面的分工)共用身份、状态和设备操作。
它展示 `demo-forward-c` 增加 access 职责、获得 media 后，完成上述 `demo-video / demo-direct-policy` 策略替换的场景，
不与主页面仅 forward 的角色集合混作同一时刻。当前配置、运行、所选路径及该设备的媒体业务
都等待新范围的回读，显示 unknown；原有有效接口流量仍作为历史观测展示。未变更的 WG 资源
保持自己的当前可用观测，不能替代新配置应用。页面同时保留服务权限、当前路径、资源、LinkID、
RX／TX 图表和共享 LAN，分别进入左栏的“概览 / 访问策略 / 转发与 LAN / 身份与操作”。
默认概览直接展示状态与流量，切换时设备与策略引用不变。组合职责节点丢失身份时使用现有删除、添加设备操作；
重新添加快捷入口仅保留在纯 access 场景。
同一 SVG 的其他 fragment 展示加入中的设备：概览突出等待条件，“身份与操作”回读具体执行与加入记录；
只有尚未绑定且有效的交付物可重开。普通未知执行与 control 多数签名等待分别有恢复操作，无二次人工批准。

实时路径只保留两张原型：`04-live-paths.svg` 左侧服务导航、右侧设备列表；`04-live-paths-detail.svg` 为设备路径详情。
默认选中 media，普通图片预览即可同时看到服务与设备，不需要先跳转服务页；设备表前不放路径分组表。
目录仍为 media、office-network、private-app 和 work-apps；work-apps 保持冲突暂停，private-app 没有分配。
列表采用独立的多设备合成场景，共四台已加入设备、
五条设备/服务分配：手机的 media、workstation 的 media 与 office-network、new-phone 的 media、
relay-west 的 media。此场景比 Services/Policies 的单设备编辑稿更晚，不把那些页面的使用者数量
与本稿混作同一时刻，不增加 Service 或 Policy 对象。

media 下手机和 workstation 均报告相同 WG 中继路径，分别有目标成功和 HTTPS 503；new-phone
已选择 Direct，但尚无该目标业务结果；relay-west 已替换为 direct-access，设备尚未确认新范围。
因此 media 是四台设备、两种已确认路径和一台路径未知，不能把其四条候选当作四台设备。
office-network 下 workstation 的路径选择与目标结果均未知。同一 workstation 出现在两个服务的设备列表中，
第一层全网设备总数仍去重为四台，不能把五条服务分配冒充五台设备。服务计数、路径筛选与设备清单从同一组
绘图输入派生；路径汇总不平均业务耗时、不叠加共享链路速率，未知选择也不借用旧路径计数。

点击左侧服务只更新右侧设备列表和所选标记，并清除旧服务的设备搜索与筛选；服务目录保持可见。
设备表上方提供搜索及路径/目标结果快捷筛选，快捷范围互斥且不暗中叠加，选择“全部”清除筛选。
默认 media 清单含全部四台设备，成功设备也可直接进入详情；服务已经固定，不在每行重复服务列。
目标结果与更新时间放在同一列，保留来源与缺失原因。点击具体设备才进入第二层详情，所有入口携带同一设备与 Service。
详情页头右侧返回设备列表，正文并列回读设备、Service、已分配策略和设备实际报告的策略。LAN 显示固定网关。
当前路线有独立标题带，端到端结果与设备运行回读各占一栏。手机详情仍选中
`demo-phone-f` 的 `demo-video / demo-policy`，设备报告所选 media-access 策略及
经 `demo-control-a`、`demo-egress-e` 访问 `media.example` 的 WG 路线。业务当前成功，设备 runtime
仍未知。中继段测量与 Topology 的 `demo-link-wg` 共用输入；首跳检查、完整 HTTPS 耗时和业务历史
是各有范围的独立合成观测。固定受管出口下的三条候选均到达 internet-exit；一跳出口的入口报告过期，
原位展开原因，hy2 中继仍没有当前报告。new-phone 使用另一条固定 Direct 的授权策略。
详情只读回显访问、入口、中继与出口条件，当前成功只对应 `media.example/health`，
图中的速率标为共享 LinkID 速率。下方“候选路径 / 历史采样”页签共用一个区域。24 小时业务图保留
20 个成功、2 个明确失败、2 个未知小时，表示每小时最后一个匹配样本，不是完整请求数或连续在线率。

两张原型分别有默认可见的页面；服务切换、筛选、历史页签和异常场景是同页状态，可用 fragment 定位，
不增加页面层级，也不是操作者修改设备状态的开关。等待确认场景为 relay-west 已换成
`demo-direct-policy`，新范围尚无回读，旧 WG 路线只作历史预览；过期场景保持原策略，但当前选择已
超过有效期，不能显示旧绿色结果，但历史页签仍保留原 WG 路线的 24 个样本，窗口明确截止于最后
报告（12 分钟前），不把历史成功移到现在。未授权场景是手机没有 `demo-private` 的策略。
等待确认及未授权场景不借用
默认场景的当前观测或历史图。
LAN 场景选中已加入的 `demo-laptop` 与 `demo-office / demo-lan-policy`：固定网关为 `demo-forward-c`，
示例目标 `198.51.100.42` 在网关映射到 `192.0.2.42`；路径仅为获授权候选预览，设备选择、首跳及目标
结果未知。中继段仍只读同一 `demo-link-a-c` 的共享观测，没有为该目标编造业务样本。

| 实时路径预览 | 可直接打开的原型 |
|---|---|
| 第一层：左侧服务目录，右侧所选服务的设备 | [服务与设备](../../assets/control-center/04-live-paths.svg) |
| 第二层：当前路线、候选与历史页签、异常原因 | [设备路径详情](../../assets/control-center/04-live-paths-detail.svg) |

主页面的同页预览包括 [WG 路径筛选](../../assets/control-center/04-live-paths.svg#paths-service-media-wg)、
[目标失败](../../assets/control-center/04-live-paths.svg#paths-service-media-failed) 和
[LAN 服务设备](../../assets/control-center/04-live-paths.svg#paths-service-office)。详情中的
[24 小时历史页签](../../assets/control-center/04-live-paths-detail.svg#paths-current-history)与候选使用同一范围；
[失败](../../assets/control-center/04-live-paths-detail.svg#paths-failed-candidates)、
[Direct](../../assets/control-center/04-live-paths-detail.svg#paths-direct-candidates)、
[等待确认](../../assets/control-center/04-live-paths-detail.svg#paths-pending-candidates)、
[LAN](../../assets/control-center/04-live-paths-detail.svg#paths-lan-candidates)沿用同一详情布局。
补充的[报告过期](../../assets/control-center/04-live-paths-detail.svg#paths-expired-candidates)及其
[历史](../../assets/control-center/04-live-paths-detail.svg#paths-expired-history)、
[未授权](../../assets/control-center/04-live-paths-detail.svg#paths-unassigned-candidates)也只作为详情状态。

两个文件各自的默认画面可在缩略图、编辑器预览和 `<img>` 中直接查看；浏览器打开可操作服务导航、筛选与页签。
主链只有服务与设备同页 → 设备路径详情。浏览器返回恢复当前服务及设备筛选，详情返回链接打开同一服务的设备列表。
管理链接的数据路由携带同一设备/服务/策略。只有存在对应
选中对象的目标原型才添加文件跳转，没有手机详情稿时不错误打开默认的 relay-west。最小复核覆盖
两个文件与两层上限、默认同时显示服务和设备、服务切换与筛选不离开主页面、空/暂停服务不残留前一个服务的设备、默认静态预览、跨文件链接、页签的鼠标/键盘与浏览器前进后退、状态切换不残留当前路线、LAN 不出现互联网选路字段、24 小时
样本保全、汇总计数与成员一致、组内失败不被成功覆盖、候选不计入已选路径、布局边界与生成确定性。
服务暂停沿用 work-apps 已有冲突事实，并提供 Configuration state 的冲突对比入口。

原 Observations 的通用矩阵和两块规则说明已移除；过期、缺失、不同传输不可互相代替等语义在对应
候选和图表中保留。部署回读留在设备详情及 Releases。当前 SPA 的 `/routing` 已恢复该两层布局、实际路径归组、逐设备 Service/Policy、目标与业务历史；
三个正式浏览器及原度量回读见[交付对账](../delivery-audit.md)，原型不作为远端即时状态。

Access configuration 的三个视图及 `07` 至 `09` 的管理稿沿用这种组织方式。服务目录展示五个对象，
策略目录展示三个对象。选中有效对象时编辑草稿，使用者列表从设备授权派生。
LAN 服务详情选中同一个 office-network，展示网关 relay-west 和虚拟到本地的地址映射。
节点详情中的 LAN 区域按网关过滤同一目录，创建入口仍签发 Service。
策略页选中 media-access 时固定显示所属 media、目标、完整路径限制及唯一的 android-phone 引用；
共享保存影响引用，复制另存不改原对象。LAN 状态选中既有 office-lan，终点仍是 relay-west。
同一个新建原型可打开 [多规则服务](../../assets/control-center/06-policies-new.svg#new-policy-media)、
[单精确端点](../../assets/control-center/06-policies-new.svg#new-policy-private)及
[LAN 服务](../../assets/control-center/06-policies-new.svg#new-policy-office)草稿。
默认示例为 media 的固定受管出口。只有单端点草稿展示 Auto，LAN 草稿显示固定网关。从服务详情进入时带入对应服务。
Services 右侧展示范围统计、固定版来源、规则分页、关联策略和 Probe URLs。回读基于已保存配置。DNS 将保留名的两个入口答案归入一行，来源和只读性跟随记录，
名称总数与自定义记录数分开；普通记录在原位编辑，保留多 A/AAAA 地址，解析观测仍为 unknown。
旧版独立 Probe targets 页可在 Git 历史中查阅。原型使用 `role="document"` 保留浏览器中的链接导航。
DNS 合成场景改为 3 个名称、1 个系统名、2 条自定义记录、5 个答案：`control.loom`
含两个 IPv4 入口，`demo-printer.loom` 仍关联 office-network 且只有 IPv4，独立的 `demo-app.loom`
同时有 IPv4/IPv6 并默认展开编辑。新增双栈场景只检验多答案表达，不改写原生产记录或历史验收。
该次历史审阅覆盖原四视图往返、完整目录与分组、共享影响、DNS 多答案、Service 内网址与限制开关的操作场景；
生成文件和固定场景演示不表示正式写入、运行消费或部署已经完成。

发布目录固定为 generation 42，共九个已验签精确文件，每平台三个；三张图的选中文件均未声明最低
兼容版本。文件表将 `Download` 与 `Copy link` 放在同一行，两者等高并相隔 12 px。APK、Windows
安装包与 portable 的按钮直接标明下载对象，受限文件保留认证分发说明。交互原型使用合成制品。
Linux 的 `demo-forward-c` 有同组件、平台与摘要的匹配回报，Android 的 `demo-phone-f`
缺少新鲜回报，Windows 没有已入网部署目标。Device versions 的五行保持一匹配、一不同、三未知：
`demo-egress-e` 期望 `sha256:6b…`，当前报告 `sha256:51…`，原因及交付情况未知；其余未知分别来自
手机无新鲜报告、`demo-control-a` 未报告应用摘要、`demo-forward-b` 报告过期。摘要都是合成缩写，
不是可复制的完整发布坐标。

Device versions 与 Events 的搜索、筛选和应用控件统一高 36 px，同组间隔 12 px。菜单从控件下缘展开，
覆盖当前内容，展开或收起时表格位置和页面滚动保持原位。可打开[设备结果菜单](../../assets/control-center/07-releases-deployments.svg#version-results)、
[事件时间范围菜单](../../assets/control-center/08-events.svg#event-window)及[制品设备菜单](../../assets/control-center/07-releases-linux.svg#application-device)查看。
Events 默认 Last 72 hours / 10 min buckets。柱状图使用固定
`2030-01-01 10:50 UTC` 作为窗口结束，共 432 个十分钟区间；合成历史记录的类型、时间与计数由同一
输入生成，图例总数、各柱段及列表总数一致。原有六条记录作为首批加载内容保留，新增更早的合成历史用于
展示 72 小时分布；不把六条列表记录冒充完整窗口。底部展示已加载数量和 Loading earlier events，表示
页面滚动到底继续加载，不使用翻页控件。悬停显示每桶类型数量，列表标记沿用同一颜色。
该合成窗口明确完整覆盖；实际历史未覆盖区间须按 Web 模型显示缺失。结果列仍是接收当时的状态，
冲突历史链接当前 Configuration state。
后者保留五个目标和两个独立签发者前沿；列表优先显示影响，签发序号放入来源详情。
`demo-work` 的对比状态展示两个并发 Probe URL 值及其签名引用。选择 A 或 B 后审阅最终 URL，再提交普通
元数据冲突解决。流量范围键由成员多数确认。解决结果分别展示本地投影已恢复、其他 control 接收未知、设备应用未知。
默认与解决后的 fragment 是不同的合成时刻。
对比与提交确认均展示本机已知的受影响引用：`demo-work-access` / work-access、已分配设备
`demo-laptop` / workstation，以及未绑定 Invite `demo-work-phone-invite` / join-work-phone，
其目标为 `demo-work-phone` / work-phone、职责 access、期限 `2030-01-02T00:00Z`。
这些属于独立冲突场景，不加入主页面的设备计数；冲突期间相关设备授权投影与 Invite claim 暂停。
页面明确已知范围，远端尚未同步的引用不能宣称已完整列出。
证书按固定 `2030-01-01 00:00 UTC` 计算本机剩余 24 天，peer 回读陈旧而未知；成功续签场景的新叶
有效至 `2031-01-01 00:00 UTC`。下载、请求、导入、预检、切换和浏览器回读分别绘图，不把尚未执行的
步骤预先标为已完成。当前 SPA 已按
[管理记录的阅读顺序](web-ui-projection.md#服务发布与管理记录的阅读顺序)接入 Events、网站证书和
Configuration state；普通同对象显式解决已完成正常浏览器、签名原件、运行消费和生产部署，范围见
[交付对账](../delivery-audit.md)。生产网站材料及用户实体终验仍分别单列；原生截图基准已获整组批准，范围见交付对账，SVG 不是部署回读。

| 场景/页面 | 目标原型 | 当前界面迭代重点 |
|---|---|---|
| Overview | [页面基线](../../assets/control-center/01-overview.svg) · [地球交互原型](../../assets/control-center/03-topology-globe.html) | 一体地球、24 小时 TX 柱状图和设备 RX／TX；成员前沿、授权、运行及应用回读分开 |
| Devices | [nodes](../../assets/control-center/02-nodes.svg) | 每个稳定设备一行，保留职责、授权、服务策略、当前状态与证据，并展示状态历史和 RX／TX 小柱图 |
| Device detail | [统一设备详情](../../assets/control-center/02-nodes-detail.svg) | 同一页组合服务权限、当前路径、转发资源、LinkID、RX／TX 与局域网服务；身份和设备操作共用 |
| Topology | [页面基线](../../assets/control-center/03-topology.svg) · [地球交互原型](../../assets/control-center/03-topology-globe.html) | 一体地球、独立 WG/hy2 观测；选中连线及逐链路的延迟、实测速率、RTT 波动和历史流量 |
| Live paths | [服务与设备](../../assets/control-center/04-live-paths.svg) · [路径详情](../../assets/control-center/04-live-paths-detail.svg) | 两层；左侧服务导航、右侧设备表；详情含候选/历史页签及 LAN 范围 |
| Services | [互联网服务](../../assets/control-center/05-services.svg) · [局域网服务](../../assets/control-center/05-services-lan.svg) | 统一目录；互联网范围及独立 Probe URLs，或 LAN 网关及地址映射；从设备授权回读使用者，无全局 Policy 选择器 |
| Policies | [互联网策略](../../assets/control-center/06-policies.svg) · [新建](../../assets/control-center/06-policies-new.svg) · [LAN 策略](../../assets/control-center/06-policies-lan.svg) | 策略固定所属服务；新写入仅 allow，路径范围及引用节点明确；历史 deny 只读；完整编辑与复制在此完成 |
| Private DNS | [私有名称与编辑](../../assets/control-center/05-services-dns.svg) | 系统与自定义来源、名称与自定义计数、多 A/AAAA 答案；保留名只读 |
| Device versions | [device versions](../../assets/control-center/07-releases-deployments.svg) | 按设备对照期望与实报摘要；不一致行原位展开，未知逐行说明原因 |
| Events | [events](../../assets/control-center/08-events.svg) | 单行筛选、72h / 10min 类型堆叠柱状图、三列历史；展开事件说明当时影响，再链接当前对象状态 |
| Administration | [控制节点](../../assets/control-center/09-administration.svg) · [管理员](../../assets/control-center/09-administration-administrators.svg) · [网站证书](../../assets/control-center/09-administration-certificates.svg) · [配置状态](../../assets/control-center/09-administration-configuration.svg) | 四项左侧导航；成员与同步分离，管理员公开叶授权，网站证书手工续签，原位解决配置冲突 |
| Add Device | [SSH](../../assets/control-center/02-nodes-add-ssh.svg) · [脚本](../../assets/control-center/02-nodes-add-script.svg) · [二维码](../../assets/control-center/02-nodes-add-qr.svg) | 角色决定交付；只选择策略，服务与规则只读；平台由目标识别 |
| 添加交付与结果 | [二维码交付](../../assets/control-center/02-nodes-add-qr-delivery.svg) · [SSH 执行结果](../../assets/control-center/02-nodes-add-ssh-result.svg) · [脚本交付](../../assets/control-center/02-nodes-add-script-delivery.svg) | 具体交付物或执行结果；后续统一链接对应设备详情；异步执行不依赖网页停留 |
| Releases | [Linux](../../assets/control-center/07-releases-linux.svg) · [Android](../../assets/control-center/07-releases-android.svg) · [Windows](../../assets/control-center/07-releases-windows.svg) | 目录摘要、文件列表、选中文件的设备应用；文件验签和设备回报独立 |

补充状态稿：[无 admin 私有入口](../../assets/control-center/10-entry-guest.svg)、
[设备修改后的本地接受与应用结果](../../assets/control-center/02-nodes-access-result.svg)、
[网站证书](../../assets/control-center/09-administration-certificates.svg)。过期的 Web TLS 无法呈现该入口的浏览器管理页；
从其他有效 control 入口或受保护本机 CLI 诊断，不把过期页画成可直接操作的恢复入口。

Administration 的四个文件共用左侧导航、标题基线和表格内边距。续签、添加、撤权和冲突审阅在右侧内容
面板按章节展开。浏览器打开下列 fragment 可查看同页的固定操作/结果场景，按钮链接只是原型
演示；下载控件标明交付对象和认证边界，不生成虚构的证书、CSR、API 地址或可执行命令。

| 视图 | 同页场景 |
|---|---|
| Control nodes | [成员和待加入节点](../../assets/control-center/09-administration.svg) · [按签发者查看同步依据](../../assets/control-center/09-administration.svg#sync) |
| Administrators | [已选公开证书](../../assets/control-center/09-administration-administrators.svg#add) · [验链失败](../../assets/control-center/09-administration-administrators.svg#invalid) · [本地授权结果](../../assets/control-center/09-administration-administrators.svg#added) · [本机补发指引](../../assets/control-center/09-administration-administrators.svg#replace) · [撤销确认](../../assets/control-center/09-administration-administrators.svg#revoke) · [本地撤权结果](../../assets/control-center/09-administration-administrators.svg#revoked) |
| Web certificates | [公开下载](../../assets/control-center/09-administration-certificates.svg#downloads) · [准备续签](../../assets/control-center/09-administration-certificates.svg#renewal) · [绑定请求已生成](../../assets/control-center/09-administration-certificates.svg#request) · [选择签回文件](../../assets/control-center/09-administration-certificates.svg#import) · [导入失败](../../assets/control-center/09-administration-certificates.svg#import-failed) · [预检通过](../../assets/control-center/09-administration-certificates.svg#ready) · [切换后等待浏览器验证](../../assets/control-center/09-administration-certificates.svg#verify) · [新入口验证失败](../../assets/control-center/09-administration-certificates.svg#activation-failed) · [验证成功并退出旧入口](../../assets/control-center/09-administration-certificates.svg#complete) |
| Configuration state | [差异](../../assets/control-center/09-administration-configuration.svg#compare) · [采用 A](../../assets/control-center/09-administration-configuration.svg#review-a) · [采用 B](../../assets/control-center/09-administration-configuration.svg#review-b) · [新冲突需重读](../../assets/control-center/09-administration-configuration.svg#changed) · [A 的本地结果](../../assets/control-center/09-administration-configuration.svg#resolved-a) · [B 的本地结果](../../assets/control-center/09-administration-configuration.svg#resolved-b) · [签发来源](../../assets/control-center/09-administration-configuration.svg#sources) |

当前 `internal/control/static/app.js` 的 `/ssot` 已显示 schema 3 签名事实前沿、成员、管理员、公开网站根的
导入/下载和证书到期信息。网站 CSR 生成、签回叶导入、实际预检/切换、续签及退休已接入正式 Web，完成隔离真实浏览器与生产页面回读，
见[网站证书管理](../progress.md#网站证书的管理页面接线)。生产网站根公开证书和原 CSR 签回叶仍由操作者提供；
页面验收不能抵扣生产网站激活。
管理员本机补发、独立验链锚、普通授信/撤销及生产登录已有验收，
目标原型中的验链/授信合成结果不是已具备该能力的证明；用户已实际完成过管理员包取回、导入及登录
的操作史继续保留，见[管理员交付模型](../operations/admin-access.md)。原型按钮本身不签发证书、不修改现网信任或管理入口；正式实现的具体结果按验收记录判断。

节点详情的加入状态均在同一 SVG 内预览，单独用浏览器打开下面的 fragment 链接；这只是固定场景，
不是页面内的业务状态切换器：

| 同一设备/方式 | 等待或执行结果 | 后续状态 |
|---|---|---|
| new-phone · QR | [等待扫码加入](../../assets/control-center/02-nodes-detail.svg#detail-qr-waiting-overview) | [已加入，运行未报告](../../assets/control-center/02-nodes-detail.svg#detail-qr-joined-overview) |
| new-relay · sh | [等待执行](../../assets/control-center/02-nodes-detail.svg#detail-script-waiting-overview) | [已加入，运行失败回读](../../assets/control-center/02-nodes-detail.svg#detail-script-joined-identity) |
| workstation · SSH | [执行成功](../../assets/control-center/02-nodes-add-ssh-result.svg) · [执行失败](../../assets/control-center/02-nodes-add-ssh-result.svg#ssh-failed) · [结果未确认](../../assets/control-center/02-nodes-add-ssh-result.svg#ssh-unconfirmed) | [已加入](../../assets/control-center/02-nodes-detail.svg#detail-ssh-joined-overview) · [失败后的原次记录](../../assets/control-center/02-nodes-detail.svg#detail-ssh-failed-identity) · [中断后的原次记录](../../assets/control-center/02-nodes-detail.svg#detail-ssh-unconfirmed-identity) |
| control-c · sh | [等待成员签名](../../assets/control-center/02-nodes-detail.svg#detail-control-waiting-overview) | [成员证书已形成](../../assets/control-center/02-nodes-detail.svg#detail-control-joined-overview) |

输入和操作另有同一路由内的状态稿：

- [设备权限编辑](../../assets/control-center/02-nodes-access-edit.svg)：只增加、移除或替换策略，服务自动推导；保存或取消；页面将当前授权与未提交草稿分开。
- [重新添加 access](../../assets/control-center/02-nodes-rejoin.svg)：审阅旧身份删除、新 ID 邀请和重新授予的服务/策略；暂时离线与同事务 resume 不使用此入口。

- [精确 DNS 编辑](../../assets/control-center/05-services-dns.svg)：Access configuration 的 Private DNS 视图，3 个名称共 5 个答案；
  `control.loom` 合并显示两个 serving 入口且只读，printer 保留 LAN IPv4，独立 app 记录默认展开双栈编辑。
- [局域网服务创建](../../assets/control-center/02-nodes-lan-mapping.svg)：设备详情中预选网关的创建表单，只选择网关已认证
  报告的前缀，展示自动分配的等长虚拟前缀和固定网关；创建后进入统一 Services 目录。随后为该 Service 创建 Policy，
  再给访问节点分配策略；映射不绑定全局唯一策略。

以上共 32 张路由页面及补充状态稿，均为可编辑矢量。Live paths 只保留两张稿，对应主页面与设备路径详情；
交付/加入分支及策略创建/编辑也是既有入口的状态，
不增加独立产品导航或权威状态。生成器写入正式 SVG 后须逐图渲染核对，并再次运行
比较文件摘要；只预览临时渲染图不能算更新了 README 引用的原型。程序解析、边界检查和仓库测试通过仅代表
相应检查通过，视觉质量仍需与旧版及目标截图逐项审查，不自动表示用户已经接受该设计。

### 布局与间距

添加、交付、SSH 执行结果、权限编辑与保存反馈、LAN 创建共用页头。面包屑、主标题、副标题与内容面板外沿
左对齐，顶栏到面包屑及副标题到内容面板各留约 24 px。

Add Device 的三种媒介共用居中白底面板，内容宽 880 px，按设备与职责、安装方式、适用的策略授权分区。
SSH 在安装方式下另列目标、安装公钥和检查结果。角色用一行复选框，SSH/sh 用紧凑切换控件，二维码直接显示媒介。
策略使用可搜索、删除和换行的多选标签，下方显示所属服务和规则摘要；有 access 职责时展示该区。
收起的邀请设置紧邻提交区，底部对齐职责与授权摘要、取消及主动作。
策略页的节点限制使用范围模式与标签选择，LAN 固定网关和互联网出口各有对应控件。SVG 表达控件与状态，
搜索、替换、草稿保留、焦点及提交行为见 [Web 控制台投影](web-ui-projection.md#管理页面的分工)。

统一设备详情使用宽 1586 px 的双区布局。270 px 浅色导航与右侧白底内容面板间隔 24 px。
右侧通过贯穿浅色标题带区分设备状态、流量、授权、当前路径、转发与 LAN、身份与操作。状态行等宽，相关动作贴近所属章节。
同一 SVG 按职责显示分区，浏览器独立打开可演示，作为普通图片嵌入时显示默认概览。交付稿的“打开节点详情”
链接定位对应设备，左栏切换保持同一设备与加入状态。授权、配置、runtime 和业务状态仍各自表达，
已有设备的完整 RX/TX 序列保留，撤权/删除放在身份分区。最小检查覆盖添加→交付→对应详情、各状态与分区、
默认/未知 fragment、鼠标与键盘导航、前进/后退、内容边界、图表数据不变与无关原型不变；
核对待加入无授权、control 等待无临时权限、未报告不伪造失败、完成不等于运行、旧交付页引用已清理。
这种页面选择只是 UI 展示，不新增领域、wire、持久或运行时状态。

QR 和脚本交付先呈现二维码或完整命令，再读邀请资料和加入状态。SSH 先显示本次执行结果，
再读邀请、执行与加入证据及获授策略，失败或结果未确认时把继续原邀请作为主动作。权限编辑将选择区与授权前后对比分开；
保存结果先显示本地接受和设备应用，再列授权变更和各项回读。LAN 服务创建依次呈现固定网关和已报告前缀、
地址映射预览、创建后的授权操作。这些流程与添加页共用标题带和底部动作区，面板高度随内容变化。

重新添加和无 admin 私有入口使用纵向布局。Services、Policies、Private DNS 提供目录或记录查询；
Services 与 Policies 的编辑区使用单一主要内容面板，字段与章节平铺。Private DNS、Service 范围及 Probe URLs
使用原详情分区，范围正文按页查看。身份只读，删除操作与主保存按钮分开，当前事实、草稿和待回读结果各有明确状态。
列表和监测页面保留面板式布局。Nodes 在每行并列状态采样条与 RX／TX 小柱图；Topology 增加选中链路
的三项测量，连线数字使用无背景、无边框的纯文字。链路表按链路、当前度量、状态历史、传输历史四列
组织。单向连接为 64 px 一行，并列方向、LinkID、时序和共享发送量。双向连接为 96 px，两个方向
各显示小时采样，共用同一个发送量图。详细统计在悬停和右侧展示。
Live paths 只有两层：服务导航与设备表在同一主页面，切换服务或点击数量仅筛选右侧设备；设备行直接打开路径详情。
详情只读显示已携带的设备/服务，当前路线下以候选/历史页签共用内容区；页签、返回主页面及浏览器前进/后退
保留来源 Service 与筛选。直接打开详情而无来源时，返回该 Service 的全部设备。来源 fragment 只保存导航上下文，
不决定授权、路径或健康。服务导航和右侧设备清单顶部对齐，正式页面中各自按内容确定高度。搜索与快捷筛选共用一行。
目标结果与更新时间相邻，选择设备行可进入详情。路径详情用同一白底面板展示路线、候选及历史图。
Services 与 Policies 共用 300 px 浅底目录、24 px 列间距及白底编辑面板，目录和编辑面板的标题带及顶部对齐。
Service 顶部展示流量范围统计或 LAN 地址映射，名称和单行 Probe URLs 并排编辑，共享影响跟随保存动作。
下方按页签切换适用的 Traffic range、Related policies 和 Saved probe URLs。范围页签保留搜索、导出和预设更新。
Policy 将互联网出口或 LAN 固定网关、
受管入口与中继、规则预览和保存影响分区，删除单独放在底部。
Private DNS 的已保存名称与答案在表中对应显示，草稿在选中行下展开，名称和 LAN 关系位于左列，地址位于右列。
解析观测回读紧随保存区。Device versions、Events 和 Administration 使用对象列表与原位展开内容；
筛选只出现一次，状态、依据和关联入口跟随对应对象，不再旁置通用规则卡。
Administration 的四个视图共用浅底导航面板及单一白底主内容面板，原有表格、续签、授权和冲突审阅
在其内部以章节分隔。无 admin 的私有入口独立展示证书取回、导入和重载，标题与步骤面板共用左边线。
Releases 以验签摘要、三列文件列表、设备应用结果组织，取消把验签与应用混合的步骤进度。
Releases 与 Device versions 的哈希使用 11 px、400 字重和浅灰绿色（目录摘要 10 px），仍可选择和复制完整原值；文件名、普通版本、验签状态与下载操作保持原样。
展开区域使用同一列表的留白或浅底色，不再嵌套面板。

Web 原型共用顶栏及八个一级导航。页面主标题使用 29 px，面板标题使用 16 px，较小的子章节标题保留 14 px。
页面组间距以 8、12、16、24 px 为基准。正文使用系统字体，技术标识保留等宽体，选中行统一使用浅蓝底和蓝色侧线。
16 px 面板和章节标题前放置与内容对应的 16 px 线条 SVG 图标，图文间距为 8 px，图标使用说明文字色。
图标只作装饰，不进入可访问名称或键盘焦点；标题文字、换行及页面操作沿用原行为。

面板沿用当前 Web 界面的贯穿分隔线：48 px 标题栏下的横线连接左右边框，指标栏及已有分栏的竖线
连接上下边框。面板内部的章节线、表头线和行分隔线也延伸到各自容器边缘；文字与控件仍保留内边距。
相邻面板以 16 px 为主要间距，标题线下首个控件至少留 16 px，正文至少留 12 px。
正式 Web 的设备操作和主编辑面板在末行下方留 16 px。折叠行与表格说明使用自身的行内留白。

实时路径、访问配置、发布、事件与管理清单的列表工具使用 36 px 高的控件，同组控件横向间隔 12 px。范围规则、
关联策略和管理详情的单行记录为 36 px，带说明的设备、发布文件、事件、成员和两条答案的 DNS 记录为 56 px。
更多 DNS 答案按内容增高，展开编辑独立占位。
单行值、状态徽标与相邻的双行内容在行内垂直居中。选中背景覆盖完整行高，
不会跨行或与分隔线错位。Events 的筛选工具栏、设备列表、签名事实、发布表格及表单页均按此核对，
表格底部说明使用独立空间。正式 Overview 的拓扑与设备表共用左列，其余面板共用右列，两列间距为 16 px。
各列独立堆叠，面板随内容确定高度，设备表使用等高行。近期事件使用 Events 的
同一批合成记录和截至时间，显示最近一小时内最新三条的接收时间。

原页面图形、文字、柱状图与坐标轴保留为 SVG 元素；新版地球以 Canvas 绘制陆地点阵，
前景保留原节点、LinkID、路径的 SVG 身份和命中交互。正式文件须逐页渲染，检查正文与徽标对齐、
行距、内边距、分隔线、SVG 边界、图例和节点标签；几何检查不能代替视觉复看。
现行 SVG 画布统一为 1586 px 宽，高度保留各页主要内容与操作所需空间。同页详情和结果共用对应视图画布，
Live paths 的服务切换、设备筛选及候选和历史仍由两张原型承载。脚本交付稿为完整命令和后续入口留出空间。

检查历史与原型修订范围统一记录在[实施状态](../progress.md#文档与原型审查记录)。

Web 原型呈现现行模型目标，不表示当前 SPA、控制协议或生产切换已经完成。后续开发以正式私有 Web 入口
提交 operation、control 持久接受、运行端消费和浏览器回读验收；不能以 SVG、Chrome fixture 或端口可达代替。
