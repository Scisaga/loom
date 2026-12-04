<p align="center">
  <img src="assets/loom-logo-v4.svg" width="180" alt="Loom logo">
</p>

<h1 align="center">Loom</h1>

<p align="center">基于 WireGuard、Hysteria2 和 sing-box 的组网与选路工具。</p>

Loom 的控制、Enrollment、客户端运行和界面以[同一套设计](docs/README.md)为准。
正式业务链的实施与验收进度见[实施状态](docs/progress.md)。

第 191 代签名目录提供 Android 0.5.42（版本码 51）和 Windows 安装版 0.13.191。
Windows 安装版、Portable TUN 和 Portable Mixed 均提供 x64 与 ARM64 包。
[下载页](https://control.loom/releases) · [发布与验收记录](docs/progress.md#android-和-windows-固定出口路径界面发布)

## 产品模型

Loom 管理可组合承担 `access`、`forward`、`internet_egress`、`control` 职责的节点，以及不受管的目标地址。
最终出口是路径上的位置，不是节点类型。
客户端可以启用多个获授的互联网 Service，每项选择一条获授的 Policy。Service 管理显式的流量范围和独立的探测网址，
每台设备最多启用一个空范围兜底服务。access 自动选入口，forward 在相同 Policy 与最终出口约束内继续选路。
固定出口允许经 WG 或 Hy2 一跳直达，也允许通过不同中继到达同一出口。连接可分配到不同路径，单条连接也可使用多条路径。
授权配置与当前可用性分开：实际 transport 或业务结果才产生 `available / unavailable / unknown`。
认证的 `.loom` 精确记录提供私有名称；有 `forward` 职责的节点可在 control 授权后共享等长虚拟前缀映射的局域网。

控制面用一套模型处理单个或多个 control 成员：普通签名事实最终一致，control 成员变更由旧成员多数签名。
设备通过受限 bootstrap tunnel 和私有认证通道加入、取得配置并上报；
公网 Nginx 只提供伪装网站和明确认证为公开的通用不可变制品。

## 界面

控制面 Web 包含 Overview、Nodes、Topology、Live paths、Services、Policies、Releases、Events 与 Administration。
Android 和 Windows 提供原生页面、配置选择与实际路径显示。界面从认证状态和真实运行结果单向投影；
业务验收状态见[实施状态](docs/progress.md)。下列 Web 图片是现有设计资产，部分旧字段和流程须按当前模型修订；
与当前浏览器页面的差距见[原型对照](docs/clients/prototype-review.md)。
[服务管理](assets/control-center/05-services.svg)统一包含互联网与[局域网服务](assets/control-center/05-services-lan.svg)，
[策略管理](assets/control-center/06-policies.svg)为一个固定服务定义可复用的访问规则；
[添加设备](assets/control-center/02-nodes-add-ssh.svg)先多选角色：纯 access 使用[二维码](assets/control-center/02-nodes-add-qr.svg)，
含其他角色使用 SSH 或 [sh 脚本](assets/control-center/02-nodes-add-script.svg)。包含 access 时可授权策略集合，
客户端按服务启用并选择策略。设备详情管理可选集合，共享规则在策略页[创建](assets/control-center/06-policies-new.svg)、复制或编辑。
[统一设备详情](assets/control-center/02-nodes-detail.svg)按组合角色展示服务权限、当前路径、转发资源、
共享 LAN 和重新添加入口，并保留独立的 RX／TX 历史；缺失观测以空档或 `unknown` 表示。
添加后分别显示 [SSH 执行结果](assets/control-center/02-nodes-add-ssh-result.svg)、
[带 URL 的安装命令](assets/control-center/02-nodes-add-script-delivery.svg)或[二维码](assets/control-center/02-nodes-add-qr-delivery.svg)；
等待执行、成员签名、加入完成及实际运行结果都在同一节点详情中回读，不另设 enrollment 进度页。
总览与拓扑共用[一体点阵地球交互原型](assets/control-center/03-topology-globe.html)，支持拖动旋转、
滚轮缩放和四角信息悬放；保留 24 小时传输柱状图。下列 SVG 中的双圈仅作原页面内容基线，
地球部分以交互原型为准。
实时路径只保留两层、两张原型：[服务与设备](assets/control-center/04-live-paths.svg) →
[设备路径详情](assets/control-center/04-live-paths-detail.svg)。左侧选服务，右侧直接显示对应设备，
切换服务和筛选都在同页完成；点击设备查看路线、度量、候选与历史，异常和 LAN 沿用同一详情布局。

<p align="center">
  <img src="assets/control-center/01-overview.svg" width="100%" alt="Loom 控制中心目标总览原型">
</p>

| 拓扑页面基线（地球见上方交互原型） | Service 管理 |
|---|---|
| ![Loom 拓扑页面基线](assets/control-center/03-topology.svg) | ![Loom Service 设计资产，字段待按当前模型修订](assets/control-center/05-services.svg) |

### 客户端当前路径

连接页按服务展示固定出口、活跃路径数和逐路有效流量。Android 手机在路径条目右侧分两行显示下行和上行，
平板与 Windows 将上下行并排分列。流量读数使用蓝紫色和常规字重。连接数、补发字节和完整节点链可在详情查看。

Windows 支持在同一面板展开详情。示例图由原生客户端使用四条合成路径渲染。

<p align="center">
  <img src="clients/windows/testdata/ui-golden/connected.png" width="876" alt="Loom Windows 当前路径，四条线路分别显示下行和上行">
</p>

[Windows 路径详情](clients/windows/testdata/ui-golden/path-expanded.png) · [Android 与 Windows 原生场景](docs/clients/prototype-review.md#固定出口的当前路径)

<p align="center">
  <img src="clients/android/app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/connectionFixedPaths_connection-fixed-paths_19522f27_0.png" width="300" alt="Loom Android 手机当前路径，上下行分两行显示">
  <img src="clients/android/app/src/screenshotTestDebug/reference/io/github/scisaga/loom/HomeScreenshotTestKt/connectionFixedPathsTablet_connection-fixed-paths-tablet_be5ea333_0.png" width="640" alt="Loom Android 平板当前路径，分列显示四条线路的上下行">
</p>

两端的可编辑原型按原生布局整理。浅色使用暖白，深色使用石墨灰，主操作和选中项使用从蓝紫色 `#6061B6` 派生的配色。Loom 图标保留品牌紫，Windows 外框另表达目标圆角。
Windows 连接页可对照[浅色稿](assets/client/windows/connected.svg)与[深色稿](assets/client/windows/connected-dark.svg)。
Android 提供[浅色连接页](assets/client/android/connection-connected-auto.svg)、[深色连接页](assets/client/android/connection-connected-auto-dark.svg)和[手机与平板原型索引](assets/client/android/index.html)。

## 设计与操作入口

- [设计文档与阅读顺序](docs/README.md)
- [统一契约](docs/core/current-contract.md)
- [控制权威模型](docs/core/control-model.md)
- [Enrollment 与 Endpoint 模型](docs/core/enrollment-endpoint-model.md)
- [客户端运行与选路模型](docs/clients/client-runtime-model.md)
- [Linux 客户端安装与安全暂停](docs/operations/linux-client-install.md)
- [Windows 客户端](clients/windows/README.md)和 [Android 客户端](clients/android/README.md)
- [实施状态](docs/progress.md)

模型与实现中的错误修订同一现行契约；协议或版本变更须由用户明确提出。

## 本地开发检查

需要 Go 1.27 或更高版本。修改相关功能后先运行对应测试；提交前执行：

```bash
go build ./...
go test ./...
go vet ./...
git ls-files --cached --others --exclude-standard -z -- '*.go' | xargs -0 gofmt -l
python3 scripts/check_repository_safety.py
git diff --check
```

Linux access/hybrid 的宿主初始 network namespace TUN 目前受安全门禁阻止。不要启用本机
`loom-client.service`；隔离方案和验收要求见[宿主网络事故记录](docs/incidents/2026-09-21-host-network-takeover.md)。

## 许可证

Loom 自有代码采用 [Apache License 2.0](LICENSE)，版权声明见 [NOTICE](NOTICE)。第三方组件保留各自许可。
Windows 外部签名计划见 [Code signing policy](docs/operations/code-signing-policy.md)。
