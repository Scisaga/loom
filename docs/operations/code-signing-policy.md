# Code signing policy

Loom 自有代码使用 [Apache License 2.0](../../LICENSE)。Windows 发行的
[SignPath Foundation](https://signpath.org/) 开通史、仓库接线、逐次批准和具体制品的签名结果
分别核对，未签名的包继续标为预览版。本页规定交付边界，不构成已签名或已完成客户端
业务验收的证明；当前进度见[实施状态](../progress.md)。

## 范围与来源

签名范围为 Loom 自己维护的 Windows 客户端 EXE 和 MSI。提交给 SignPath 的产物
须来自当前服务器上的精确仓库提交和可回读的构建制品；源码、构建和制品判断不转移到第二套
开发环境。当前源码没有可执行的外部签名提交接线；这不否定操作者已确认的提供方开通史。
本机证书库为空、旧 issue 或缺少本地提交配置，都不能据此判断云端账户没有开通。
接入时须证明签名请求与这份已验证制品的摘要绑定，并在签名后重新验证文件，再生成下载
校验清单。不能用另一次 runner 构建的文件替换已验收制品。当前可定位的接线与实际结果见
[实施状态](../progress.md)；这一步缺条件不阻塞原有清单验签、未签名预览包或 VM 功能验收。

sing-box 和 Wintun 随包保留各自许可及来源记录。Loom 修订的 sing-box 必须绑定原上游版本、
实际补丁和构建字节，不能称为未修改上游原件；Wintun 保持其发布者原签名，不以 Loom 签名替代。sing-box 使用 GPL-3.0-or-later；官方 Wintun DLL 使用其单独的
预编译许可。Loom 的 Apache-2.0 许可不改变这些条件；Wintun 在 SignPath 申请中的
可接受性须另经审核。

## 维护与批准

仓库维护者 [Scisaga](https://github.com/Scisaga) 负责提交代码、审查外部贡献和
批准发行签名。正式启用前须在 SignPath 配置实际批准人，为参与签名的 GitHub 和
SignPath 账号启用 MFA。每个正式发行版本的签名均须由维护者人工批准。

## Privacy policy

用户通过邀请选择加入的网络。Windows 客户端通过受限 bootstrap tunnel 和私有认证设备通道
交换加入信息、获取认证配置，并在数据面运行期间发送签名健康报告。报告包含设备身份、
时间、已应用配置标识、健康结果和诊断类别；探测响应正文不进入报告。
设备私钥在本机生成并由 Windows DPAPI 保护。

应用流量、DNS 和健康探测按所加入网络的签名配置及用户的出口偏好处理。
所选控制面、DNS、代理和目标服务的运营方可能处理相关请求，其数据处理规则
由相应运营方提供。SignPath 用于构建期间的签名，客户端不向其上报运行信息。

Installed 版创建 Windows 服务和受限机器状态目录，连接时创建 TUN 接口及路由。
通过 Windows 已安装应用界面卸载会停止服务并移除活动路由，保留受保护身份供
重装使用。需要清除身份时，在客户端断开后确认“删除本机 Device”。
Portable TUN 在连接期间接管配置范围内的流量；Portable Mixed 供显式配置代理的应用使用。

## 提供方声明

只有获得 SignPath 接纳并实际启用签名后，发行页才使用以下声明：

Free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

申请条件见 [SignPath Foundation terms](https://signpath.org/terms)。
