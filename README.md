# EasyConnect Rust

[![Build and release](https://github.com/class-undefined/easy-connect/actions/workflows/build.yml/badge.svg)](https://github.com/class-undefined/easy-connect/actions/workflows/build.yml)

独立的 EasyConnect 兼容 Rust 客户端，提供 **GPUI 桌面窗口、系统托盘、TUN 和命令行**，支持 macOS 与 Windows 桌面，以及 Linux CLI/TUN。运行时不依赖官方 APP、后台、Docker 或虚拟机。

界面采用紧凑间距、直角控件、状态摘要和事件日志，支持 URL 和账号密码。记住密码使用 **macOS 钥匙串 / Windows 凭据管理器**，配置 JSON 不存密码。连接成功后自动隐藏至托盘并保持连接；关闭窗口或在 macOS 按 **⌘W** 也会隐藏至托盘 / 菜单栏。托盘支持显示窗口、断开和退出。

这是第三方兼容客户端，并非深信服官方软件。协议引擎和许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 软件截图

以下为 macOS 桌面界面。截图使用虚构账号、示例域名和文档示例 IP，连接状态与资源列表均为演示数据。

| 登录界面 | 连接后的资源界面 |
|:---:|:---:|
| <img src="docs/screenshots/login.png" alt="EasyConnect 登录界面，展示示例网关和账号" width="400"> | <img src="docs/screenshots/resources.png" alt="EasyConnect 已连接界面，展示两组示例资源" width="400"> |

## 下载与桌面使用

从 [Releases](https://github.com/class-undefined/easy-connect/releases) 下载对应平台：

| 平台 | 架构 | 产物 |
|---|---|---|
| macOS | Apple Silicon / Intel | DMG，内含 EasyConnect Rust.app |
| Windows | x86_64 / aarch64 | ZIP，内含桌面、CLI 与对应架构的 wintun.dll |
| Linux | x86_64 / aarch64 | TAR.GZ，内含 CLI、systemd 服务和安装脚本 |

macOS 将应用拖入 Applications；Windows 解压后运行 `easy-connect-gui.exe`，保持 CLI 和 `wintun.dll` 在同一目录。

1. 打开应用后自动准备后台服务；首次安装或版本升级时，按系统提示授权管理员权限。底部显示准备进度，完成后提示 **连接环境已就绪**。
2. 输入网关 URL、VPN 账号密码（支持密码显隐切换与回车直接连接）。
3. 点击 **连接**，自动导入资源网段和 DNS；若网关启用图形验证码、短信验证码、动态口令或挑战认证，桌面与命令行均支持交互验证、刷新/重发及随时取消。连接中，原按钮变为 **取消连接** 并即时中断等待。
4. 默认记住密码，保存在 macOS 钥匙串 / Windows 凭据管理器。取消勾选会删除已保存的系统凭据，并关闭自动登录。
5. 默认启用 **启动时自动登录**，可取消勾选，下次打开 GUI 时自动连接已保存的账号；不会重复连接已有会话，也不自动重试失败登录。

连接成功后，主窗口自动收起至托盘 / 菜单栏。从托盘选择 **显示 EasyConnect** 可重新打开，窗口显示隧道摘要（网卡、分配 IP、路由数、资源数），按服务器分组列出资源名称、地址和端口（点击资源地址可复制），并提供 **断开连接** 按钮；连接保持期间不会再次自动收起。资源目录来自当前登录会话；目录或字段过长时，会提示已简化显示。断开后恢复登录表单。

事件日志按本地时间记录到秒（`YYYY-MM-DD HH:mm:ss`），默认**最新在前**并采用**按需分页加载**（默认加载最新 50 条，可按需加载更早记录），支持鼠标滚轮和滚动条浏览、跨行选择、一键复制及 Ctrl+C / ⌘C 复制；主窗口顶栏与失败提示条均可直接打开日志窗口。自动重连保留此前的日志，并记录重试次数和结果。展开或收起高级设置时，网关、账号和密码输入框保持相同宽度。

底部显示连接状态、应用版本和连接环境就绪提示。**高级设置**提供 Tailscale 客户端模式、修改密码和保存设置；**日志**和**关于**从菜单打开。macOS 提供原生应用、连接、编辑和窗口菜单。macOS / Windows 托盘也可打开主窗口、日志、关于及检查更新。

高级设置中的 **Tailscale 客户端模式**用于访问已部署的子网出口。可填写出口主机名或 Tailscale IP，也可留空自动检测。开启后，应用接收已批准的 IPv4 子网路由，停用本机 VPN 自动登录，并将连接按钮改为检查 Tailscale 状态。客户端模式不安装或查询本机 VPN 后台，也不读取 VPN 密码。关闭时恢复开启前的子网路由接收设置。桌面客户端首次连接时自动获取并保存网关证书指纹，按 HTTPS 地址和端口分别固定；后续连接校验已保存的证书，证书变化会拒绝连接。首次获取采用首次使用信任（TOFU），无法独立验证首次连接的网关身份。命令行仍可使用 `--cert-sha256` 显式指定指纹。

客户端通过隧道心跳和独立会话续期维护连接，约每 5 秒查询续期；续期中断时在剩余有效期和 60 秒响应预算内恢复原会话。通道故障时检查当前会话并尝试恢复。后台管理的连接在网络恢复耗尽或会话超时后，先清理旧隧道，再自动重新登录并建立连接；重试间隔依次为 3、5、10、20、30 秒，此后每 30 秒重试网络故障。界面显示“正在重连”，可以随时取消。初次登录失败、密码或证书错误、顶号、管理员断开、访问时段限制和会话切换均停止重试并等待手动处理。

自动重连只在手动连接成功后启用，使用当前连接在后台内存中的凭据；取消、断开或退出会清除这份凭据，不写入磁盘。手动断开和退出也会取消待执行的重连。

续期兼容 macOS 官方 7.6.7 的 TIMQ/ACKQ 协议：该独立旧式 TCP 通道会明文传送会话 ID，且没有服务器身份校验；HTTPS 证书固定和数据面 TLS 不能保护它。服务器要求替换会话 ID 时，客户端会整体断开并提示重新连接；暂不支持透明切换到新会话。实现与实网验证边界见 [会话续期记录](docs/session-renewal-tasks.md)。

默认在启动时、之后每 12 小时检测本仓库最新正式 GitHub Release，可关闭自动检测或手动检查。发现新版后，点击 **一键更新**，应用会下载当前系统和架构的安装包，显示进度并校验 SHA-256。macOS 还会检查应用签名、标识和版本。

更新检查、校验文件和安装包下载会自动识别 macOS / Windows 的系统 HTTP / HTTPS 代理，以及 `HTTPS_PROXY` / `ALL_PROXY` 等代理环境变量，支持 HTTP、HTTPS 和 SOCKS 代理，并遵循 `NO_PROXY` 排除规则。修改系统代理后重新检查或重试更新即可生效。VPN 网关登录和隧道仍保持直连。

安装前会断开 VPN 并等待清理完成，再退出应用、替换文件并启动新版。macOS 一键更新将应用替换和后台服务升级合并到同一次管理员授权，新版启动后无需再次授权。下载或校验失败时保留当前应用；文件替换失败时尝试恢复旧版，并提供重试和手动下载入口。Windows 更新只替换安装包管理的文件，保留安装目录中的其他文件。

一键更新从 0.4.7 起提供。旧版用户需要先手动安装一次 0.4.7 或更新版本。关于页显示开发者“野漫横江 / class-undefined”。macOS / Windows 发布包同时包含 CLI 和 GUI。

**后续连接无需重复输入 sudo / UAC 密码**。应用自动检查后台版本；新版启动时先断开旧连接并等待清理完成，再更新并启动匹配版本的后台服务。安装或更新时仍需系统管理员授权，无需手动管理后台服务。准备失败时显示原因和重试入口，不会反复弹出授权框。桌面以普通用户运行；后台不保存 VPN 密码到磁盘。

macOS 升级会等待旧 launchd 作业注销、旧进程退出，再替换后台程序。短暂的注册冲突会在同次授权中有限重试；最终失败会保留系统退出码和错误原因。

macOS 首次安装后台服务只需一次管理员授权，之后由系统在开机时自动启动，正常重启和连接无需再次输入系统密码。已安装的同版本后台暂不可用时，应用最多等待 30 秒恢复；仍不可用则显示错误，不会自动重装或在每次打开时弹出授权框。若在系统设置中关闭了后台运行，请重新启用，或点击 **重试** 手动修复（修复可能需要管理员授权）。手动换装新版时，首次启动仍可能需要一次后台升级授权。

macOS 发布包使用 `class-undefined` 自签名代码签名证书（非 Apple Developer ID，未公证）；Windows 应用未做商业代码签名，Wintun 使用上游已签名驱动。首次打开需按系统提示允许运行。

## 命令行

通常只需 URL，不需要配置文件：

```sh
easy-connect connect --gateway https://vpn.example.com/
easy-connect resources --gateway https://vpn.example.com/
```

账号密码在本机隐藏输入。安装后台后，普通用户 TUN 连接委托给服务。未安装服务时，macOS / Linux 使用 sudo，Windows 在管理员终端连接。Linux 使用 systemd 直接运行 CLI，部署见 [Linux 与 Tailscale 子网共享](docs/linux-tailscale.md)。

macOS 命令行一次性安装：

```sh
sudo easy-connect install-service --owner "$(id -u)"
```

macOS launchd 标签为 `com.easy-connect.service`，Windows SCM 服务为 `EasyConnectRust`。macOS 使用受保护 Unix socket 并验证服务端 root 身份；Windows 检查监听 PID 与 SCM 一致。随机挑战和双向 HMAC 在传输密码前验证后台身份。凭据通过本地 IPC 和工作进程标准输入传递，不出现在进程参数里。

高级配置与 SOCKS5：

```sh
easy-connect init --gateway https://vpn.example.com --output config/local.json
easy-connect connect --config config/local.json --mode socks
curl --socks5-hostname 127.0.0.1:1080 https://INTRANET_HOST/
```

`--config` 和 `--gateway` 二选一，可调整 MTU、DNS、路由及端点。后台代理使用网关默认参数；手动路由配置需直接在管理员终端运行。其他自签名网关用 `--cert-sha256` 指定已核对的指纹，不自动信任新证书。

脚本可通过 `--credentials-stdin` 安全输入两行账号、密码并关闭输入，不要把明文密码写进 shell 历史或仓库。

## TUN 与路由

TUN 转发 IPv4 TCP、UDP、ICMP，普通应用无需配置代理：

```sh
ping INTERNAL_GATEWAY_IP
curl https://INTRANET_HOST/
```

macOS 使用 utun，Windows 使用 Wintun，Linux 使用 `/dev/net/tun`。外层服务器和物理下一跳被排除，避免递归隧道。安装及登记 DNS 后核验路由，运行中每 3 秒恢复丢失的自有路由，不覆盖其他出口。退出清理路由、DNS 和网卡。

macOS / Windows 的内网域名使用静态 DNS 表或网关 DNS。Linux 当前只处理 IP 资源，不设置 DNS。macOS 使用临时 SystemConfiguration，Windows 使用带进程标记的 NRPT，工作进程结束后后台清理。DNS 的 IPv4 结果按需添加主机路由。不支持 IPv6，内网 AAAA 查询返回空结果。

管理员终端可运行无需 VPN 账号的网卡自测：

```sh
easy-connect tun-self-test
```

它创建临时 TUN 和测试路由，反射系统 ping 检查内核收发，完成后清理，不连接 VPN 网关。

## 构建与发布

需要 Rust 1.94.1 和平台 SDK：macOS Xcode/Command Line Tools；Windows Visual Studio C++ 工具和 Windows SDK。

```sh
cargo build --locked --release --features desktop --bins
cargo test --locked --features desktop --lib
cargo clippy --locked --features desktop --bins -- -D warnings
```

GPUI 0.2.2 使用运行时 Metal 着色器编译，避免独立 Metal 编译工具依赖。仅构建 CLI 可省略 `--features desktop`。

Linux 构建使用 `cargo build --locked --release --bin easy-connect`。Actions 在 main/PR 上验证并打包六种平台与架构组合；推送 `v*` 标签，全部构建成功后自动发布 Release、DMG/ZIP/TAR.GZ 和 SHA-256 清单。Windows 固定下载 Wintun 0.14.1 并验证 SHA-256。产物包含项目、上游和依赖许可证。

## 验证范围

- 已在 M7.6.7R1 网关验证账号密码登录、资源读取、macOS TUN 与内网 ICMP。
- 路由曾在启动后丢失，已加入核验和恢复；新会话已确认完整自动路由，无需手动添加。
- macOS 桌面已启动并完成 GPUI/托盘初始化，密码存储与服务安装需用户本机操作。
- 0.4.6 的取消、资源展示和会话结束逻辑参考已安装的官方 EasyConnect 7.6.7 Web SDK。已用模拟响应验证状态转换；首次升级和真实顶号仍需在测试环境验收。
- Windows 双架构由原生 GitHub runner 编译；x86_64 已通过静默 SOCKS 检查，并由用户通过桌面测试版确认内网访问恢复。ARM64 仍需实机验收。Windows 路由修复和验证范围见 [连接维护记录](docs/connection-maintenance.md)。
- Linux x86_64 已在 Ubuntu 24.04 验证 TUN、SNAT、systemd 与 Tailscale 子网共享，并从 macOS 验证实际 TCP/UDP 连通。Linux ARM64 已加入 CI，实体机器验证待完成。
- 不支持 SSO（微信/企业微信/域单点登录）、硬件特征码/证书认证、旧版四通道自动降级或 IPv6。
- 示例证书指纹由网络观测取得，仅绑定对应 IP 和端口，尚未管理员独立核对；证书变化会拒绝连接。

授权、端口及 ICMP 是否允许仍由网关和目标决定。不会自动停止官方连接，对照测试前请自行断开官方连接。

## 密码策略与改密

兼容网关的临近过期提醒、密码过期和首次强制改密。强制改密时暂停建隧道，桌面端自动弹出修改密码窗口（同时在主窗口展示修改入口）；也可从菜单栏或高级设置主动修改。改密与登录一致，支持图形验证码、短信验证码、动态口令及挑战认证。修改成功后同步保存的密码，再重新连接。GUI 修改前需先断开现有连接。

```sh
easy-connect change-password --gateway https://vpn.example.com/
```

命令会分别询问当前密码、新密码和确认密码，不接收明文密码参数。协议依据及验证范围见 [密码策略兼容](docs/password-policy.md)。

## macOS 签名

本地打包默认使用有效签名身份 `class-undefined`（SHA-1 `16CA7F918F2452512BEC526ECFF8561349493198`）。CLI、GUI 与 `.app` 分别签名并严格验证。可用 `MACOS_SIGNING_IDENTITY` 指定其他身份。

GitHub Actions 从 `MACOS_CERTIFICATE_P12`（加密 P12 的 Base64）和 `MACOS_CERTIFICATE_PASSWORD` Secrets 导入临时钥匙串，签名后删除。PR 构建使用 ad-hoc 签名，不读取签名私钥；main / tag 发布构建必须使用配置的证书。
