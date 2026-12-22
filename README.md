# clash-rs

一个用 **Rust** 编写的、Clash 配置兼容的代理内核，支持 **Linux 命令行**与 **Android AAR（JNI）** 两种形态，可以作为 Android VPN 内核接管整机 TCP/UDP 流量。

对标 FlClash 新版采用的 Rust 内核思路：把「壳」（UI）与「芯」（代理核心）分离，`clash-rs` 就是那颗「芯」——纯 Rust、异步（tokio）、无 UI 依赖、无 GC，空闲内存约 3.5 MB（同机实测约为 Go 版 mihomo 的 1/12）。

## 特性

| 模块 | 已实现 |
|------|--------|
| 入站 | mixed 端口：**SOCKS5**（CONNECT + **UDP ASSOCIATE**）、**HTTP**（CONNECT 隧道 + 普通 GET/POST 代理）、**TUN**（Android VpnService fd，smoltcp 用户态 TCP/IP 栈，完整 TCP + UDP/DNS 转发） |
| 出站 | **DIRECT** / **Shadowsocks(AEAD)** / **VMess(AEAD)** / **VLESS** / **Trojan** / **SOCKS5** / **HTTP** |
| TLS | rustls + webpki-roots，`tls` / `sni` / `skip-cert-verify`，支持 VMess/VLESS/Trojan 叠加 TLS |
| DNS | 内置 UDP DNS 服务器，**fake-ip**（198.18.0.0/16 映射与域名还原）、上游转发、`fake-ip-filter` |
| 路由 | `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN-REGEX` / `IP-CIDR` / `GEOIP` / `GEOSITE` / `DST-PORT` / `SRC-IP-CIDR` / `MATCH` + `REJECT` |
| 代理组 | `select` / `url-test` / `fallback`（当前取首成员） |
| Android | `cargo-ndk` 编出 arm64-v8a / armeabi-v7a / x86_64 的 `libclash_rs.so`，配 `ClashRs.java` + `ClashRsVpnService.java` 打包成 AAR |

## 架构

```
入站 ──► mixed(SOCKS5/HTTP) / TUN(fd: smoltcp TCP + UDP) / DNS(udp)
                │  解析目标 Target（TUN 经 fake-ip 还原域名）
                ▼
            Router 规则路由（含 GEOSITE / DST-PORT / SRC-IP-CIDR / REJECT）
                │  命中规则 → 出站名 / 组名
                ▼
            proxy::resolve_groups
                ▼
            outbound::connect_outbound ──► TLS 层（可选）
                │  明文流 / SS 加密隧道 / VMess AEAD 隧道
                ▼
            双向字节转发
```

TUN 链路：

```
App 原始 IPv4 包 ──► tun fd ──► TunDevice(rx)
    ├─ TCP: SYN 分配 TcpSocket ──► smoltcp ──► bridge 任务 ──► Core::connect_target
    └─ UDP/DNS: fake-ip 还原 ──► UdpSessions ──► 上游 UDP
                                      │
回包 ◄── tun fd ◄── TunDevice(tx) ◄────┘
```

```
src/
├── lib.rs              # 库入口：C ABI + Android JNI + 生命周期管理
├── main.rs             # CLI 入口
├── core.rs             # 核心调度
├── config/             # Clash YAML 解析
├── dns/                # 内置 DNS 服务器 + fake-ip 映射表
├── inbound/            # socks5.rs（含 UDP ASSOCIATE）/ http.rs
├── outbound/           # direct / shadowsocks / vmess / vless / trojan / socks5 / http / tls
├── router/             # 规则路由（geoip.rs + geosite.rs）
├── tun/                # Android VpnService fd 接管；tcp.rs（smoltcp 用户态 TCP/IP 栈）
├── udp/                # UDP 会话表与回包投递
└── proxy/              # 代理组解析
```

## 命令行构建与运行

```bash
cargo build --release
./target/release/clash-rs config.example.yaml
```

系统代理设为 `127.0.0.1:7890`（HTTP / SOCKS5 均支持）。

## Android AAR 构建与接入

```bash
export ANDROID_NDK_HOME=/opt/android-sdk/ndk/26.1.10909125
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o android/jniLibs build --release
javac --release 8 -d android/build/classes android/src/com/github/clashrs/*.java
jar cf android/build/classes.jar -C android/build/classes .
# 将 AndroidManifest.xml、classes.jar、jniLibs/ 打包为 AAR
```

方式一：直接用 AAR 内置的 `ClashRsVpnService`（已声明权限与 intent-filter）：

```java
Intent intent = VpnService.prepare(context);
if (intent != null) { startActivityForResult(intent, 1); }
else {
    context.startService(new Intent(context, ClashRsVpnService.class)
            .putExtra("config", yamlConfig));
}
```

VPN 配置中 DNS 为 `10.0.0.1`，因此 YAML 里启用内置 DNS 并监听 `10.0.0.1:53`：

```yaml
dns:
  enable: true
  listen: 10.0.0.1:53
  fake-ip: true
```

方式二：自己实现 VpnService，只调 JNI 桥接：

```java
int port = ClashRs.start(yamlConfig);                       // 仅 mixed 端口
ParcelFileDescriptor pfd = builder.establish();
int port = ClashRs.startWithTun(yamlConfig, pfd.getFd());   // 同时接管 VPN 流量
ClashRs.stop();
```

## 作为 Mihomo Proxy 的可选内核（v0.4.0+）

内核已适配 Mihomo Proxy 的外部内核契约，作为**预置内核**打包进 App，与内置 mihomo 并存、随时点选切换：

- CLI：支持 `-d <dir> -f <yaml>` 与 `-v`（版本探测）
- TUN：从配置 `tun.file-descriptor` 接管 Android VpnService 的 fd 3
- 控制接口：实现 `external-controller` + `secret` Bearer 鉴权，兼容 `/version`、`/configs`、`/connections`、`/proxies`、`/rules`、`/proxies/<name>`（PUT/POST 切组）、`/proxies/<name>/delay`
- 容错：订阅中未支持的协议/代理组降级跳过，不影响整份配置加载

编译成 Android arm64 ELF 并打包预置：

```bash
export ANDROID_NDK_HOME=/opt/android-sdk/ndk/26.1.10909125
cargo ndk -t arm64-v8a build --release --bin clash-rs
gzip -9 -c target/aarch64-linux-android/release/clash-rs > preset/clash-rs.gz
```

## 已验证

- **VMess KDF**：与 Xray-core `proxy/vmess/aead/kdf.go` 生成的官方向量逐字节一致
- **端到端（mixed 端口）**：HTTP 普通代理 / SOCKS5 TCP / SOCKS5 UDP ASSOCIATE / DNS fake-ip / REJECT 规则全部通过
- **真实 TUN 端到端（Linux tun0 路由）**：App socket → tun0 → smoltcp TCP → 规则路由 → SOCKS5 出站 → HTTP 200；单连接、串行 5 连接、4 并发连接全部通过，socket 池正常回收；同时 DNS fake-ip 与 UDP 路径不受影响
- **单元测试**：13 项通过（规则解析、GeoIP、GEOSITE、DNS、TUN 包、TCP SYN 解析、UDP 头、VMess KDF 等）
- **Android 交叉编译**：三个 ABI 全部通过，JNI 符号 `Java_com_github_clashrs_ClashRs_*` 完整导出

## 已知边界与待办

- `url-test` / `fallback` 暂取首成员，未做真实延迟测速。
- `select` 组可通过 `PUT /proxies/<name>` 切换，`url-test` / `fallback` 仍取首成员。
- `GEOIP` 使用内置粗粒度 CN 网段，精确分流需接入 maxminddb。
- smoltcp 的 TCP 拥塞控制为默认 Reno 简化实现，极端高丢包场景不如内核协议栈。
- 出站暂不支持 Hysteria2 / WireGuard / Reality / SS UDP 等。
- 许可证：GPL-3.0。
