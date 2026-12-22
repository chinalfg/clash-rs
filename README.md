# clash-rs

一个用 **Rust** 编写的、Clash 配置兼容的代理内核，支持 **Linux 命令行**与 **Android AAR（JNI）** 两种形态。

对标 FlClash 新版采用的 Rust 内核思路：把「壳」（UI）与「芯」（代理核心）分离，`clash-rs` 就是那颗「芯」——纯 Rust、异步（tokio）、无 UI 依赖，无 GC，空闲内存约 3.5 MB（同机实测约为 Go 版 mihomo 的 1/12）。

## 特性

| 模块 | 已实现 |
|------|--------|
| 入站 | mixed 端口：**SOCKS5**（CONNECT + **UDP ASSOCIATE**）、**HTTP**（CONNECT 隧道 + 普通 GET/POST 代理）、**TUN**（Android VpnService fd） |
| 出站 | **DIRECT** / **Shadowsocks(AEAD)** / **VMess(AEAD)** / **VLESS** / **Trojan** / **SOCKS5** / **HTTP** |
| TLS | rustls + webpki-roots，`tls` / `sni` / `skip-cert-verify`，支持 VMess/VLESS/Trojan 叠加 TLS |
| DNS | 内置 UDP DNS 服务器，**fake-ip**（198.18.0.0/16 映射与域名还原）、上游转发、`fake-ip-filter` |
| 路由 | `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN-REGEX` / `IP-CIDR` / `GEOIP` / `GEOSITE` / `DST-PORT` / `SRC-IP-CIDR` / `MATCH` + `REJECT` |
| 代理组 | `select` / `url-test` / `fallback`（当前取首成员） |
| Android | `cargo-ndk` 编出 arm64-v8a / armeabi-v7a / x86_64 的 `libclash_rs.so`，配 `ClashRs.java` 打包成 AAR |

## 架构

```
入站 ──► mixed(SOCKS5/HTTP) / TUN(fd) / DNS(udp)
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
├── tun/                # Android VpnService fd 接管与 IP 包解析
├── udp/                # UDP 会话表与回包投递
└── proxy/              # 代理组解析
```

## 命令行构建与运行

```bash
cargo build --release
./target/release/clash-rs config.example.yaml
```

系统代理设为 `127.0.0.1:7890`（HTTP / SOCKS5 均支持）。

## Android AAR 构建

```bash
export ANDROID_NDK_HOME=/opt/android-sdk/ndk/26.1.10909125
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o android/jniLibs build --release
javac --release 8 -d android/build/classes android/src/com/github/clashrs/ClashRs.java
jar cf android/build/classes.jar -C android/build/classes .
# 将 AndroidManifest.xml、classes.jar、jniLibs/ 打包为 AAR
```

Java 侧调用：

```java
// 仅 mixed 端口
int port = ClashRs.start(yamlConfig);

// 同时接管 Android VpnService 的 ParcelFileDescriptor
ParcelFileDescriptor pfd = builder.establish();
int port = ClashRs.startWithTun(yamlConfig, pfd.getFd());

ClashRs.stop();
```

## 已验证

- **VMess KDF**：与 Xray-core `proxy/vmess/aead/kdf.go` 生成的官方向量逐字节一致
- **端到端**：HTTP 普通代理 / SOCKS5 TCP / SOCKS5 UDP ASSOCIATE / DNS fake-ip / REJECT 规则全部通过
- **单元测试**：11 项通过（规则解析、GeoIP、GEOSITE、DNS、TUN 包、UDP 头、VMess KDF 等）
- **Android 交叉编译**：三个 ABI 全部通过，JNI 符号 `Java_com_github_clashrs_ClashRs_*` 完整导出

## 已知边界与待办

- **TUN 的 TCP 流量**尚未处理：需要完整的用户态 TCP/IP 栈（smoltcp 或 tun2socks），目前 TUN 仅转发 UDP/DNS。因此还不能一键替换 mihomo 的 VPN 内核。
- `url-test` / `fallback` 暂取首成员，未做真实延迟测速。
- `select` 组暂无运行时切换接口（待补 RESTful 控制 API）。
- `GEOIP` 使用内置粗粒度 CN 网段，精确分流需接入 maxminddb。
- 出站暂不支持 Hysteria2 / WireGuard / Reality / SS UDP 等。
- 许可证：GPL-3.0。
