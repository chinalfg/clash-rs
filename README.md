# Dance RS

一个轻量的纯 Rust 代理内核，兼容 Clash 配置。可以直接在 Linux 上跑命令行，也能嵌进 Android 应用，通过 VpnService 接管整机流量。

当前版本 **0.5.24**，在 Mihomo Proxy 中以 **Dance RS+Smart+钉钉直连** 作为唯一预置内核分发。

## 它有什么不一样

- **轻**：纯 Rust 异步实现，无 GC、无 UI 依赖，空闲内存约 3~4 MB，长期后台运行负担小。
- **会自己挑节点**：内置轻量 `smart` 策略组，按实测延迟、抖动与成功率给节点打分；优质节点之间保持黏性、同一域名稳定落点，不来回跳线；节点失败自动指数退避，建连失败换点重试（最多 3 次）。
- **支持钉钉直连**：HTTP 出站支持 `With-At`、`Baidu-Direct`、`del-host` 与自定义 CONNECT 路径。`With-At: im.dingtalk.com` 会直接改写 CONNECT 目标行，且不会把该请求头泄漏出去。
- **TUN 稳得住**：Android VpnService fd + smoltcp 用户态 TCP/IP 栈，160 个 TCP 槽位，启用 RFC 9438 CUBIC 拥塞控制，配合 TIME_WAIT 立即回收、关闭宽限期与握手超时，避免槽位耗尽刷屏。
- **连接看得见**：`/connections` 返回真实活跃连接，包含命中规则、代理链与上下行字节，支持按 ID 断开或一键清空。
- **GeoIP 精确分流**：随内核打包 GeoLite2-Country 数据库，按国家码精确匹配（支持 `CN` / `US` / `!CN` 等写法），不再用粗粒度 /8 网段近似；也可在工作目录放同名 `.mmdb` 覆盖更新。
- **UDP 也能走代理**：SOCKS5 UDP ASSOCIATE 与 TUN 的 UDP/DNS 均可经 SOCKS5、Shadowsocks（AEAD / 2022）、VLESS、WireGuard 出站中继，会话按空闲时间自动回收。
- **订阅更宽容**：配置里不认识的协议、代理组或规则会跳过，不会因为一条不支持的节点让整份订阅加载失败；跳过项会汇总成可读警告，可在「配置校验」中查看。

## 能力一览

| 模块 | 支持情况 |
|------|----------|
| 入站 | mixed 端口（SOCKS5 CONNECT + UDP ASSOCIATE、HTTP CONNECT + 普通 GET/POST 代理）；TUN（Android VpnService fd，smoltcp 用户态 TCP + UDP/DNS）；内置 UDP DNS |
| 出站 | DIRECT / Shadowsocks(AEAD/2022) / VMess(AEAD) / VLESS / Trojan / SOCKS5 / HTTP / AnyTLS / ShadowTLS / Mieru(TCP/UDP) / Snell v1-v5 / SSH / Hysteria v1 / Hysteria2 / TuIC v4+v5 / WireGuard（IPv4/IPv6 隧道） / DNS Hijack |
| 传输与 TLS | rustls + webpki-roots，`tls` / `sni` / `skip-cert-verify`，VMess / VLESS / Trojan 支持 TCP、WebSocket、HTTP/2（h2-opts）、gRPC Gun（grpc-opts）、HTTP Upgrade（http-upgrade-opts）、XHTTP 传输，VLESS 支持 Reality / XTLS Vision；SS v2ray-plugin 支持 mux.cool 多路 |
| 代理组 | `select` / `url-test` / `fallback` / `load-balance` / `smart` / `relay` |
| DNS | fake-ip（198.18.0.0/16 映射与域名还原）、上游转发、fallback、`fake-ip-filter` |
| 路由 | `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN-REGEX` / `IP-CIDR` / `GEOIP`（maxminddb 精确国家码，含 `!` 取反）/ `GEOSITE` / `DST-PORT` / `SRC-IP-CIDR` / `MATCH` + `REJECT`，支持 rule-providers |
| UDP 出站中继 | SOCKS5 UDP ASSOCIATE、Shadowsocks AEAD / SS2022、VLESS（Command 2 长度前缀包）、VMess（Command 2 chunk 包）、Trojan UDP ASSOCIATE、TuIC v4/v5 Packet（native 分片 / quic 流）、AnyTLS UoT、Mieru UDP associate、Snell v3+ UDP-over-TCP、Hysteria v1 datagram、WireGuard；TUN 下 UDP/DNS 同样按规则分流 |
| 控制接口 | `/version`、`/configs`、`/config/warnings`、`/connections`、`/proxies`、`/rules`、`/providers/proxies`、`/traffic`、`/logs`、`/memory`；支持切组、延迟测试、断开连接 |
| Android | `cargo-ndk` 编出 arm64-v8a / armeabi-v7a / x86_64 的 `libdance_rs.so`，通过 JNI `ClashRs` 类接入 |

## 工作流程

```
入站  mixed(SOCKS5 / HTTP)  ·  TUN(smoltcp TCP + UDP)  ·  DNS(fake-ip)
          │  解析目标地址（TUN 经 fake-ip 还原域名）
          ▼
      Router 规则路由（GEOSITE / GEOIP / DST-PORT / REJECT ...）
          │  命中规则 → 出站节点或代理组
          ▼
      代理组解析（smart 按健康评分择点，失败时排除并换点重试）
          │
          ▼
      outbound 建连 ──► TLS / 加密隧道（可选）
          │  登记活跃连接表，实时统计上下行
          ▼
        双向转发
```

## 命令行运行

```bash
cargo build --release
./target/release/dance-rs -f config.example.yaml
```

支持 `-d <dir>` 指定工作目录、`-f <yaml>` 指定配置文件、`-v` 打印版本、`-t` 只校验配置并打印警告（不启动代理）。启动后把系统代理设为 `127.0.0.1:7890` 即可（HTTP / SOCKS5 均可）。

### 配置校验与警告

订阅里不支持的节点、代理组或规则会被跳过而不阻塞整份配置；现在这些跳过项会汇总成可读警告，便于定位「某个节点为什么连不上」：

```bash
./target/release/dance-rs -t -f config.yaml
# 配置校验通过：2 个节点（可用 1，跳过 1）、1 个代理组、3 条规则（未知 1）
#   [WARN] 节点「Naive节点」类型 naive 不支持或字段不完整，已跳过
#   [WARN] 规则类型 URL-REGEX 不支持，已忽略
```

运行期间也可通过控制接口 `GET /config/warnings` 获取同样的报告（含 `usableProxies`、`unsupportedProxies`、`unknownRules`、`warnings`），Mihomo Proxy 首页的「配置校验」入口即读取此接口。

### Smart 与钉钉直连示例

```yaml
proxies:
  - name: "钉钉直连"
    type: http
    server: "代理地址"
    port: 8080
    headers:
      With-At: im.dingtalk.com

  - name: "节点 A"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: aes-256-gcm
    password: "your-password"

proxy-groups:
  - name: "智能选点"
    type: smart
    proxies:
      - "钉钉直连"
      - "节点 A"
```

`With-At` 只会改写 CONNECT 请求行（例如 `CONNECT example.com:443@im.dingtalk.com HTTP/1.1`），不会作为普通请求头发出；如需自定义目标后缀，也可以直接用 `path` 字段覆盖。

## Android 接入

先编出各 ABI 的原生库：

```bash
export ANDROID_NDK_HOME=/opt/android-sdk/ndk/26.1.10909125
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o android/jniLibs build --release
```

两种方式任选其一：

1. 直接使用 AAR 内置的 `ClashRsVpnService`（已声明权限与 intent-filter），通过 `putExtra("config", yamlConfig)` 启动。
2. 自己实现 VpnService，只调 JNI 桥接：

```java
int port = ClashRs.start(yamlConfig);                       // 仅 mixed 端口
ParcelFileDescriptor pfd = builder.establish();
int port = ClashRs.startWithTun(yamlConfig, pfd.getFd());   // 同时接管 VPN 流量
ClashRs.stop();
```

VPN 配置中 DNS 为 `10.0.0.1`，因此 YAML 里需要启用内置 DNS 并监听 `10.0.0.1:53`：

```yaml
dns:
  enable: true
  listen: 10.0.0.1:53
  fake-ip: true
```

## 作为 Mihomo Proxy 的内核

内核已适配 Mihomo Proxy 的外部内核契约：`-d <dir> -f <yaml>` 启动、`-v` 版本探测、从 `tun.file-descriptor` 接管 VpnService fd、控制接口带 `secret` Bearer 鉴权。编译打包方式：

```bash
export ANDROID_NDK_HOME=/opt/android-sdk/ndk/26.1.10909125
cargo ndk -t arm64-v8a build --release --bin dance-rs
gzip -9 -c target/aarch64-linux-android/release/dance-rs > preset/dance-rs.gz
```

## 验证情况

- **单元测试**：65 项（64 通过、1 忽略），覆盖配置解析、配置校验警告收集、规则、GeoIP / GEOSITE、DNS、TUN 包、CUBIC 拥塞控制生效、VLESS UDP 中继、Smart 选点、With-At CONNECT 等
- **TUN 端到端**：顺序 300 连接 / 并发 140 连接稳定运行，TCP 槽位正常回收，无池耗尽
- **吞吐**：10 MB 上传 / 20 MB 下载通过
- **Smart 与直连**：With-At CONNECT 改写与节点故障时自动切换均通过单测和联调验证
- **Android 交叉编译**：三个 ABI 全部通过，JNI 符号完整导出

## TCP 拥塞控制

TUN 与 WireGuard 两条用户态 TCP 路径都启用了 smoltcp 0.14 的 **CUBIC**（RFC 9438，含慢启动、快速恢复、RTO 恢复与空闲期处理）。此前依赖未开启 `socket-tcp-cubic` feature，socket 实际运行在 `NoControl` 下——发送窗口只受对端接收窗口约束，高丢包时会持续猛发、进一步加剧拥塞；启用 CUBIC 后会在丢包时按 cubic 曲线退避并重传。

库本身仍有上限：SACK 仅支持单个块、RTO 下限固定 1 秒、不提供 BBR 与 TSO/GRO 卸载；每连接 32KB 缓冲是为 160 并发槽位做的内存权衡。因此高丢包场景会比之前稳定，但极端条件下仍不及 Linux 内核协议栈。

## GeoIP 与 UDP 转发

GeoIP 使用 `maxminddb` 读取随二进制打包的 `geoip/GeoLite2-Country.mmdb`（约 3.3 MB，无需联网）。`GEOIP,CN` 按 ISO 国家码精确命中，也支持 `GEOIP,US`、`GEOIP,!CN`；若工作目录（CLI `-d` 指定）放有同名 `GeoLite2-Country.mmdb`，启动时自动优先加载，便于更新数据库。

UDP 转发按客户端五元组维护上游会话，空闲 60 秒自动回收；SOCKS5 回包会校验目标地址避免串包。出站中继支持 SOCKS5、Shadowsocks（AEAD / 2022）、VLESS（Command 2 + 2 字节长度前缀）与 WireGuard；不支持 UDP 的节点不会静默回退直连，避免流量泄漏。

## 已知边界

- VMess / Trojan / Hysteria2 / TuIC 的 UDP 出站中继暂不支持（分别需要 mux/XUDP 或 QUIC UDP 隧道）；SSH（direct-tcpip 仅 TCP）、Snell v1/v2 的 UDP 明确报错；选中不支持 UDP 的节点时 UDP 会被丢弃而非回退直连。
- Hysteria v1 的 `protocol: faketcp` 不支持（需 raw IP socket + iptables，普通应用进程不可用），明确报错；`udp` / `wechat-video` 支持。Snell v6 与 v5 QUIC 模式不支持（v5 按 v4 线格式兼容）。
- 许可证：GPL-3.0。
