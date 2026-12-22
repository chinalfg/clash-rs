# clash-rs

一个用 **Rust** 编写的、Clash 配置兼容的代理内核（教育用途 MVP）。

对标 FlClash 新版采用的 Rust 内核思路：把「壳」（UI）与「芯」（代理核心）分离，
这里的 `clash-rs` 就是那颗「芯」——纯 Rust、异步（tokio）、无 UI 依赖的命令行代理内核。

## 特性（MVP 已实现）

| 模块 | 说明 |
|------|------|
| 入站 | mixed 端口，自动识别 **SOCKS5** 与 **HTTP CONNECT**（HTTPS 隧道） |
| 出站 | **DIRECT** / **Shadowsocks(AEAD)** / **SOCKS5** / **HTTP** |
| 路由 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`GEOIP`、`MATCH` |
| 代理组 | `select` / `url-test` / `fallback`（MVP 暂取第一个成员，不做真实测速） |
| 加密 | Shadowsocks AEAD：`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` |

## 架构

```
入站请求 ──► mixed 监听(SOCKS5/HTTP)
                │  解析出目标地址 Target
                ▼
            Router 规则路由
                │  命中规则 → 出站名 / 组名
                ▼
            proxy::resolve_groups
                │  组 → 节点
                ▼
            outbound::connect_outbound
                │  建立到目标的连接（明文流 / SS 加密隧道）
                ▼
            双向字节转发
```

```
src/
├── main.rs            # 入口：加载配置、绑定监听
├── core.rs            # 核心调度：路由 → 选节点 → 出站 → 转发
├── config/            # Clash YAML 解析（model.rs）
├── inbound/           # mixed 入站（socks5.rs / http.rs）
├── outbound/          # 出站协议（direct / shadowsocks / socks5 / http / crypto）
├── router/            # 规则路由引擎（含 geoip.rs 内置 CN 网段）
└── proxy/             # 代理组解析
```

## 构建与运行

```bash
# 构建（需 Rust 1.75+，本项目在 1.100 上开发）
cargo build --release

# 运行
./target/release/clash-rs config.example.yaml
```

启动后，`mixed-port` 默认 `7890`。系统代理或浏览器代理设置为：

```
HTTP / SOCKS5 代理：127.0.0.1:7890
```

## 快速验证（纯直连）

用一份最简配置跑通链路：

```yaml
# /tmp/direct.yaml
mixed-port: 7890
proxies: []
proxy-groups: []
rules:
  - "MATCH,DIRECT"
```

```bash
./target/release/clash-rs /tmp/direct.yaml &
curl -x http://127.0.0.1:7890 https://example.com -I
```

## 已实现 vs 待办

**已实现**
- [x] Clash YAML 配置解析（proxies / proxy-groups / rules 子集）
- [x] SOCKS5 / HTTP CONNECT 入站
- [x] DIRECT / Shadowsocks(AEAD) / SOCKS5 / HTTP 出站
- [x] 域名规则 + IP-CIDR + GEOIP(内置 CN 网段) + MATCH 路由
- [x] select / url-test / fallback 代理组（默认取首成员）

**待办（后续迭代）**
- [ ] url-test / fallback 真实延迟测速与主备切换
- [ ] select 组运行时切换（通过 RESTful API 或控制接口）
- [ ] UDP 支持（SOCKS5 UDP ASSOCIATE、SS UDP、TUN）
- [ ] VMess / Trojan / VLESS / Hysteria2 等更多出站协议
- [ ] 精确 GeoIP（接入 maxminddb 的 GeoLite2 数据库，替代内置粗粒度网段）
- [ ] fake-ip DNS 与域名分流 DNS
- [ ] TUN 虚拟网卡模式
- [ ] RESTful 控制 API（/configs /proxies /rules，兼容 Clash 控制面板）
- [ ] 规则集（rule-providers）、订阅自动更新
- [ ] 单元测试与协议级互操作测试（与标准 ss-server 对测）

## 说明

- 这是**教育用途**的最小可用内核，用于演示 Rust 代理内核的架构与核心链路，
  距离生产可用的 mihomo / Concord 尚有距离。
- GEOIP 使用内置的粗粒度 CN 网段（/8 近似），会误判少量邻国/港澳台 IP，
  生产请改用 maxminddb。
- 许可证：GPL-3.0。
