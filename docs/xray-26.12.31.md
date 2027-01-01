# Xray-core v26.12.31 升级说明

N2X 的 Xray 核心从官方 v26.11.9 基线升级到 [v26.12.31](https://github.com/XTLS/Xray-core/releases/tag/v26.12.31)（`b1ed35bdafa1625a8764fe8df95009fc66df0841`），保留 ArtX、AnyTLS、TUIC、回落和 REALITY 兼容等自有改动。

## 升级后无需改动的配置

新核心删除了以下写法，N2X 在读取自定义出站文件时自动转换，旧文件可以继续使用：

| 协议 | 旧写法 | 现行写法 |
| --- | --- | --- |
| socks、http、trojan、shadowsocks | `settings.servers[0]`（含 `users[0]`） | 字段直接写在 `settings` 下 |
| vless、vmess | `settings.vnext[0].users[0]` | 字段直接写在 `settings` 下 |
| vless、vmess | 出站顶层 `mux` | `settings.multiplex` |

一个出站只能有一个服务器和至多一个用户，与此前一致。新文件建议使用现行写法，见 `example/custom_outbound.json`。

新核心只为 VLESS 和 VMess 入站处理 Mux.Cool。N2X 在自己的调度器中为 Trojan、Shadowsocks、AnyTLS 等入站补回，已开启 `mux` 的客户端不受影响，每条子连接仍按用户计费和限速。

## 行为变化

- trojan、shadowsocks、socks、http **出站**的 `mux` 不再生效，连接照常工作，只是不再复用。
- `mux.xudpConcurrency` 为负数（UDP 不走 Mux）无法再表达，UDP 会与 TCP 共用连接池。
- XHTTP 不再接受 `brutal` 拥塞控制。
- XDRIVE 的 `s3` 字段改为 `endpoint` 加 `s3.prefix`、`s3.region`。

## 新能力

- **vlessRoute**（此前的核心已支持，本次补充回归测试）：客户端 UUID 的第 7、8 字节可作为路由编号，在路由规则中写 `"vlessRoute": "443"` 即可选择出站。认证和计费仍归原用户。
- **XDRIVE 节点**（N2X 新增入口；核心本次新增的是 `db` 服务）：VLESS 节点的 `network` 可设为 `xdrive`，`networkSettings` 对应核心的 `xdriveSettings`。`service` 支持 `db`（MySQL、PostgreSQL、Redis）、`google-drive`、`s3`、`template`、`local`。
  - 必须启用 VLESS Encryption，不能使用 flow 或 REALITY。
  - 节点安全设为 TLS 时，表示节点以 TLS 连接存储服务，不使用节点证书。自建数据库用私有 CA 时，把 CA 加入节点系统的证书库即可；Xray 客户端还需在 `tlsSettings` 中设置 `"useSystemCA": true`。
  - 节点不监听端口，客户端与节点须指向同一份存储。每个节点使用独立的表或前缀。
- **armv7 修复**（旧版本已有的问题）：Shadowsocks 用户缓存的 64 位时间戳在 32 位 ARM 上未对齐，同一用户再次连接时 N2X 会退出。
- WebSocket、gRPC、MASQUE 改用核心自己的实现，XHTTP 客户端可模拟 Chrome、Firefox、Safari 的 HTTP/2 特征。这些随核心生效，无需配置。

数据库示例（面板 `networkSettings`）：

```json
{
  "service": "db",
  "endpoint": "mysql://db.example.org/mydb/objects",
  "secrets": ["username", "password"]
}
```

