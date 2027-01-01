# 2027-01-01 sing-box v1.14.13 升级

从 v1.14.4 合并到官方 [v1.14.13](https://github.com/SagerNet/sing-box/releases/tag/v1.14.13)，共 316 个上游提交。

| 项目 | 提交 |
| --- | --- |
| 官方 v1.14.13 | `e154af25aba0511eb2d8efd89178c5e2ed619007` |
| 升级前 fork | `cf2c304794983957a786302e2aae5c1ec6027275` |
| 升级后 fork | `f6e57453946347f1cc111595391f14c1badd2ec0`（分支 `upgrade/sing-box-v1.14.13`） |

go.mod 固定的是上面的 fork 提交，已推送到 `Designdocs/sing-box_mod`；从 GitHub 重新下载后，校验值与 go.sum 一致。

## 本地功能的处理

- 每节点嗅探覆盖：上游删除了目标覆盖，且嗅探不到域名时会保留 DNS 反查域名。覆盖逻辑移到 fork 的 `Router.sniffInbound`，只接受真正嗅探到的域名。
- 动态用户：`internal/compat` 中的 sing-vmess、sing-quic 副本不会随 git 合并更新，已按新旧上游源码三方合并，包含 VMess/VLESS 多路复用、xudp 和 Hysteria 混淆修复。
- Shadowsocks 保留可撤销的用户身份，同时采用上游的 detour 用户传递。
- 监听：上游的网卡跟随需要原始套接字，先于 N2X 监听包装执行；默认关闭 MPTCP 的缓解保留。
- 节点独立 Scope、Naive 浏览器代理、AnyTLS 清理、扫描路径过滤、REALITY Xver 均保留。

## 配置行为变化

上游现在会在启动时拒绝：路由和 DNS 规则动作中的未知字段、规则引用的不存在出站、不存在的 DNS 服务器引用。使用 OriginalPath 自定义底层配置的节点，升级前应先检查配置。

## 验证

Go 1.27.3、GOEXPERIMENT=jsonv2、GOWORK=off、生产标签：N2X 全项目测试与静态检查，core、node、limiter、common 的 race；fork 定制路径测试与 race；Linux amd64、arm64、armv7 构建。没有做线上或长期压力测试。

`TestWatchRouteConfigSaves` 在 macOS 并发压力下偶发超时，升级前后各 80 次均失败 5 次，与本次升级无关。
