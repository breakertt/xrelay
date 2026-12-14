# xrelay
[English](README.md)

xrelay 是一个 Linux UDP 中转工具。它能把**同一条 QUIC 连接的数据报逐包分给多台中转**，
同时使用多条路径。某个包丢了，可以换一路补发；某台中转故障，可以在连接存续期间换掉它。

QUIC 客户端只向本机的一个 UDP 端口发包，QUIC 服务端始终看到同一个源地址和端口。
两端应用都不需要支持多路径。中转原样转发 QUIC 密文，**每个业务包增加 0 字节**。

## 一条连接，三台中转

假设 A、B 两条路径的时延接近，C 稍慢。xrelay 让 A、B 一起传输同一条连接的数据，
同时让 C 保持认证，定期探测。

| 发生了什么 | xrelay 怎么处理 |
| --- | --- |
| 三条路径都正常 | 两端各自选择预计最早抵达的路径。请求走 A 可能更快，响应走 B 可能更快。 |
| A 仍能响应探针，但第 3 个包迟迟没有回执 | 客户端可以经另一台中转补发第 3 个包，无需切换主路。如果两份都到达，接收端只交付一次。 |
| A 失去响应 | B 继续转发。C 的质量达标且两端确认新路径后，B、C 共同承载这条连接。 |

![A、B 逐包分流，C 保持预热。A 失效后 C 接替 A，落地端沿用原来的上游 socket。](figures/xrelay-wire.svg)

**落地端**在 QUIC 服务端附近运行 `xrelay server`，把同一会话的所有路径汇聚到一个上游 UDP socket。
换中转时，这个 socket 始终保持打开。图中的包号只表示发送顺序，不写入业务包。

## xrelay 怎样选路和补包

- **一台中转算一组。** 同一台机器的 IPv4、IPv6 和不同 UDP 源端口分别探测，每组挑一条主路。
- **看上下行实际收包情况。** 两端用密钥为密文数据报计算指纹，再核对收发记录。即使探针正常，也能发现业务包丢失或迟到，无需解密 QUIC ACK。
- **同时考虑质量和包长。** 选路参考往返时延、抖动、丢包和迟到情况。每个包只走能装下它的路径。评分小幅波动时保持原路。
- **减少乱序。** 发送端用独立的加密顺序表标记包序。接收端遇到缺口时短暂等待，再交付后续包。
- **限制补包开销。** 回执超时后可以跨组补发。QUIC v1 Initial 或短暂停顿后的首包可以立即走第二组。最快路径变化时，xrelay 可以在预算内提前补发在途包。

每台中转先认证客户端，再向 XDP 写入正反向转发表项。XDP 负责改写地址和端口。
探针、调度表和回执走独立的加密控制包。端到端加密和载荷认证仍由 QUIC 负责。

## 怎么控制同时使用几台中转

下面这段[客户端配置](docs/reference.md#build-and-run)允许最多两组同时转发，第三组作为候选：

```json
{
  "groups": [
    {"name": "A", "entries": ["a.example.net:5443"]},
    {"name": "B", "entries": ["b.example.net:5443"]},
    {"name": "C", "entries": ["c.example.net:5443"]}
  ],
  "max_active_groups": 2
}
```

| `max_active_groups` | 行为 |
| --- | --- |
| `1` | 只用一组转发，其他组预热待命，故障时切换。关闭跨组补包。 |
| `2` 或更大 | 最多同时使用指定数量的组，实际数量取决于路径质量。 |
| 省略 | 所有达标的组都可以参与转发，最多八组。 |

路径间时延差太大时，乱序可能降低 QUIC 吞吐量。如果只需要故障切换，可以先设为 `1`。

## 快速开始

在 Linux 主机上分别部署以下角色。只有中转需要支持多缓冲区的原生 XDP、IP 转发和配额检查命令。

| 角色 | 数据路径示例 |
| --- | --- |
| 客户端 `client` | QUIC 客户端 → `127.0.0.1:7000` → 选中的中转 |
| 中转 `relay` | UDP 5443 → XDP → `landing.example.net:443` |
| 落地端 `server` | UDP 443 → 每个会话一个 socket → `127.0.0.1:8443` 上的 QUIC 服务 |

从一次成功的 [CI 运行](https://github.com/breakertt/xrelay/actions/workflows/ci.yml)下载并解压 `xrelay-release`。
在 Debian 或 Ubuntu 上，安装与主机架构匹配的 amd64 或 arm64 `.deb`。
XDP 程序已编入可执行文件。软件包还包含 systemd 模板。安装后不会自动启动服务。

```sh
sudo apt install ./xrelay_*_"$(dpkg --print-architecture)".deb
```

1. 生成[两把密钥](docs/reference.md#build-and-run)。客户端与落地端共享一把，客户端与各台中转共享另一把。
2. 配置[客户端与落地端](docs/reference.md#build-and-run)和[各台中转](docs/reference.md#authenticated-xdp-entry)。替换示例地址、网卡名和配额。
3. 按落地端、中转、客户端的顺序启动 [systemd 服务](docs/reference.md#service-setup-health-and-cleanup)。
4. 将 QUIC 客户端指向 `127.0.0.1:7000`，保留原来的 TLS 服务名和证书校验配置。

在客户端查看选中的组、载荷上限和补包计数：

```sh
sudo /opt/xrelay/xrelayctl health client
```

## 使用限制

- xrelay 不拆分数据报。UDP 载荷上限默认为 1400 字节。如果所有已选路径都装不下一个包，xrelay 会丢弃它。
- 如果应用需要接收内容完全相同的 UDP 数据报，在两端设置 `deduplicate: false`。这也会关闭补包。
- 落地端重启会关闭上游 socket，已有连接可能需要重连。

[从源码构建](docs/reference.md#service-setup-health-and-cleanup) · [选路规则](docs/reference.md#group-selection) · [补包机制](docs/reference.md#delayed-repair-copies) · [MTU](docs/reference.md#mtu) · [测试](docs/reference.md#verification) · [GPL-2.0-only](LICENSE)
