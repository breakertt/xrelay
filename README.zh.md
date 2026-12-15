# xrelay

[English](README.md) · [下载版本](https://github.com/breakertt/xrelay/releases) · [配置参考](docs/reference.md)

xrelay 是一个 Linux UDP 中转工具，让**一条 QUIC 连接同时使用多条路径**。
它为每个数据报选择路径。丢包时可以换一路补发，中转故障时可以在传输中切换。

QUIC 客户端只向本机的一个 UDP 端口发包，QUIC 服务端始终看到同一个源地址和端口。
两端应用都不需要支持多路径。中转原样转发 QUIC 密文，**不增加业务包头**。
探针、顺序表和额外副本会占用带宽。

## 一条连接，三台中转

假设客户端选中两组，A 发请求更快，B 回响应更快。C 保持预热，随时可以补包或接替故障路径。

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
- **上下行独立选路。** 两端各自比较能装下整包的路径，考虑单向时延、排队时间和交付情况。回程慢的路径仍可优先发请求。
- **短突发抢发。** QUIC v1 Initial 或高时延路径上的短突发可立即走最多三组，接收端只保留先到的副本。
- **持续传输分流。** 接收端根据大包的到达间隔估算各条路径的速率，首次集齐后立即回报。发送端据此估算排队时间，逐包分流。
- **排序和补包。** 发送端用独立的加密顺序表标记包序。接收端遇到缺口时短暂等待。回执超时后可以跨组补发。

每台中转先认证客户端，再向 XDP 写入正反向转发表项。XDP 负责改写地址和端口。
探针、调度表和回执走独立的加密控制包。端到端加密和载荷认证仍由 QUIC 负责。

## 怎么控制同时使用几台中转

下面这段[客户端配置](docs/reference.md#build-and-run)让最多两组承载原包，第三组仍可参与补包：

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

多条路径共用同一瓶颈时，带宽无法叠加。路径间时延差太大时，乱序可能降低 QUIC 吞吐量。
如果只需要故障切换，可以先设为 `1`。

## 快速开始

在客户端、每台中转和落地端安装 xrelay。只有[中转](docs/reference.md#authenticated-xdp-entry)需要支持多缓冲区的原生 XDP、IP 转发和配额检查命令。

| 角色 | 数据路径示例 |
| --- | --- |
| 客户端 `client` | QUIC 客户端 → `127.0.0.1:7000` → 选中的中转 |
| 中转 `relay` | UDP 5443 → XDP → `landing.example.net:443` |
| 落地端 `server` | UDP 443 → 每个会话一个 socket → `127.0.0.1:8443` 上的 QUIC 服务 |

### 安装

[v0.0.1](https://github.com/breakertt/xrelay/releases/tag/v0.0.1) 提供 amd64 和 arm64 两种架构的 Linux 静态可执行文件及 Debian 软件包。
可执行文件内置 XDP 程序。软件包还包含 `xrelayctl`、配额检查脚本和 systemd 模板。安装后不会自动启动服务。

在每台 Debian 或 Ubuntu 主机上，进入空目录后运行以下命令：

```sh
version=0.0.1
base="https://github.com/breakertt/xrelay/releases/download/v$version"
pkg="xrelay_${version}_$(dpkg --print-architecture).deb"
curl -fSLO "$base/$pkg" &&
curl -fSLO "$base/SHA256SUMS" &&
sha256sum --check --ignore-missing SHA256SUMS &&
sudo apt install "./$pkg"
```

### 配置和启动

1. 生成[两把密钥](docs/reference.md#build-and-run)。客户端与落地端共享一把，客户端与各台中转共享另一把。
2. 配置[客户端与落地端](docs/reference.md#build-and-run)和[各台中转](docs/reference.md#authenticated-xdp-entry)。替换示例地址、网卡名和配额。
3. 按落地端、中转、客户端的顺序启动 [systemd 服务](docs/reference.md#service-setup-health-and-cleanup)。
4. 将 QUIC 客户端指向 `127.0.0.1:7000`，保留原来的 TLS 服务名和证书校验配置。

在客户端查看选中的组 `selected_groups`、载荷上限 `effective_mtu` 和补包计数 `repairs`：

```sh
sudo /opt/xrelay/xrelayctl health client
```

## 使用限制

- xrelay 不拆分数据报。UDP 载荷上限默认为 1400 字节。如果所有已选路径都装不下一个包，xrelay 会丢弃它。
- 补包和短暂等待可以减少丢包和乱序，但无法保证每个包都按序送达。
- 如果应用需要接收内容完全相同的 UDP 数据报，在两端设置 `deduplicate: false`。这也会关闭补包。
- 落地端重启会关闭上游 socket，已有连接可能需要重连。

[从源码构建](docs/reference.md#service-setup-health-and-cleanup) · [选路规则](docs/reference.md#group-selection) · [补包机制](docs/reference.md#repair-copies) · [MTU](docs/reference.md#mtu) · [测试](docs/reference.md#verification) · [GPL-2.0-only](LICENSE)
