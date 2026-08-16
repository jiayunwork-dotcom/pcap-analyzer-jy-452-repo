# pcap-analyzer

离线网络流量分析与入侵检测命令行工具（纯标准库实现，无需任何第三方依赖）。

读取 `.pcap` 抓包文件（libpcap 经典格式，支持大端/小端、微秒/纳秒时间戳），
解析以太网 / IPv4 / TCP / UDP 报文，完成：

- **流量统计**：按协议、源/目的 IP、目的端口的计数与 Top-N 排名
- **异常检测**：端口扫描（单源 IP 短时间内探测大量目的端口）、
  暴力破解（单源 IP 对单一服务端口发起大量连接）

## 用法

```bash
# 统计概览
go run . analyze example/sample.pcap

# 仅异常检测
go run . detect example/sample.pcap

# 同时输出统计与异常
go run . all example/sample.pcap
```

不传参数或子命令会打印用法并以退出码 2 退出（受控错误，非崩溃）。

## 实现说明

- `internal/pcap`：二进制格式解析（含坏魔数 / 截断报文的受控报错）
- `internal/stats`：流量聚合与 Top-N 排名
- `internal/detect`：端口扫描 / 暴力破解启发式检测

仅解析 IPv4（EtherType 0x0800）；其余链路层类型视为无流信息，跳过但不报错。
