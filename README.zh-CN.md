# xiaomi-mesh

通过 Linux 主机本地蓝牙适配器（例如运行 Home Assistant OS 的树莓派）的 Raw HCI 广播，控制小米 BLE Mesh 智能插线板（`qmi.plug.psv3`）——无需 ESP32、无需 GATT 代理、无需小米网关、无需闭源二进制文件。

该插线板忽略 SIG Generic OnOff，只响应小米 MiOT 厂商负载。本工具构建完整的蓝牙 Mesh 网络 PDU（s1/k2/k4、AES-CCM 上层传输层 + 网络层、PECB 混淆，遵循 Bluetooth SIG Mesh Profile v1.0.1），并通过 `AF_BLUETOOTH` / `HCI_CHANNEL_RAW` 以 AD Type `0x2A`（`ADV_NONCONN_IND`，100 ms 间隔，350 ms 突发）广播。

两种实现，CLI 相同，状态文件兼容：

- **Rust**（`src/main.rs`）——生产版本。零外部 crate：AES-128/CMAC/CCM、极简 JSON、`flock` 与 HCI 原始套接字均以 `std` + 直接 libc FFI 实现。
- **Python**（`mesh_poc.py`）——最初的概念验证与备用方案。需要 Python 3 与 `cryptography`（或显式指定 `--allow-software-aes`）。

2026-12-27 已在真实硬件上实测验证（关/开，继电器动作确认），随后按计划定时运行（高峰电价时段前关、后开，并周期性对账重发）。

## 作者

1. Cangheng (苍衡) — implementation（实现）
2. Gemini — security audit（安全审计）
3. Junhao Wang (WN2NULL) — project initiator, hardware testing（项目发起、硬件实测）

## 构建（Rust）

```sh
cargo build --release
# 树莓派 / HAOS（aarch64）静态二进制：
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl
# -> target/aarch64-unknown-linux-musl/release/xiaomi-mesh
```

## 配置

将 `config.example.json` 复制为 `config.json`，填入你自己的 Mesh 密钥与地址，并执行 `chmod 600 config.json`。密钥来自你自己的 Mesh 配网（例如你现有 Mesh 网络的 NetKey / AppKey 与设备的单播地址）。**切勿提交真实的 `config.json`。**

```json
{
  "netkey": "00000000000000000000000000000000",
  "appkey": "11111111111111111111111111111111",
  "dst": "0x0018",
  "src": "0x7e88",
  "iv_index": 0
}
```

## 用法

```sh
# 自测：SIG 规范 §8 向量 + 安全防护（无需蓝牙、无需密钥）
./xiaomi-mesh --self-test
python3 mesh_poc.py --self-test

# 干运行（默认）：构建并打印 PDU，不发送任何内容
./xiaomi-mesh --config /path/to/config.json \
  --state-dir /path/to/state --off --miot

# 发送
./xiaomi-mesh --config /path/to/config.json \
  --state-dir /path/to/state --off --miot --send
./xiaomi-mesh --config /path/to/config.json \
  --state-dir /path/to/state --on --miot --send
```

- `--miot` 发送小米厂商负载 `[C4/C3][8F 03][siid=2][piid=1][value LE 4B][tid][type=1]`。不加此参数时发送 SIG Generic OnOff（`0x8202`/`0x8203`），该插线板会静默忽略。
- `--send` 时 `--state-dir` 必须是绝对路径；它保存持久化的 SEQ/TID/速率状态。请备份它，且在帧可能已发送后切勿回滚 SEQ（重放保护）。
- 定时调度由 cron/systemd 定时器调用二进制完成。

## 安全

本工具切换真实市电。安全防护正是重点：

- 默认干运行；`--send` 需要显式的绝对 `--state-dir` 与 `0600` 权限的配置文件。
- 独占非阻塞 `flock`；状态损坏/为空时**失败关闭**，而非重置。
- 持久化速率限制：切换间隔 ≥2 秒、≤6 次/分钟、≤20 次/小时、≤60 次/天；反复违规会自动创建 `KILL` 熔断文件，阻止一切发送，直到手动删除。
- SEQ/TID 在发送**之前**原子持久化（tmp + fsync + rename + 父目录 fsync，`0600`）；重试复用同一 PDU。
- HCI 过滤器 + Command Complete/Status 验证、看门狗超时、≤3 次带退避的尝试。
- 广播清理在启用前就已布防；`Drop`/信号处理程序始终尝试停止广播。
- 代码、argv、日志中均无密钥。

已知限制：通过 `HCI_CHANNEL_RAW` 与 `bluetoothd` 共享 `hci0` 本质上存在竞态（偶发 `Command Disallowed 0x0C`，可能干扰扫描）；设备偶尔会漏收一帧，因此请安排周期性对账重发。Rust 版 AES 不是常数时间的。无人值守定时运行前，请先在有人监督、负载可见的条件下测试。

## 许可证

MITNC-1.0（MIT + NO CLAUDE）—— 见 [LICENSE](LICENSE)。
