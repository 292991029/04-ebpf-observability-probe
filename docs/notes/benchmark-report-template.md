# L3 性能开销基准报告（模板）

> 在 Ubuntu 24.04 LTS 虚拟机执行 `make demo-up && make bench`（或低资源 `make bench-quick`）后，将实测表格粘贴至下方归档。

## 测试环境
- 日期：YYYY-MM-DD
- 宿主 / VM 配置：vCPU / RAM（如 2 vCPU / 4 GiB）
- 内核版本：`uname -r`
- Go 版本：`go version`
- 探针模式：`--headless --metrics-addr :9090`（RingBuffer 8 MiB，truncation cap 1024 B）

## 压测结果（填入 `scripts/bench.sh` 输出）

| Metric | Baseline (OFF) | Probe ON | Delta / Value | MVP Target |
| :--- | :---: | :---: | :---: | :---: |
| QPS | TBD | TBD | TBD | loss < 2.0% |
| p99 Latency | TBD | TBD | TBD | < +0.2ms |
| Probe CPU (host-normalized) | - | TBD | single-core TBD | < 2.0% |
| Probe RSS | - | TBD | - | < 128 MB |
| RingBuffer Drops | - | TBD | - | == 0 |

## 观察与调优笔记
- （记录是否出现截断、丢事件、热点锁或 GC 抖动及优化动作）
