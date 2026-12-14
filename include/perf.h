/*
 * perf.h - 工具自身开销测量
 *
 * 设计依据：设计文档 V1.1 §19.1（性能原则）、§19.2（性能测试指标）
 *
 * 为什么必须测量自身开销
 * ====================
 * 本工具用 eBPF 观测内核内存分配。如果它自身的开销大到改变被测系统行为，
 * 观测结果就不再可信——这属于观测者效应。
 *
 * §19.2 要求的指标：
 *   - 事件产生速率、Ring Buffer 消费速率
 *   - 提交失败次数、用户态队列丢失
 *   - 事件处理延迟
 *   - 采集进程 CPU、RSS
 *   - 长时间运行内存变化
 *
 * 本模块负责其中"进程自身资源占用"与"处理延迟"两项，
 * 事件速率与丢失计数由 collector_stats 提供。
 *
 * 测量方式
 * ========
 *   CPU   : getrusage(RUSAGE_SELF)，区分 user/sys
 *   RSS   : /proc/self/statm（单位页）与 /proc/self/status 的 VmHWM
 *   延迟  : 调用方在事件处理前后取单调时钟，这里只负责累计与统计
 *
 * 注意：本模块只测量，不做判断。是否"开销过大"需要使用者
 * 结合目标设备与工作负载判断，工具不设固定阈值（§19.2 末尾）。
 */
#ifndef KMSCOPE_PERF_H
#define KMSCOPE_PERF_H

#include <stddef.h>
#include <stdint.h>

/* 内存占用快照 */
struct perf_mem {
    uint64_t rss_bytes;  /* 当前常驻集 */
    uint64_t peak_bytes; /* 峰值常驻集（VmHWM） */
    int rss_valid;
    int peak_valid;
};

/*
 * CPU 时间（秒）。区分用户态与内核态：
 *   - 用户态高：账本哈希、规则计算等本工具的算法成本
 *   - 内核态高：系统调用、Ring Buffer 读取、文件解析的成本
 * 这个区分对定位瓶颈有意义。
 */
struct perf_cpu {
    double user_sec;
    double sys_sec;
    double total_sec;
};

/*
 * 事件处理延迟统计。
 *
 * 采用"累计 + 极值"而非保存全部样本：
 * 保存全部样本需要无界内存，违反 §19.1。
 * 平均值 + 最大值 + 分桶足以判断是否存在长尾。
 */
struct perf_latency {
    uint64_t samples;
    uint64_t total_ns;
    uint64_t min_ns;
    uint64_t max_ns;

    /*
     * 分桶计数，边界：<1us, <10us, <100us, <1ms, <10ms, >=10ms
     * 用于观察分布形态，而不是只看平均值。
     */
    uint64_t buckets[6];
};

/* 读取当前内存占用 */
int perf_read_mem(struct perf_mem *out);

/* 读取进程 CPU 时间（自进程启动累计） */
int perf_read_cpu(struct perf_cpu *out);

/* 延迟统计初始化 */
void perf_latency_init(struct perf_latency *l);

/* 记录一次样本（纳秒） */
void perf_latency_add(struct perf_latency *l, uint64_t ns);

/* 平均延迟（纳秒）；无样本时返回 0 */
uint64_t perf_latency_avg_ns(const struct perf_latency *l);

/* 把延迟值归类到桶索引（0..5），供测试与实现共用 */
int perf_latency_bucket(uint64_t ns);

/* 桶边界文本，如 "1us" */
const char *perf_latency_bucket_name(int idx);

#endif /* KMSCOPE_PERF_H */
