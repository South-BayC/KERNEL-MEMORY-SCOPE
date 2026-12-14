/*
 * perf.c - 工具自身开销测量实现
 *
 * 设计依据：设计文档 V1.1 §19.1、§19.2
 *
 * 实现纪律
 * ========
 * 1. 只测量，不做判断：不设"开销过大"的阈值（§19.2 要求实测校准）
 * 2. 读取失败时明确返回失败，不返回 0 冒充"开销为零"
 * 3. 延迟统计用固定桶而非保存全部样本，保证内存有界（§19.1）
 */
#include "perf.h"

#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "common.h"
#include "fsutil.h"

/* 分桶上界（纳秒）。最后一桶为 >= 10ms。 */
static const uint64_t k_bucket_bounds_ns[5] = {
    1000ULL,       /* 1 us   */
    10000ULL,      /* 10 us  */
    100000ULL,     /* 100 us */
    1000000ULL,    /* 1 ms   */
    10000000ULL,   /* 10 ms  */
};

static const char *const k_bucket_names[6] = {
    "<1us", "<10us", "<100us", "<1ms", "<10ms", ">=10ms",
};

int perf_read_mem(struct perf_mem *out)
{
    char buf[1024];
    size_t len = 0;
    int truncated = 0;

    if (!out)
        return -1;

    memset(out, 0, sizeof(*out));

    /*
     * RSS 用 /proc/self/statm 的第二字段（resident pages）。
     * 选它而非 /proc/self/status：statm 更小、解析更快，
     * 且不受 status 中大量其他字段的干扰。
     */
    if (km_read_small_file("/proc/self/statm", buf, sizeof(buf), &len,
                           &truncated) == 0) {
        unsigned long size_pages = 0;
        unsigned long resident_pages = 0;

        if (sscanf(buf, "%lu %lu", &size_pages, &resident_pages) == 2) {
            long page = sysconf(_SC_PAGESIZE);

            if (page > 0) {
                out->rss_bytes = (uint64_t)resident_pages * (uint64_t)page;
                out->rss_valid = 1;
            }
        }
    }

    /*
     * 峰值 RSS 用 VmHWM。它由内核维护，能捕捉"曾经涨到多高"，
     * 这对判断长时间运行是否有内存增长很关键（§19.2）。
     */
    if (km_read_small_file("/proc/self/status", buf, sizeof(buf), &len,
                           &truncated) == 0) {
        const char *p = strstr(buf, "VmHWM:");

        if (p) {
            unsigned long kb = 0;

            if (sscanf(p + 6, "%lu", &kb) == 1 && kb > 0) {
                out->peak_bytes = (uint64_t)kb * 1024ULL;
                out->peak_valid = 1;
            }
        }
    }

    return (out->rss_valid || out->peak_valid) ? 0 : -1;
}

int perf_read_cpu(struct perf_cpu *out)
{
    struct rusage ru;

    if (!out)
        return -1;

    memset(out, 0, sizeof(*out));

    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return -1;

    out->user_sec = (double)ru.ru_utime.tv_sec +
                    (double)ru.ru_utime.tv_usec / 1e6;
    out->sys_sec = (double)ru.ru_stime.tv_sec +
                   (double)ru.ru_stime.tv_usec / 1e6;
    out->total_sec = out->user_sec + out->sys_sec;
    return 0;
}

void perf_latency_init(struct perf_latency *l)
{
    if (!l)
        return;

    memset(l, 0, sizeof(*l));
}

int perf_latency_bucket(uint64_t ns)
{
    int i;

    for (i = 0; i < 5; i++) {
        if (ns < k_bucket_bounds_ns[i])
            return i;
    }
    return 5;
}

void perf_latency_add(struct perf_latency *l, uint64_t ns)
{
    int idx;

    if (!l)
        return;

    if (l->samples == 0 || ns < l->min_ns)
        l->min_ns = ns;
    if (ns > l->max_ns)
        l->max_ns = ns;

    l->total_ns += ns;
    l->samples++;

    idx = perf_latency_bucket(ns);
    l->buckets[idx]++;
}

uint64_t perf_latency_avg_ns(const struct perf_latency *l)
{
    if (!l || l->samples == 0)
        return 0;
    return l->total_ns / l->samples;
}

const char *perf_latency_bucket_name(int idx)
{
    if (idx < 0 || idx > 5)
        return "?";
    return k_bucket_names[idx];
}
