/*
 * collector_common.c - 两条加载路径共享的逻辑
 *
 * 内容包括：
 *   - 事件结构校验（km_event_validate）
 *   - Ring Buffer 回调到用户态队列的转换与计数
 *   - 提交失败计数读取
 *
 * 这样 A/B 两条加载路径只负责"怎样把程序挂上去"，
 * 事件处理逻辑完全共用，避免两份实现漂移。
 */
#include "collector.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "common.h"

/*
 * 事件"可进入账本"的判定规则（§8.3「对异常地址、大小和字段做校验」）：
 *   - type 必须是 ALLOC 或 FREE
 *   - address 必须非 0：账本按地址索引，零地址无法形成生命周期
 *   - timestamp_ns 必须非 0：否则无法参与时间线排序
 *
 * 注意：本函数只回答"能否进入账本"。
 * 零地址事件在语义上可能是合法的（kfree(NULL)、分配失败），
 * 它们由 km_collector_enqueue_event 单独分类计数，不调用本函数，
 * 因此不会被误计为 malformed。
 */
int km_event_validate(const struct km_mem_event *ev)
{
    if (!ev)
        return 0;

    if (ev->type != KM_MEM_EVENT_ALLOC && ev->type != KM_MEM_EVENT_FREE)
        return 0;

    if (ev->address == 0)
        return 0;

    if (ev->timestamp_ns == 0)
        return 0;

    return 1;
}

/*
 * 把一条来自 Ring Buffer 的记录分类并入队。
 *
 * 返回值：
 *    0  已入队
 *   -1  零时间戳（数据源异常）
 *   -2  队列满丢弃
 *   -3  type 未知
 *   -4  free 事件地址为 0（kfree(NULL)，合法 no-op，已计数后跳过）
 *   -5  alloc 事件地址为 0（分配失败，真实内核行为，已计数后跳过）
 */
int km_collector_enqueue_event(struct km_event_queue *q,
                              struct collector_stats *stats,
                              const struct km_mem_event *ev)
{
    if (!q || !stats || !ev)
        return -1;

    if (ev->type != KM_MEM_EVENT_ALLOC && ev->type != KM_MEM_EVENT_FREE) {
        stats->unknown_type++;
        return -3;
    }

    /*
     * 时间戳为 0 意味着 bpf_ktime_get_ns 未填充或字段偏移错误，
     * 事件无法参与时间线排序，属于真正的异常。
     */
    if (ev->timestamp_ns == 0) {
        stats->event_zero_timestamp++;
        stats->malformed_event++;
        return -1;
    }

    /*
     * 地址为 0 不等于数据损坏：
     *   - free  方向：kfree(NULL) 是内核明文允许的 no-op，tracepoint 仍触发；
     *   - alloc 方向：内存压力下 kmalloc 返回 NULL 是分配失败的真实记录。
     * 两者都不能进入对象账本（没有对象），但也不应污染数据质量判定。
     */
    if (ev->address == 0) {
        if (ev->type == KM_MEM_EVENT_FREE) {
            stats->event_null_addr_free++;
            return -4;
        }
        stats->event_null_addr_alloc++;
        return -5;
    }

    if (km_event_queue_push(q, ev) != 0) {
        /*
         * push 内部已累加队列自身的 drop_count；
         * 这里同步到 stats 供报告使用。
         */
        stats->userspace_queue_drop++;
        return -2;
    }

    /*
     * 按来源拆分 free 事件计数。
     * 补采 cache_free 后必须能回答"新增的 free 是否真的来自补充路径"，
     * 否则无法验证补采是否生效。
     */
    if (ev->type == KM_MEM_EVENT_FREE) {
        if (ev->flags & KM_MEM_EVENT_F_FROM_KFREE_RCU)
            stats->free_from_kfree_rcu++;
        else if (ev->flags & KM_MEM_EVENT_F_FROM_BULK_FREE)
            stats->free_from_bulk_free++;
        else if (ev->flags & KM_MEM_EVENT_F_FROM_CACHE_FREE)
            stats->free_from_cache_free++;
        else
            stats->free_from_kfree++;
    }

    stats->enqueued++;
    return 0;
}
