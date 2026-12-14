/*
 * event_queue.h - 有界事件队列（用户态背压控制）
 *
 * 设计依据：设计文档 V1.1 §9.3（背压与丢失）
 *
 * 硬约束：
 *   - 队列容量固定，满时不得无限申请内存；
 *   - 队列满必须计数（userspace_queue_drop_count），不得静默丢弃；
 *   - 生产者不阻塞等待（宁可计数丢弃，也不允许内核侧反压堆积）；
 *   - 消费者阻塞等待，直到有事件或队列被关闭。
 */
#ifndef KMSCOPE_EVENT_QUEUE_H
#define KMSCOPE_EVENT_QUEUE_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "event.h"

struct km_event_queue {
    struct km_mem_event *buf;
    size_t cap;
    size_t head;   /* 下一个出队位置 */
    size_t tail;   /* 下一个入队位置 */
    size_t count;

    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;

    int closed;
    uint64_t drop_count; /* 因队列满而被丢弃的事件数 */
};

/* 初始化队列；capacity 为 0 时使用默认值。返回 0 成功 */
int km_event_queue_init(struct km_event_queue *q, size_t capacity);
void km_event_queue_destroy(struct km_event_queue *q);

/*
 * 非阻塞入队。
 * 返回 0 表示成功；队列满返回 -1 且 drop_count 递增；队列已关闭返回 -2。
 */
int km_event_queue_push(struct km_event_queue *q, const struct km_mem_event *ev);

/*
 * 阻塞出队，直到有事件或队列关闭。
 * 返回 0 表示取出成功；队列已关闭且为空返回 -1。
 */
int km_event_queue_pop(struct km_event_queue *q, struct km_mem_event *out);

/* 关闭队列：唤醒所有等待者，之后 push 一律失败 */
void km_event_queue_close(struct km_event_queue *q);

uint64_t km_event_queue_drop_count(struct km_event_queue *q);
size_t km_event_queue_size(struct km_event_queue *q);

#endif /* KMSCOPE_EVENT_QUEUE_H */
