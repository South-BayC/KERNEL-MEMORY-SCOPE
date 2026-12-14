/*
 * event_queue.c - 有界事件队列实现
 */
#include "event_queue.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define KM_EVENT_QUEUE_DEFAULT_CAPACITY 65536

int km_event_queue_init(struct km_event_queue *q, size_t capacity)
{
    if (!q)
        return -1;

    memset(q, 0, sizeof(*q));

    if (capacity == 0)
        capacity = KM_EVENT_QUEUE_DEFAULT_CAPACITY;

    q->buf = calloc(capacity, sizeof(*q->buf));
    if (!q->buf)
        return -1;

    q->cap = capacity;

    if (pthread_mutex_init(&q->mu, NULL) != 0) {
        free(q->buf);
        q->buf = NULL;
        return -1;
    }
    if (pthread_cond_init(&q->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&q->mu);
        free(q->buf);
        q->buf = NULL;
        return -1;
    }
    if (pthread_cond_init(&q->not_full, NULL) != 0) {
        pthread_cond_destroy(&q->not_empty);
        pthread_mutex_destroy(&q->mu);
        free(q->buf);
        q->buf = NULL;
        return -1;
    }

    return 0;
}

void km_event_queue_destroy(struct km_event_queue *q)
{
    if (!q)
        return;

    pthread_cond_destroy(&q->not_full);
    pthread_cond_destroy(&q->not_empty);
    pthread_mutex_destroy(&q->mu);
    free(q->buf);
    q->buf = NULL;
    q->cap = 0;
    q->count = 0;
}

int km_event_queue_push(struct km_event_queue *q, const struct km_mem_event *ev)
{
    int rc = 0;

    if (!q || !ev)
        return -1;

    pthread_mutex_lock(&q->mu);

    if (q->closed) {
        rc = -2;
    } else if (q->count >= q->cap) {
        /*
         * 队列满：计数后丢弃，绝不在热路径上分配内存。
         * 该计数最终会影响数据质量判定（DEGRADED/INCOMPLETE）。
         */
        q->drop_count++;
        rc = -1;
    } else {
        q->buf[q->tail] = *ev;
        q->tail = (q->tail + 1) % q->cap;
        q->count++;
        pthread_cond_signal(&q->not_empty);
    }

    pthread_mutex_unlock(&q->mu);
    return rc;
}

int km_event_queue_pop(struct km_event_queue *q, struct km_mem_event *out)
{
    int rc = 0;

    if (!q || !out)
        return -1;

    pthread_mutex_lock(&q->mu);

    while (q->count == 0 && !q->closed)
        pthread_cond_wait(&q->not_empty, &q->mu);

    if (q->count == 0) {
        /* 已关闭且已排空 */
        rc = -1;
    } else {
        *out = q->buf[q->head];
        q->head = (q->head + 1) % q->cap;
        q->count--;
        pthread_cond_signal(&q->not_full);
    }

    pthread_mutex_unlock(&q->mu);
    return rc;
}

void km_event_queue_close(struct km_event_queue *q)
{
    if (!q)
        return;

    pthread_mutex_lock(&q->mu);
    q->closed = 1;
    pthread_cond_broadcast(&q->not_empty);
    pthread_cond_broadcast(&q->not_full);
    pthread_mutex_unlock(&q->mu);
}

uint64_t km_event_queue_drop_count(struct km_event_queue *q)
{
    uint64_t v;

    if (!q)
        return 0;

    pthread_mutex_lock(&q->mu);
    v = q->drop_count;
    pthread_mutex_unlock(&q->mu);
    return v;
}

size_t km_event_queue_size(struct km_event_queue *q)
{
    size_t v;

    if (!q)
        return 0;

    pthread_mutex_lock(&q->mu);
    v = q->count;
    pthread_mutex_unlock(&q->mu);
    return v;
}
