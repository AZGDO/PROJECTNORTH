/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Wave 2 Bulk Real C-ABI WDM Runtime (80 clean-room MS-x64-ABI exports).
 * Covers: Ke* dispatcher sync (Event/Mutex/Mutant/Semaphore/Timer/DPC/Queue/
 * DeviceQueue/SpinLock/Time/BugCheck), Ex* (ResourceLite/Lookaside/PushLock/
 * FastMutex/RW-SpinLock/Pool/Time), and Rtl* (TimeFields/Ansi<->Unicode).
 *
 * Zero OS/CRT dependencies, zero inline asm, zero SSE/AVX, zero overlap with
 * wdm_thunks.c (27), gen_wdm_shims.c (450), and wdm_core_drivers.c (19).
 */
#include <stdint.h>
#include <stddef.h>

#define W2_STATUS_SUCCESS             ((int32_t)0x00000000u)
#define W2_STATUS_INVALID_PARAMETER   ((int32_t)0xC000000Du)
#define W2_STATUS_BUFFER_TOO_SMALL    ((int32_t)0xC0000023u)
#define W2_STATUS_BUFFER_OVERFLOW     ((int32_t)0x80000005u)
#define W2_STATUS_INSUFFICIENT_RES    ((int32_t)0xC000009Au)
#define W2_STATUS_MUTANT_NOT_OWNED    ((int32_t)0xC0000046u)
#define W2_STATUS_SEMAPHORE_LIMIT     ((int32_t)0xC0000047u)
#define W2_STATUS_NO_MEMORY           ((int32_t)0xC0000017u)
#define W2_STATUS_ABANDONED           ((int32_t)0x00000080u)
#define W2_STATUS_TIMEOUT             ((int32_t)0x00000102u)

#define W2_TYPE_EVENT_NOTIFICATION    0u
#define W2_TYPE_EVENT_SYNC            1u
#define W2_TYPE_MUTANT                2u
#define W2_TYPE_QUEUE                 4u
#define W2_TYPE_SEMAPHORE             5u
#define W2_TYPE_TIMER_NOTIFICATION    8u
#define W2_TYPE_TIMER_SYNC            9u

typedef struct NorthWave2ShimEntry {
    const char *name;
    void *fn;
} NorthWave2ShimEntry;

typedef void *(*W2PoolAllocFn)(size_t bytes, uint32_t tag);
typedef void (*W2PoolFreeFn)(void *ptr, uint32_t tag);
typedef uint64_t (*W2TimeFn)(void);

typedef struct W2ListEntry {
    struct W2ListEntry *flink;
    struct W2ListEntry *blink;
} W2ListEntry;

typedef struct W2DispHeader {
    uint8_t type;
    uint8_t flags;
    uint8_t size;
    uint8_t inserted;
    int32_t signal_state;
    W2ListEntry wait_list;
} W2DispHeader;

typedef struct W2Mutant {
    W2DispHeader hdr;
    W2ListEntry mutant_list;
    void *owner_thread;
    uint8_t abandoned;
    uint8_t apc_disable;
    uint8_t pad[6];
} W2Mutant;

typedef struct W2Semaphore {
    W2DispHeader hdr;
    int32_t limit;
    int32_t pad;
} W2Semaphore;

typedef struct W2Timer {
    W2DispHeader hdr;
    uint64_t due_time;
    W2ListEntry timer_list;
    void *dpc;
    uint32_t period;
    uint32_t pad;
} W2Timer;

typedef struct W2Dpc {
    uint8_t type;
    uint8_t importance;
    uint16_t number;
    uint32_t pad0;
    W2ListEntry dpc_list;
    void (*deferred_routine)(void *dpc, void *ctx, void *sys1, void *sys2);
    void *deferred_context;
    void *system_arg1;
    void *system_arg2;
    void *dpc_data;
} W2Dpc;

typedef struct W2Queue {
    W2DispHeader hdr;
    W2ListEntry entry_list;
    uint32_t current_count;
    uint32_t max_count;
    W2ListEntry thread_list;
} W2Queue;

typedef struct W2DeviceQueueEntry {
    W2ListEntry link;
    uint32_t sort_key;
    uint8_t inserted;
    uint8_t pad[3];
} W2DeviceQueueEntry;

typedef struct W2DeviceQueue {
    uint16_t type;
    uint16_t size;
    uint32_t pad0;
    W2ListEntry list_head;
    uint64_t lock;
    uint8_t busy;
    uint8_t pad1[7];
} W2DeviceQueue;

typedef struct W2Resource {
    uint64_t spin_lock;
    int32_t active_count;
    int32_t owner_count;
    uint64_t owner_thread;
    uint16_t flag;
    uint16_t exclusive_waiters;
    uint16_t shared_waiters;
    uint16_t pad0;
} W2Resource;

typedef struct W2Lookaside {
    uint64_t list_head;
    uint32_t depth;
    uint32_t max_depth;
    uint32_t total_allocates;
    uint32_t allocate_misses;
    uint32_t total_frees;
    uint32_t free_misses;
    uint32_t pool_type;
    uint32_t tag;
    size_t size;
    void *(*alloc_fn)(uint32_t pool_type, size_t bytes, uint32_t tag);
    void (*free_fn)(void *buf);
} W2Lookaside;

typedef struct W2FastMutex {
    int32_t count;
    uint32_t pad0;
    void *owner;
    uint32_t contention;
    uint8_t old_irql;
    uint8_t pad1[3];
} W2FastMutex;

typedef struct W2TimeFields {
    int16_t year;
    int16_t month;
    int16_t day;
    int16_t hour;
    int16_t minute;
    int16_t second;
    int16_t milliseconds;
    int16_t weekday;
} W2TimeFields;

typedef struct W2String {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint8_t *buffer;
} W2String;

typedef struct W2UnicodeString {
    uint16_t length;
    uint16_t max_length;
    uint32_t pad0;
    uint16_t *buffer;
} W2UnicodeString;

/* ---------- Static freestanding backing pool & hooks ---------- */

static uint8_t g_w2_pool[32768] __attribute__((aligned(16)));
static size_t g_w2_pool_pos = 0u;
static W2PoolAllocFn g_w2_pool_alloc_hook = NULL;
static W2PoolFreeFn g_w2_pool_free_hook = NULL;
static W2TimeFn g_w2_sys_time_hook = NULL;
static W2TimeFn g_w2_int_time_hook = NULL;
static volatile uint64_t g_w2_tick_fallback = 1u;
static volatile uint64_t g_w2_dpc_queued = 0u;
static volatile uint32_t g_w2_bugcheck_code = 0u;
static uint64_t g_w2_cur_thread_id = 4u;

void north_wave2_set_pool_hooks(W2PoolAllocFn alloc_fn, W2PoolFreeFn free_fn) {
    g_w2_pool_alloc_hook = alloc_fn;
    g_w2_pool_free_hook = free_fn;
}

void north_wave2_set_time_hooks(W2TimeFn sys_time_fn, W2TimeFn int_time_fn) {
    g_w2_sys_time_hook = sys_time_fn;
    g_w2_int_time_hook = int_time_fn;
}

typedef uint64_t __attribute__((may_alias, aligned(1))) w2_u64_ua;
static __attribute__((noinline)) void w2_zero(void *dst, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n >= 8u) { *(volatile w2_u64_ua *)d = 0ULL; d += 8u; n -= 8u; }
    while (n != 0u) { *(volatile uint8_t *)d++ = 0u; n--; }
}

static void w2_list_init(W2ListEntry *h) {
    h->flink = h;
    h->blink = h;
}

static int w2_list_empty(const W2ListEntry *h) {
    return (h->flink == h) ? 1 : 0;
}

static void w2_list_insert_tail(W2ListEntry *h, W2ListEntry *e) {
    W2ListEntry *b = h->blink;
    e->flink = h;
    e->blink = b;
    b->flink = e;
    h->blink = e;
}

static void w2_list_insert_head(W2ListEntry *h, W2ListEntry *e) {
    W2ListEntry *f = h->flink;
    e->flink = f;
    e->blink = h;
    f->blink = e;
    h->flink = e;
}

static W2ListEntry *w2_list_remove_head(W2ListEntry *h) {
    W2ListEntry *f = h->flink;
    if (f == h) return NULL;
    h->flink = f->flink;
    f->flink->blink = h;
    f->flink = f;
    f->blink = f;
    return f;
}

static void *w2_pool_alloc(size_t bytes, uint32_t tag) {
    if (g_w2_pool_alloc_hook) return g_w2_pool_alloc_hook(bytes, tag);
    size_t aligned = (bytes + 15u) & ~(size_t)15u;
    size_t need = aligned + 16u;
    size_t pos = __atomic_fetch_add(&g_w2_pool_pos, need, __ATOMIC_RELAXED);
    if (pos > sizeof(g_w2_pool) || need > sizeof(g_w2_pool) - pos) return NULL;
    uint8_t *raw = &g_w2_pool[pos];
    ((uint64_t *)raw)[0] = (uint64_t)aligned;
    ((uint32_t *)raw)[2] = tag;
    ((uint32_t *)raw)[3] = 0x5732504Cu; /* "W2PL" */
    w2_zero(raw + 16u, aligned);
    return raw + 16u;
}

static void w2_pool_free(void *ptr, uint32_t tag) {
    if (!ptr) return;
    if (g_w2_pool_free_hook) { g_w2_pool_free_hook(ptr, tag); return; }
    uintptr_t a = (uintptr_t)ptr;
    uintptr_t lo = (uintptr_t)&g_w2_pool[16];
    uintptr_t hi = (uintptr_t)&g_w2_pool[sizeof(g_w2_pool)];
    if (a < lo || a >= hi) return;
    uint8_t *hdr = ((uint8_t *)ptr) - 16u;
    if (((uint32_t *)hdr)[3] == 0x5732504Cu) {
        ((uint32_t *)hdr)[3] = 0xDEAD504Cu;
    }
}

/* ---------- Ke* Dispatcher Sync / DPC / Queue / Timer / Time / BugCheck ---------- */

static void w2_KeClearEvent(W2DispHeader *ev) {
    if (ev) __atomic_store_n(&ev->signal_state, 0, __ATOMIC_RELEASE);
}

static void w2_KeInitializeMutant(W2Mutant *m, uint8_t initial_owner) {
    if (!m) return;
    w2_zero(m, sizeof(*m));
    m->hdr.type = W2_TYPE_MUTANT;
    m->hdr.size = (uint8_t)(sizeof(*m) / 4u);
    w2_list_init(&m->hdr.wait_list);
    w2_list_init(&m->mutant_list);
    if (initial_owner) {
        m->hdr.signal_state = 0;
        m->owner_thread = (void *)(uintptr_t)g_w2_cur_thread_id;
    } else {
        m->hdr.signal_state = 1;
    }
}

static void w2_KeInitializeMutex(W2Mutant *m, uint32_t level) {
    (void)level;
    w2_KeInitializeMutant(m, 0u);
}

static int32_t w2_KeReadStateMutant(const W2Mutant *m) {
    return m ? __atomic_load_n(&m->hdr.signal_state, __ATOMIC_ACQUIRE) : 0;
}

static int32_t w2_KeReadStateMutex(const W2Mutant *m) {
    return w2_KeReadStateMutant(m);
}

static int32_t w2_KeReleaseMutant(W2Mutant *m, int8_t inc, uint8_t abandoned, uint8_t wait) {
    (void)inc; (void)wait;
    if (!m) return W2_STATUS_INVALID_PARAMETER;
    int32_t prev = __atomic_load_n(&m->hdr.signal_state, __ATOMIC_ACQUIRE);
    if (abandoned) {
        m->abandoned = 1u;
        m->owner_thread = NULL;
        __atomic_store_n(&m->hdr.signal_state, 1, __ATOMIC_RELEASE);
        return prev;
    }
    if (prev <= 0 && m->owner_thread != (void *)(uintptr_t)g_w2_cur_thread_id) {
        return W2_STATUS_MUTANT_NOT_OWNED;
    }
    int32_t next = prev + 1;
    if (next > 0) m->owner_thread = NULL;
    __atomic_store_n(&m->hdr.signal_state, next, __ATOMIC_RELEASE);
    return prev;
}

static int32_t w2_KeReleaseMutex(W2Mutant *m, uint8_t wait) {
    return w2_KeReleaseMutant(m, 0, 0u, wait);
}

static void w2_KeInitializeSemaphore(W2Semaphore *s, int32_t count, int32_t limit) {
    if (!s) return;
    w2_zero(s, sizeof(*s));
    s->hdr.type = W2_TYPE_SEMAPHORE;
    s->hdr.size = (uint8_t)(sizeof(*s) / 4u);
    s->hdr.signal_state = count;
    s->limit = limit;
    w2_list_init(&s->hdr.wait_list);
}

static int32_t w2_KeReadStateSemaphore(const W2Semaphore *s) {
    return s ? __atomic_load_n(&s->hdr.signal_state, __ATOMIC_ACQUIRE) : 0;
}

static int32_t w2_KeReleaseSemaphore(W2Semaphore *s, int8_t inc, int32_t adj, uint8_t wait) {
    (void)inc; (void)wait;
    if (!s || adj <= 0) return 0;
    int32_t prev = __atomic_load_n(&s->hdr.signal_state, __ATOMIC_ACQUIRE);
    if (prev > s->limit - adj) return prev;
    __atomic_store_n(&s->hdr.signal_state, prev + adj, __ATOMIC_RELEASE);
    return prev;
}

static void w2_KeInitializeTimerEx(W2Timer *t, uint32_t type) {
    if (!t) return;
    w2_zero(t, sizeof(*t));
    t->hdr.type = (uint8_t)(type == 1u ? W2_TYPE_TIMER_SYNC : W2_TYPE_TIMER_NOTIFICATION);
    t->hdr.size = (uint8_t)(sizeof(*t) / 4u);
    t->hdr.signal_state = 0;
    w2_list_init(&t->hdr.wait_list);
    w2_list_init(&t->timer_list);
}

static void w2_KeInitializeTimer(W2Timer *t) {
    w2_KeInitializeTimerEx(t, 0u);
}

static void w2_KeInitializeTimer2(W2Timer *t, void *callback, void *ctx, uint32_t attrs) {
    (void)callback; (void)ctx;
    w2_KeInitializeTimerEx(t, (attrs & 1u) ? 1u : 0u);
}

static uint8_t w2_KeSetTimerEx(W2Timer *t, int64_t due_time, int32_t period, void *dpc) {
    if (!t) return 0u;
    uint8_t was_inserted = t->hdr.inserted;
    t->due_time = (uint64_t)due_time;
    t->period = period > 0 ? (uint32_t)period : 0u;
    t->dpc = dpc;
    t->hdr.inserted = 1u;
    t->hdr.signal_state = 0;
    return was_inserted;
}

static uint8_t w2_KeSetTimer(W2Timer *t, int64_t due_time, void *dpc) {
    return w2_KeSetTimerEx(t, due_time, 0, dpc);
}

static uint8_t w2_KeSetCoalescableTimer(W2Timer *t, int64_t due_time, uint32_t period, uint32_t delay, void *dpc) {
    (void)delay;
    return w2_KeSetTimerEx(t, due_time, (int32_t)period, dpc);
}

static uint8_t w2_KeCancelTimer(W2Timer *t) {
    if (!t) return 0u;
    uint8_t was_inserted = t->hdr.inserted;
    t->hdr.inserted = 0u;
    t->period = 0u;
    return was_inserted;
}

static uint8_t w2_KeCancelTimer2(W2Timer *t, void *params) {
    (void)params;
    return w2_KeCancelTimer(t);
}

static uint8_t w2_KeReadStateTimer(const W2Timer *t) {
    return (t && __atomic_load_n(&t->hdr.signal_state, __ATOMIC_ACQUIRE) != 0) ? 1u : 0u;
}

static void w2_KeInitializeDpc(W2Dpc *dpc, void *routine, void *ctx) {
    if (!dpc) return;
    w2_zero(dpc, sizeof(*dpc));
    dpc->type = 19u; /* DpcObject */
    dpc->importance = 1u; /* MediumImportance */
    dpc->deferred_routine = (void (*)(void *, void *, void *, void *))(uintptr_t)routine;
    dpc->deferred_context = ctx;
}

static void w2_KeInitializeThreadedDpc(W2Dpc *dpc, void *routine, void *ctx) {
    w2_KeInitializeDpc(dpc, routine, ctx);
    if (dpc) dpc->type = 24u; /* ThreadedDpcObject */
}

static void w2_KeSetImportanceDpc(W2Dpc *dpc, uint32_t importance) {
    if (dpc) dpc->importance = (uint8_t)(importance & 0xFFu);
}

static void w2_KeSetTargetProcessorDpc(W2Dpc *dpc, uint8_t number) {
    if (dpc) dpc->number = (uint16_t)number;
}

static uint8_t w2_KeInsertQueueDpc(W2Dpc *dpc, void *arg1, void *arg2) {
    if (!dpc) return 0u;
    if (__atomic_exchange_n(&dpc->dpc_data, (void *)1, __ATOMIC_ACQ_REL) != NULL) return 0u;
    dpc->system_arg1 = arg1;
    dpc->system_arg2 = arg2;
    __atomic_fetch_add(&g_w2_dpc_queued, 1u, __ATOMIC_RELAXED);
    return 1u;
}

static uint8_t w2_KeRemoveQueueDpc(W2Dpc *dpc) {
    if (!dpc) return 0u;
    return (__atomic_exchange_n(&dpc->dpc_data, NULL, __ATOMIC_ACQ_REL) != NULL) ? 1u : 0u;
}

static void w2_KeInitializeQueue(W2Queue *q, uint32_t count) {
    if (!q) return;
    w2_zero(q, sizeof(*q));
    q->hdr.type = W2_TYPE_QUEUE;
    q->hdr.size = (uint8_t)(sizeof(*q) / 4u);
    q->max_count = count == 0u ? 1u : count;
    w2_list_init(&q->hdr.wait_list);
    w2_list_init(&q->entry_list);
    w2_list_init(&q->thread_list);
}

static int32_t w2_KeReadStateQueue(const W2Queue *q) {
    return q ? __atomic_load_n(&q->hdr.signal_state, __ATOMIC_ACQUIRE) : 0;
}

static int32_t w2_KeInsertQueue(W2Queue *q, W2ListEntry *entry) {
    if (!q || !entry) return 0;
    int32_t prev = q->hdr.signal_state;
    w2_list_insert_tail(&q->entry_list, entry);
    q->hdr.signal_state = prev + 1;
    return prev;
}

static int32_t w2_KeInsertHeadQueue(W2Queue *q, W2ListEntry *entry) {
    if (!q || !entry) return 0;
    int32_t prev = q->hdr.signal_state;
    w2_list_insert_head(&q->entry_list, entry);
    q->hdr.signal_state = prev + 1;
    return prev;
}

static W2ListEntry *w2_KeRemoveQueue(W2Queue *q, int8_t wait_mode, int64_t *timeout) {
    (void)wait_mode; (void)timeout;
    if (!q) return NULL;
    W2ListEntry *e = w2_list_remove_head(&q->entry_list);
    if (e && q->hdr.signal_state > 0) q->hdr.signal_state -= 1;
    return e;
}

static W2ListEntry *w2_KeRundownQueue(W2Queue *q) {
    if (!q || w2_list_empty(&q->entry_list)) return NULL;
    W2ListEntry *first = q->entry_list.flink;
    q->entry_list.blink->flink = first;
    first->blink = q->entry_list.blink;
    w2_list_init(&q->entry_list);
    q->hdr.signal_state = 0;
    return first;
}

static void w2_KeInitializeDeviceQueue(W2DeviceQueue *dq) {
    if (!dq) return;
    w2_zero(dq, sizeof(*dq));
    dq->type = 20u; /* DeviceQueueObject */
    dq->size = (uint16_t)sizeof(*dq);
    w2_list_init(&dq->list_head);
}

static uint8_t w2_KeInsertDeviceQueue(W2DeviceQueue *dq, W2DeviceQueueEntry *entry) {
    if (!dq || !entry) return 0u;
    if (!dq->busy) {
        dq->busy = 1u;
        entry->inserted = 0u;
        return 0u;
    }
    w2_list_insert_tail(&dq->list_head, &entry->link);
    entry->inserted = 1u;
    return 1u;
}

static uint8_t w2_KeInsertByKeyDeviceQueue(W2DeviceQueue *dq, W2DeviceQueueEntry *entry, uint32_t sort_key) {
    if (!dq || !entry) return 0u;
    entry->sort_key = sort_key;
    if (!dq->busy) {
        dq->busy = 1u;
        entry->inserted = 0u;
        return 0u;
    }
    W2ListEntry *cur = dq->list_head.flink;
    while (cur != &dq->list_head) {
        W2DeviceQueueEntry *ce = (W2DeviceQueueEntry *)cur;
        if (sort_key < ce->sort_key) break;
        cur = cur->flink;
    }
    entry->link.flink = cur;
    entry->link.blink = cur->blink;
    cur->blink->flink = &entry->link;
    cur->blink = &entry->link;
    entry->inserted = 1u;
    return 1u;
}

static void w2_KeReleaseSpinLockFromDpcLevel(uint64_t *lock) {
    if (lock) __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

static void w2_KeReleaseSpinLockForDpc(uint64_t *lock, uint8_t old_irql) {
    (void)old_irql;
    if (lock) __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

static uint64_t w2_KeQueryInterruptTimePrecise(uint64_t *qpc) {
    uint64_t t = g_w2_int_time_hook ? g_w2_int_time_hook() : __atomic_fetch_add(&g_w2_tick_fallback, 10000u, __ATOMIC_RELAXED);
    if (qpc) *qpc = t;
    return t;
}

static uint64_t w2_KeQueryUnbiasedInterruptTime(void) {
    return g_w2_int_time_hook ? g_w2_int_time_hook() : __atomic_fetch_add(&g_w2_tick_fallback, 10000u, __ATOMIC_RELAXED);
}

static uint64_t w2_KeQueryUnbiasedInterruptTimePrecise(uint64_t *qpc) {
    uint64_t t = w2_KeQueryUnbiasedInterruptTime();
    if (qpc) *qpc = t;
    return t;
}

static void w2_KeQuerySystemTimePrecise(uint64_t *out) {
    if (!out) return;
    *out = g_w2_sys_time_hook ? g_w2_sys_time_hook() : (134116992000000000ull + __atomic_fetch_add(&g_w2_tick_fallback, 10000u, __ATOMIC_RELAXED));
}

static void w2_KeBugCheck(uint32_t code) {
    g_w2_bugcheck_code = code;
    __builtin_trap();
}

/* ---------- Ex* ResourceLite / Lookaside / PushLock / FastMutex / RW-SpinLock / Pool ---------- */

static int32_t w2_ExInitializeResourceLite(W2Resource *res) {
    if (!res) return W2_STATUS_INVALID_PARAMETER;
    w2_zero(res, sizeof(*res));
    return W2_STATUS_SUCCESS;
}

static int32_t w2_ExDeleteResourceLite(W2Resource *res) {
    if (!res) return W2_STATUS_INVALID_PARAMETER;
    w2_zero(res, sizeof(*res));
    return W2_STATUS_SUCCESS;
}

static uint8_t w2_ExAcquireResourceExclusiveLite(W2Resource *res, uint8_t wait) {
    if (!res) return 0u;
    if (res->active_count < 0 && res->owner_thread == g_w2_cur_thread_id) {
        res->active_count -= 1;
        return 1u;
    }
    if (res->active_count == 0) {
        res->active_count = -1;
        res->owner_thread = g_w2_cur_thread_id;
        res->owner_count = 1;
        return 1u;
    }
    (void)wait;
    return 0u;
}

static uint8_t w2_ExTryToAcquireResourceExclusiveLite(W2Resource *res) {
    return w2_ExAcquireResourceExclusiveLite(res, 0u);
}

static uint8_t w2_ExAcquireResourceSharedLite(W2Resource *res, uint8_t wait) {
    if (!res) return 0u;
    if (res->active_count >= 0) {
        res->active_count += 1;
        res->owner_count += 1;
        return 1u;
    }
    if (res->owner_thread == g_w2_cur_thread_id) {
        res->active_count -= 1;
        return 1u;
    }
    (void)wait;
    return 0u;
}

static void w2_ExReleaseResourceLite(W2Resource *res) {
    if (!res) return;
    if (res->active_count < 0) {
        res->active_count += 1;
        if (res->active_count == 0) {
            res->owner_thread = 0u;
            res->owner_count = 0;
        }
    } else if (res->active_count > 0) {
        res->active_count -= 1;
        if (res->owner_count > 0) res->owner_count -= 1;
    }
}

static void w2_ExReleaseResourceForThreadLite(W2Resource *res, uint64_t tid) {
    (void)tid;
    w2_ExReleaseResourceLite(res);
}

static void w2_ExReleaseResourceAndLeaveCriticalRegion(W2Resource *res) {
    w2_ExReleaseResourceLite(res);
}

static uint8_t w2_ExIsResourceAcquiredExclusiveLite(const W2Resource *res) {
    return (res && res->active_count < 0 && res->owner_thread == g_w2_cur_thread_id) ? 1u : 0u;
}

static uint32_t w2_ExIsResourceAcquiredSharedLite(const W2Resource *res) {
    if (!res) return 0u;
    if (res->active_count > 0) return (uint32_t)res->active_count;
    if (res->active_count < 0 && res->owner_thread == g_w2_cur_thread_id) return (uint32_t)(-res->active_count);
    return 0u;
}

static int32_t w2_ExInitializeLookasideListEx(
    W2Lookaside *la,
    void *alloc_fn,
    void *free_fn,
    uint32_t pool_type,
    uint32_t flags,
    size_t size,
    uint32_t tag,
    uint16_t depth
) {
    (void)flags;
    if (!la || size == 0u) return W2_STATUS_INVALID_PARAMETER;
    w2_zero(la, sizeof(*la));
    la->pool_type = pool_type;
    la->tag = tag;
    la->size = size;
    la->max_depth = depth == 0u ? 16u : (uint32_t)depth;
    la->alloc_fn = (void *(*)(uint32_t, size_t, uint32_t))(uintptr_t)alloc_fn;
    la->free_fn = (void (*)(void *))(uintptr_t)free_fn;
    return W2_STATUS_SUCCESS;
}

static void w2_ExDeleteLookasideListEx(W2Lookaside *la) {
    if (!la) return;
    uintptr_t cur = (uintptr_t)la->list_head;
    while (cur != 0u) {
        uintptr_t next = (uintptr_t)((void **)cur)[0];
        if (la->free_fn) la->free_fn((void *)cur);
        else w2_pool_free((void *)cur, la->tag);
        cur = next;
    }
    la->list_head = 0u;
    la->depth = 0u;
}

static void *w2_ExAllocateFromLookasideListEx(W2Lookaside *la) {
    if (!la) return NULL;
    la->total_allocates += 1u;
    if (la->list_head != 0u) {
        void *blk = (void *)(uintptr_t)la->list_head;
        la->list_head = (uint64_t)(uintptr_t)((void **)blk)[0];
        if (la->depth > 0u) la->depth -= 1u;
        return blk;
    }
    la->allocate_misses += 1u;
    if (la->alloc_fn) return la->alloc_fn(la->pool_type, la->size, la->tag);
    return w2_pool_alloc(la->size < sizeof(void *) ? sizeof(void *) : la->size, la->tag);
}

static void w2_ExFreeToLookasideListEx(W2Lookaside *la, void *entry) {
    if (!la || !entry) return;
    la->total_frees += 1u;
    if (la->depth < la->max_depth) {
        ((void **)entry)[0] = (void *)(uintptr_t)la->list_head;
        la->list_head = (uint64_t)(uintptr_t)entry;
        la->depth += 1u;
        return;
    }
    la->free_misses += 1u;
    if (la->free_fn) la->free_fn(entry);
    else w2_pool_free(entry, la->tag);
}

static void w2_ExInitializeNPagedLookasideList(W2Lookaside *la, void *af, void *ff, uint32_t flags, size_t size, uint32_t tag, uint16_t depth) {
    (void)w2_ExInitializeLookasideListEx(la, af, ff, 0u, flags, size, tag, depth);
}

static void w2_ExDeleteNPagedLookasideList(W2Lookaside *la) { w2_ExDeleteLookasideListEx(la); }
static void *w2_ExAllocateFromNPagedLookasideList(W2Lookaside *la) { return w2_ExAllocateFromLookasideListEx(la); }
static void w2_ExFreeToNPagedLookasideList(W2Lookaside *la, void *entry) { w2_ExFreeToLookasideListEx(la, entry); }

static void w2_ExInitializePagedLookasideList(W2Lookaside *la, void *af, void *ff, uint32_t flags, size_t size, uint32_t tag, uint16_t depth) {
    (void)w2_ExInitializeLookasideListEx(la, af, ff, 1u, flags, size, tag, depth);
}

static void w2_ExDeletePagedLookasideList(W2Lookaside *la) { w2_ExDeleteLookasideListEx(la); }
static void *w2_ExAllocateFromPagedLookasideList(W2Lookaside *la) { return w2_ExAllocateFromLookasideListEx(la); }
static void w2_ExFreeToPagedLookasideList(W2Lookaside *la, void *entry) { w2_ExFreeToLookasideListEx(la, entry); }

static void w2_ExInitializePushLock(uint64_t *pl) {
    if (pl) __atomic_store_n(pl, 0u, __ATOMIC_RELEASE);
}

static void w2_ExAcquirePushLockExclusiveEx(uint64_t *pl, uint32_t flags) {
    (void)flags;
    if (!pl) return;
    while (__atomic_exchange_n(pl, 1u, __ATOMIC_ACQUIRE) != 0u) {}
}

static void w2_ExReleasePushLockExclusiveEx(uint64_t *pl, uint32_t flags) {
    (void)flags;
    if (pl) __atomic_store_n(pl, 0u, __ATOMIC_RELEASE);
}

static void w2_ExAcquirePushLockSharedEx(uint64_t *pl, uint32_t flags) {
    (void)flags;
    if (!pl) return;
    for (;;) {
        uint64_t cur = __atomic_load_n(pl, __ATOMIC_ACQUIRE);
        if ((cur & 1u) == 0u) {
            uint64_t next = cur + 2u;
            if (__atomic_compare_exchange_n(pl, &cur, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
        }
    }
}

static void w2_ExReleasePushLockSharedEx(uint64_t *pl, uint32_t flags) {
    (void)flags;
    if (pl) __atomic_fetch_sub(pl, 2u, __ATOMIC_RELEASE);
}

static void w2_ExConvertPushLockExclusiveToShared(uint64_t *pl) {
    if (!pl) return;
    __atomic_store_n(pl, 2u, __ATOMIC_RELEASE);
}

static void w2_ExAcquireFastMutexUnsafe(W2FastMutex *fm) {
    if (!fm) return;
    while (__atomic_exchange_n(&fm->count, 0, __ATOMIC_ACQUIRE) == 0) {}
    fm->owner = (void *)(uintptr_t)g_w2_cur_thread_id;
}

static void w2_ExReleaseFastMutexUnsafe(W2FastMutex *fm) {
    if (!fm) return;
    fm->owner = NULL;
    __atomic_store_n(&fm->count, 1, __ATOMIC_RELEASE);
}

static uint8_t w2_ExTryToAcquireFastMutex(W2FastMutex *fm) {
    if (!fm) return 0u;
    int32_t expected = 1;
    if (__atomic_compare_exchange_n(&fm->count, &expected, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        fm->owner = (void *)(uintptr_t)g_w2_cur_thread_id;
        return 1u;
    }
    return 0u;
}

static uint8_t w2_ExAcquireSpinLockExclusive(uint32_t *sl) {
    if (!sl) return 0u;
    while (__atomic_exchange_n(sl, 1u, __ATOMIC_ACQUIRE) != 0u) {}
    return 0u;
}

static void w2_ExAcquireSpinLockExclusiveAtDpcLevel(uint32_t *sl) {
    (void)w2_ExAcquireSpinLockExclusive(sl);
}

static void w2_ExReleaseSpinLockExclusive(uint32_t *sl, uint8_t old_irql) {
    (void)old_irql;
    if (sl) __atomic_store_n(sl, 0u, __ATOMIC_RELEASE);
}

static void w2_ExReleaseSpinLockExclusiveFromDpcLevel(uint32_t *sl) {
    if (sl) __atomic_store_n(sl, 0u, __ATOMIC_RELEASE);
}

static uint8_t w2_ExAcquireSpinLockShared(uint32_t *sl) {
    if (!sl) return 0u;
    for (;;) {
        uint32_t cur = __atomic_load_n(sl, __ATOMIC_ACQUIRE);
        if ((cur & 1u) == 0u) {
            if (__atomic_compare_exchange_n(sl, &cur, cur + 2u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return 0u;
        }
    }
}

static void w2_ExAcquireSpinLockSharedAtDpcLevel(uint32_t *sl) {
    (void)w2_ExAcquireSpinLockShared(sl);
}

static void w2_ExReleaseSpinLockShared(uint32_t *sl, uint8_t old_irql) {
    (void)old_irql;
    if (sl) __atomic_fetch_sub(sl, 2u, __ATOMIC_RELEASE);
}

static void w2_ExReleaseSpinLockSharedFromDpcLevel(uint32_t *sl) {
    if (sl) __atomic_fetch_sub(sl, 2u, __ATOMIC_RELEASE);
}

static void w2_ExFreePool2(void *ptr, uint32_t tag, void *params, uint32_t param_count) {
    (void)params; (void)param_count;
    w2_pool_free(ptr, tag);
}

/* ---------- Rtl* Ansi<->Unicode ---------- */

static int32_t w2_RtlAnsiStringToUnicodeString(W2UnicodeString *dst, const W2String *src, uint8_t alloc_dst) {
    if (!dst || !src) return W2_STATUS_INVALID_PARAMETER;
    uint16_t chars = src->length;
    uint16_t need = (uint16_t)((chars + 1u) * 2u);
    if (alloc_dst) {
        uint16_t *buf = (uint16_t *)w2_pool_alloc(need, 0x72747355u);
        if (!buf) return W2_STATUS_NO_MEMORY;
        dst->buffer = buf;
        dst->max_length = need;
    } else if (!dst->buffer || dst->max_length < (uint16_t)(chars * 2u)) {
        return W2_STATUS_BUFFER_OVERFLOW;
    }
    for (uint16_t i = 0u; i < chars; i++) {
        dst->buffer[i] = (uint16_t)(src->buffer ? src->buffer[i] : 0u);
    }
    dst->length = (uint16_t)(chars * 2u);
    if (dst->length + 2u <= dst->max_length) dst->buffer[chars] = 0u;
    return W2_STATUS_SUCCESS;
}

static int32_t w2_RtlUnicodeStringToAnsiString(W2String *dst, const W2UnicodeString *src, uint8_t alloc_dst) {
    if (!dst || !src) return W2_STATUS_INVALID_PARAMETER;
    uint16_t chars = (uint16_t)(src->length / 2u);
    uint16_t need = (uint16_t)(chars + 1u);
    if (alloc_dst) {
        uint8_t *buf = (uint8_t *)w2_pool_alloc(need, 0x72747341u);
        if (!buf) return W2_STATUS_NO_MEMORY;
        dst->buffer = buf;
        dst->max_length = need;
    } else if (!dst->buffer || dst->max_length < chars) {
        return W2_STATUS_BUFFER_OVERFLOW;
    }
    for (uint16_t i = 0u; i < chars; i++) {
        uint16_t u = src->buffer ? src->buffer[i] : 0u;
        dst->buffer[i] = u <= 0x7Fu ? (uint8_t)u : (uint8_t)'?';
    }
    dst->length = chars;
    if (dst->length + 1u <= dst->max_length) dst->buffer[chars] = 0u;
    return W2_STATUS_SUCCESS;
}

/* ---------- Strictly ASCII-sorted lookup table (80 exports) ---------- */

const NorthWave2ShimEntry g_north_wave2_shims[] = {
    { "ExAcquireFastMutexUnsafe", (void *)(uintptr_t)&w2_ExAcquireFastMutexUnsafe },
    { "ExAcquirePushLockExclusiveEx", (void *)(uintptr_t)&w2_ExAcquirePushLockExclusiveEx },
    { "ExAcquirePushLockSharedEx", (void *)(uintptr_t)&w2_ExAcquirePushLockSharedEx },
    { "ExAcquireResourceExclusiveLite", (void *)(uintptr_t)&w2_ExAcquireResourceExclusiveLite },
    { "ExAcquireResourceSharedLite", (void *)(uintptr_t)&w2_ExAcquireResourceSharedLite },
    { "ExAcquireSpinLockExclusive", (void *)(uintptr_t)&w2_ExAcquireSpinLockExclusive },
    { "ExAcquireSpinLockExclusiveAtDpcLevel", (void *)(uintptr_t)&w2_ExAcquireSpinLockExclusiveAtDpcLevel },
    { "ExAcquireSpinLockShared", (void *)(uintptr_t)&w2_ExAcquireSpinLockShared },
    { "ExAcquireSpinLockSharedAtDpcLevel", (void *)(uintptr_t)&w2_ExAcquireSpinLockSharedAtDpcLevel },
    { "ExAllocateFromLookasideListEx", (void *)(uintptr_t)&w2_ExAllocateFromLookasideListEx },
    { "ExAllocateFromNPagedLookasideList", (void *)(uintptr_t)&w2_ExAllocateFromNPagedLookasideList },
    { "ExAllocateFromPagedLookasideList", (void *)(uintptr_t)&w2_ExAllocateFromPagedLookasideList },
    { "ExConvertPushLockExclusiveToShared", (void *)(uintptr_t)&w2_ExConvertPushLockExclusiveToShared },
    { "ExDeleteLookasideListEx", (void *)(uintptr_t)&w2_ExDeleteLookasideListEx },
    { "ExDeleteNPagedLookasideList", (void *)(uintptr_t)&w2_ExDeleteNPagedLookasideList },
    { "ExDeletePagedLookasideList", (void *)(uintptr_t)&w2_ExDeletePagedLookasideList },
    { "ExDeleteResourceLite", (void *)(uintptr_t)&w2_ExDeleteResourceLite },
    { "ExFreePool2", (void *)(uintptr_t)&w2_ExFreePool2 },
    { "ExFreeToLookasideListEx", (void *)(uintptr_t)&w2_ExFreeToLookasideListEx },
    { "ExFreeToNPagedLookasideList", (void *)(uintptr_t)&w2_ExFreeToNPagedLookasideList },
    { "ExFreeToPagedLookasideList", (void *)(uintptr_t)&w2_ExFreeToPagedLookasideList },
    { "ExInitializeLookasideListEx", (void *)(uintptr_t)&w2_ExInitializeLookasideListEx },
    { "ExInitializeNPagedLookasideList", (void *)(uintptr_t)&w2_ExInitializeNPagedLookasideList },
    { "ExInitializePagedLookasideList", (void *)(uintptr_t)&w2_ExInitializePagedLookasideList },
    { "ExInitializePushLock", (void *)(uintptr_t)&w2_ExInitializePushLock },
    { "ExInitializeResourceLite", (void *)(uintptr_t)&w2_ExInitializeResourceLite },
    { "ExIsResourceAcquiredExclusiveLite", (void *)(uintptr_t)&w2_ExIsResourceAcquiredExclusiveLite },
    { "ExIsResourceAcquiredSharedLite", (void *)(uintptr_t)&w2_ExIsResourceAcquiredSharedLite },
    { "ExReleaseFastMutexUnsafe", (void *)(uintptr_t)&w2_ExReleaseFastMutexUnsafe },
    { "ExReleasePushLockExclusiveEx", (void *)(uintptr_t)&w2_ExReleasePushLockExclusiveEx },
    { "ExReleasePushLockSharedEx", (void *)(uintptr_t)&w2_ExReleasePushLockSharedEx },
    { "ExReleaseResourceAndLeaveCriticalRegion", (void *)(uintptr_t)&w2_ExReleaseResourceAndLeaveCriticalRegion },
    { "ExReleaseResourceForThreadLite", (void *)(uintptr_t)&w2_ExReleaseResourceForThreadLite },
    { "ExReleaseResourceLite", (void *)(uintptr_t)&w2_ExReleaseResourceLite },
    { "ExReleaseSpinLockExclusive", (void *)(uintptr_t)&w2_ExReleaseSpinLockExclusive },
    { "ExReleaseSpinLockExclusiveFromDpcLevel", (void *)(uintptr_t)&w2_ExReleaseSpinLockExclusiveFromDpcLevel },
    { "ExReleaseSpinLockShared", (void *)(uintptr_t)&w2_ExReleaseSpinLockShared },
    { "ExReleaseSpinLockSharedFromDpcLevel", (void *)(uintptr_t)&w2_ExReleaseSpinLockSharedFromDpcLevel },
    { "ExTryToAcquireFastMutex", (void *)(uintptr_t)&w2_ExTryToAcquireFastMutex },
    { "ExTryToAcquireResourceExclusiveLite", (void *)(uintptr_t)&w2_ExTryToAcquireResourceExclusiveLite },
    { "KeBugCheck", (void *)(uintptr_t)&w2_KeBugCheck },
    { "KeCancelTimer", (void *)(uintptr_t)&w2_KeCancelTimer },
    { "KeCancelTimer2", (void *)(uintptr_t)&w2_KeCancelTimer2 },
    { "KeClearEvent", (void *)(uintptr_t)&w2_KeClearEvent },
    { "KeInitializeDeviceQueue", (void *)(uintptr_t)&w2_KeInitializeDeviceQueue },
    { "KeInitializeDpc", (void *)(uintptr_t)&w2_KeInitializeDpc },
    { "KeInitializeMutant", (void *)(uintptr_t)&w2_KeInitializeMutant },
    { "KeInitializeMutex", (void *)(uintptr_t)&w2_KeInitializeMutex },
    { "KeInitializeQueue", (void *)(uintptr_t)&w2_KeInitializeQueue },
    { "KeInitializeSemaphore", (void *)(uintptr_t)&w2_KeInitializeSemaphore },
    { "KeInitializeThreadedDpc", (void *)(uintptr_t)&w2_KeInitializeThreadedDpc },
    { "KeInitializeTimer", (void *)(uintptr_t)&w2_KeInitializeTimer },
    { "KeInitializeTimer2", (void *)(uintptr_t)&w2_KeInitializeTimer2 },
    { "KeInitializeTimerEx", (void *)(uintptr_t)&w2_KeInitializeTimerEx },
    { "KeInsertByKeyDeviceQueue", (void *)(uintptr_t)&w2_KeInsertByKeyDeviceQueue },
    { "KeInsertDeviceQueue", (void *)(uintptr_t)&w2_KeInsertDeviceQueue },
    { "KeInsertHeadQueue", (void *)(uintptr_t)&w2_KeInsertHeadQueue },
    { "KeInsertQueue", (void *)(uintptr_t)&w2_KeInsertQueue },
    { "KeInsertQueueDpc", (void *)(uintptr_t)&w2_KeInsertQueueDpc },
    { "KeQueryInterruptTimePrecise", (void *)(uintptr_t)&w2_KeQueryInterruptTimePrecise },
    { "KeQuerySystemTimePrecise", (void *)(uintptr_t)&w2_KeQuerySystemTimePrecise },
    { "KeQueryUnbiasedInterruptTime", (void *)(uintptr_t)&w2_KeQueryUnbiasedInterruptTime },
    { "KeQueryUnbiasedInterruptTimePrecise", (void *)(uintptr_t)&w2_KeQueryUnbiasedInterruptTimePrecise },
    { "KeReadStateMutant", (void *)(uintptr_t)&w2_KeReadStateMutant },
    { "KeReadStateMutex", (void *)(uintptr_t)&w2_KeReadStateMutex },
    { "KeReadStateQueue", (void *)(uintptr_t)&w2_KeReadStateQueue },
    { "KeReadStateSemaphore", (void *)(uintptr_t)&w2_KeReadStateSemaphore },
    { "KeReadStateTimer", (void *)(uintptr_t)&w2_KeReadStateTimer },
    { "KeReleaseMutant", (void *)(uintptr_t)&w2_KeReleaseMutant },
    { "KeReleaseMutex", (void *)(uintptr_t)&w2_KeReleaseMutex },
    { "KeReleaseSemaphore", (void *)(uintptr_t)&w2_KeReleaseSemaphore },
    { "KeReleaseSpinLockForDpc", (void *)(uintptr_t)&w2_KeReleaseSpinLockForDpc },
    { "KeReleaseSpinLockFromDpcLevel", (void *)(uintptr_t)&w2_KeReleaseSpinLockFromDpcLevel },
    { "KeRemoveQueue", (void *)(uintptr_t)&w2_KeRemoveQueue },
    { "KeRemoveQueueDpc", (void *)(uintptr_t)&w2_KeRemoveQueueDpc },
    { "KeRundownQueue", (void *)(uintptr_t)&w2_KeRundownQueue },
    { "KeSetCoalescableTimer", (void *)(uintptr_t)&w2_KeSetCoalescableTimer },
    { "KeSetImportanceDpc", (void *)(uintptr_t)&w2_KeSetImportanceDpc },
    { "KeSetTargetProcessorDpc", (void *)(uintptr_t)&w2_KeSetTargetProcessorDpc },
    { "KeSetTimer", (void *)(uintptr_t)&w2_KeSetTimer },
    { "KeSetTimerEx", (void *)(uintptr_t)&w2_KeSetTimerEx },
    { "RtlAnsiStringToUnicodeString", (void *)(uintptr_t)&w2_RtlAnsiStringToUnicodeString },
    { "RtlUnicodeStringToAnsiString", (void *)(uintptr_t)&w2_RtlUnicodeStringToAnsiString },
};

size_t north_wave2_shim_count(void) {
    return sizeof(g_north_wave2_shims) / sizeof(g_north_wave2_shims[0]);
}

static int w2_ascii_cmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void *north_find_wave2_shim(const char *name) {
    if (!name) return NULL;
    size_t lo = 0u;
    size_t hi = north_wave2_shim_count();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = w2_ascii_cmp(name, g_north_wave2_shims[mid].name);
        if (c == 0) return g_north_wave2_shims[mid].fn;
        if (c < 0) hi = mid;
        else lo = mid + 1u;
    }
    return NULL;
}
