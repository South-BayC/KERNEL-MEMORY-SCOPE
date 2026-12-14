/*
 * symtab.h - 内核符号表与调用栈解析
 *
 * 设计依据：设计文档 V1.1 §11（Allocation Fingerprint）、§11.3（规范化原则）
 *
 * 为什么需要这个模块
 * ================
 * eBPF 采集到的栈是【内核地址数组】，对使用者毫无意义。
 * 必须把地址翻译成 "seq_read+0x2f/0x1a0" 这样的符号才有诊断价值。
 *
 * 数据来源
 * ========
 *   /proc/kallsyms  —— 地址到符号的映射
 *
 * 已知限制（必须在报告中声明）
 * ==========================
 * 1. kptr_restrict 非 0 时，非 root 读到的是全 0 地址，
 *    此时无法解析任何栈。检测到这种情况必须明确报告，
 *    不能假装"没有调用栈数据"。
 * 2. 内核模块的符号也在 kallsyms 中，但顺序不保证；
 *    这里按地址排序后二分查找。
 * 3. 符号名可能重复（如多个 static 函数同名），
 *    这里返回第一个匹配项并保留地址差值，便于使用者判断。
 */
#ifndef KMSCOPE_SYMTAB_H
#define KMSCOPE_SYMTAB_H

#include <stddef.h>
#include <stdint.h>

/* 单个符号 */
struct ksym {
    uint64_t addr;
    /*
     * 名称存为字符串池的偏移而非内联数组。
     *
     * 为什么这样改：202511 个代码符号，若每个内联 char name[64]+module[32]
     * 需要约 20 MB；改为偏移（8 字节）加一个共享字符串池，
     * 索引部分降到 202511 × 16 字节 ≈ 3.2 MB，
     * 加上池本身（约 8 MB）总共约 11 MB，省掉近一半。
     *
     * 对诊断工具而言，内存省一半是有意义的——
     * 它要和被测系统共存，不应自己成为内存压力源（§19.1）。
     */
    uint32_t name_off;
    uint32_t module_off; /* 0 表示无模块 */
};

/* 单个符号（已解析视图，供调用方读取） */
struct ksym_view {
    uint64_t addr;
    const char *name;
    const char *module; /* NULL 表示无模块 */
};

/*
 * 符号表。容量固定，避免无界内存（§19.1）。
 *
 * 取 262144（2^18）而非 250000：
 *   - 实测目标内核代码符号 202511 条
 *   - 留出 30% 余量，避免小版本内核升级后就再次不足
 *   - 2 的幂便于未来若改用哈希查找时直接取模
 *
 * 内存构成：
 *   索引   262144 × 16 字节 ≈ 4.0 MB
 *   字符串池（按实际内容增长，实测约 8 MB）
 *   合计约 12 MB
 */
#define KM_SYMTAB_MAX 262144

struct ksymtab {
    struct ksym *syms;   /* 按地址升序排列 */
    size_t count;
    size_t capacity;
    uint64_t dropped;    /* 因容量不足未加载的条目 */

    /*
     * 字符串池：所有符号名与模块名连续存放，\0 分隔。
     * 偏移 0 保留为空串（表示"无名称/无模块"）。
     */
    char *strpool;
    size_t strpool_len;
    size_t strpool_cap;

    int loaded;
    /*
     * 是否所有地址都是 0（kptr_restrict 生效的表现）。
     * 为 1 时解析必然失败，必须向使用者明确说明原因。
     */
    int addresses_are_zeroed;
};

/*
 * 加载符号表。返回 0 成功；负值失败并在 errbuf 中说明原因。
 *
 * 失败原因可能是：
 *   - /proc/kallsyms 不存在
 *   - 无读权限
 *   - 所有地址为 0（kptr_restrict），此时 loaded=1 但 addresses_are_zeroed=1
 */
int ksymtab_load(struct ksymtab *tab, const char *path, char *errbuf,
                 size_t errlen);

void ksymtab_free(struct ksymtab *tab);

/*
 * 解析单个地址。
 *
 * 成功时返回 0 并填充 name / offset / module。
 * 失败返回 -1（地址不在任何已知符号范围内）。
 *
 * 注意：内核符号地址通常对应函数【起始地址】，
 * 因此计算 offset = addr - sym.addr 表示"在函数内偏移多少字节"。
 */
int ksymtab_resolve(const struct ksymtab *tab, uint64_t addr, char *name,
                    size_t namelen, uint64_t *offset, char *module,
                    size_t modlen);

/*
 * 把一组栈帧渲染成可读文本。
 *
 * frames : 栈帧地址数组（通常从栈顶到栈底）
 * count  : 帧数
 * out    : 输出缓冲
 * outlen : 缓冲长度
 *
 * 返回写入长度。
 *
 * 规范化原则（§11.3）：
 *   - 帧顺序保持不变
 *   - 无法解析的帧保留为 "0x<addr> [未知]"，不得丢弃
 *     （丢弃会让不同未知栈被误合并为同一路径）
 *   - 用 " <- " 连接，直观表示调用方向
 */
int ksymtab_render_stack(const struct ksymtab *tab, const uint64_t *frames,
                         size_t count, char *out, size_t outlen);

/*
 * 统计一次渲染中被解析成功与失败的帧数。
 * 用于质量报告中"符号解析率"这一维度（§16.2）。
 */
struct ksym_resolve_stat {
    uint64_t total_frames;
    uint64_t resolved_frames;
    uint64_t unknown_frames;
};

/*
 * 同 ksymtab_render_stack，但额外回报符号解析情况（§11.4 symbolization_rate）。
 *
 * 为什么需要单独一个函数而不是让调用方自己数：
 *   "哪些帧解析失败"只有在渲染循环内部才知道（0 结尾、缓冲区截断、
 *   地址不在任何符号范围内）。调用方拿渲染后的文本去数 "0x...[未知]"
 *   并不可靠——符号名里也可能出现类似片段。
 *
 * stat 可为 NULL。返回写入长度。
 */
int ksymtab_render_stack_ex(const struct ksymtab *tab, const uint64_t *frames,
                            size_t count, char *out, size_t outlen,
                            struct ksym_resolve_stat *stat);

#endif /* KMSCOPE_SYMTAB_H */
