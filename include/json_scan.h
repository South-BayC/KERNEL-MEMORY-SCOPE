/*
 * json_scan.h - 从已渲染的 JSON 文本中按扁平键名取值
 *
 * 设计依据：设计文档 V1.1 §18.3（会话文件）、§18.4（报告结构）
 *
 * 为什么需要"扫描"而不是完整解析
 * ============================
 * 会话文件与报告里的键名由本工具自己写出，结构固定。
 * 对"只取几个标量字段"的场景（如 report 的统计段、diff 的对比字段），
 * 完整解析整棵 JSON 树（尤其 Buddy 快照序列）开销大且没有必要。
 *
 * 因此这里提供一组**扁平键名扫描**函数：
 *   - 只匹配 "\"key\":" 形式的对象成员，不处理数组下标；
 *   - 取第一次出现的位置；
 *   - 不支持嵌套路径（需要嵌套时用 json.h 的解析器）。
 *
 * 使用边界（必须遵守）
 * ==================
 * 1. 不要用它遍历数组——数组元素里的同名键会被误取；
 * 2. 键名必须是唯一的扁平键；若同一文件里有多处同名键，
 *    取到的可能是任意一处；
 * 3. 需要区分"缺失"与"值为 0"时，用返回值判断（返回 0 才算取到）。
 *
 * 这些限制是刻意的取舍：扫描器只有几十行、无分配、无失败路径，
 * 适合在报告渲染的热路径上使用。
 */
#ifndef KMSCOPE_JSON_SCAN_H
#define KMSCOPE_JSON_SCAN_H

#include <stddef.h>
#include <stdint.h>

/*
 * 取无符号整数字段。
 * 返回 0 成功；-1 表示键不存在或值不是数字。
 */
int json_scan_u64(const char *json, const char *key, uint64_t *out);

/*
 * 取布尔字段（JSON 的 true / false）。
 * 返回 0 成功；-1 表示键不存在或值不是布尔。
 */
int json_scan_bool(const char *json, const char *key, int *out);

/*
 * 取字符串字段，处理常见转义（\" \\ \/ \b \f \n \r \t）。
 *
 * 不支持 \uXXXX：本工具写出的字符串直接使用 UTF-8，
 * 不会产生 \u 转义。若将来引入该转义，必须在此处补齐，
 * 否则会静默输出错误内容。
 *
 * 返回 0 成功；-1 表示键不存在或值不是字符串。
 */
int json_scan_str(const char *json, const char *key, char *out, size_t outlen);

#endif /* KMSCOPE_JSON_SCAN_H */
