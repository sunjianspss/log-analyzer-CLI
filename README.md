# Log Analyzer CLI

`log_analyzer.py` 是一个仅依赖 Python 标准库的日志结构化与分析命令行工具，适合批处理、管道处理、问题排查和后续自动化分析。

它支持：

- 单文件、目录、`stdin` 输入
- 逐行结构化为 JSON
- `ndjson` 和 `json-array` 两种输出格式
- 独立摘要统计输出
- 保守类型推断
- Java 异常栈识别
- 业务消息派生字段提取

## 特性

- 正确性优先：只在可明确识别时提取字段，避免激进误解析
- 流式处理：适合大日志，默认推荐 `ndjson`
- 原文保留：可保留 `raw`、`line_number`、`source_file`
- 解析增强：支持普通键值日志、空行、异常行、堆栈帧
- 摘要分析：输出时间范围、级别计数、Top 消息、Top 线程、Top 业务编码等
- 输出裁剪：支持移除 `raw` 和空字段

## 环境要求

- Python 3.9+
- 无第三方依赖

## 快速开始

在当前目录下运行：

```bash
python log_analyzer.py --help
```

对单个日志文件做结构化并生成摘要：

```bash
python log_analyzer.py --input nc-log.log --output records.ndjson --stats --overwrite
```

这会生成：

- `records.ndjson`：逐行结构化明细
- `records.summary.json`：自动生成的摘要统计

只看摘要：

```bash
python log_analyzer.py --input nc-log.log --summary-only --pretty
```

## 输入模式

### 1. 单文件输入

```bash
python log_analyzer.py --input nc-log.log --format ndjson
```

### 2. 目录输入

```bash
python log_analyzer.py --input ./logs --recursive --include ".log" --output records.ndjson --stats --overwrite
```

### 3. 标准输入

```bash
type sample.log | python log_analyzer.py --format json-array --pretty
```

## 输出模式

### `ndjson`

每行一个 JSON object，适合：

- 大日志
- 管道处理
- `jq` / Python 脚本 / 数据平台消费

示例：

```json
{"line_number":1,"parse_status":"parsed","ts":"2026-03-08T10:58:19","debuglevel":"ERROR","message":"交易类型查询：264X-Cxx-CLFBXSQ连锁差旅费报销"}
{"line_number":2,"parse_status":"parsed","ts":"2026-03-08T10:58:19","debuglevel":"ERROR","message":"交易类型查询：2651费用结转单"}
```

### `json-array`

适合人工查看。当前实现即使不加 `--pretty`，也会自动换行，避免整个数组压成一行。

```bash
python log_analyzer.py --input nc-log.log --format json-array --output nc-log.json --overwrite
```

### 摘要输出

如果使用：

```bash
python log_analyzer.py --input nc-log.log --output records.ndjson --stats --overwrite
```

会自动生成：

- `records.ndjson`
- `records.summary.json`

也可以显式指定摘要路径：

```bash
python log_analyzer.py --input nc-log.log --output records.ndjson --summary-output summary.json --stats --overwrite
```

## 参数说明

### 输入相关

- `--input`：输入文件或目录；不传时从 `stdin` 读取
- `--recursive`：目录输入时递归扫描子目录
- `--include`：目录输入时的扩展名或 glob 模式，默认处理 `.log` 和 `.txt`
- `--encoding`：指定输入编码；不传时尝试 `utf-8`、`utf-8-sig`、`gb18030`、`gbk`
- `--fail-on-decode-error`：解码失败立即退出

### 输出相关

- `--output`：结构化记录输出路径
- `--summary-output`：摘要 JSON 输出路径
- `--format`：`ndjson` 或 `json-array`，默认 `ndjson`
- `--pretty`：仅用于 `json-array` 或 `--summary-only`
- `--ensure-ascii`：JSON 中转义非 ASCII 字符
- `--overwrite`：允许覆盖已存在文件

### 分析相关

- `--stats`：在输出明细的同时输出摘要
- `--top N`：摘要中输出前 N 个高频项
- `--level-field`：指定日志级别字段名
- `--time-field`：指定时间字段名
- `--summary-only`：仅输出摘要，不输出逐行明细

### 记录裁剪与控制

- `--omit-raw`：不输出 `raw`
- `--omit-empty-fields`：不输出空字符串、空对象、空数组、`null`
- `--keep-duplicate-keys`：重复字段保留最后一个值，同时记录到 `duplicate_keys`
- `--strict`：遇到读取/解码/解析错误即退出
- `--verbose`：输出更多处理过程信息到 `stderr`

## 结构化规则

每一行日志输出一个 JSON object。

默认行为：

- 保留原始文本到 `raw`
- 优先识别 `key=value` 和 `key:value`
- 自动归一化 `msg` / `message` 到 `message`
- 仅当 `message` 看起来像完整 JSON 且能成功反序列化时，才解析成对象/数组
- 常见时间字段会被转换成 ISO8601 字符串
- 明显整数、浮点、`true` / `false` / `null` 会做保守转换
- 前导零编号如 `0012` 默认保留字符串

## 特殊行识别

除了普通键值日志，还支持识别：

- 空行：`line_type=blank`
- Java 异常行：`line_type=exception`
- `Caused by` 行：`line_type=caused_by`
- Java 堆栈帧：`line_type=stack_frame`
- `... N more`：`line_type=stack_omitted`

这可以显著降低异常日志中的 `unparsed` 数量。

## 业务派生字段

当 `message` 类似：

```text
交易类型查询：264X-Cxx-CLFBXSQ连锁差旅费报销
```

会自动提取：

- `message_event`: `交易类型查询`
- `biz_code`: `264X-Cxx-CLFBXSQ`
- `biz_name`: `连锁差旅费报销`

示例输出：

```json
{
  "line_number": 1,
  "parse_status": "parsed",
  "ts": "2026-03-08T10:58:19",
  "debuglevel": "ERROR",
  "line_type": "fielded",
  "message": "交易类型查询：264X-Cxx-CLFBXSQ连锁差旅费报销",
  "message_event": "交易类型查询",
  "biz_code": "264X-Cxx-CLFBXSQ",
  "biz_name": "连锁差旅费报销"
}
```

## 摘要统计内容

摘要 JSON 默认包含：

- `total_lines`
- `parsed_lines`
- `partial_lines`
- `failed_lines`
- `level_counts`
- `time_range`
- `top_messages`
- `top_threads`
- `top_message_events`
- `top_biz_codes`
- `top_biz_names`
- `line_type_counts`
- `empty_field_counts`
- `input_file_count`
- `warnings`

## 当前样例日志的推荐用法

对当前目录中的 `nc-log.log`，推荐先生成明细和摘要：

```bash
python log_analyzer.py --input nc-log.log --output records.ndjson --stats --omit-empty-fields --overwrite
```

如果主要目的是排查问题概况，推荐直接看摘要：

```bash
python log_analyzer.py --input nc-log.log --summary-only --pretty
```

如果主要目的是导入别的系统，推荐：

```bash
python log_analyzer.py --input nc-log.log --format ndjson --omit-raw --omit-empty-fields --output records.ndjson --overwrite
```

## 示例

### 示例 1：普通键值日志

输入：

```text
ts=2026-03-08 10:00:00 level=INFO msg=service started port=8080
```

输出：

```json
{"raw":"ts=2026-03-08 10:00:00 level=INFO msg=service started port=8080","line_number":1,"parse_status":"parsed","ts":"2026-03-08T10:00:00","level":"INFO","line_type":"fielded","message":"service started port=8080"}
```

### 示例 2：`message` 中嵌套 JSON

输入：

```text
ts=2026-03-08 10:00:00 msg={"event":"login","ok":true,"cost":12.5}
```

输出：

```json
{"raw":"ts=2026-03-08 10:00:00 msg={\"event\":\"login\",\"ok\":true,\"cost\":12.5}","line_number":1,"parse_status":"parsed","ts":"2026-03-08T10:00:00","line_type":"fielded","message":{"event":"login","ok":true,"cost":12.5}}
```

### 示例 3：异常栈

输入：

```text
java.sql.SQLException: ORA-00942: table or view does not exist
	at oracle.jdbc.driver.T4CTTIoer.processError(T4CTTIoer.java:440)
```

输出：

```json
{"line_number":1,"parse_status":"parsed","line_type":"exception","exception_type":"java.sql.SQLException","exception_message":"ORA-00942: table or view does not exist","message":"java.sql.SQLException: ORA-00942: table or view does not exist"}
{"line_number":2,"parse_status":"parsed","line_type":"stack_frame","stack_symbol":"oracle.jdbc.driver.T4CTTIoer.processError","stack_class":"oracle.jdbc.driver.T4CTTIoer","stack_method":"processError","stack_location":"T4CTTIoer.java:440","stack_file":"T4CTTIoer.java","stack_line":440}
```

## 安全与健壮性

- 不允许把 `--output` 写回 `--input` 同一个文件
- 不允许把 `--output` 或 `--summary-output` 放到待扫描输入目录内部
- 单文件读取失败默认继续处理其他文件
- `--strict` 下遇到读取/解码/解析问题会直接退出

退出码约定：

- `0`：成功
- `2`：参数错误
- `3`：输入/文件错误
- `4`：严格模式下解析或解码失败

## 开发建议

如果你继续扩展这个工具，优先建议做：

- 按分钟或按秒的错误趋势聚合
- 组合维度统计，例如 `biz_code + thread + level`
- 基于模式的多行异常归并
- 导出 CSV 摘要
- 更丰富的业务字段提取规则
