# Burp Suite MCP Server Extension

将 Burp Suite 通过 [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) 直接暴露给 AI 客户端（Codex、Claude Code、Cursor、Antigravity 等），支持本机与跨机远程直连，无需额外安装 Stdio Proxy JAR。

## 核心特性

- **双传输协议免代理直连**：同时提供 Streamable HTTP（`/mcp`）与 Legacy SSE（`/`），主流 MCP 客户端开箱直连，彻底摆脱 `mcp-proxy-all.jar`。
- **支持跨机远程调用**：监听 `0.0.0.0` 或指定局域网 IP 即可从其他主机远程连接 Burp，自动放行非浏览器 MCP 客户端的远程 Host，并保持对浏览器跨站 / DNS Rebinding 请求的拦截。
- **强制 API Token 认证**：首次启动自动生成 32 字节强随机 Token，支持 `Authorization: Bearer <token>`、`X-API-Key: <token>` 及 `?token=<token>`（修改 Token 即时生效，无需重启服务）。
- **局域网 IP 自动识别与一键复制**：监听 `0.0.0.0` 时在 `MCP` 标签页自动识别本机局域网 IPv4，支持一键复制通用 MCP JSON 与 Codex TOML 配置。
- **默认免弹窗审批**：面向授权测试环境，默认关闭每次发包/读历史弹窗，并自动对导出配置中的敏感凭据做脱敏处理。
- **高效率低 Token 工具集**：支持 Proxy 历史倒序摘要、按 ID 精查长响应、基于历史 ID 的差分重放、自动重算 `Content-Length`、大/二进制响应防爆截断、历史高亮标注、Site Map 与 Scope 管理。

## 构建与安装

### 环境要求

- Java 21+（`java --version`）

### 方式一：直接下载 Release（推荐）

从 [GitHub Releases](https://github.com/XiaoliChan/mcp-server/releases) 下载最新的 `burp-mcp-all.jar`。

### 方式二：源码构建

```bash
git clone https://github.com/XiaoliChan/mcp-server.git
cd mcp-server
./gradlew shadowJar
```

构建产物位于 `build/libs/burp-mcp-all.jar`。

### 在 Burp Suite 中加载

1. 打开 Burp Suite -> `Extensions` -> `Installed` -> `Add`。
2. `Extension type` 选择 `Java`，选中 `burp-mcp-all.jar` -> `Next`。
3. 进入顶部 `MCP` 标签页：
   - 默认监听 `0.0.0.0:9876`（如需修改地址或端口，先关闭 `Enabled` 开关，修改后再重新开启）；
   - 点击 **`Copy MCP JSON`** 或 **`Copy Codex TOML`** 即可复制带 Token 的直连配置。

## 客户端直连配置

### 通用 MCP 客户端（JSON）

```json
{
  "mcpServers": {
    "burp": {
      "type": "http",
      "url": "http://<BURP_HOST_IP>:9876/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_API_TOKEN>"
      }
    }
  }
}
```

### Codex（`~/.codex/config.toml`）

```toml
[mcp_servers.burp]
url = "http://<BURP_HOST_IP>:9876/mcp"
http_headers = { Authorization = "Bearer <YOUR_API_TOKEN>" }
```

> 安全提示：当前监听为明文 HTTP，仅建议在可信局域网、虚拟机内网或 VPN（WireGuard / Tailscale）中使用；切勿直接暴露到公网。

## 内置 MCP 工具一览

| 分类 | 工具名称 | 说明 |
| :--- | :--- | :--- |
| **流量摘要与查询** | `list_proxy_http_history_summary` | 默认倒序（最新在前）返回总数与紧凑摘要（`id / method / url / status / length / notes`），大幅节省 Token |
| | `get_proxy_http_history_by_id` | 按 `id` 精确拉取完整请求与响应（支持自定义 `maxLength`，默认 20,000） |
| | `get_proxy_http_history` / `_regex` | 分页拉取完整 Proxy HTTP 历史（支持 `reverse`、`inScopeOnly`） |
| | `get_site_map` | 查询 Burp Site Map（默认 `summaryOnly=true`，支持 `urlPrefix` / `regex` / `inScopeOnly`） |
| | `get_proxy_websocket_history` / `_regex` | 分页或正则检索 Proxy WebSocket 历史 |
| | `get_organizer_items` / `_regex` | 分页或正则检索 Organizer 条目 |
| **发包与差分重放** | `replay_proxy_history_item` | 基于历史 `id` 差分修改 method/path/headers/body/子串后直接重放，省去整包重抄 |
| | `send_http1_request` | 发送 HTTP/1.1 请求，默认自动规范换行并重算 `Content-Length`，响应支持截断与二进制保护 |
| | `send_http2_request` | 发送 HTTP/2 请求，响应支持截断与二进制保护 |
| **标注与工作流** | `annotate_proxy_history` | 按 `id` 为 Proxy 历史条目写入备注与颜色高亮（`RED` / `ORANGE` / `YELLOW` 等） |
| | `manage_scope` | 查询、加入或排除 Burp Target Scope（`check` / `include` / `exclude`） |
| | `create_repeater_tab` / `_http2` | 创建 HTTP/1.1 或 HTTP/2 Repeater 标签页 |
| | `send_to_intruder` | 发送请求到 Intruder |
| | `get_active_editor_contents` / `set_active_editor_contents` | 读写当前聚焦的 Burp 消息编辑器 |
| **Professional 专属** | `get_scanner_issues` | 分页获取扫描器发现的问题（内置长度截断保护） |
| | `generate_collaborator_payload` / `get_collaborator_interactions` | 生成 Collaborator OOB 载荷并轮询 DNS/HTTP/SMTP 交互 |
| **配置与工具** | `output_project_options` / `output_user_options` | 导出项目/用户配置 JSON（自动脱敏密码与密钥字段） |
| | `set_project_options` / `set_user_options` | 合并修改配置（需在 `MCP` 标签页手动勾选允许编辑配置） |
| | `set_proxy_intercept_state` / `set_task_execution_engine_state` | 开关 Proxy 拦截或暂停/恢复任务引擎 |
| | `url_encode` / `url_decode` / `base64_encode` / `base64_decode` / `generate_random_string` | 编解码与随机字符串工具 |

## 二次开发与发版

- 工具定义位于 `src/main/kotlin/net/portswigger/mcp/tools/Tools.kt`，新增 `@Serializable data class` 并调用 `mcpTool<T>` 即可自动推导工具名与 JSON Schema（带默认值的字段自动标记为可选）。
- 推送 `v*` 标签（如 `git tag v1.4.3 && git push origin v1.4.3`）或在 GitHub Actions 页面手动运行 `Release` 工作流，即可自动执行全量测试、打包并发布 GitHub Release。
