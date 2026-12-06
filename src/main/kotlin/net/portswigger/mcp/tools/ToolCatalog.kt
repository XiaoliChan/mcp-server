package net.portswigger.mcp.tools

import burp.api.montoya.core.BurpSuiteEdition

/**
 * MCP 工具目录元数据，用于 Burp UI 右侧 Toolset 面板展示与注册一致性测试。
 * 注意：UI 展示文本保持与 Burp 原生一致的英文，避免跨系统字体缺字或风格割裂。
 */
data class McpToolInfo(
    val name: String,
    val category: String,
    val summary: String,
    val proOnly: Boolean = false,
    val requiresConfigEdit: Boolean = false
)

object ToolCatalog {

    val allTools: List<McpToolInfo> = listOf(
        // HTTP 发包与重放
        McpToolInfo(
            name = "send_http1_request",
            category = "HTTP & Replay",
            summary = "Send an HTTP/1.1 request with auto Content-Length, response truncation, and optional Repeater tab creation."
        ),
        McpToolInfo(
            name = "send_http2_request",
            category = "HTTP & Replay",
            summary = "Send an HTTP/2 request and return a safely truncated response."
        ),
        McpToolInfo(
            name = "send_http1_requests_batch",
            category = "HTTP & Replay",
            summary = "Send a batch of HTTP/1.1 requests (explicit list or template + payloads) with automatic response variation analysis."
        ),
        McpToolInfo(
            name = "replay_proxy_history_item",
            category = "HTTP & Replay",
            summary = "Replay an existing Proxy HTTP history item by id with differential edits and optional Repeater tab creation."
        ),

        // 代理历史与站点地图
        McpToolInfo(
            name = "list_proxy_http_history_summary",
            category = "History & SiteMap",
            summary = "List compact Proxy HTTP history summaries (newest-first by default, with regex and scope filters)."
        ),
        McpToolInfo(
            name = "get_proxy_http_history_by_id",
            category = "History & SiteMap",
            summary = "Fetch full request and response details for a single Proxy HTTP history item by id."
        ),
        McpToolInfo(
            name = "get_proxy_http_history",
            category = "History & SiteMap",
            summary = "Paginate full Proxy HTTP history items with optional reverse order and scope filtering."
        ),
        McpToolInfo(
            name = "get_proxy_http_history_regex",
            category = "History & SiteMap",
            summary = "Search full Proxy HTTP history items matching a regular expression."
        ),
        McpToolInfo(
            name = "annotate_proxy_history",
            category = "History & SiteMap",
            summary = "Set or update notes and highlight color on a Proxy HTTP history item."
        ),
        McpToolInfo(
            name = "get_site_map",
            category = "History & SiteMap",
            summary = "Query Burp Site Map items with URL prefix, regex, scope, and compact summary filters."
        ),
        McpToolInfo(
            name = "get_organizer_items",
            category = "History & SiteMap",
            summary = "Paginate items archived in Burp Organizer."
        ),
        McpToolInfo(
            name = "get_organizer_items_regex",
            category = "History & SiteMap",
            summary = "Search Burp Organizer items matching a regular expression."
        ),
        McpToolInfo(
            name = "get_proxy_websocket_history",
            category = "History & SiteMap",
            summary = "Paginate Proxy WebSocket history messages."
        ),
        McpToolInfo(
            name = "get_proxy_websocket_history_regex",
            category = "History & SiteMap",
            summary = "Search Proxy WebSocket history messages matching a regular expression."
        ),

        // Burp 工作台联动
        McpToolInfo(
            name = "create_repeater_tab",
            category = "Burp Workbench",
            summary = "Create a new HTTP/1.1 Repeater tab with a raw request and optional tab name."
        ),
        McpToolInfo(
            name = "create_repeater_tab_http2",
            category = "Burp Workbench",
            summary = "Create a new HTTP/2 Repeater tab with pseudo-headers, headers, and body."
        ),
        McpToolInfo(
            name = "send_to_intruder",
            category = "Burp Workbench",
            summary = "Send an HTTP request to Burp Intruder."
        ),
        McpToolInfo(
            name = "send_to_organizer",
            category = "Burp Workbench",
            summary = "Archive a Proxy HTTP history item or raw HTTP request into Burp Organizer."
        ),
        McpToolInfo(
            name = "send_to_comparer",
            category = "Burp Workbench",
            summary = "Send raw strings or Proxy history requests/responses to Burp Comparer for visual diffing."
        ),
        McpToolInfo(
            name = "send_to_decoder",
            category = "Burp Workbench",
            summary = "Send text data directly to Burp Decoder."
        ),
        McpToolInfo(
            name = "get_active_editor_contents",
            category = "Burp Workbench",
            summary = "Read the text of the currently focused Burp message editor."
        ),
        McpToolInfo(
            name = "set_active_editor_contents",
            category = "Burp Workbench",
            summary = "Replace the text of the currently focused editable Burp message editor."
        ),

        // 作用域与会话 Cookie
        McpToolInfo(
            name = "manage_scope",
            category = "Scope & Session",
            summary = "Check, include, or exclude a URL in Burp Target Scope."
        ),
        McpToolInfo(
            name = "get_cookie_jar",
            category = "Scope & Session",
            summary = "Inspect cookies stored in Burp's global Cookie Jar (with optional domain filter)."
        ),
        McpToolInfo(
            name = "set_cookie_jar_cookie",
            category = "Scope & Session",
            summary = "Add or update a cookie in Burp's global Cookie Jar."
        ),

        // 扫描器与 Collaborator（Pro 专属）
        McpToolInfo(
            name = "get_scanner_issues",
            category = "Scanner & Collaborator",
            summary = "Paginate audit issues identified by Burp Scanner.",
            proOnly = true
        ),
        McpToolInfo(
            name = "add_audit_issue",
            category = "Scanner & Collaborator",
            summary = "Create a custom AuditIssue in Burp SiteMap/Dashboard with optional Proxy history evidence.",
            proOnly = true
        ),
        McpToolInfo(
            name = "start_scanner_audit",
            category = "Scanner & Collaborator",
            summary = "Start a Burp Scanner active or passive audit against Proxy history IDs or URLs.",
            proOnly = true
        ),
        McpToolInfo(
            name = "start_scanner_crawl",
            category = "Scanner & Collaborator",
            summary = "Start a Burp Scanner crawl from one or more seed URLs.",
            proOnly = true
        ),
        McpToolInfo(
            name = "export_scanner_report",
            category = "Scanner & Collaborator",
            summary = "Export current Scanner issues to an HTML or XML report file.",
            proOnly = true
        ),
        McpToolInfo(
            name = "generate_collaborator_payload",
            category = "Scanner & Collaborator",
            summary = "Generate a Burp Collaborator OOB payload domain for DNS/HTTP/SMTP interaction testing.",
            proOnly = true
        ),
        McpToolInfo(
            name = "get_collaborator_interactions",
            category = "Scanner & Collaborator",
            summary = "Poll Burp Collaborator for captured OOB interactions (optionally filtered by payloadId).",
            proOnly = true
        ),

        // 配置与引擎控制
        McpToolInfo(
            name = "get_project_info",
            category = "Config & Control",
            summary = "Inspect Burp version, edition, project name/ID, intercept state, and active tool counts."
        ),
        McpToolInfo(
            name = "output_project_options",
            category = "Config & Control",
            summary = "Export project-level Burp configuration JSON (with credentials redacted)."
        ),
        McpToolInfo(
            name = "output_user_options",
            category = "Config & Control",
            summary = "Export user-level Burp configuration JSON (with credentials redacted)."
        ),
        McpToolInfo(
            name = "set_project_options",
            category = "Config & Control",
            summary = "Merge JSON updates into project-level Burp configuration (requires config edit toggle).",
            requiresConfigEdit = true
        ),
        McpToolInfo(
            name = "set_user_options",
            category = "Config & Control",
            summary = "Merge JSON updates into user-level Burp configuration (requires config edit toggle).",
            requiresConfigEdit = true
        ),
        McpToolInfo(
            name = "set_task_execution_engine_state",
            category = "Config & Control",
            summary = "Pause or resume Burp's Task Execution Engine."
        ),
        McpToolInfo(
            name = "set_proxy_intercept_state",
            category = "Config & Control",
            summary = "Enable or disable Burp Proxy Intercept."
        ),

        // 编码与辅助工具
        McpToolInfo(
            name = "url_encode",
            category = "Utilities",
            summary = "URL-encode an input string."
        ),
        McpToolInfo(
            name = "url_decode",
            category = "Utilities",
            summary = "URL-decode an input string."
        ),
        McpToolInfo(
            name = "base64_encode",
            category = "Utilities",
            summary = "Base64-encode an input string."
        ),
        McpToolInfo(
            name = "base64_decode",
            category = "Utilities",
            summary = "Base64-decode an input string."
        ),
        McpToolInfo(
            name = "generate_random_string",
            category = "Utilities",
            summary = "Generate a random string of given length and character set."
        )
    )

    fun toolsForEdition(edition: BurpSuiteEdition): List<McpToolInfo> =
        if (edition == BurpSuiteEdition.PROFESSIONAL) {
            allTools
        } else {
            allTools.filterNot { it.proOnly }
        }

    fun categories(): List<String> = allTools.map { it.category }.distinct()
}
