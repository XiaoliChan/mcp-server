package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Annotations
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.ByteArray
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.Cookie
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import net.portswigger.mcp.KtorServerManager
import net.portswigger.mcp.STREAMABLE_HTTP_PATH
import net.portswigger.mcp.ServerState
import net.portswigger.mcp.TestSseMcpClient
import net.portswigger.mcp.config.ConfigUi
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.config.components.ToolsetPanel
import net.portswigger.mcp.schema.asInputSchema
import net.portswigger.mcp.schema.toSerializableForm
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.net.ServerSocket
import java.nio.file.Files
import java.util.Optional
import java.util.concurrent.atomic.AtomicBoolean

class EnhancedToolsTest {

    @Test
    fun `updateContentLengthIfNeeded fixes stale and missing Content-Length while respecting chunked and GET`() {
        val stalePost = "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 999\r\n\r\n{\"a\":1}"
        assertEquals(
            "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
            updateContentLengthIfNeeded(stalePost)
        )

        val missingClUtf8 = "POST /api HTTP/1.1\r\nHost: example.com\r\n\r\n你好"
        assertEquals(
            "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 6\r\n\r\n你好",
            updateContentLengthIfNeeded(missingClUtf8)
        )

        val chunked = "POST /api HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n"
        assertEquals(chunked, updateContentLengthIfNeeded(chunked))

        val plainGet = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        assertEquals(plainGet, updateContentLengthIfNeeded(plainGet))
    }

    @Test
    fun `asInputSchema excludes optional parameters with default values from required`() {
        val sendSchema = SendHttp1Request::class.asInputSchema()
        assertFalse("autoUpdateContentLength" in (sendSchema.required ?: emptyList()))
        assertTrue("content" in (sendSchema.required ?: emptyList()))

        val summarySchema = ListProxyHttpHistorySummary::class.asInputSchema()
        assertTrue((summarySchema.required ?: emptyList()).isEmpty())

        val replaySchema = ReplayProxyHistoryItem::class.asInputSchema()
        assertEquals(listOf("id"), replaySchema.required)
    }

    @Test
    fun `formatHttpResponse truncates large text and omits binary media bodies`() {
        val largeResp = mockk<HttpRequestResponse>(relaxed = true)
        every { largeResp.response() } returns null
        every { largeResp.toString() } returns "A".repeat(5000)
        val truncated = formatHttpResponse(largeResp, maxResponseLength = 1500)
        assertTrue(truncated.startsWith("A".repeat(1500)))
        assertTrue(truncated.contains("response truncated: showing 1500 of 5000 chars"))

        val binaryHttpResp = mockk<HttpResponse>(relaxed = true)
        every { binaryHttpResp.mimeType() } returns MimeType.IMAGE_PNG
        every { binaryHttpResp.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n<raw-bytes>"
        every { binaryHttpResp.body() } returns mockByteArray(123456)
        val binaryWrapper = mockk<HttpRequestResponse>(relaxed = true)
        every { binaryWrapper.response() } returns binaryHttpResp
        val formattedBinary = formatHttpResponse(binaryWrapper)
        assertTrue(formattedBinary.contains("Content-Type: image/png"))
        assertTrue(formattedBinary.contains("<binary response body omitted: 123456 bytes, mimeType=IMAGE_PNG>"))
        assertFalse(formattedBinary.contains("<raw-bytes>"))
    }

    @Test
    fun `mutateRawHttpRequest applies method, path, headers, body, and string replacements`() {
        val raw = "GET /api/user?id=1001 HTTP/1.1\r\nHost: target.test\r\nCookie: sid=old\r\nIf-None-Match: abc\r\n\r\n"
        val mutated = mutateRawHttpRequest(
            rawRequest = raw,
            newMethod = "POST",
            newPath = "/api/user?id=1002",
            setHeaders = mapOf("Cookie" to "sid=new", "X-Test" to "1"),
            removeHeaders = listOf("if-none-match"),
            newBody = "{\"role\":\"admin\"}"
        )
        assertTrue(mutated.startsWith("POST /api/user?id=1002 HTTP/1.1\r\n"))
        assertTrue(mutated.contains("Cookie: sid=new\r\n"))
        assertTrue(mutated.contains("X-Test: 1\r\n"))
        assertFalse(mutated.contains("If-None-Match"))
        assertTrue(mutated.contains("Content-Length: 16\r\n"))
        assertTrue(mutated.endsWith("\r\n\r\n{\"role\":\"admin\"}"))

        val replaced = mutateRawHttpRequest(
            rawRequest = "POST /pay HTTP/1.1\r\nHost: t\r\nContent-Length: 11\r\n\r\namount=1000",
            replaceInRequest = mapOf("amount=1000" to "amount=1")
        )
        assertTrue(replaced.contains("Content-Length: 8\r\n"))
        assertTrue(replaced.endsWith("\r\n\r\namount=1"))
    }

    @Test
    fun `new history summary, by-id, annotate, site map and fixed option descriptions work end to end`() = runBlocking {
        val port = ServerSocket(0).use { it.localPort }
        val api = mockk<MontoyaApi>(relaxed = true)

        val ann1 = mockk<Annotations>(relaxed = true)
        every { ann1.notes() } returns "old note"
        every { ann1.highlightColor() } returns HighlightColor.NONE

        val ann2 = mockk<Annotations>(relaxed = true)
        every { ann2.notes() } returns "admin api"
        every { ann2.highlightColor() } returns HighlightColor.RED

        val item1 = mockProxyItem(1, "GET", "https://out-of-scope.test/a", 200, "body1", ann1)
        val item2 = mockProxyItem(2, "POST", "https://target.test/api/login", 200, "X".repeat(8000), ann2)

        every { api.burpSuite().version().edition() } returns BurpSuiteEdition.PROFESSIONAL
        every { api.burpSuite().version().toString() } returns "2025.10"
        every { api.project().name() } returns "Demo Project"
        every { api.project().id() } returns "proj-123"
        every { api.proxy().isInterceptEnabled() } returns false
        every { api.proxy().history() } returns listOf(item1, item2)
        every { api.scope().isInScope("https://target.test/api/login") } returns true
        every { api.scope().isInScope("https://target.test/api/users") } returns true
        every { api.scope().isInScope("https://out-of-scope.test/a") } returns false

        val cookie = mockk<Cookie>(relaxed = true)
        every { cookie.name() } returns "JSESSIONID"
        every { cookie.value() } returns "abc123"
        every { cookie.domain() } returns "target.test"
        every { cookie.path() } returns "/"
        every { cookie.expiration() } returns Optional.empty()
        every { api.http().cookieJar().cookies() } returns listOf(cookie)

        val smReq = mockk<HttpRequest>(relaxed = true)
        every { smReq.method() } returns "GET"
        every { smReq.url() } returns "https://target.test/api/users"
        val smResp = mockk<HttpResponse>(relaxed = true)
        every { smResp.statusCode() } returns 200
        every { smResp.toByteArray() } returns mockByteArray(128)
        val smItem = mockk<HttpRequestResponse>(relaxed = true)
        every { smItem.request() } returns smReq
        every { smItem.response() } returns smResp
        every { smItem.annotations() } returns ann2
        every { api.siteMap().requestResponses() } returns listOf(smItem)

        val storage = mutableMapOf<String, Any>(
            "host" to "127.0.0.1",
            "port" to port,
            "_requireAuth" to false,
            "_apiToken" to "tok",
            "enabled" to true,
            "requireHttpRequestApproval" to false,
            "requireDataAccessApproval" to false
        )
        val persisted = mockk<PersistedObject>()
        every { persisted.getBoolean(any()) } answers { storage[firstArg()] as? Boolean ?: false }
        every { persisted.getString(any()) } answers { storage[firstArg()] as? String ?: "" }
        every { persisted.getInteger(any()) } answers { storage[firstArg()] as? Int ?: 0 }
        every { persisted.setBoolean(any(), any()) } answers { storage[firstArg()] = secondArg<Boolean>() }
        every { persisted.setString(any(), any()) } answers { storage[firstArg()] = secondArg<String>() }
        every { persisted.setInteger(any(), any()) } answers { storage[firstArg()] = secondArg<Int>() }

        val logging = mockk<Logging>(relaxed = true)
        val config = McpConfig(persisted, logging)
        val manager = KtorServerManager(api)
        val started = AtomicBoolean(false)
        manager.start(config) { if (it is ServerState.Running) started.set(true) }

        val client = TestSseMcpClient()
        try {
            var attempts = 0
            while (!started.get() && attempts < 30) {
                delay(100)
                attempts++
            }
            assertTrue(started.get())

            client.connectToStreamableHttpServer("http://127.0.0.1:$port$STREAMABLE_HTTP_PATH")

            // 1. Verify fixed option tool descriptions
            val toolsByName = client.listTools().associateBy { it.name }
            assertTrue(toolsByName["set_project_options"]?.description?.contains("'project_options'") == true)
            assertTrue(toolsByName["set_user_options"]?.description?.contains("'user_options'") == true)

            // 2. Summary defaults to newest-first and supports inScopeOnly
            val summaryAll = (client.callTool("list_proxy_http_history_summary", emptyMap())?.content?.first() as TextContent).text
            assertTrue(summaryAll.contains("Total matching items: 2"))
            assertTrue(summaryAll.indexOf("\"id\":2") < summaryAll.indexOf("\"id\":1"), "Default order should be newest-first")

            val summaryScoped = (client.callTool("list_proxy_http_history_summary", mapOf("inScopeOnly" to true))?.content?.first() as TextContent).text
            assertTrue(summaryScoped.contains("Total matching items: 1"))
            assertTrue(summaryScoped.contains("target.test/api/login"))
            assertFalse(summaryScoped.contains("out-of-scope.test"))

            // 3. Fetch full item by ID with custom maxLength > 5000
            val detail = (client.callTool("get_proxy_http_history_by_id", mapOf("id" to 2, "maxLength" to 15000))?.content?.first() as TextContent).text
            assertTrue(detail.length > 7000, "Custom maxLength should allow full large response")
            assertTrue(detail.contains("target.test/api/login"))

            // 4. Annotate history item
            val annotateRes = (client.callTool(
                "annotate_proxy_history",
                mapOf("id" to 1, "notes" to "IDOR candidate", "highlightColor" to "orange")
            )?.content?.first() as TextContent).text
            assertTrue(annotateRes.contains("Updated proxy history item #1"))
            verify { ann1.setNotes("IDOR candidate") }
            verify { ann1.setHighlightColor(HighlightColor.ORANGE) }

            // 5. Site Map summary
            val siteMapRes = (client.callTool("get_site_map", mapOf("inScopeOnly" to true))?.content?.first() as TextContent).text
            assertTrue(siteMapRes.contains("Total matching Site Map items: 1"))
            assertTrue(siteMapRes.contains("target.test/api/users"))

            // 6. Manage Scope
            val scopeCheck = (client.callTool(
                "manage_scope",
                mapOf("action" to "check", "url" to "https://target.test/api/login")
            )?.content?.first() as TextContent).text
            assertTrue(scopeCheck.contains("IN target scope"))

            val scopeInc = (client.callTool(
                "manage_scope",
                mapOf("action" to "include", "url" to "https://new.test/")
            )?.content?.first() as TextContent).text
            assertTrue(scopeInc.contains("Included"))
            verify { api.scope().includeInScope("https://new.test/") }

            val scopeExc = (client.callTool(
                "manage_scope",
                mapOf("action" to "exclude", "url" to "https://noise.test/")
            )?.content?.first() as TextContent).text
            assertTrue(scopeExc.contains("Excluded"))
            verify { api.scope().excludeFromScope("https://noise.test/") }

            // 7. ToolCatalog matches all registered MCP tools 1:1 in Professional edition
            val catalogProNames = ToolCatalog.toolsForEdition(BurpSuiteEdition.PROFESSIONAL).map { it.name }.toSet()
            assertEquals(catalogProNames, toolsByName.keys, "ToolCatalog must stay 100% synced with registered Pro tools")

            // 8. Project info & Cookie Jar tools
            val projectInfo = (client.callTool("get_project_info", emptyMap())?.content?.first() as TextContent).text
            assertTrue(projectInfo.contains("Demo Project"))
            assertTrue(projectInfo.contains("PROFESSIONAL"))

            val cookiesRes = (client.callTool("get_cookie_jar", mapOf("domainFilter" to "target.test"))?.content?.first() as TextContent).text
            assertTrue(cookiesRes.contains("JSESSIONID"))

            val setCookieRes = (client.callTool(
                "set_cookie_jar_cookie",
                mapOf("name" to "role", "value" to "admin", "domain" to "target.test", "path" to "/api")
            )?.content?.first() as TextContent).text
            assertTrue(setCookieRes.contains("Set cookie 'role'"))
            verify { api.http().cookieJar().setCookie("role", "admin", "/api", "target.test", null) }

            // 9. Unknown extra JSON fields are tolerated by toolArgumentsJson
            val tolerantScope = (client.callTool(
                "manage_scope",
                mapOf("action" to "check", "url" to "https://target.test/api/login", "extraUnknownKey" to "ignored")
            )?.content?.first() as TextContent).text
            assertTrue(tolerantScope.contains("IN target scope"))

            // 10. start_scanner_audit does not leak empty audit when all IDs are missing
            val emptyAuditRes = (client.callTool(
                "start_scanner_audit",
                mapOf("proxyHistoryIds" to listOf(9999))
            )?.content?.first() as TextContent).text
            assertTrue(emptyAuditRes.contains("No valid audit targets"))
            verify(exactly = 0) { api.scanner().startAudit(any()) }

            // 11. export_scanner_report enforces extension & overwrite guard
            val badExtRes = (client.callTool(
                "export_scanner_report",
                mapOf("outputPath" to "/tmp/not-a-report.bashrc", "format" to "HTML")
            )?.content?.first() as TextContent).text
            assertTrue(badExtRes.contains("must end with .html/.htm"))

            val existingTemp = Files.createTempFile("burp-report-test", ".html")
            try {
                val noOverwriteRes = (client.callTool(
                    "export_scanner_report",
                    mapOf("outputPath" to existingTemp.toString(), "format" to "HTML")
                )?.content?.first() as TextContent).text
                assertTrue(noOverwriteRes.contains("File already exists"))
            } finally {
                Files.deleteIfExists(existingTemp)
            }

            // 12. add_audit_issue rejects FALSE_POSITIVE
            val badSevRes = (client.callTool(
                "add_audit_issue",
                mapOf(
                    "name" to "Test",
                    "detail" to "Detail",
                    "baseUrl" to "https://target.test/",
                    "severity" to "FALSE_POSITIVE"
                )
            )?.content?.first() as TextContent).text
            assertTrue(badSevRes.contains("Invalid severity"))
        } finally {
            client.close()
            manager.shutdown()
        }
    }

    @Test
    fun `review regressions - binary content types, duplicate headers, null AuditIssue fields, and ToolsetPanel UI`() {
        // Binary detection covers application/pdf and application/octet-stream even if mimeType is NONE
        val pdfResp = mockk<HttpResponse>(relaxed = true)
        every { pdfResp.mimeType() } returns MimeType.NONE
        every { pdfResp.headerValue("Content-Type") } returns "application/pdf; charset=binary"
        every { pdfResp.body() } returns mockByteArray(4096)
        every { pdfResp.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7..."
        assertTrue(isBinaryHttpResponse(pdfResp))

        val pdfPair = mockk<HttpRequestResponse>(relaxed = true)
        every { pdfPair.response() } returns pdfResp
        val formattedPdf = formatHttpResponse(pdfPair)
        assertTrue(formattedPdf.contains("<binary response body omitted: 4096 bytes"))

        // Text response uses response only (does not mix huge request into maxResponseLength quota)
        val textResp = mockk<HttpResponse>(relaxed = true)
        every { textResp.mimeType() } returns MimeType.JSON
        every { textResp.headerValue("Content-Type") } returns "application/json"
        every { textResp.toString() } returns "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"
        val textPair = mockk<HttpRequestResponse>(relaxed = true)
        every { textPair.response() } returns textResp
        every { textPair.toString() } returns "HUGE_REQUEST_PREFIX\r\n\r\nHTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"
        assertEquals("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}", formatHttpResponse(textPair))

        // Duplicate headers are deduplicated on setHeaders & spaced Transfer-Encoding is respected
        val dupReq = "POST /a HTTP/1.1\r\nHost: t\r\nX-Role: user\r\nX-Role: guest\r\n\r\nhi"
        val mutated = mutateRawHttpRequest(dupReq, setHeaders = mapOf("X-Role" to "admin"))
        assertEquals(1, Regex("(?i)X-Role:").findAll(mutated).count())
        assertTrue(mutated.contains("X-Role: admin"))

        val spacedChunked = "POST /a HTTP/1.1\r\nHost: t\r\nTransfer-Encoding : chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n"
        assertEquals(spacedChunked, updateContentLengthIfNeeded(spacedChunked))

        // AuditIssue.toSerializableForm safely handles null httpService and null definition
        val nullServiceIssue = mockk<AuditIssue>(relaxed = true)
        every { nullServiceIssue.name() } returns "Custom Finding"
        every { nullServiceIssue.detail() } returns "Details"
        every { nullServiceIssue.remediation() } returns null
        every { nullServiceIssue.httpService() } returns null
        every { nullServiceIssue.baseUrl() } returns "https://target.test/"
        every { nullServiceIssue.severity() } returns AuditIssueSeverity.HIGH
        every { nullServiceIssue.confidence() } returns AuditIssueConfidence.CERTAIN
        every { nullServiceIssue.requestResponses() } returns emptyList()
        every { nullServiceIssue.collaboratorInteractions() } returns emptyList()
        every { nullServiceIssue.definition() } returns null

        val serializedIssue = nullServiceIssue.toSerializableForm()
        assertNull(serializedIssue.httpService)
        assertEquals("Custom Finding", serializedIssue.definition.id)

        // ToolsetPanel constructs cleanly and handles updateUI() without NPE
        val storage = mockk<PersistedObject>(relaxed = true)
        val logging = mockk<Logging>(relaxed = true)
        every { storage.getBoolean(any()) } returns false
        every { storage.getString("_apiToken") } returns "tok"
        val config = McpConfig(storage, logging)
        val panel = ToolsetPanel(config, BurpSuiteEdition.PROFESSIONAL)
        assertDoesNotThrow { panel.updateUI() }

        // ConfigUi fixed two-column layout gives both config pane and Toolset pane exact widths (never squashed)
        val ui = ConfigUi(config, BurpSuiteEdition.PROFESSIONAL)
        val root = ui.component
        root.setBounds(0, 0, 1440, 820)
        root.doLayout()
        val columns = root.getComponent(0) as java.awt.Container
        columns.doLayout()
        val leftPane = columns.getComponent(0)
        val rightPane = columns.getComponent(1)
        assertTrue(leftPane.width >= 520, "Left config pane width was squashed: ${leftPane.width}")
        assertTrue(rightPane.width >= 600, "Right toolset pane width was squashed: ${rightPane.width}")
        assertTrue(rightPane.x > leftPane.x + leftPane.width, "Left and right panes must not overlap")
        ui.cleanup()
    }

    @Test
    fun `ToolCatalog stays synced with registered Community edition tools and new schemas`() {
        val storage = mockk<PersistedObject>(relaxed = true)
        val logging = mockk<Logging>(relaxed = true)
        every { storage.getBoolean(any()) } returns false
        every { storage.getString("_apiToken") } returns "test-token"
        val config = McpConfig(storage, logging)

        val api = mockk<MontoyaApi>(relaxed = true)
        every { api.burpSuite().version().edition() } returns BurpSuiteEdition.COMMUNITY_EDITION

        val server = Server(
            serverInfo = Implementation("test", "1.5.0"),
            options = ServerOptions(capabilities = ServerCapabilities(tools = ServerCapabilities.Tools(listChanged = false)))
        )
        server.registerTools(api, config)

        val expectedCommunityNames = ToolCatalog.toolsForEdition(BurpSuiteEdition.COMMUNITY_EDITION).map { it.name }.toSet()
        assertEquals(expectedCommunityNames, server.tools.keys, "ToolCatalog must stay 100% synced with Community tools")
        assertEquals(ToolCatalog.allTools.size, ToolCatalog.allTools.map { it.name }.toSet().size, "Duplicate tool names in ToolCatalog")

        val batchSchema = SendHttp1RequestsBatch::class.asInputSchema()
        assertTrue("targetHostname" in (batchSchema.required ?: emptyList()))
        assertFalse("payloads" in (batchSchema.required ?: emptyList()))
        assertFalse("requests" in (batchSchema.required ?: emptyList()))

        val issueSchema = AddAuditIssue::class.asInputSchema()
        assertEquals(setOf("name", "detail", "baseUrl"), (issueSchema.required ?: emptyList()).toSet())
    }

    private fun mockByteArray(len: Int): ByteArray {
        val ba = mockk<ByteArray>()
        every { ba.length() } returns len
        return ba
    }

    private fun mockProxyItem(
        id: Int,
        method: String,
        url: String,
        status: Short,
        respText: String,
        annotations: Annotations
    ): ProxyHttpRequestResponse {
        val req = mockk<HttpRequest>(relaxed = true)
        every { req.method() } returns method
        every { req.url() } returns url
        every { req.toString() } returns "$method $url HTTP/1.1\r\nHost: test\r\n\r\n"

        val resp = mockk<HttpResponse>(relaxed = true)
        every { resp.statusCode() } returns status
        every { resp.toString() } returns "HTTP/1.1 $status OK\r\n\r\n$respText"
        every { resp.toByteArray() } returns mockByteArray(respText.length)

        val item = mockk<ProxyHttpRequestResponse>(relaxed = true)
        every { item.id() } returns id
        every { item.request() } returns req
        every { item.response() } returns resp
        every { item.annotations() } returns annotations
        every { item.mimeType() } returns MimeType.JSON
        return item
    }
}
