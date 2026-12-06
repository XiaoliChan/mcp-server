package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Annotations
import burp.api.montoya.core.ByteArray
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import net.portswigger.mcp.KtorServerManager
import net.portswigger.mcp.STREAMABLE_HTTP_PATH
import net.portswigger.mcp.ServerState
import net.portswigger.mcp.TestSseMcpClient
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.schema.asInputSchema
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.net.ServerSocket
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

        every { api.proxy().history() } returns listOf(item1, item2)
        every { api.scope().isInScope("https://target.test/api/login") } returns true
        every { api.scope().isInScope("https://target.test/api/users") } returns true
        every { api.scope().isInScope("https://out-of-scope.test/a") } returns false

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
        } finally {
            client.close()
            manager.shutdown()
        }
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
