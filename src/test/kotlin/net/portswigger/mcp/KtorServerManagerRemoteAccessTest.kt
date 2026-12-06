package net.portswigger.mcp

import burp.api.montoya.MontoyaApi
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

class KtorServerManagerRemoteAccessTest {

    private val initializeBody =
        """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"ubuntu-client","version":"1.0"}}}"""

    @Test
    fun `parseHostHeader supports ipv4 hostname and ipv6 with optional port`() {
        assertEquals("192.168.1.100" to 9876, KtorServerManager.parseHostHeader("192.168.1.100:9876"))
        assertEquals("kali.local" to null, KtorServerManager.parseHostHeader("Kali.Local"))
        assertEquals("::1" to 9876, KtorServerManager.parseHostHeader("[::1]:9876"))
        assertEquals("::1" to null, KtorServerManager.parseHostHeader("[::1]"))
        assertNull(KtorServerManager.parseHostHeader("bad:host:9876"))
        assertNull(KtorServerManager.parseHostHeader("example.com:99999"))
        assertNull(KtorServerManager.parseHostHeader("example.com:abc"))
        assertNull(KtorServerManager.parseHostHeader(""))
    }

    @Test
    fun `resolveAllowedHosts includes configured specific remote ip`() {
        val allowed = KtorServerManager.resolveAllowedHosts("192.168.56.101")
        assertTrue("192.168.56.101" in allowed)
        assertTrue("127.0.0.1" in allowed)
        assertTrue("localhost" in allowed)

        assertTrue(KtorServerManager.isValidHost("192.168.56.101:9876", 9876, allowed))
        assertFalse(KtorServerManager.isValidHost("192.168.56.102:9876", 9876, allowed))
        assertFalse(KtorServerManager.isValidHost("192.168.56.101:8080", 9876, allowed))
    }

    @Test
    fun `extractToken and isValidToken handle bearer api-key and query params`() {
        assertEquals("secret", KtorServerManager.extractToken("Bearer secret", null, null))
        assertEquals("secret", KtorServerManager.extractToken("bearer   secret  ", null, null))
        assertEquals("secret", KtorServerManager.extractToken(null, "secret", null))
        assertEquals("secret", KtorServerManager.extractToken(null, null, "secret"))
        assertNull(KtorServerManager.extractToken("Bearer ", "", ""))

        assertTrue(KtorServerManager.isValidToken("secret", "secret"))
        assertFalse(KtorServerManager.isValidToken("secret", "wrong"))
        assertFalse(KtorServerManager.isValidToken("", "secret"))
        assertFalse(KtorServerManager.isValidToken("secret", null))
    }

    @Test
    fun `wildcard bind enforces api token and allows remote host via bearer x-api-key or query token`() = runBlocking {
        val port = ServerSocket(0).use { it.localPort }
        val token = "test-remote-token-123456"
        val serverManager = startTestServer("0.0.0.0", port, requireAuth = true, apiToken = token)
        try {
            // 1. 远程客户端缺少 Token -> 401
            val missingTokenStatus = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(host = "192.168.56.101:$port")
            )
            assertEquals(401, missingTokenStatus, "Missing token must return 401")

            // 2. 远程客户端错误 Token -> 401
            val wrongTokenStatus = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(
                    host = "192.168.56.101:$port",
                    extraHeaders = listOf("Authorization: Bearer wrong-token")
                )
            )
            assertEquals(401, wrongTokenStatus, "Wrong token must return 401")

            // 3. 远程客户端携带 Authorization: Bearer <token> -> 200
            val bearerStatus = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(
                    host = "192.168.56.101:$port",
                    extraHeaders = listOf("Authorization: Bearer $token")
                )
            )
            assertEquals(200, bearerStatus, "Valid Bearer token on remote Host must succeed")

            // 4. 远程客户端携带 X-API-Key -> 200
            val apiKeyStatus = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(
                    host = "kali.internal:$port",
                    extraHeaders = listOf("X-API-Key: $token")
                )
            )
            assertEquals(200, apiKeyStatus, "Valid X-API-Key on remote Host must succeed")

            // 5. 远程客户端通过 ?token= 查询参数认证 -> 200
            val queryTokenStatus = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(
                    path = "$STREAMABLE_HTTP_PATH?token=$token",
                    host = "192.168.56.101:$port"
                )
            )
            assertEquals(200, queryTokenStatus, "Valid query token on remote Host must succeed")

            // 6. 携带恶意 Origin 即使有正确 Token 仍必须 403 拦截
            val evilOriginStatus = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(
                    host = "192.168.56.101:$port",
                    extraHeaders = listOf(
                        "Origin: http://evil.example.com",
                        "Authorization: Bearer $token"
                    )
                )
            )
            assertEquals(403, evilOriginStatus, "Malicious Origin must still be rejected with 403")

            // 7. 浏览器 UA 无 Origin 仍必须 403 拦截
            val browserNoOriginStatus = sendRawHttpRequest(
                port = port,
                request = buildString {
                    append("GET $STREAMABLE_HTTP_PATH HTTP/1.1\r\n")
                    append("Host: 127.0.0.1:$port\r\n")
                    append("User-Agent: Mozilla/5.0 Chrome/130.0.0.0\r\n")
                    append("Authorization: Bearer $token\r\n")
                    append("Connection: close\r\n\r\n")
                }
            )
            assertEquals(403, browserNoOriginStatus, "Browser request without Origin must still be rejected with 403")
        } finally {
            serverManager.shutdown()
        }
    }

    @Test
    fun `wildcard bind allows unauthenticated remote client when requireAuth is false`() = runBlocking {
        val port = ServerSocket(0).use { it.localPort }
        val serverManager = startTestServer("0.0.0.0", port, requireAuth = false, apiToken = "unused")
        try {
            val status = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(host = "192.168.56.101:$port")
            )
            assertEquals(200, status, "Remote request should succeed without token when auth is disabled")
        } finally {
            serverManager.shutdown()
        }
    }

    @Test
    fun `loopback bind continues to reject remote host header`() = runBlocking {
        val port = ServerSocket(0).use { it.localPort }
        val serverManager = startTestServer("127.0.0.1", port, requireAuth = false, apiToken = "")
        try {
            val status = sendRawHttpRequest(
                port = port,
                request = buildMcpInitializeRequest(host = "192.168.56.101:$port")
            )
            assertEquals(403, status, "Loopback-only bind must reject non-local Host headers")
        } finally {
            serverManager.shutdown()
        }
    }

    private fun buildMcpInitializeRequest(
        path: String = STREAMABLE_HTTP_PATH,
        host: String,
        extraHeaders: List<String> = emptyList()
    ): String = buildString {
        append("POST $path HTTP/1.1\r\n")
        append("Host: $host\r\n")
        append("Content-Type: application/json\r\n")
        append("Accept: application/json, text/event-stream\r\n")
        append("User-Agent: codex-mcp-client/1.0\r\n")
        extraHeaders.forEach { append("$it\r\n") }
        append("Content-Length: ${initializeBody.toByteArray().size}\r\n")
        append("Connection: close\r\n\r\n")
        append(initializeBody)
    }

    private suspend fun startTestServer(
        host: String,
        port: Int,
        requireAuth: Boolean,
        apiToken: String
    ): KtorServerManager {
        val api = mockk<MontoyaApi>(relaxed = true)
        val storage = mutableMapOf<String, Any>(
            "host" to host,
            "port" to port,
            "_requireAuth" to requireAuth,
            "_apiToken" to apiToken,
            "enabled" to true
        )
        val persistedObject = mockk<PersistedObject>()
        every { persistedObject.getBoolean(any()) } answers { storage[firstArg()] as? Boolean ?: false }
        every { persistedObject.getString(any()) } answers { storage[firstArg()] as? String ?: "" }
        every { persistedObject.getInteger(any()) } answers { storage[firstArg()] as? Int ?: 0 }
        every { persistedObject.setBoolean(any(), any()) } answers { storage[firstArg()] = secondArg<Boolean>() }
        every { persistedObject.setString(any(), any()) } answers { storage[firstArg()] = secondArg<String>() }
        every { persistedObject.setInteger(any(), any()) } answers { storage[firstArg()] = secondArg<Int>() }

        val logging = mockk<Logging>().apply {
            every { logToError(any<String>()) } returns Unit
            every { logToOutput(any<String>()) } returns Unit
        }

        val config = McpConfig(persistedObject, logging)
        val serverManager = KtorServerManager(api)

        val started = AtomicBoolean(false)
        serverManager.start(config) { state ->
            if (state is ServerState.Running) started.set(true)
        }

        var attempts = 0
        while (!started.get() && attempts < 30) {
            delay(100)
            attempts++
        }
        assertTrue(started.get(), "Server failed to start on $host:$port")
        return serverManager
    }

    private fun sendRawHttpRequest(port: Int, request: String): Int {
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = 5000
            socket.getOutputStream().write(request.toByteArray(Charsets.UTF_8))
            socket.getOutputStream().flush()
            val statusLine = BufferedReader(InputStreamReader(socket.getInputStream())).readLine()
                ?: fail("No HTTP response received")
            return statusLine.split(" ")[1].toInt()
        }
    }
}
