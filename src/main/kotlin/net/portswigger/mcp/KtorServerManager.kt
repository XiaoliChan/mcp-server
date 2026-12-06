package net.portswigger.mcp

import burp.api.montoya.MontoyaApi
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.cors.routing.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.server.mcp
import io.modelcontextprotocol.kotlin.sdk.server.mcpStreamableHttp
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.tools.registerTools
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

const val STREAMABLE_HTTP_PATH = "/mcp"
private const val MCP_SESSION_ID_HEADER = "Mcp-Session-Id"
private const val MCP_PROTOCOL_VERSION_HEADER = "Mcp-Protocol-Version"
private const val API_KEY_HEADER = "X-API-Key"
private const val TOKEN_QUERY_PARAM = "token"

class KtorServerManager(private val api: MontoyaApi) : ServerManager {

    @Volatile
    private var server: EmbeddedServer<*, *>? = null
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()

    override fun start(config: McpConfig, callback: (ServerState) -> Unit) {
        callback(ServerState.Starting)

        executor.submit {
            try {
                server?.stop(1000, 5000)
                server = null

                val bindHost = config.host.trim()
                val wildcardBind = isWildcardBindHost(bindHost)
                val allowedHosts = resolveAllowedHosts(bindHost)

                val mcpServer = Server(
                    serverInfo = Implementation("burp-suite", resolveServerVersion()), options = ServerOptions(
                        capabilities = ServerCapabilities(
                            tools = ServerCapabilities.Tools(listChanged = false)
                        )
                    )
                )

                server = embeddedServer(Netty, port = config.port, host = bindHost) {
                    install(CORS) {
                        allowedHosts.forEach { allowedHost ->
                            val hostForCors = if (allowedHost.contains(":")) "[$allowedHost]" else allowedHost
                            allowHost("$hostForCors:${config.port}")
                        }

                        allowMethod(HttpMethod.Get)
                        allowMethod(HttpMethod.Post)
                        allowMethod(HttpMethod.Delete)

                        allowHeader(HttpHeaders.ContentType)
                        allowHeader(HttpHeaders.Accept)
                        allowHeader(HttpHeaders.Authorization)
                        allowHeader(API_KEY_HEADER)
                        allowHeader("Last-Event-ID")
                        allowHeader(MCP_SESSION_ID_HEADER)
                        allowHeader(MCP_PROTOCOL_VERSION_HEADER)
                        exposeHeader(MCP_SESSION_ID_HEADER)

                        allowCredentials = false
                        allowNonSimpleContentTypes = true
                        maxAgeInSeconds = 3600
                    }

                    intercept(ApplicationCallPipeline.Call) {
                        val origin = call.request.header("Origin")
                        val host = call.request.header("Host")
                        val referer = call.request.header("Referer")
                        val userAgent = call.request.header("User-Agent")
                        val browserRequest = isBrowserRequest(userAgent)

                        if (origin != null && !isValidOrigin(origin, allowedHosts)) {
                            api.logging().logToOutput("Blocked DNS rebinding attack from origin: $origin")
                            call.respond(HttpStatusCode.Forbidden)
                            finish()
                            return@intercept
                        } else if (origin == null && browserRequest) {
                            api.logging().logToOutput("Blocked browser request without Origin header")
                            call.respond(HttpStatusCode.Forbidden)
                            finish()
                            return@intercept
                        }

                        val allowAnyNonBrowserHost = wildcardBind && !browserRequest && origin == null && referer == null
                        if (host != null && !isValidHost(host, config.port, allowedHosts, allowAnyNonBrowserHost)) {
                            api.logging().logToOutput("Blocked DNS rebinding attack from host: $host")
                            call.respond(HttpStatusCode.Forbidden)
                            finish()
                            return@intercept
                        }

                        if (referer != null && !isValidReferer(referer, allowedHosts)) {
                            api.logging().logToOutput("Blocked suspicious request from referer: $referer")
                            call.respond(HttpStatusCode.Forbidden)
                            finish()
                            return@intercept
                        }

                        if (config.requireAuth && call.request.httpMethod != HttpMethod.Options) {
                            val providedToken = extractToken(
                                authorizationHeader = call.request.header(HttpHeaders.Authorization),
                                apiKeyHeader = call.request.header(API_KEY_HEADER),
                                queryToken = call.request.queryParameters[TOKEN_QUERY_PARAM]
                            )
                            if (!isValidToken(config.apiToken, providedToken)) {
                                api.logging().logToOutput("Blocked unauthorized MCP request to ${call.request.path()}")
                                call.response.header(HttpHeaders.WWWAuthenticate, "Bearer")
                                call.respond(HttpStatusCode.Unauthorized, "Unauthorized: invalid or missing API token")
                                finish()
                                return@intercept
                            }
                        }

                        call.response.header("X-Frame-Options", "DENY")
                        call.response.header("X-Content-Type-Options", "nosniff")
                        call.response.header("Referrer-Policy", "same-origin")
                        call.response.header("Content-Security-Policy", "default-src 'none'")
                    }

                    // Legacy HTTP+SSE transport at "/", used by the bundled stdio proxy and existing clients.
                    // DNS rebinding protection is enforced by the outer Ktor pipeline interceptor above,
                    // which dynamically supports configured remote bind hosts and wildcard binds.
                    @Suppress("DEPRECATION")
                    mcp(enableDnsRebindingProtection = false) {
                        mcpServer
                    }

                    // Streamable HTTP transport at "/mcp", for clients that do not speak legacy SSE (e.g. Codex).
                    mcpStreamableHttp(
                        path = STREAMABLE_HTTP_PATH,
                        enableDnsRebindingProtection = false
                    ) {
                        mcpServer
                    }

                    mcpServer.registerTools(api, config)
                }.apply {
                    start(wait = false)
                }

                api.logging().logToOutput("Started MCP server on $bindHost:${config.port}")
                callback(ServerState.Running)

            } catch (e: Exception) {
                api.logging().logToError(e)
                callback(ServerState.Failed(e))
            }
        }
    }

    override fun stop(callback: (ServerState) -> Unit) {
        callback(ServerState.Stopping)

        executor.submit {
            try {
                server?.stop(1000, 5000)
                server = null
                api.logging().logToOutput("Stopped MCP server")
                callback(ServerState.Stopped)
            } catch (e: Exception) {
                api.logging().logToError(e)
                callback(ServerState.Failed(e))
            }
        }
    }

    override fun shutdown() {
        runCatching {
            executor.submit {
                server?.stop(1000, 5000)
                server = null
            }.get(6, TimeUnit.SECONDS)
        }.onFailure {
            runCatching { server?.stop(1000, 3000) }
            server = null
        }

        executor.shutdown()
        if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
            executor.shutdownNow()
        }
    }

    private fun isValidOrigin(origin: String, allowedHosts: Set<String>): Boolean {
        val hostname = extractUriHost(origin) ?: return false
        return hostname in allowedHosts
    }

    private fun isBrowserRequest(userAgent: String?): Boolean {
        if (userAgent == null) return false

        val userAgentLower = userAgent.lowercase()
        val browserIndicators = listOf(
            "mozilla/", "chrome/", "safari/", "webkit/", "gecko/", "firefox/", "edge/", "opera/", "browser"
        )

        return browserIndicators.any { userAgentLower.contains(it) }
    }

    private fun isValidReferer(referer: String, allowedHosts: Set<String>): Boolean {
        val hostname = extractUriHost(referer) ?: return false
        return hostname in allowedHosts
    }

    private fun extractUriHost(uriString: String): String? {
        return try {
            val uri = URI(uriString)
            val scheme = uri.scheme?.lowercase()
            if (scheme != "http" && scheme != "https") return null
            val rawHost = uri.host ?: return null
            rawHost.removeSurrounding("[", "]").lowercase().takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private val VIRTUAL_CONTAINER_PREFIXES = listOf(
            "docker", "br-", "veth", "virbr", "lo", "vmnet", "vboxnet", "cni", "flannel"
        )
        private val VPN_INTERFACE_PREFIXES = listOf("tun", "tap", "wg", "tailscale")
        private const val LAN_IP_CACHE_TTL_MS = 10_000L

        @Volatile
        private var cachedLanIp: Pair<Long, String?>? = null

        internal fun resolveServerVersion(): String {
            return KtorServerManager::class.java.`package`?.implementationVersion
                ?.takeIf { it.isNotBlank() }
                ?: "1.5.1"
        }

        internal fun detectPreferredLanIpv4(forceRefresh: Boolean = false): String? {
            val now = System.currentTimeMillis()
            val cached = cachedLanIp
            if (!forceRefresh && cached != null && (now - cached.first) < LAN_IP_CACHE_TTL_MS) {
                return cached.second
            }

            val detected = runCatching {
                val candidates = mutableListOf<Pair<Int, String>>()
                NetworkInterface.getNetworkInterfaces()?.asSequence()?.forEach { iface ->
                    val name = iface.name.lowercase()
                    if (!iface.isUp || iface.isLoopback || iface.isVirtual) return@forEach
                    if (VIRTUAL_CONTAINER_PREFIXES.any { name.startsWith(it) }) return@forEach

                    val isVpn = VPN_INTERFACE_PREFIXES.any { name.startsWith(it) }
                    iface.inetAddresses.asSequence()
                        .filterIsInstance<Inet4Address>()
                        .filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                        .forEach { addr ->
                            val ip = addr.hostAddress ?: return@forEach
                            val priority = when {
                                isVpn -> 5
                                ip.startsWith("192.168.") -> 1
                                ip.startsWith("10.") -> 2
                                addr.isSiteLocalAddress -> 3
                                else -> 4
                            }
                            candidates.add(priority to ip)
                        }
                }
                candidates.minByOrNull { it.first }?.second
            }.getOrNull()

            cachedLanIp = now to detected
            return detected
        }

        internal fun extractToken(
            authorizationHeader: String?,
            apiKeyHeader: String?,
            queryToken: String?
        ): String? {
            if (!authorizationHeader.isNullOrBlank()) {
                val trimmed = authorizationHeader.trim()
                if (trimmed.equals("Bearer", ignoreCase = true)) {
                    return null
                }
                if (trimmed.startsWith("Bearer ", ignoreCase = true)) {
                    return trimmed.substring(7).trim().takeIf { it.isNotEmpty() }
                }
                return trimmed
            }
            if (!apiKeyHeader.isNullOrBlank()) {
                return apiKeyHeader.trim()
            }
            if (!queryToken.isNullOrBlank()) {
                return queryToken.trim()
            }
            return null
        }

        internal fun isValidToken(expectedToken: String, providedToken: String?): Boolean {
            val expected = expectedToken.trim()
            val provided = providedToken?.trim()
            if (expected.isEmpty() || provided.isNullOrEmpty()) return false
            return MessageDigest.isEqual(
                expected.toByteArray(Charsets.UTF_8),
                provided.toByteArray(Charsets.UTF_8)
            )
        }

        internal fun isWildcardBindHost(bindHost: String): Boolean {
            return bindHost.trim().removeSurrounding("[", "]").lowercase() in setOf("0.0.0.0", "::")
        }

        internal fun resolveAllowedHosts(bindHost: String): Set<String> {
            val hosts = linkedSetOf("localhost", "127.0.0.1", "::1")
            val normalized = bindHost.trim().removeSurrounding("[", "]").lowercase()

            if (isWildcardBindHost(normalized)) {
                runCatching {
                    NetworkInterface.getNetworkInterfaces()?.asSequence()?.forEach { iface ->
                        iface.inetAddresses.asSequence().forEach { addr ->
                            addr.hostAddress?.substringBefore('%')?.lowercase()?.let { hosts.add(it) }
                        }
                    }
                }
                runCatching {
                    InetAddress.getLocalHost().hostName?.lowercase()?.takeIf { it.isNotBlank() }?.let { hosts.add(it) }
                }
            } else if (normalized.isNotEmpty()) {
                hosts.add(normalized)
            }

            return hosts
        }

        internal fun parseHostHeader(host: String): Pair<String, Int?>? {
            val trimmed = host.trim()
            if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return null

            if (trimmed.startsWith("[")) {
                val closingBracket = trimmed.indexOf(']')
                if (closingBracket <= 1) return null
                val hostname = trimmed.substring(1, closingBracket).lowercase()
                val remainder = trimmed.substring(closingBracket + 1)
                return when {
                    remainder.isEmpty() -> hostname to null
                    remainder.startsWith(":") -> {
                        val port = remainder.substring(1).toIntOrNull() ?: return null
                        if (port !in 1..65535) return null
                        hostname to port
                    }
                    else -> null
                }
            }

            val colonIndex = trimmed.indexOf(':')
            if (colonIndex < 0) {
                return trimmed.lowercase() to null
            }
            if (trimmed.indexOf(':', colonIndex + 1) >= 0) return null

            val hostname = trimmed.substring(0, colonIndex).lowercase()
            if (hostname.isEmpty()) return null
            val port = trimmed.substring(colonIndex + 1).toIntOrNull() ?: return null
            if (port !in 1..65535) return null
            return hostname to port
        }

        internal fun isValidHost(
            host: String,
            expectedPort: Int,
            allowedHosts: Set<String>,
            allowAnyNonBrowserHost: Boolean = false
        ): Boolean {
            val (hostname, port) = parseHostHeader(host) ?: return false

            if (allowAnyNonBrowserHost) {
                return true
            }

            if (hostname !in allowedHosts) {
                return false
            }

            if (port != null && port != expectedPort) {
                return false
            }

            return true
        }
    }
}