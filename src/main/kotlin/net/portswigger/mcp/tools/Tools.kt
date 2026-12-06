package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.PAUSED
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING
import burp.api.montoya.collaborator.InteractionFilter
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.ByteArray as MontoyaByteArray
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.HttpRequestResponse as MontoyaHttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import burp.api.montoya.scanner.CrawlConfiguration
import burp.api.montoya.scanner.ReportFormat
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity
import burp.api.montoya.sitemap.SiteMapFilter
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import net.portswigger.mcp.Swing
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.schema.encodeHistoryItem
import net.portswigger.mcp.schema.toDetailForm
import net.portswigger.mcp.schema.toSerializableForm
import net.portswigger.mcp.schema.toSiteMapSummary
import net.portswigger.mcp.schema.toSummaryForm
import net.portswigger.mcp.security.DataAccessSecurity
import net.portswigger.mcp.security.DataAccessType
import net.portswigger.mcp.security.HttpRequestSecurity
import net.portswigger.mcp.security.filterConfigCredentials
import java.awt.KeyboardFocusManager
import java.nio.file.Files
import java.nio.file.Path
import java.time.ZonedDateTime
import java.util.regex.Pattern
import javax.swing.JTextArea

private suspend fun checkDataAccessOrDeny(
    accessType: DataAccessType, config: McpConfig, api: MontoyaApi, logMessage: String
): Boolean {
    val allowed = DataAccessSecurity.checkDataAccessPermission(accessType, config)
    if (!allowed) {
        api.logging().logToOutput("MCP $logMessage access denied")
        return false
    }
    api.logging().logToOutput("MCP $logMessage access granted")
    return true
}

private fun buildHttp2HeaderList(
    pseudoHeaders: Map<String, String>, headers: Map<String, String>
): List<HttpHeader> {
    val orderedPseudoHeaderNames = listOf(":scheme", ":method", ":path", ":authority")

    val fixedPseudoHeaders = LinkedHashMap<String, String>().apply {
        orderedPseudoHeaderNames.forEach { name ->
            val value = pseudoHeaders[name.removePrefix(":")] ?: pseudoHeaders[name]
            if (value != null) {
                put(name, value)
            }
        }

        pseudoHeaders.forEach { (key, value) ->
            val properKey = if (key.startsWith(":")) key else ":$key"
            if (!containsKey(properKey)) {
                put(properKey, value)
            }
        }
    }

    return (fixedPseudoHeaders + headers).map { HttpHeader.httpHeader(it.key.lowercase(), it.value) }
}

/**
 * Normalizes HTTP request line endings from MCP clients.
 *
 * MCP clients (e.g. Claude Code) often emit `\r\n` as the 4-character literal
 * sequence backslash-r-backslash-n in JSON tool parameters rather than actual
 * CR (0x0D) + LF (0x0A) bytes. The resulting text parses as a single line,
 * which strict servers (e.g. Apache-Coyote) reject with 400 Bad Request and
 * which Burp/Montoya may "repair" by injecting headers after the body
 * separator.
 *
 * Normalization is applied only to the request prelude (request line and
 * headers, up to and including the first blank line). The body is preserved
 * verbatim so that legitimate escape sequences in bodies — e.g. `\n` inside a
 * JSON string literal — and binary payloads remain byte-exact. If no blank
 * line is present, the entire content is treated as prelude.
 */
internal fun normalizeHttpContent(content: String): String {
    val preludeEnd = findPreludeEnd(content) ?: return normalizePrelude(content)
    return normalizePrelude(content.substring(0, preludeEnd)) + content.substring(preludeEnd)
}

private val BLANK_LINE_MARKERS = listOf(
    "\r\n\r\n",         // actual CRLF blank line
    "\n\n",              // actual LF blank line
    "\\r\\n\\r\\n",     // literal CRLF blank line
    "\\n\\n",            // literal LF blank line
)

private fun findPreludeEnd(content: String): Int? {
    var bestStart = -1
    var bestLen = 0
    for (marker in BLANK_LINE_MARKERS) {
        val idx = content.indexOf(marker)
        if (idx >= 0 && (bestStart < 0 || idx < bestStart)) {
            bestStart = idx
            bestLen = marker.length
        }
    }
    return if (bestStart < 0) null else bestStart + bestLen
}

private fun normalizePrelude(prelude: String): String = prelude
    .replace("\\r\\n", "\n")   // Literal \r\n escape sequences → LF
    .replace("\\n", "\n")      // Remaining literal \n → LF
    .replace("\\r", "")        // Remaining literal \r → remove
    .replace("\r", "")          // Actual CR → remove
    .replace("\n", "\r\n")      // All LF → proper CRLF

private fun headerNameEquals(headerLine: String, expectedName: String): Boolean {
    val colonIdx = headerLine.indexOf(':')
    if (colonIdx <= 0) return false
    return headerLine.substring(0, colonIdx).trim().equals(expectedName, ignoreCase = true)
}

/**
 * 自动在规范化后的 HTTP/1.1 请求中更新或补全 Content-Length 头；
 * 若存在 Transfer-Encoding（如 chunked）则跳过。
 */
internal fun updateContentLengthIfNeeded(normalizedContent: String): String {
    val separatorIndex = normalizedContent.indexOf("\r\n\r\n")
    if (separatorIndex < 0) return normalizedContent

    val prelude = normalizedContent.substring(0, separatorIndex)
    val body = normalizedContent.substring(separatorIndex + 4)
    val lines = prelude.split("\r\n")
    if (lines.isEmpty()) return normalizedContent

    val headers = lines.drop(1)
    if (headers.any { headerNameEquals(it, "transfer-encoding") }) {
        return normalizedContent
    }

    val bodyByteLength = body.toByteArray(Charsets.UTF_8).size
    val hasContentLength = headers.any { headerNameEquals(it, "content-length") }

    if (!hasContentLength && bodyByteLength == 0) {
        return normalizedContent
    }

    val updatedHeaders = mutableListOf<String>()
    var inserted = false
    for (header in headers) {
        if (headerNameEquals(header, "content-length")) {
            if (!inserted) {
                updatedHeaders.add("Content-Length: $bodyByteLength")
                inserted = true
            }
        } else {
            updatedHeaders.add(header)
        }
    }
    if (!inserted) {
        updatedHeaders.add("Content-Length: $bodyByteLength")
    }

    val rebuiltPrelude = (listOf(lines.first()) + updatedHeaders).joinToString("\r\n")
    return "$rebuiltPrelude\r\n\r\n$body"
}

private val BINARY_MIME_TYPES = setOf(
    MimeType.IMAGE_UNKNOWN,
    MimeType.IMAGE_JPEG,
    MimeType.IMAGE_GIF,
    MimeType.IMAGE_PNG,
    MimeType.IMAGE_BMP,
    MimeType.IMAGE_TIFF,
    MimeType.SOUND,
    MimeType.VIDEO,
    MimeType.APPLICATION_FLASH,
    MimeType.FONT_WOFF,
    MimeType.FONT_WOFF2,
    MimeType.LEGACY_SER_AMF
)

private val BINARY_CONTENT_TYPE_PREFIXES = listOf("image/", "video/", "audio/", "font/")

private val BINARY_CONTENT_TYPES = setOf(
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/wasm",
    "application/java-archive"
)

internal fun isBinaryHttpResponse(httpResponse: HttpResponse): Boolean {
    val mime = runCatching { httpResponse.mimeType() }.getOrNull()
    if (mime != null && mime in BINARY_MIME_TYPES) return true

    val contentType = runCatching { httpResponse.headerValue("Content-Type") }.getOrNull()
        ?.substringBefore(';')
        ?.trim()
        ?.lowercase()
        ?: return false

    return BINARY_CONTENT_TYPE_PREFIXES.any { contentType.startsWith(it) } || contentType in BINARY_CONTENT_TYPES
}

internal fun formatHttpResponse(
    response: MontoyaHttpRequestResponse?,
    maxResponseLength: Int = 20_000
): String {
    if (response == null) return "<no response>"

    val safeMax = maxResponseLength.coerceIn(1_000, 200_000)
    val httpResponse = runCatching { response.response() }.getOrNull()
    if (httpResponse != null) {
        if (isBinaryHttpResponse(httpResponse)) {
            val rawResponse = httpResponse.toString()
            val headerEnd = rawResponse.indexOf("\r\n\r\n")
            val headerSection = if (headerEnd >= 0) rawResponse.substring(0, headerEnd) else rawResponse.take(2_000)
            val bodyLen = runCatching { httpResponse.body()?.length() }.getOrNull() ?: 0
            val mimeLabel = runCatching { httpResponse.mimeType()?.name }.getOrNull()
                ?: runCatching { httpResponse.headerValue("Content-Type")?.substringBefore(';')?.trim() }.getOrNull()
                ?: "BINARY"
            return "$headerSection\r\n\r\n<binary response body omitted: $bodyLen bytes, mimeType=$mimeLabel>"
        }

        // 优先仅输出响应原文，避免将冗长的原始请求混入并挤占 maxResponseLength 配额
        val respText = httpResponse.toString()
        if (respText.length <= safeMax) return respText
        return respText.take(safeMax) +
            "\n... (response truncated: showing $safeMax of ${respText.length} chars; pass a higher maxResponseLength up to 200000 to view more)"
    }

    val text = response.toString()
    if (text.length <= safeMax) return text
    return text.take(safeMax) +
        "\n... (response truncated: showing $safeMax of ${text.length} chars; pass a higher maxResponseLength up to 200000 to view more)"
}

internal fun mutateRawHttpRequest(
    rawRequest: String,
    newMethod: String? = null,
    newPath: String? = null,
    setHeaders: Map<String, String>? = null,
    removeHeaders: List<String>? = null,
    newBody: String? = null,
    replaceInRequest: Map<String, String>? = null,
    autoUpdateContentLength: Boolean = true
): String {
    var working = normalizeHttpContent(rawRequest)
    if (!replaceInRequest.isNullOrEmpty()) {
        for ((target, replacement) in replaceInRequest) {
            if (target.isNotEmpty()) {
                working = working.replace(target, replacement)
            }
        }
        working = normalizeHttpContent(working)
    }

    val sepIdx = working.indexOf("\r\n\r\n")
    val prelude = if (sepIdx >= 0) working.substring(0, sepIdx) else working
    var body = if (sepIdx >= 0) working.substring(sepIdx + 4) else ""

    if (newBody != null) {
        body = newBody
    }

    val lines = prelude.split("\r\n").toMutableList()
    if (lines.isNotEmpty()) {
        val reqParts = lines[0].split(" ")
        if (reqParts.size >= 3) {
            val method = newMethod?.trim()?.takeIf { it.isNotEmpty() } ?: reqParts[0]
            val path = newPath?.trim()?.takeIf { it.isNotEmpty() } ?: reqParts[1]
            val version = reqParts.drop(2).joinToString(" ")
            lines[0] = "$method $path $version"
        }
    }

    val headers = lines.drop(1).toMutableList()
    val removeSet = removeHeaders?.map { it.trim().lowercase() }?.filter { it.isNotEmpty() }?.toSet().orEmpty()
    if (removeSet.isNotEmpty()) {
        headers.removeAll { line ->
            val colonIdx = line.indexOf(':')
            colonIdx > 0 && line.substring(0, colonIdx).trim().lowercase() in removeSet
        }
    }

    if (!setHeaders.isNullOrEmpty()) {
        for ((key, value) in setHeaders) {
            val trimmedKey = key.trim()
            if (trimmedKey.isEmpty()) continue
            val existingIdx = headers.indexOfFirst { headerNameEquals(it, trimmedKey) }
            if (existingIdx >= 0) {
                headers[existingIdx] = "$trimmedKey: $value"
                // 移除同名的其余重复头，避免残留旧值
                var i = headers.size - 1
                while (i > existingIdx) {
                    if (headerNameEquals(headers[i], trimmedKey)) {
                        headers.removeAt(i)
                    }
                    i--
                }
            } else {
                headers.add("$trimmedKey: $value")
            }
        }
    }

    val rebuilt = (listOf(lines.firstOrNull().orEmpty()) + headers).joinToString("\r\n") + "\r\n\r\n" + body
    return if (autoUpdateContentLength) updateContentLengthIfNeeded(rebuilt) else rebuilt
}

private fun findProxyHistoryById(api: MontoyaApi, id: Int): ProxyHttpRequestResponse? {
    val history = api.proxy().history()
    if (id > 0 && id <= history.size) {
        val fastHit = history[id - 1]
        if (fastHit.id() == id) return fastHit
    }
    return history.firstOrNull { it.id() == id }
}

fun Server.registerTools(api: MontoyaApi, config: McpConfig) {

    mcpTool<SendHttp1Request>(
        "Issues an HTTP/1.1 request and returns the response. " +
        "Automatically recalculates Content-Length by default (set autoUpdateContentLength=false for smuggling tests). " +
        "Large or binary responses are safely truncated (default maxResponseLength=20000). " +
        "Set sendToRepeater=true to also open the request in a new Repeater tab."
    ) {
        val allowed = HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, content, api)
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/1.1 request: $targetHostname:$targetPort")

        val normalized = normalizeHttpContent(content)
        val fixedContent = if (autoUpdateContentLength) updateContentLengthIfNeeded(normalized) else normalized

        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        currentCoroutineContext().ensureActive()
        val response = withContext(Dispatchers.IO) { api.http().sendRequest(request) }
        if (sendToRepeater) {
            api.repeater().sendToRepeater(request, repeaterTabName)
        }

        formatHttpResponse(response, maxResponseLength)
    }

    mcpTool<SendHttp2Request>(
        "Issues an HTTP/2 request and returns the response. Do NOT pass headers to the body parameter. " +
        "Large or binary responses are safely truncated (default maxResponseLength=20000)."
    ) {
        val http2RequestDisplay = buildString {
            pseudoHeaders.forEach { (key, value) ->
                val headerName = if (key.startsWith(":")) key else ":$key"
                appendLine("$headerName: $value")
            }
            headers.forEach { (key, value) ->
                appendLine("$key: $value")
            }
            if (requestBody.isNotBlank()) {
                appendLine()
                append(requestBody)
            }
        }

        val allowed = HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, http2RequestDisplay, api)
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/2 request: $targetHostname:$targetPort")

        val headerList = buildHttp2HeaderList(pseudoHeaders, headers)

        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        currentCoroutineContext().ensureActive()
        val response = withContext(Dispatchers.IO) { api.http().sendRequest(request, HttpMode.HTTP_2) }

        formatHttpResponse(response, maxResponseLength)
    }

    mcpTool<SendHttp1RequestsBatch>(
        "Sends a batch of HTTP/1.1 requests (up to 50) using either an explicit requests list or " +
        "templateRequest + placeholder + payloads, then summarizes status codes, lengths, key headers, " +
        "and ResponseVariationsAnalyzer diffs."
    ) {
        val rawEntries: List<Pair<String?, String>> = when {
            !requests.isNullOrEmpty() -> requests.map { null to it }
            !templateRequest.isNullOrBlank() && !payloads.isNullOrEmpty() -> {
                if (placeholder.isEmpty() || !templateRequest.contains(placeholder)) {
                    return@mcpTool "placeholder '$placeholder' was not found in templateRequest"
                }
                payloads.map { payload -> payload to templateRequest.replace(placeholder, payload) }
            }

            else -> return@mcpTool "Provide either non-empty 'requests' or both 'templateRequest' and 'payloads'"
        }

        if (rawEntries.size > 50) {
            return@mcpTool "Batch size ${rawEntries.size} exceeds maximum limit of 50 requests"
        }

        val service = toMontoyaService()
        val prepared = rawEntries.map { (payload, raw) ->
            val normalized = normalizeHttpContent(raw)
            val fixed = if (autoUpdateContentLength) updateContentLengthIfNeeded(normalized) else normalized
            payload to fixed
        }

        val allowed = HttpRequestSecurity.checkHttpRequestPermission(
            targetHostname,
            targetPort,
            config,
            "Batch (${prepared.size} requests)\n${prepared.first().second}",
            api
        )
        if (!allowed) {
            api.logging().logToOutput("MCP batch HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/1.1 batch (${prepared.size} requests): $targetHostname:$targetPort")
        val montoyaRequests = prepared.map { (_, raw) -> HttpRequest.httpRequest(service, raw) }
        currentCoroutineContext().ensureActive()
        val responses = withContext(Dispatchers.IO) { api.http().sendRequests(montoyaRequests, HttpMode.HTTP_1) }

        val analyzer = runCatching { api.http().createResponseVariationsAnalyzer() }.getOrNull()
        val safePreview = previewLength.coerceIn(0, 5_000)

        val items = responses.mapIndexed { index, rr ->
            val resp = rr?.response()
            if (resp != null) {
                runCatching { analyzer?.updateWith(resp) }
            }
            val bodyPreview = if (safePreview == 0 || resp == null) {
                null
            } else if (isBinaryHttpResponse(resp)) {
                "<binary body omitted: ${resp.body().length()} bytes>"
            } else {
                val bodyText = resp.bodyToString()
                if (bodyText.length > safePreview) {
                    bodyText.take(safePreview) + "...[truncated]"
                } else {
                    bodyText
                }
            }
            BatchResponseSummary(
                index = index,
                payload = prepared.getOrNull(index)?.first,
                statusCode = resp?.statusCode()?.toInt(),
                responseLength = resp?.toByteArray()?.length() ?: 0,
                mimeType = resp?.let { runCatching { it.mimeType()?.name }.getOrNull() },
                location = resp?.headerValue("Location"),
                contentType = resp?.headerValue("Content-Type"),
                bodyPreview = bodyPreview
            )
        }

        val variantAttrs = analyzer?.let { runCatching { it.variantAttributes().map { a -> a.name }.sorted() }.getOrNull() }
            ?: emptyList()
        val invariantAttrs = analyzer?.let { runCatching { it.invariantAttributes().map { a -> a.name }.sorted() }.getOrNull() }
            ?: emptyList()

        Json.encodeToString(
            BatchHttpResult(
                totalSent = responses.size,
                variantAttributes = variantAttrs,
                invariantAttributes = invariantAttrs,
                responses = items
            )
        )
    }

    mcpTool<ReplayProxyHistoryItem>(
        "Replays an existing Proxy HTTP history item by id with optional differential mutations " +
        "(newMethod, newPath, setHeaders, removeHeaders, newBody, replaceInRequest). " +
        "Set sendToRepeater=true to also open the mutated request in a new Repeater tab."
    ) {
        val item = findProxyHistoryById(api, id)
            ?: return@mcpTool "Proxy HTTP history item with id=$id not found"

        val service = item.httpService()
            ?: return@mcpTool "Proxy HTTP history item #$id has no target HTTP service"
        val rawRequest = item.request()?.toString()
            ?: return@mcpTool "Proxy HTTP history item #$id has no request"

        val mutatedContent = mutateRawHttpRequest(
            rawRequest = rawRequest,
            newMethod = newMethod,
            newPath = newPath,
            setHeaders = setHeaders,
            removeHeaders = removeHeaders,
            newBody = newBody,
            replaceInRequest = replaceInRequest,
            autoUpdateContentLength = autoUpdateContentLength
        )

        val allowed = HttpRequestSecurity.checkHttpRequestPermission(service.host(), service.port(), config, mutatedContent, api)
        if (!allowed) {
            api.logging().logToOutput("MCP replay HTTP request denied: ${service.host()}:${service.port()}")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP replaying proxy history item #$id -> ${service.host()}:${service.port()}")
        val request = HttpRequest.httpRequest(service, mutatedContent)
        currentCoroutineContext().ensureActive()
        val response = withContext(Dispatchers.IO) { api.http().sendRequest(request) }
        if (sendToRepeater) {
            api.repeater().sendToRepeater(request, repeaterTabName)
        }

        formatHttpResponse(response, maxResponseLength)
    }

    mcpUnitTool<CreateRepeaterTab>("Creates an HTTP/1.1 Repeater tab with the specified raw HTTP request and optional tab name. Make sure to use carriage returns appropriately. Prefer create_repeater_tab_http2 for modern web targets that speak HTTP/2.") {
        val fixedContent = normalizeHttpContent(content)
        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        api.repeater().sendToRepeater(request, tabName)
    }

    mcpUnitTool<CreateRepeaterTabHttp2>("Creates an HTTP/2 Repeater tab with the specified HTTP/2 request and optional tab name. Use this by default for modern web targets. Do NOT pass headers to the body parameter.") {
        val headerList = buildHttp2HeaderList(pseudoHeaders, headers)
        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        api.repeater().sendToRepeater(request, tabName)
    }

    mcpUnitTool<SendToIntruder>("Sends an HTTP request to Intruder with the specified HTTP request and optional tab name. Make sure to use carriage returns appropriately.") {
        val fixedContent = normalizeHttpContent(content)
        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        api.intruder().sendToIntruder(request, tabName)
    }

    mcpTool<SendToOrganizer>(
        "Archives an existing Proxy HTTP history item (by proxyHistoryId) or a raw HTTP request into Burp Organizer."
    ) {
        if (proxyHistoryId != null) {
            val item = findProxyHistoryById(api, proxyHistoryId)
                ?: return@mcpTool "Proxy HTTP history item with id=$proxyHistoryId not found"
            val req = item.request() ?: return@mcpTool "Proxy HTTP history item #$proxyHistoryId has no request"
            val resp = item.response()
            if (resp != null) {
                api.organizer().sendToOrganizer(MontoyaHttpRequestResponse.httpRequestResponse(req, resp))
            } else {
                api.organizer().sendToOrganizer(req)
            }
            "Sent proxy history item #$proxyHistoryId to Organizer"
        } else {
            val raw = content?.takeIf { it.isNotBlank() }
                ?: return@mcpTool "Provide either 'proxyHistoryId' or 'content' with targetHostname/targetPort"
            val host = targetHostname?.takeIf { it.isNotBlank() }
                ?: return@mcpTool "'targetHostname' is required when sending raw content to Organizer"
            val port = targetPort ?: if (usesHttps) 443 else 80
            val fixed = normalizeHttpContent(raw)
            val request = HttpRequest.httpRequest(HttpService.httpService(host, port, usesHttps), fixed)
            api.organizer().sendToOrganizer(request)
            "Sent HTTP request ($host:$port) to Organizer"
        }
    }

    mcpTool<SendToComparer>(
        "Sends raw text strings and/or Proxy HTTP history requests/responses (by proxyHistoryIds) to Burp Comparer."
    ) {
        val payloads = mutableListOf<MontoyaByteArray>()
        items?.forEach { payloads.add(MontoyaByteArray.byteArray(it)) }

        val targetPart = part.trim().lowercase()
        proxyHistoryIds?.forEach { historyId ->
            val item = findProxyHistoryById(api, historyId)
                ?: return@mcpTool "Proxy HTTP history item with id=$historyId not found"
            val bytes = when (targetPart) {
                "request" -> item.request()?.toByteArray()
                "response" -> item.response()?.toByteArray()
                else -> return@mcpTool "Invalid part '$part'. Expected 'request' or 'response'"
            } ?: return@mcpTool "Proxy HTTP history item #$historyId has no $targetPart"
            payloads.add(bytes)
        }

        if (payloads.isEmpty()) {
            return@mcpTool "Provide at least one entry in 'items' or 'proxyHistoryIds'"
        }

        api.comparer().sendToComparer(*payloads.toTypedArray())
        "Sent ${payloads.size} item(s) to Comparer"
    }

    mcpTool<SendToDecoder>("Sends text content directly to Burp Decoder.") {
        api.decoder().sendToDecoder(MontoyaByteArray.byteArray(content))
        "Sent ${content.length} character(s) to Decoder"
    }

    mcpTool<UrlEncode>("URL encodes the input string") {
        api.utilities().urlUtils().encode(content)
    }

    mcpTool<UrlDecode>("URL decodes the input string") {
        api.utilities().urlUtils().decode(content)
    }

    mcpTool<Base64Encode>("Base64 encodes the input string") {
        api.utilities().base64Utils().encodeToString(content)
    }

    mcpTool<Base64Decode>("Base64 decodes the input string") {
        api.utilities().base64Utils().decode(content).toString()
    }

    mcpTool<GenerateRandomString>("Generates a random string of specified length and character set") {
        api.utilities().randomUtils().randomString(length, characterSet)
    }

    mcpTool(
        "output_project_options",
        "Outputs current project-level configuration in JSON format. You can use this to determine the schema for available config options."
    ) {
        val json = api.burpSuite().exportProjectOptionsAsJson()
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    mcpTool(
        "output_user_options",
        "Outputs current user-level configuration in JSON format. You can use this to determine the schema for available config options."
    ) {
        val json = api.burpSuite().exportUserOptionsAsJson()
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    val toolingDisabledMessage =
        "User has disabled configuration editing. They can enable it in the MCP tab in Burp by selecting 'Enable tools that can edit your config'"

    mcpTool<SetProjectOptions>("Sets project-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know what the schema is. Make sure the JSON has a top level 'project_options' object!") {
        if (config.configEditingTooling) {
            api.logging().logToOutput("Setting project-level configuration: $json")
            api.burpSuite().importProjectOptionsFromJson(json)

            "Project configuration has been applied"
        } else {
            toolingDisabledMessage
        }
    }


    mcpTool<SetUserOptions>("Sets user-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know what the schema is. Make sure the JSON has a top level 'user_options' object!") {
        if (config.configEditingTooling) {
            api.logging().logToOutput("Setting user-level configuration: $json")
            api.burpSuite().importUserOptionsFromJson(json)

            "User configuration has been applied"
        } else {
            toolingDisabledMessage
        }
    }

    if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
        mcpPaginatedTool<GetScannerIssues>("Displays information about issues identified by the scanner") {
            api.siteMap().issues().asSequence().map { encodeHistoryItem(it.toSerializableForm(), maxLength = 10_000) }
        }

        mcpTool<AddAuditIssue>(
            "Creates a custom AuditIssue in Burp SiteMap / Dashboard Issues. " +
            "Valid severity: HIGH, MEDIUM, LOW, INFORMATION. Valid confidence: CERTAIN, FIRM, TENTATIVE. " +
            "Optionally attach a Proxy HTTP history item by proxyHistoryId as evidence."
        ) {
            val allowedSeverities = listOf(
                AuditIssueSeverity.HIGH,
                AuditIssueSeverity.MEDIUM,
                AuditIssueSeverity.LOW,
                AuditIssueSeverity.INFORMATION
            )
            val parsedSeverity = allowedSeverities.firstOrNull { it.name.equals(severity.trim(), ignoreCase = true) }
                ?: return@mcpTool "Invalid severity '$severity'. Valid values: HIGH, MEDIUM, LOW, INFORMATION"
            val parsedConfidence = AuditIssueConfidence.entries.firstOrNull { it.name.equals(confidence.trim(), ignoreCase = true) }
                ?: return@mcpTool "Invalid confidence '$confidence'. Valid values: CERTAIN, FIRM, TENTATIVE"

            val evidence = if (proxyHistoryId != null) {
                val item = findProxyHistoryById(api, proxyHistoryId)
                    ?: return@mcpTool "Proxy HTTP history item with id=$proxyHistoryId not found"
                val req = item.request() ?: return@mcpTool "Proxy HTTP history item #$proxyHistoryId has no request"
                listOf(MontoyaHttpRequestResponse.httpRequestResponse(req, item.response()))
            } else {
                emptyList()
            }

            val issue = AuditIssue.auditIssue(
                name,
                detail,
                remediation,
                baseUrl,
                parsedSeverity,
                parsedConfidence,
                background,
                remediationBackground,
                parsedSeverity,
                evidence
            )
            api.siteMap().add(issue)
            "Added AuditIssue '$name' ($parsedSeverity/$parsedConfidence) for $baseUrl (evidence=${evidence.size})"
        }

        mcpTool<StartScannerAudit>(
            "Starts a Burp Scanner active or passive audit task against specified proxyHistoryIds and/or URLs."
        ) {
            val builtIn = if (active) {
                BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS
            } else {
                BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS
            }
            val ids = proxyHistoryIds.orEmpty()
            val targetUrls = urls.orEmpty().map { it.trim() }.filter { it.isNotEmpty() }
            if (ids.isEmpty() && targetUrls.isEmpty()) {
                return@mcpTool "Provide at least one entry in 'proxyHistoryIds' or 'urls'"
            }

            // 先解析并验证目标，避免全部 ID 无效时在 Dashboard 创建空的僵尸 Audit 任务
            val resolvedHistory = mutableListOf<ProxyHttpRequestResponse>()
            val missingIds = mutableListOf<Int>()
            ids.forEach { historyId ->
                val item = findProxyHistoryById(api, historyId)
                if (item != null && item.request() != null) {
                    resolvedHistory.add(item)
                } else {
                    missingIds.add(historyId)
                }
            }

            if (resolvedHistory.isEmpty() && targetUrls.isEmpty()) {
                return@mcpTool "No valid audit targets found (missing proxyHistoryIds: $missingIds)"
            }

            val audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(builtIn))
            var addedCount = 0

            resolvedHistory.forEach { item ->
                val req = item.request()
                val resp = item.response()
                if (resp != null) {
                    audit.addRequestResponse(MontoyaHttpRequestResponse.httpRequestResponse(req, resp))
                } else {
                    audit.addRequest(req)
                }
                addedCount++
            }

            targetUrls.forEach { url ->
                audit.addRequest(HttpRequest.httpRequestFromUrl(url))
                addedCount++
            }

            val missingNote = if (missingIds.isNotEmpty()) " (missing proxyHistoryIds: $missingIds)" else ""
            "Started ${if (active) "active" else "passive"} scanner audit with $addedCount target(s)$missingNote. Status: ${audit.statusMessage()}"
        }

        mcpTool<StartScannerCrawl>(
            "Starts a Burp Scanner crawl from one or more seed URLs."
        ) {
            val cleanedUrls = seedUrls.map { it.trim() }.filter { it.isNotEmpty() }
            if (cleanedUrls.isEmpty()) {
                return@mcpTool "seedUrls must not be empty"
            }
            val crawl = api.scanner().startCrawl(CrawlConfiguration.crawlConfiguration(*cleanedUrls.toTypedArray()))
            "Started scanner crawl for ${cleanedUrls.size} seed URL(s). Status: ${crawl.statusMessage()}"
        }

        mcpTool<ExportScannerReport>(
            "Exports current Burp Scanner issues to an HTML or XML report file on the Burp host. " +
            "File extension must match the format (.html/.htm or .xml). Existing files are not overwritten unless overwrite=true."
        ) {
            val reportFormat = ReportFormat.entries.firstOrNull { it.name.equals(format.trim(), ignoreCase = true) }
                ?: return@mcpTool "Invalid format '$format'. Valid values: HTML, XML"

            val rawPath = outputPath.trim()
            if (rawPath.isEmpty() || rawPath.contains('\u0000')) {
                return@mcpTool "Invalid outputPath"
            }

            val lowerPath = rawPath.lowercase()
            val validExt = when (reportFormat) {
                ReportFormat.HTML -> lowerPath.endsWith(".html") || lowerPath.endsWith(".htm")
                ReportFormat.XML -> lowerPath.endsWith(".xml")
            }
            if (!validExt) {
                val expectedExt = if (reportFormat == ReportFormat.HTML) ".html/.htm" else ".xml"
                return@mcpTool "outputPath must end with $expectedExt for ${reportFormat.name} report format"
            }

            val targetPath = Path.of(rawPath).toAbsolutePath().normalize()
            if (Files.isDirectory(targetPath)) {
                return@mcpTool "outputPath points to an existing directory: $targetPath"
            }
            if (Files.exists(targetPath) && !overwrite) {
                return@mcpTool "File already exists: $targetPath (pass overwrite=true to replace it)"
            }

            val issues = if (!urlPrefix.isNullOrBlank()) {
                api.siteMap().issues(SiteMapFilter.prefixFilter(urlPrefix))
            } else {
                api.siteMap().issues()
            }

            if (issues.isEmpty()) {
                return@mcpTool "No matching scanner issues found to export"
            }

            targetPath.parent?.let { Files.createDirectories(it) }
            api.scanner().generateReport(issues, reportFormat, targetPath)
            "Exported ${issues.size} scanner issue(s) as ${reportFormat.name} to $targetPath"
        }

        val collaboratorClient by lazy { api.collaborator().createClient() }

        mcpTool<GenerateCollaboratorPayload>(
            "Generates a Burp Collaborator payload URL for out-of-band (OOB) testing. " +
            "Inject this payload into requests to detect server-side interactions (DNS lookups, HTTP requests, SMTP). " +
            "Use get_collaborator_interactions with the returned payloadId to check for interactions."
        ) {
            api.logging().logToOutput("MCP generating Collaborator payload${customData?.let { " with custom data" } ?: ""}")

            val payload = if (customData != null) {
                collaboratorClient.generatePayload(customData)
            } else {
                collaboratorClient.generatePayload()
            }

            val server = collaboratorClient.server()
            "Payload: $payload\nPayload ID: ${payload.id()}\nCollaborator server: ${server.address()}"
        }

        mcpTool<GetCollaboratorInteractions>(
            "Polls Burp Collaborator for out-of-band interactions (DNS, HTTP, SMTP). " +
            "Optionally filter by payloadId from generate_collaborator_payload. " +
            "Returns interaction details including type, timestamp, client IP, and protocol-specific data."
        ) {
            api.logging().logToOutput("MCP polling Collaborator interactions${payloadId?.let { " for payload: $it" } ?: ""}")

            val interactions = if (payloadId != null) {
                collaboratorClient.getInteractions(InteractionFilter.interactionIdFilter(payloadId))
            } else {
                collaboratorClient.getAllInteractions()
            }

            if (interactions.isEmpty()) {
                "No interactions detected"
            } else {
                interactions.joinToString("\n\n") {
                    Json.encodeToString(it.toSerializableForm())
                }
            }
        }
    }

    mcpPaginatedTool<GetProxyHttpHistory>(
        "Displays full request/response items within the proxy HTTP history. " +
        "Prefer list_proxy_http_history_summary + get_proxy_http_history_by_id to save tokens. " +
        "Set reverse=true for newest-first and inScopeOnly=true to filter to target scope."
    ) {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Burp Suite")
        }

        val items = api.proxy().history()
        val ordered = if (reverse) items.asReversed() else items
        ordered.asSequence()
            .filter { !inScopeOnly || (it.request()?.url()?.let { url -> api.scope().isInScope(url) } == true) }
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyHttpHistoryRegex>(
        "Displays full request/response items matching a regex within the proxy HTTP history. " +
        "Set reverse=true for newest-first and inScopeOnly=true to filter to target scope."
    ) {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        val items = api.proxy().history { it.contains(compiledRegex) }
        val ordered = if (reverse) items.asReversed() else items
        ordered.asSequence()
            .filter { !inScopeOnly || (it.request()?.url()?.let { url -> api.scope().isInScope(url) } == true) }
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpTool<ListProxyHttpHistorySummary>(
        "Lists compact summaries (id, method, url, statusCode, responseLength, mimeType, notes, highlightColor) " +
        "of Proxy HTTP history items with total count. Defaults to newest-first (reverse=true). " +
        "Use this first to find interesting item IDs with minimal token usage, then fetch details via get_proxy_http_history_by_id."
    ) {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history summary")
        if (!allowed) {
            return@mcpTool "HTTP history access denied by Burp Suite"
        }

        val safeCount = count.coerceIn(1, 200)
        val safeOffset = offset.coerceAtLeast(0)
        val rawItems = if (!regex.isNullOrBlank()) {
            val compiledRegex = Pattern.compile(regex)
            api.proxy().history { it.contains(compiledRegex) }
        } else {
            api.proxy().history()
        }

        val filtered = rawItems.let { list ->
            val ordered = if (reverse) list.asReversed() else list
            if (inScopeOnly) {
                ordered.filter { it.request()?.url()?.let { url -> api.scope().isInScope(url) } == true }
            } else {
                ordered
            }
        }

        val total = filtered.size
        if (safeOffset >= total) {
            return@mcpTool "Total matching items: $total. Reached end of items."
        }

        val page = filtered.subList(safeOffset, (safeOffset + safeCount).coerceAtMost(total))
        val orderLabel = if (reverse) "newest-first" else "oldest-first"
        buildString {
            appendLine("Total matching items: $total (showing $safeOffset..${safeOffset + page.size - 1}, order=$orderLabel)")
            page.forEach { item ->
                appendLine(Json.encodeToString(item.toSummaryForm()))
            }
        }.trimEnd()
    }

    mcpTool<GetProxyHttpHistoryById>(
        "Fetches the full HTTP request and response for a specific Proxy HTTP history item by its numeric id " +
        "(obtained from list_proxy_http_history_summary). Supports custom maxLength (default 20000, max 200000)."
    ) {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history item #$id")
        if (!allowed) {
            return@mcpTool "HTTP history access denied by Burp Suite"
        }

        val item = findProxyHistoryById(api, id)
            ?: return@mcpTool "Proxy HTTP history item with id=$id not found"

        val safeMaxLength = maxLength.coerceIn(1_000, 200_000)
        encodeHistoryItem(item.toDetailForm(), maxLength = safeMaxLength)
    }

    mcpTool<AnnotateProxyHistory>(
        "Adds or updates notes and/or highlight color on a Proxy HTTP history item by id. " +
        "Valid highlightColor values: NONE, RED, ORANGE, YELLOW, GREEN, CYAN, BLUE, PINK, MAGENTA, GRAY."
    ) {
        val item = findProxyHistoryById(api, id)
            ?: return@mcpTool "Proxy HTTP history item with id=$id not found"

        val parsedColor = highlightColor?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            HighlightColor.entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }
                ?: return@mcpTool "Invalid highlightColor '$raw'. Valid values: ${HighlightColor.entries.joinToString(", ") { it.name }}"
        }

        if (notes != null) {
            item.annotations().setNotes(notes)
        }
        if (parsedColor != null) {
            item.annotations().setHighlightColor(parsedColor)
        }

        "Updated proxy history item #$id (notes=${notes != null}, highlightColor=${parsedColor?.name ?: "unchanged"})"
    }

    mcpTool<GetSiteMap>(
        "Lists items from Burp's Site Map. Supports optional urlPrefix, regex, and inScopeOnly filters. " +
        "Defaults to summaryOnly=true to save tokens; set summaryOnly=false for full request/response pairs."
    ) {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "Site Map")
        if (!allowed) {
            return@mcpTool "Site Map access denied by Burp Suite"
        }

        val safeCount = count.coerceIn(1, 200)
        val safeOffset = offset.coerceAtLeast(0)
        val safeMaxLength = maxLength.coerceIn(1_000, 100_000)

        val baseItems = if (!urlPrefix.isNullOrBlank()) {
            api.siteMap().requestResponses(SiteMapFilter.prefixFilter(urlPrefix))
        } else {
            api.siteMap().requestResponses()
        }

        val compiledRegex = regex?.takeIf { it.isNotBlank() }?.let { Pattern.compile(it) }
        val filtered = baseItems.filter { item ->
            val inScopeOk = !inScopeOnly || (item.request()?.url()?.let { url -> api.scope().isInScope(url) } == true)
            val regexOk = compiledRegex == null || item.contains(compiledRegex)
            inScopeOk && regexOk
        }

        val total = filtered.size
        if (safeOffset >= total) {
            return@mcpTool "Total matching Site Map items: $total. Reached end of items."
        }

        val page = filtered.subList(safeOffset, (safeOffset + safeCount).coerceAtMost(total))
        buildString {
            appendLine("Total matching Site Map items: $total (showing $safeOffset..${safeOffset + page.size - 1})")
            page.forEach { item ->
                if (summaryOnly) {
                    appendLine(Json.encodeToString(item.toSiteMapSummary()))
                } else {
                    appendLine(encodeHistoryItem(item.toSerializableForm(), maxLength = safeMaxLength))
                }
            }
        }.trimEnd()
    }

    mcpPaginatedTool<GetOrganizerItems>("Displays items within the Organizer tab") {
        val allowed = checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("Organizer access denied by Burp Suite")
        }

        api.organizer().items().asSequence().map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetOrganizerItemsRegex>("Displays items matching a specified regex within the Organizer tab") {
        val allowed = checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("Organizer access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.organizer().items { it.contains(compiledRegex) }.asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistory>("Displays items within the proxy WebSocket history") {
        val allowed = checkDataAccessOrDeny(DataAccessType.WEBSOCKET_HISTORY, config, api, "WebSocket history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Burp Suite")
        }

        api.proxy().webSocketHistory().asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistoryRegex>("Displays items matching a specified regex within the proxy WebSocket history") {
        val allowed = checkDataAccessOrDeny(DataAccessType.WEBSOCKET_HISTORY, config, api, "WebSocket history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.proxy().webSocketHistory { it.contains(compiledRegex) }.asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpTool<ManageScope>(
        "Checks or updates Burp Target Scope for a URL prefix. " +
        "action must be one of: 'check' (returns whether URL is in scope), 'include', or 'exclude'."
    ) {
        when (action.trim().lowercase()) {
            "check" -> {
                val inScope = api.scope().isInScope(url)
                "URL '$url' is ${if (inScope) "IN" else "OUT OF"} target scope"
            }

            "include" -> {
                api.scope().includeInScope(url)
                "Included '$url' in target scope"
            }

            "exclude" -> {
                api.scope().excludeFromScope(url)
                "Excluded '$url' from target scope"
            }

            else -> "Invalid action '$action'. Expected one of: check, include, exclude"
        }
    }

    mcpTool<GetCookieJar>(
        "Lists cookies stored in Burp's global Cookie Jar. Optionally filter by domain substring."
    ) {
        val filter = domainFilter?.trim()?.takeIf { it.isNotEmpty() }
        val cookies = api.http().cookieJar().cookies()
            .filter { filter == null || it.domain().contains(filter, ignoreCase = true) }
            .map { cookie ->
                CookieJarEntry(
                    name = cookie.name(),
                    value = cookie.value(),
                    domain = cookie.domain(),
                    path = cookie.path(),
                    expiration = cookie.expiration().orElse(null)?.toString()
                )
            }
        Json.encodeToString(cookies)
    }

    mcpTool<SetCookieJarCookie>(
        "Adds or updates a cookie in Burp's global Cookie Jar. " +
        "Optional expirationIso accepts ISO-8601 ZonedDateTime (e.g. 2027-01-01T00:00:00Z)."
    ) {
        val expiration = expirationIso?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            runCatching { ZonedDateTime.parse(raw) }.getOrElse {
                return@mcpTool "Invalid expirationIso '$raw'. Expected ISO-8601 ZonedDateTime such as 2027-01-01T00:00:00Z"
            }
        }
        api.http().cookieJar().setCookie(name, value, path, domain, expiration)
        "Set cookie '$name' for domain='$domain' path='$path'"
    }

    mcpTool(
        "get_project_info",
        "Returns current Burp Suite version, edition, project name/ID, proxy intercept state, and active MCP tool count."
    ) {
        val version = api.burpSuite().version()
        val edition = version.edition()
        val info = ProjectInfoSummary(
            burpVersion = version.toString(),
            edition = edition.name,
            projectName = runCatching { api.project().name() }.getOrDefault(""),
            projectId = runCatching { api.project().id() }.getOrDefault(""),
            interceptEnabled = runCatching { api.proxy().isInterceptEnabled() }.getOrDefault(false),
            configEditingEnabled = config.configEditingTooling,
            activeToolCount = ToolCatalog.toolsForEdition(edition).size
        )
        Json.encodeToString(info)
    }

    mcpTool<SetTaskExecutionEngineState>("Sets the state of Burp's task execution engine (paused or unpaused)") {
        api.burpSuite().taskExecutionEngine().state = if (running) RUNNING else PAUSED

        "Task execution engine is now ${if (running) "running" else "paused"}"
    }

    mcpTool<SetProxyInterceptState>("Enables or disables Burp Proxy Intercept") {
        if (intercepting) {
            api.proxy().enableIntercept()
        } else {
            api.proxy().disableIntercept()
        }

        "Intercept has been ${if (intercepting) "enabled" else "disabled"}"
    }

    mcpTool("get_active_editor_contents", "Outputs the contents of the user's active message editor") {
        withContext(Dispatchers.Swing) {
            getActiveEditor(api)?.text ?: "<No active editor>"
        }
    }

    mcpTool<SetActiveEditorContents>("Sets the content of the user's active message editor") {
        withContext(Dispatchers.Swing) {
            val editor = getActiveEditor(api) ?: return@withContext "<No active editor>"

            if (!editor.isEditable) {
                return@withContext "<Current editor is not editable>"
            }

            editor.text = text

            "Editor text has been set"
        }
    }
}

fun getActiveEditor(api: MontoyaApi): JTextArea? {
    val frame = api.userInterface().swingUtils().suiteFrame()

    val focusManager = KeyboardFocusManager.getCurrentKeyboardFocusManager()
    val permanentFocusOwner = focusManager.permanentFocusOwner

    val isInBurpWindow = generateSequence(permanentFocusOwner) { it.parent }.any { it == frame }

    return if (isInBurpWindow && permanentFocusOwner is JTextArea) {
        permanentFocusOwner
    } else {
        null
    }
}

interface HttpServiceParams {
    val targetHostname: String
    val targetPort: Int
    val usesHttps: Boolean

    fun toMontoyaService(): HttpService = HttpService.httpService(targetHostname, targetPort, usesHttps)
}

@Serializable
data class SendHttp1Request(
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    val autoUpdateContentLength: Boolean = true,
    val maxResponseLength: Int = 20_000,
    val sendToRepeater: Boolean = false,
    val repeaterTabName: String? = null
) : HttpServiceParams

@Serializable
data class SendHttp1RequestsBatch(
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    val requests: List<String>? = null,
    val templateRequest: String? = null,
    val placeholder: String = "FUZZ",
    val payloads: List<String>? = null,
    val autoUpdateContentLength: Boolean = true,
    val previewLength: Int = 500
) : HttpServiceParams

@Serializable
data class BatchResponseSummary(
    val index: Int,
    val payload: String? = null,
    val statusCode: Int? = null,
    val responseLength: Int = 0,
    val mimeType: String? = null,
    val location: String? = null,
    val contentType: String? = null,
    val bodyPreview: String? = null
)

@Serializable
data class BatchHttpResult(
    val totalSent: Int,
    val variantAttributes: List<String>,
    val invariantAttributes: List<String>,
    val responses: List<BatchResponseSummary>
)

@Serializable
data class SendHttp2Request(
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    val maxResponseLength: Int = 20_000
) : HttpServiceParams

@Serializable
data class ReplayProxyHistoryItem(
    val id: Int,
    val newMethod: String? = null,
    val newPath: String? = null,
    val setHeaders: Map<String, String>? = null,
    val removeHeaders: List<String>? = null,
    val newBody: String? = null,
    val replaceInRequest: Map<String, String>? = null,
    val autoUpdateContentLength: Boolean = true,
    val maxResponseLength: Int = 20_000,
    val sendToRepeater: Boolean = false,
    val repeaterTabName: String? = null
)

@Serializable
data class ManageScope(
    val action: String,
    val url: String
)

@Serializable
data class GetCookieJar(
    val domainFilter: String? = null
)

@Serializable
data class CookieJarEntry(
    val name: String,
    val value: String,
    val domain: String,
    val path: String,
    val expiration: String? = null
)

@Serializable
data class SetCookieJarCookie(
    val name: String,
    val value: String,
    val domain: String,
    val path: String = "/",
    val expirationIso: String? = null
)

@Serializable
data class ProjectInfoSummary(
    val burpVersion: String,
    val edition: String,
    val projectName: String,
    val projectId: String,
    val interceptEnabled: Boolean,
    val configEditingEnabled: Boolean,
    val activeToolCount: Int
)

@Serializable
data class SendToOrganizer(
    val proxyHistoryId: Int? = null,
    val content: String? = null,
    val targetHostname: String? = null,
    val targetPort: Int? = null,
    val usesHttps: Boolean = true
)

@Serializable
data class SendToComparer(
    val items: List<String>? = null,
    val proxyHistoryIds: List<Int>? = null,
    val part: String = "response"
)

@Serializable
data class SendToDecoder(
    val content: String
)

@Serializable
data class AddAuditIssue(
    val name: String,
    val detail: String,
    val baseUrl: String,
    val severity: String = "MEDIUM",
    val confidence: String = "FIRM",
    val remediation: String? = null,
    val background: String? = null,
    val remediationBackground: String? = null,
    val proxyHistoryId: Int? = null
)

@Serializable
data class StartScannerAudit(
    val proxyHistoryIds: List<Int>? = null,
    val urls: List<String>? = null,
    val active: Boolean = true
)

@Serializable
data class StartScannerCrawl(
    val seedUrls: List<String>
)

@Serializable
data class ExportScannerReport(
    val outputPath: String,
    val format: String = "HTML",
    val urlPrefix: String? = null,
    val overwrite: Boolean = false
)

@Serializable
data class CreateRepeaterTab(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class CreateRepeaterTabHttp2(
    val tabName: String?,
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendToIntruder(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class UrlEncode(val content: String)

@Serializable
data class UrlDecode(val content: String)

@Serializable
data class Base64Encode(val content: String)

@Serializable
data class Base64Decode(val content: String)

@Serializable
data class GenerateRandomString(val length: Int, val characterSet: String)

@Serializable
data class SetProjectOptions(val json: String)

@Serializable
data class SetUserOptions(val json: String)

@Serializable
data class SetTaskExecutionEngineState(val running: Boolean)

@Serializable
data class SetProxyInterceptState(val intercepting: Boolean)

@Serializable
data class SetActiveEditorContents(val text: String)

@Serializable
data class GetScannerIssues(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistory(
    override val count: Int,
    override val offset: Int,
    val reverse: Boolean = false,
    val inScopeOnly: Boolean = false
) : Paginated

@Serializable
data class GetProxyHttpHistoryRegex(
    val regex: String,
    override val count: Int,
    override val offset: Int,
    val reverse: Boolean = false,
    val inScopeOnly: Boolean = false
) : Paginated

@Serializable
data class ListProxyHttpHistorySummary(
    val count: Int = 50,
    val offset: Int = 0,
    val regex: String? = null,
    val inScopeOnly: Boolean = false,
    val reverse: Boolean = true
)

@Serializable
data class GetProxyHttpHistoryById(
    val id: Int,
    val maxLength: Int = 20_000
)

@Serializable
data class AnnotateProxyHistory(
    val id: Int,
    val notes: String? = null,
    val highlightColor: String? = null
)

@Serializable
data class GetSiteMap(
    val urlPrefix: String? = null,
    val regex: String? = null,
    val inScopeOnly: Boolean = false,
    val summaryOnly: Boolean = true,
    val count: Int = 50,
    val offset: Int = 0,
    val maxLength: Int = 5_000
)

@Serializable
data class GetOrganizerItems(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetOrganizerItemsRegex(val regex: String, override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistoryRegex(val regex: String, override val count: Int, override val offset: Int) :
    Paginated

@Serializable
data class GenerateCollaboratorPayload(
    val customData: String? = null
)

@Serializable
data class GetCollaboratorInteractions(
    val payloadId: String? = null
)
