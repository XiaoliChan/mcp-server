package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.PAUSED
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING
import burp.api.montoya.collaborator.InteractionFilter
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.HttpRequestResponse as MontoyaHttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.proxy.ProxyHttpRequestResponse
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

/**
 * Automatically updates or inserts the Content-Length header on a normalized HTTP/1.1 request
 * when body bytes are present (or an existing Content-Length header is stale).
 * Skips requests that use Transfer-Encoding (e.g. chunked).
 */
internal fun updateContentLengthIfNeeded(normalizedContent: String): String {
    val separatorIndex = normalizedContent.indexOf("\r\n\r\n")
    if (separatorIndex < 0) return normalizedContent

    val prelude = normalizedContent.substring(0, separatorIndex)
    val body = normalizedContent.substring(separatorIndex + 4)
    val lines = prelude.split("\r\n")
    if (lines.isEmpty()) return normalizedContent

    val headers = lines.drop(1)
    if (headers.any { it.startsWith("transfer-encoding:", ignoreCase = true) }) {
        return normalizedContent
    }

    val bodyByteLength = body.toByteArray(Charsets.UTF_8).size
    val hasContentLength = headers.any { it.startsWith("content-length:", ignoreCase = true) }

    if (!hasContentLength && bodyByteLength == 0) {
        return normalizedContent
    }

    val updatedHeaders = mutableListOf<String>()
    var inserted = false
    for (header in headers) {
        if (header.startsWith("content-length:", ignoreCase = true)) {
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

internal fun formatHttpResponse(
    response: MontoyaHttpRequestResponse?,
    maxResponseLength: Int = 20_000
): String {
    if (response == null) return "<no response>"

    val safeMax = maxResponseLength.coerceIn(1_000, 200_000)
    val httpResponse = runCatching { response.response() }.getOrNull()
    if (httpResponse != null) {
        val mime = runCatching { httpResponse.mimeType() }.getOrNull()
        if (mime != null && mime in BINARY_MIME_TYPES) {
            val rawResponse = httpResponse.toString()
            val headerEnd = rawResponse.indexOf("\r\n\r\n")
            val headerSection = if (headerEnd >= 0) rawResponse.substring(0, headerEnd) else rawResponse.take(2_000)
            val bodyLen = runCatching { httpResponse.body()?.length() }.getOrNull() ?: 0
            return "$headerSection\r\n\r\n<binary response body omitted: $bodyLen bytes, mimeType=${mime.name}>"
        }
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
    val removeSet = removeHeaders?.map { it.trim().lowercase() }?.toSet().orEmpty()
    if (removeSet.isNotEmpty()) {
        headers.removeAll { line ->
            val name = line.substringBefore(':').trim().lowercase()
            name in removeSet
        }
    }

    if (!setHeaders.isNullOrEmpty()) {
        for ((key, value) in setHeaders) {
            val trimmedKey = key.trim()
            if (trimmedKey.isEmpty()) continue
            val existingIdx = headers.indexOfFirst { it.substringBefore(':').trim().equals(trimmedKey, ignoreCase = true) }
            if (existingIdx >= 0) {
                headers[existingIdx] = "$trimmedKey: $value"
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
        "Large or binary responses are safely truncated (default maxResponseLength=20000)."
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
        val response = api.http().sendRequest(request)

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
        val response = api.http().sendRequest(request, HttpMode.HTTP_2)

        formatHttpResponse(response, maxResponseLength)
    }

    mcpTool<ReplayProxyHistoryItem>(
        "Replays an existing Proxy HTTP history item by id with optional differential mutations " +
        "(newMethod, newPath, setHeaders, removeHeaders, newBody, replaceInRequest). " +
        "Ideal for IDOR, auth bypass, and parameter tampering without resending huge raw headers/cookies."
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
        val response = api.http().sendRequest(request)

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
    val maxResponseLength: Int = 20_000
) : HttpServiceParams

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
    val maxResponseLength: Int = 20_000
)

@Serializable
data class ManageScope(
    val action: String,
    val url: String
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
