package net.portswigger.mcp.schema

import burp.api.montoya.collaborator.Interaction as CollaboratorInteraction
import burp.api.montoya.organizer.OrganizerItem
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import burp.api.montoya.proxy.ProxyWebSocketMessage
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.websocket.Direction
import kotlinx.serialization.Serializable

fun AuditIssue.toSerializableForm(): IssueDetails {
    val service = httpService()
    val def = definition()
    return IssueDetails(
        name = name(),
        detail = detail(),
        remediation = remediation(),
        httpService = service?.let {
            HttpService(
                host = it.host(),
                port = it.port(),
                secure = it.secure()
            )
        },
        baseUrl = baseUrl(),
        severity = AuditIssueSeverity.valueOf(severity().name),
        confidence = AuditIssueConfidence.valueOf(confidence().name),
        requestResponses = requestResponses().orEmpty().map { it.toSerializableForm() },
        collaboratorInteractions = collaboratorInteractions().orEmpty().map {
            Interaction(
                interactionId = it.id().toString(),
                timestamp = it.timeStamp().toString()
            )
        },
        definition = AuditIssueDefinition(
            id = def?.name() ?: name().orEmpty(),
            background = def?.background(),
            remediation = def?.remediation(),
            typeIndex = def?.typeIndex() ?: 0,
        )
    )
}

fun burp.api.montoya.http.message.HttpRequestResponse.toSerializableForm(): HttpRequestResponse {
    return HttpRequestResponse(
        request = request()?.toString() ?: "<no request>",
        response = response()?.toString() ?: "<no response>",
        notes = annotations().notes()
    )
}

fun ProxyHttpRequestResponse.toSerializableForm(): HttpRequestResponse {
    return HttpRequestResponse(
        request = request()?.toString() ?: "<no request>",
        response = response()?.toString() ?: "<no response>",
        notes = annotations().notes()
    )
}

fun ProxyHttpRequestResponse.toSummaryForm(): ProxyHistorySummary {
    val resp = response()
    val ann = annotations()
    return ProxyHistorySummary(
        id = id(),
        method = request()?.method() ?: "",
        url = request()?.url() ?: "",
        statusCode = resp?.statusCode(),
        responseLength = resp?.toByteArray()?.length(),
        mimeType = runCatching { mimeType()?.name }.getOrNull(),
        notes = ann?.notes()?.takeIf { it.isNotBlank() },
        highlightColor = ann?.highlightColor()?.name?.takeIf { it != "NONE" }
    )
}

fun ProxyHttpRequestResponse.toDetailForm(): ProxyHistoryItemDetail {
    val req = request()
    val resp = response()
    val ann = annotations()
    return ProxyHistoryItemDetail(
        id = id(),
        method = req?.method() ?: "",
        url = req?.url() ?: "",
        statusCode = resp?.statusCode(),
        mimeType = runCatching { mimeType()?.name }.getOrNull(),
        request = req?.toString() ?: "<no request>",
        response = resp?.toString() ?: "<no response>",
        notes = ann?.notes(),
        highlightColor = ann?.highlightColor()?.name?.takeIf { it != "NONE" }
    )
}

fun burp.api.montoya.http.message.HttpRequestResponse.toSiteMapSummary(): SiteMapSummary {
    val req = request()
    val resp = response()
    val ann = annotations()
    return SiteMapSummary(
        method = req?.method() ?: "",
        url = req?.url() ?: "",
        statusCode = resp?.statusCode(),
        responseLength = resp?.toByteArray()?.length(),
        notes = ann?.notes()?.takeIf { it.isNotBlank() }
    )
}

fun OrganizerItem.toSerializableForm(): OrganizerItemDetails {
    return OrganizerItemDetails(
        id = id(),
        status = status().displayName(),
        request = request()?.toString() ?: "<no request>",
        response = response()?.toString() ?: "<no response>",
        notes = annotations().notes()
    )
}

fun ProxyWebSocketMessage.toSerializableForm(): WebSocketMessage {
    return WebSocketMessage(
        payload = payload()?.toString() ?: "<no payload>",
        direction =
            if (direction() == Direction.CLIENT_TO_SERVER)
                WebSocketMessageDirection.CLIENT_TO_SERVER
            else
                WebSocketMessageDirection.SERVER_TO_CLIENT,
        notes = annotations().notes()
    )
}

@Serializable
data class IssueDetails(
    val name: String?,
    val detail: String?,
    val remediation: String?,
    val httpService: HttpService?,
    val baseUrl: String?,
    val severity: AuditIssueSeverity,
    val confidence: AuditIssueConfidence,
    val requestResponses: List<HttpRequestResponse>,
    val collaboratorInteractions: List<Interaction>,
    val definition: AuditIssueDefinition
)

@Serializable
data class HttpService(
    val host: String,
    val port: Int,
    val secure: Boolean
)

@Serializable
enum class AuditIssueSeverity {
    HIGH,
    MEDIUM,
    LOW,
    INFORMATION,
    FALSE_POSITIVE;
}

@Serializable
enum class AuditIssueConfidence {
    CERTAIN,
    FIRM,
    TENTATIVE
}

@Serializable
data class HttpRequestResponse(
    val request: String?,
    val response: String?,
    val notes: String?
)

@Serializable
data class ProxyHistorySummary(
    val id: Int,
    val method: String,
    val url: String,
    val statusCode: Short?,
    val responseLength: Int?,
    val mimeType: String?,
    val notes: String?,
    val highlightColor: String?
)

@Serializable
data class ProxyHistoryItemDetail(
    val id: Int,
    val method: String,
    val url: String,
    val statusCode: Short?,
    val mimeType: String?,
    val request: String?,
    val response: String?,
    val notes: String?,
    val highlightColor: String?
)

@Serializable
data class SiteMapSummary(
    val method: String,
    val url: String,
    val statusCode: Short?,
    val responseLength: Int?,
    val notes: String?
)

@Serializable
data class OrganizerItemDetails(
    val id: Int,
    val status: String,
    val request: String?,
    val response: String?,
    val notes: String?
)

@Serializable
data class Interaction(
    val interactionId: String,
    val timestamp: String
)

@Serializable
data class AuditIssueDefinition(
    val id: String,
    val background: String?,
    val remediation: String?,
    val typeIndex: Int
)


@Serializable
enum class WebSocketMessageDirection {
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT
}

@Serializable
data class WebSocketMessage(
    val payload: String?,
    val direction: WebSocketMessageDirection,
    val notes: String?
)

fun CollaboratorInteraction.toSerializableForm(): CollaboratorInteractionDetails {
    return CollaboratorInteractionDetails(
        id = id().toString(),
        type = type().name,
        timestamp = timeStamp().toString(),
        clientIp = clientIp().hostAddress,
        clientPort = clientPort(),
        customData = customData().orElse(null),
        dnsDetails = dnsDetails().orElse(null)?.let {
            CollaboratorDnsDetails(queryType = it.queryType().name)
        },
        httpDetails = httpDetails().orElse(null)?.let {
            CollaboratorHttpDetails(
                protocol = it.protocol().name,
                request = it.requestResponse()?.request()?.toString(),
                response = it.requestResponse()?.response()?.toString()
            )
        },
        smtpDetails = smtpDetails().orElse(null)?.let {
            CollaboratorSmtpDetails(
                protocol = it.protocol().name,
                conversation = it.conversation()
            )
        }
    )
}

@Serializable
data class CollaboratorInteractionDetails(
    val id: String,
    val type: String,
    val timestamp: String,
    val clientIp: String,
    val clientPort: Int,
    val customData: String?,
    val dnsDetails: CollaboratorDnsDetails?,
    val httpDetails: CollaboratorHttpDetails?,
    val smtpDetails: CollaboratorSmtpDetails?
)

@Serializable
data class CollaboratorDnsDetails(
    val queryType: String
)

@Serializable
data class CollaboratorHttpDetails(
    val protocol: String,
    val request: String?,
    val response: String?
)

@Serializable
data class CollaboratorSmtpDetails(
    val protocol: String,
    val conversation: String
)