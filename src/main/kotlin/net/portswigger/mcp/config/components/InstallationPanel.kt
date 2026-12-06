package net.portswigger.mcp.config.components

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import net.portswigger.mcp.KtorServerManager
import net.portswigger.mcp.STREAMABLE_HTTP_PATH
import net.portswigger.mcp.config.Design
import net.portswigger.mcp.config.Dialogs
import net.portswigger.mcp.config.McpConfig
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import javax.swing.*
import javax.swing.Box.createVerticalStrut
import javax.swing.JOptionPane.INFORMATION_MESSAGE

class InstallationPanel(
    private val config: McpConfig,
    private val parentComponent: JComponent,
    private val hostProvider: () -> String = { config.host },
    private val portProvider: () -> Int = { config.port }
) : JPanel() {

    private lateinit var streamableEndpointLabel: JLabel
    private lateinit var sseEndpointLabel: JLabel
    private lateinit var directConfigPreview: JTextArea

    init {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        updateColors()
        alignmentX = LEFT_ALIGNMENT

        buildPanel()
    }

    override fun updateUI() {
        super.updateUI()
        updateColors()
    }

    private fun updateColors() {
        background = Design.Colors.surface
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1),
            BorderFactory.createEmptyBorder(Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD)
        )
    }

    private fun buildPanel() {
        add(Design.createSectionLabel("Direct Connection"))
        add(createVerticalStrut(Design.Spacing.SM))

        streamableEndpointLabel = JLabel().apply {
            alignmentX = LEFT_ALIGNMENT
            font = Design.Typography.bodyMedium
            foreground = Design.Colors.onSurface
        }
        add(streamableEndpointLabel)
        add(createVerticalStrut(Design.Spacing.SM))

        sseEndpointLabel = JLabel().apply {
            alignmentX = LEFT_ALIGNMENT
            font = Design.Typography.labelMedium
            foreground = Design.Colors.onSurfaceVariant
        }
        add(sseEndpointLabel)
        add(createVerticalStrut(Design.Spacing.SM))

        directConfigPreview = JTextArea().apply {
            font = Design.Typography.bodyMedium
            foreground = Design.Colors.onSurface
            background = Design.Colors.listBackground
            isEditable = false
            lineWrap = false
            border = BorderFactory.createEmptyBorder(
                Design.Spacing.SM, Design.Spacing.SM, Design.Spacing.SM, Design.Spacing.SM
            )
        }
        val previewScroll = JScrollPane(directConfigPreview).apply {
            alignmentX = LEFT_ALIGNMENT
            preferredSize = Dimension(380, 170)
            maximumSize = Dimension(Int.MAX_VALUE, 190)
            border = BorderFactory.createLineBorder(Design.Colors.listBorder, 1)
        }
        add(previewScroll)
        add(createVerticalStrut(Design.Spacing.SM))

        val copyButtonsRow = JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, Design.Spacing.SM)).apply {
            alignmentX = LEFT_ALIGNMENT
            isOpaque = false
            add(Design.createFilledButton("Copy MCP JSON").apply {
                addActionListener {
                    copyToClipboard(buildDirectMcpJson())
                    Dialogs.showMessageDialog(
                        parentComponent, "Copied direct Streamable HTTP MCP JSON config to clipboard.", INFORMATION_MESSAGE
                    )
                }
            })
            add(Design.createOutlinedButton("Copy Codex TOML").apply {
                addActionListener {
                    copyToClipboard(buildCodexToml())
                    Dialogs.showMessageDialog(
                        parentComponent, "Copied Codex TOML config to clipboard.", INFORMATION_MESSAGE
                    )
                }
            })
        }
        add(copyButtonsRow)

        refreshConnectionInfo()
    }

    fun refreshConnectionInfo() {
        if (!::streamableEndpointLabel.isInitialized || !::directConfigPreview.isInitialized) return
        val rawHost = hostProvider().trim()
        val host = displayHost()
        val port = portProvider()
        val wildcardHint = when {
            !KtorServerManager.isWildcardBindHost(rawHost) -> ""
            host == "<burp-host-ip>" -> "  (replace <burp-host-ip> with this machine's LAN IP)"
            else -> "  (listening on $rawHost)"
        }
        streamableEndpointLabel.text = "Streamable HTTP: http://$host:$port$STREAMABLE_HTTP_PATH$wildcardHint"
        sseEndpointLabel.text = "Legacy SSE: http://$host:$port"
        directConfigPreview.text = buildDirectMcpJson()
        directConfigPreview.caretPosition = 0
    }

    private fun displayHost(): String {
        val raw = hostProvider().trim()
        return when {
            raw.isEmpty() -> "127.0.0.1"
            KtorServerManager.isWildcardBindHost(raw) -> KtorServerManager.detectPreferredLanIpv4() ?: "<burp-host-ip>"
            raw.contains(":") && !raw.startsWith("[") -> "[$raw]"
            else -> raw
        }
    }

    private fun buildDirectMcpJson(): String {
        val url = "http://${displayHost()}:${portProvider()}$STREAMABLE_HTTP_PATH"
        val jsonObj = buildJsonObject {
            put("mcpServers", buildJsonObject {
                put("burp", buildJsonObject {
                    put("type", JsonPrimitive("http"))
                    put("url", JsonPrimitive(url))
                    if (config.requireAuth && config.apiToken.isNotBlank()) {
                        put("headers", buildJsonObject {
                            put("Authorization", JsonPrimitive("Bearer ${config.apiToken}"))
                        })
                    }
                })
            })
        }
        val prettyJson = Json { prettyPrint = true }
        return prettyJson.encodeToString(JsonObject.serializer(), jsonObj)
    }

    private fun buildCodexToml(): String {
        val url = "http://${displayHost()}:${portProvider()}$STREAMABLE_HTTP_PATH"
        return buildString {
            appendLine("[mcp_servers.burp]")
            appendLine("""url = "$url"""")
            if (config.requireAuth && config.apiToken.isNotBlank()) {
                val escapedToken = config.apiToken.replace("\\", "\\\\").replace("\"", "\\\"")
                appendLine("""http_headers = { Authorization = "Bearer $escapedToken" }""")
            }
        }.trimEnd()
    }

    private fun copyToClipboard(text: String) {
        val selection = StringSelection(text)
        Toolkit.getDefaultToolkit().systemClipboard.setContents(selection, selection)
    }
}
