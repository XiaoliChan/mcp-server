package net.portswigger.mcp.config

import burp.api.montoya.core.BurpSuiteEdition
import io.ktor.util.network.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import net.portswigger.mcp.KtorServerManager
import net.portswigger.mcp.ServerState
import net.portswigger.mcp.Swing
import net.portswigger.mcp.config.components.*
import java.awt.BorderLayout
import java.awt.FlowLayout
import javax.swing.*
import javax.swing.Box.createVerticalGlue
import javax.swing.Box.createVerticalStrut
import javax.swing.JOptionPane.ERROR_MESSAGE
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener

class ConfigUi(
    private val config: McpConfig,
    private val edition: BurpSuiteEdition = BurpSuiteEdition.PROFESSIONAL
) {

    private val panel = JPanel(BorderLayout())
    val component: JComponent get() = panel

    private val listenerHandles = mutableListOf<ListenerHandle>()

    private val statusBadgeLabel = JLabel("Stopped").apply {
        font = Design.Typography.labelMedium
        foreground = Design.Colors.onSurfaceVariant
    }

    private val enabledToggle: ToggleSwitch = Design.createToggleSwitch(false) { enabled ->
        if (suppressToggleEvents) return@createToggleSwitch

        if (enabled) {
            ConfigValidation.validateServerConfig(hostField.text, portField.text)?.let { error ->
                validationErrorLabel.text = error
                validationErrorLabel.isVisible = true
                suppressToggleEvents = true
                enabledToggle.setState(false, animate = true)
                suppressToggleEvents = false
                return@createToggleSwitch
            }
        }

        validationErrorLabel.isVisible = false
        config.enabled = enabled
        toggleListener?.invoke(enabled)
    }
    private val validationErrorLabel = WarningLabel()
    private val hostField = JTextField(15)
    private val portField = JTextField(5)

    private lateinit var serverConfigurationPanel: ServerConfigurationPanel
    private lateinit var advancedOptionsPanel: AdvancedOptionsPanel
    private lateinit var installationPanel: InstallationPanel
    private lateinit var toolsetPanel: ToolsetPanel

    private var toggleListener: ((Boolean) -> Unit)? = null
    private var suppressToggleEvents: Boolean = false

    private val authRefreshListener: () -> Unit = {
        SwingUtilities.invokeLater {
            if (::installationPanel.isInitialized) {
                installationPanel.refreshConnectionInfo()
            }
        }
    }

    init {
        enabledToggle.setState(config.enabled, animate = false)
        hostField.text = config.host
        portField.text = config.port.toString()

        initializeComponents()
        buildUi()
    }

    private fun initializeComponents() {
        toolsetPanel = ToolsetPanel(config = config, edition = edition)

        serverConfigurationPanel = ServerConfigurationPanel(
            config = config,
            enabledToggle = enabledToggle,
            validationErrorLabel = validationErrorLabel,
            onConfigEditingChanged = { toolsetPanel.refresh() }
        )

        advancedOptionsPanel = AdvancedOptionsPanel(
            hostField = hostField, portField = portField
        )

        installationPanel = InstallationPanel(
            config = config,
            parentComponent = panel,
            hostProvider = { hostField.text },
            portProvider = { portField.text.trim().toIntOrNull() ?: config.port }
        )

        val endpointSyncListener = object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent?) = installationPanel.refreshConnectionInfo()
            override fun removeUpdate(e: DocumentEvent?) = installationPanel.refreshConnectionInfo()
            override fun changedUpdate(e: DocumentEvent?) = installationPanel.refreshConnectionInfo()
        }
        hostField.document.addDocumentListener(endpointSyncListener)
        portField.document.addDocumentListener(endpointSyncListener)

        setupConfigListeners()
    }

    private fun setupConfigListeners() {
        val authHandle = config.addAuthChangeListener(authRefreshListener)
        listenerHandles.add(authHandle)
    }

    fun cleanup() {
        listenerHandles.forEach { it.remove() }
        listenerHandles.clear()
    }

    fun onEnabledToggled(listener: (Boolean) -> Unit) {
        toggleListener = listener
    }

    fun getConfig(): McpConfig {
        config.host = hostField.text.trim()
        portField.text.trim().toIntOrNull()?.let { config.port = it }
        return config
    }

    fun updateServerState(state: ServerState) {
        CoroutineScope(Dispatchers.Swing).launch {
            suppressToggleEvents = true

            val enableAdvancedOptions = state is ServerState.Stopped || state is ServerState.Failed
            if (::advancedOptionsPanel.isInitialized) {
                advancedOptionsPanel.setFieldsEnabled(enableAdvancedOptions)
            }

            when (state) {
                ServerState.Starting -> {
                    enabledToggle.isEnabled = false
                    statusBadgeLabel.text = "Starting..."
                    statusBadgeLabel.foreground = Design.Colors.warning
                }

                ServerState.Stopping -> {
                    enabledToggle.isEnabled = false
                    statusBadgeLabel.text = "Stopping..."
                    statusBadgeLabel.foreground = Design.Colors.warning
                }

                ServerState.Running -> {
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(true, animate = false)
                    statusBadgeLabel.text = "Running"
                    statusBadgeLabel.foreground = Design.Colors.primary
                }

                ServerState.Stopped -> {
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(false, animate = false)
                    statusBadgeLabel.text = "Stopped"
                    statusBadgeLabel.foreground = Design.Colors.onSurfaceVariant
                }

                is ServerState.Failed -> {
                    enabledToggle.isEnabled = true
                    enabledToggle.setState(false, animate = false)
                    statusBadgeLabel.text = "Failed"
                    statusBadgeLabel.foreground = Design.Colors.error

                    val friendlyMessage = when (state.exception) {
                        is UnresolvedAddressException -> "Unable to resolve address"
                        else -> state.exception.message ?: state.exception.javaClass.simpleName
                    }

                    Dialogs.showMessageDialog(
                        panel, "Failed to start Burp MCP Server: $friendlyMessage", ERROR_MESSAGE
                    )
                }
            }

            suppressToggleEvents = false
        }
    }

    private fun buildUi() {
        // 左侧紧凑配置区：顶部状态栏 + 三个配置卡片，消除原左半屏大面积留白
        val leftConfigContent = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            background = Design.Colors.surface
        }

        val compactHeader = JPanel(BorderLayout(Design.Spacing.SM, 0)).apply {
            background = Design.Colors.surface
            alignmentX = java.awt.Component.LEFT_ALIGNMENT
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1),
                BorderFactory.createEmptyBorder(Design.Spacing.SM, Design.Spacing.MD, Design.Spacing.SM, Design.Spacing.MD)
            )

            val titleLine = JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, 0)).apply {
                isOpaque = false
                add(JLabel("Burp MCP Server").apply {
                    font = Design.Typography.titleMedium
                    foreground = Design.Colors.onSurface
                })
                add(JLabel("v${KtorServerManager.resolveServerVersion()}").apply {
                    font = Design.Typography.labelMedium
                    foreground = Design.Colors.onSurfaceVariant
                })
            }

            val rightMeta = JPanel(FlowLayout(FlowLayout.RIGHT, Design.Spacing.SM, 0)).apply {
                isOpaque = false
                add(statusBadgeLabel)
                add(JLabel("|").apply { foreground = Design.Colors.outline })
                add(Anchor(text = "MCP Docs", url = "https://modelcontextprotocol.io/introduction"))
            }

            add(titleLine, BorderLayout.WEST)
            add(rightMeta, BorderLayout.EAST)
        }.apply {
            maximumSize = java.awt.Dimension(Int.MAX_VALUE, preferredSize.height)
        }

        leftConfigContent.add(compactHeader)
        leftConfigContent.add(createVerticalStrut(Design.Spacing.MD))

        leftConfigContent.add(serverConfigurationPanel)
        leftConfigContent.add(createVerticalStrut(Design.Spacing.MD))

        leftConfigContent.add(advancedOptionsPanel)
        leftConfigContent.add(createVerticalStrut(Design.Spacing.MD))

        leftConfigContent.add(installationPanel)
        leftConfigContent.add(createVerticalGlue())

        val leftScroll = JScrollPane(leftConfigContent).apply {
            border = null
            background = Design.Colors.surface
            viewport.background = Design.Colors.surface
            verticalScrollBarPolicy = JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED
            horizontalScrollBarPolicy = JScrollPane.HORIZONTAL_SCROLLBAR_NEVER
            verticalScrollBar.unitIncrement = 16
        }

        val columnsPanel = ResponsiveColumnsPanel(leftScroll, toolsetPanel)
        panel.add(columnsPanel, BorderLayout.CENTER)
    }
}
