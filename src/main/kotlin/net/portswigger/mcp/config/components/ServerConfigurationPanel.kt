package net.portswigger.mcp.config.components

import net.portswigger.mcp.config.Design
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.config.ToggleSwitch
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.awt.event.ItemEvent
import javax.swing.*
import javax.swing.Box.createHorizontalStrut
import javax.swing.Box.createVerticalStrut
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener

class ServerConfigurationPanel(
    private val config: McpConfig,
    private val enabledToggle: ToggleSwitch,
    private val validationErrorLabel: WarningLabel,
    private val onConfigEditingChanged: (Boolean) -> Unit = {}
) : JPanel() {

    private lateinit var apiTokenField: JTextField
    private var suppressTokenEvents: Boolean = false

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
        add(Design.createSectionLabel("Server Configuration"))
        add(createVerticalStrut(Design.Spacing.MD))

        add(createEnabledPanel())
        add(createVerticalStrut(Design.Spacing.MD))

        val configEditingToolingCheckBox = createCheckBoxWithSubtitle(
            "Enable tools that can edit your config",
            "WARNING: Allows MCP client to modify Burp config (can execute code)",
            config.configEditingTooling
        ) { enabled ->
            config.configEditingTooling = enabled
            onConfigEditingChanged(enabled)
        }
        add(configEditingToolingCheckBox)
        add(createVerticalStrut(Design.Spacing.MD))

        add(createApiTokenPanel())
        add(createVerticalStrut(Design.Spacing.SM))
        add(JLabel("Token authentication is always enabled (Authorization: Bearer <token> or X-API-Key).").apply {
            alignmentX = LEFT_ALIGNMENT
            font = Design.Typography.labelMedium
            foreground = Design.Colors.onSurfaceVariant
        })

        add(validationErrorLabel)
    }

    private fun createEnabledPanel(): JPanel {
        val enabledPanel = JPanel(FlowLayout(FlowLayout.LEFT, 0, 4)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
        }
        enabledPanel.add(JLabel("Enabled").apply {
            font = Design.Typography.bodyLarge
            foreground = Design.Colors.onSurface
        })
        enabledPanel.add(createHorizontalStrut(Design.Spacing.MD))
        enabledPanel.add(enabledToggle)
        return enabledPanel
    }

    private fun createApiTokenPanel(): JPanel {
        apiTokenField = JTextField(config.apiToken, 22).apply {
            font = Design.Typography.bodyMedium
            preferredSize = Dimension(235, 32)
            maximumSize = Dimension(320, 32)
            document.addDocumentListener(object : DocumentListener {
                override fun insertUpdate(e: DocumentEvent?) = syncToken()
                override fun removeUpdate(e: DocumentEvent?) = syncToken()
                override fun changedUpdate(e: DocumentEvent?) = syncToken()
                private fun syncToken() {
                    if (!suppressTokenEvents) {
                        config.apiToken = text
                    }
                }
            })
        }

        val copyTokenButton = Design.createOutlinedButton("Copy").apply {
            addActionListener {
                val selection = StringSelection(apiTokenField.text.trim())
                Toolkit.getDefaultToolkit().systemClipboard.setContents(selection, selection)
            }
        }

        val regenerateTokenButton = Design.createOutlinedButton("Regenerate").apply {
            addActionListener {
                val newToken = config.regenerateApiToken()
                suppressTokenEvents = true
                apiTokenField.text = newToken
                suppressTokenEvents = false
            }
        }

        return JPanel(FlowLayout(FlowLayout.LEFT, Design.Spacing.SM, 0)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(JLabel("API token:").apply {
                font = Design.Typography.bodyLarge
                foreground = Design.Colors.onSurface
            })
            add(apiTokenField)
            add(copyTokenButton)
            add(regenerateTokenButton)
        }
    }

    private fun createCheckBoxWithSubtitle(
        mainText: String, subtitleText: String, initialValue: Boolean, onChange: (Boolean) -> Unit
    ): JPanel {
        val checkBox = JCheckBox(mainText).apply {
            alignmentX = LEFT_ALIGNMENT
            isSelected = initialValue
            font = Design.Typography.bodyLarge
            foreground = Design.Colors.onSurface
            addItemListener { event ->
                onChange(event.stateChange == ItemEvent.SELECTED)
            }
        }

        val subtitleLabel = JLabel(subtitleText).apply {
            font = Design.Typography.labelMedium
            foreground = Design.Colors.onSurfaceVariant
        }

        val subtitlePanel = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(createHorizontalStrut(20))
            add(subtitleLabel)
        }

        return JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            alignmentX = LEFT_ALIGNMENT
            isOpaque = false
            add(checkBox)
            add(subtitlePanel)
        }
    }
}
