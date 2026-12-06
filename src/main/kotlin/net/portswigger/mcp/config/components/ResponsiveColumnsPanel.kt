package net.portswigger.mcp.config.components

import net.portswigger.mcp.config.Design
import java.awt.BorderLayout
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Insets
import javax.swing.BorderFactory
import javax.swing.BoxLayout
import javax.swing.JComponent
import javax.swing.JPanel
import javax.swing.JScrollPane

/**
 * 响应式两栏容器：宽屏时左侧显示配置区、右侧显示 MCP Toolset；窄屏时自动切换为上下单栏。
 */
class ResponsiveColumnsPanel(
    private val leftComponent: JComponent,
    private val rightComponent: JComponent
) : JPanel() {
    private val minWidthForTwoColumns = 1020
    private val minWidthForLargePadding = 800
    private var lastLayout = Layout.TWO_COLUMNS
    private var lastPaddingSize = PaddingSize.LARGE
    private var isInitialized = false

    enum class Layout { SINGLE_COLUMN, TWO_COLUMNS }
    enum class PaddingSize { SMALL, LARGE }

    init {
        background = Design.Colors.surface
        isInitialized = true
        updateLayout()
    }

    override fun updateUI() {
        super.updateUI()
        background = Design.Colors.surface
        if (isInitialized) {
            updateLayout()
        }
    }

    override fun doLayout() {
        super.doLayout()
        val currentLayout = if (width >= minWidthForTwoColumns || width == 0) Layout.TWO_COLUMNS else Layout.SINGLE_COLUMN
        val currentPaddingSize = if (width >= minWidthForLargePadding || width == 0) PaddingSize.LARGE else PaddingSize.SMALL

        if (currentLayout != lastLayout || currentPaddingSize != lastPaddingSize) {
            lastLayout = currentLayout
            lastPaddingSize = currentPaddingSize
            updateLayout()
        }
    }

    private fun updateLayout() {
        removeAll()

        val padding = when (lastPaddingSize) {
            PaddingSize.LARGE -> Design.Spacing.MD
            PaddingSize.SMALL -> Design.Spacing.SM
        }

        border = BorderFactory.createEmptyBorder(padding, padding, padding, padding)

        when (lastLayout) {
            Layout.TWO_COLUMNS -> {
                layout = GridBagLayout()

                val leftConstraints = GridBagConstraints().apply {
                    gridx = 0
                    gridy = 0
                    weightx = 0.45
                    weighty = 1.0
                    fill = GridBagConstraints.BOTH
                    insets = Insets(0, 0, 0, padding / 2)
                }
                add(leftComponent, leftConstraints)

                val rightConstraints = GridBagConstraints().apply {
                    gridx = 1
                    gridy = 0
                    weightx = 0.55
                    weighty = 1.0
                    fill = GridBagConstraints.BOTH
                    insets = Insets(0, padding / 2, 0, 0)
                }
                add(rightComponent, rightConstraints)
            }

            Layout.SINGLE_COLUMN -> {
                layout = BorderLayout()
                val singleColumnContent = JPanel().apply {
                    layout = BoxLayout(this, BoxLayout.Y_AXIS)
                    background = Design.Colors.surface
                }
                singleColumnContent.add(leftComponent)
                singleColumnContent.add(javax.swing.Box.createVerticalStrut(Design.Spacing.MD))
                singleColumnContent.add(rightComponent)

                val outerScroll = JScrollPane(singleColumnContent).apply {
                    border = null
                    background = Design.Colors.surface
                    viewport.background = Design.Colors.surface
                    verticalScrollBar.unitIncrement = 16
                }
                add(outerScroll, BorderLayout.CENTER)
            }
        }

        revalidate()
        repaint()
    }
}
