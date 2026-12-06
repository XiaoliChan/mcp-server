package net.portswigger.mcp.config.components

import net.portswigger.mcp.config.Design
import java.awt.BorderLayout
import java.awt.Component
import java.awt.Container
import java.awt.Dimension
import java.awt.LayoutManager
import javax.swing.BorderFactory
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JComponent
import javax.swing.JPanel
import javax.swing.JScrollPane

/**
 * 响应式两栏容器：
 * - 宽屏（>= 980px）采用固定比例双栏（左侧配置区约 44%、右侧 MCP Toolset 约 56%，无拖拽条，且绝不会被子组件 preferredSize 挤扁）；
 * - 窄屏（< 980px）自动切换为上下单栏滚动。
 */
class ResponsiveColumnsPanel(
    private val leftComponent: JComponent,
    private val rightComponent: JComponent
) : JPanel() {
    private val minWidthForTwoColumns = 980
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
        val currentLayout = if (width >= minWidthForTwoColumns || width == 0) Layout.TWO_COLUMNS else Layout.SINGLE_COLUMN
        val currentPaddingSize = if (width >= minWidthForLargePadding || width == 0) PaddingSize.LARGE else PaddingSize.SMALL

        if (currentLayout != lastLayout || currentPaddingSize != lastPaddingSize) {
            lastLayout = currentLayout
            lastPaddingSize = currentPaddingSize
            updateLayout()
        }
        super.doLayout()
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
                layout = FixedTwoColumnLayout(
                    leftRatio = 0.44,
                    minLeftWidth = 520,
                    minRightWidth = 440,
                    gap = padding
                )
                add(leftComponent)
                add(rightComponent)
            }

            Layout.SINGLE_COLUMN -> {
                layout = BorderLayout()
                rightComponent.preferredSize = Dimension(400, 440)

                val singleColumnContent = JPanel().apply {
                    layout = BoxLayout(this, BoxLayout.Y_AXIS)
                    background = Design.Colors.surface
                }
                singleColumnContent.add(leftComponent)
                singleColumnContent.add(Box.createVerticalStrut(Design.Spacing.MD))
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

    /**
     * 固定比例双栏布局管理器：直接依据容器实际可用宽度精确分配左右两栏，
     * 避免 Swing GridBagLayout 在 JScrollPane 与 JTable 混排时触发 minimumSize 退化。
     */
    private class FixedTwoColumnLayout(
        private val leftRatio: Double,
        private val minLeftWidth: Int,
        private val minRightWidth: Int,
        private val gap: Int
    ) : LayoutManager {
        override fun addLayoutComponent(name: String?, comp: Component?) = Unit
        override fun removeLayoutComponent(comp: Component?) = Unit

        override fun preferredLayoutSize(parent: Container): Dimension = Dimension(1200, 720)
        override fun minimumLayoutSize(parent: Container): Dimension = Dimension(640, 400)

        override fun layoutContainer(parent: Container) {
            if (parent.componentCount < 2) return
            val ins = parent.insets
            val availWidth = (parent.width - ins.left - ins.right).coerceAtLeast(0)
            val availHeight = (parent.height - ins.top - ins.bottom).coerceAtLeast(0)

            val usableWidth = (availWidth - gap).coerceAtLeast(0)
            val maxLeft = (usableWidth - minRightWidth).coerceAtLeast(usableWidth / 2)
            val leftWidth = maxOf((usableWidth * leftRatio).toInt(), minLeftWidth)
                .coerceAtMost(maxLeft)
                .coerceIn(0, usableWidth)
            val rightWidth = (usableWidth - leftWidth).coerceAtLeast(0)

            val left = parent.getComponent(0)
            val right = parent.getComponent(1)
            left.setBounds(ins.left, ins.top, leftWidth, availHeight)
            right.setBounds(ins.left + leftWidth + gap, ins.top, rightWidth, availHeight)
        }
    }
}
