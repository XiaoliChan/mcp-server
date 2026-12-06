package net.portswigger.mcp.config.components

import burp.api.montoya.core.BurpSuiteEdition
import net.portswigger.mcp.config.Design
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.tools.McpToolInfo
import net.portswigger.mcp.tools.ToolCatalog
import java.awt.BorderLayout
import java.awt.Component
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import javax.swing.*
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.table.AbstractTableModel
import javax.swing.table.DefaultTableCellRenderer

/**
 * 右侧 MCP Toolset 实时面板：展示所有工具的分类、状态与说明，支持实时搜索、分类筛选与复制工具名。
 */
class ToolsetPanel(
    private val config: McpConfig,
    private val edition: BurpSuiteEdition
) : JPanel(BorderLayout(0, Design.Spacing.SM)) {

    private val allTools: List<McpToolInfo> = ToolCatalog.allTools
    private var filteredTools: List<McpToolInfo> = allTools

    private val countLabel = JLabel()
    private val categoryCombo = JComboBox(arrayOf("All Categories") + ToolCatalog.categories().toTypedArray())
    private val searchField = JTextField()

    private val tableModel = ToolsetTableModel()
    private val toolTable = JTable(tableModel)
    private var tableScroll: JScrollPane? = null
    private var detailPanel: JPanel? = null

    private val detailTitleLabel = JLabel("Select a tool to inspect details")
    private val detailTextArea = JTextArea(2, 20)
    private val copyNameButton = Design.createOutlinedButton("Copy Tool Name")
    private var uiInitialized = false

    init {
        buildUi()
        uiInitialized = true
        updateColors()
        refresh()
    }

    override fun updateUI() {
        super.updateUI()
        if (uiInitialized) {
            updateColors()
        }
    }

    private fun updateColors() {
        background = Design.Colors.surface
        border = BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1),
            BorderFactory.createEmptyBorder(Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD, Design.Spacing.MD)
        )
        countLabel.foreground = Design.Colors.onSurfaceVariant
        tableScroll?.apply {
            border = BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1)
            viewport.background = Design.Colors.listBackground
        }
        detailPanel?.apply {
            background = Design.Colors.listBackground
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1),
                BorderFactory.createEmptyBorder(Design.Spacing.SM, Design.Spacing.SM, Design.Spacing.SM, Design.Spacing.SM)
            )
        }
        detailTitleLabel.foreground = Design.Colors.onSurface
        detailTextArea.foreground = Design.Colors.onSurfaceVariant
        toolTable.repaint()
    }

    private fun buildUi() {
        // 顶部标题与筛选条
        val topContainer = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
        }

        val headerRow = JPanel(BorderLayout(Design.Spacing.SM, 0)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            add(Design.createSectionLabel("MCP Toolset"), BorderLayout.WEST)
            countLabel.font = Design.Typography.labelMedium
            countLabel.foreground = Design.Colors.onSurfaceVariant
            add(countLabel, BorderLayout.EAST)
        }
        topContainer.add(headerRow)
        topContainer.add(Box.createVerticalStrut(Design.Spacing.SM))

        val filterRow = JPanel(BorderLayout(Design.Spacing.SM, 0)).apply {
            isOpaque = false
            alignmentX = LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 34)
        }

        categoryCombo.apply {
            font = Design.Typography.bodyMedium
            preferredSize = Dimension(190, 30)
            addActionListener { applyFilters() }
        }

        val searchBox = JPanel(BorderLayout(Design.Spacing.SM, 0)).apply {
            isOpaque = false
            add(JLabel("Filter:").apply {
                font = Design.Typography.bodyMedium
                foreground = Design.Colors.onSurfaceVariant
            }, BorderLayout.WEST)
            searchField.apply {
                font = Design.Typography.bodyMedium
                preferredSize = Dimension(200, 30)
                toolTipText = "Search by tool name, category, or description"
                document.addDocumentListener(object : DocumentListener {
                    override fun insertUpdate(e: DocumentEvent?) = applyFilters()
                    override fun removeUpdate(e: DocumentEvent?) = applyFilters()
                    override fun changedUpdate(e: DocumentEvent?) = applyFilters()
                })
            }
            add(searchField, BorderLayout.CENTER)
        }

        filterRow.add(categoryCombo, BorderLayout.WEST)
        filterRow.add(searchBox, BorderLayout.CENTER)
        topContainer.add(filterRow)

        add(topContainer, BorderLayout.NORTH)

        // 中间工具表格
        toolTable.apply {
            setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
            rowHeight = 26
            font = Design.Typography.bodyMedium
            tableHeader.font = Design.Typography.labelMedium
            tableHeader.reorderingAllowed = false
            setShowGrid(false)
            intercellSpacing = Dimension(0, 1)
            fillsViewportHeight = true
            preferredScrollableViewportSize = Dimension(520, 360)
            autoResizeMode = JTable.AUTO_RESIZE_LAST_COLUMN

            columnModel.getColumn(0).apply {
                preferredWidth = 145
                minWidth = 110
                maxWidth = 190
            }
            columnModel.getColumn(1).apply {
                preferredWidth = 225
                minWidth = 160
                maxWidth = 280
            }
            columnModel.getColumn(2).apply {
                preferredWidth = 95
                minWidth = 80
                maxWidth = 120
            }
            columnModel.getColumn(3).preferredWidth = 320

            setDefaultRenderer(Any::class.java, ToolsetCellRenderer())
            selectionModel.addListSelectionListener { e ->
                if (!e.valueIsAdjusting) {
                    updateSelectionDetail()
                }
            }
        }

        val scroll = JScrollPane(toolTable).apply {
            border = BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1)
            viewport.background = Design.Colors.listBackground
            verticalScrollBar.unitIncrement = 16
        }
        tableScroll = scroll
        add(scroll, BorderLayout.CENTER)

        // 底部选中工具详情栏
        val detail = JPanel(BorderLayout(Design.Spacing.SM, Design.Spacing.SM)).apply {
            background = Design.Colors.listBackground
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Design.Colors.outlineVariant, 1),
                BorderFactory.createEmptyBorder(Design.Spacing.SM, Design.Spacing.SM, Design.Spacing.SM, Design.Spacing.SM)
            )
        }
        detailPanel = detail

        val detailHeader = JPanel(BorderLayout(Design.Spacing.SM, 0)).apply {
            isOpaque = false
            detailTitleLabel.font = Design.Typography.labelLarge
            detailTitleLabel.foreground = Design.Colors.onSurface
            add(detailTitleLabel, BorderLayout.WEST)

            copyNameButton.isEnabled = false
            copyNameButton.addActionListener {
                val selected = selectedTool() ?: return@addActionListener
                val selection = StringSelection(selected.name)
                Toolkit.getDefaultToolkit().systemClipboard.setContents(selection, selection)
            }
            val btnWrap = JPanel(FlowLayout(FlowLayout.RIGHT, 0, 0)).apply {
                isOpaque = false
                add(copyNameButton)
            }
            add(btnWrap, BorderLayout.EAST)
        }

        detailTextArea.apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            font = Design.Typography.bodyMedium
            foreground = Design.Colors.onSurfaceVariant
            isOpaque = false
            border = null
        }

        detail.add(detailHeader, BorderLayout.NORTH)
        detail.add(detailTextArea, BorderLayout.CENTER)
        add(detail, BorderLayout.SOUTH)
    }

    fun refresh() {
        applyFilters()
    }

    private fun applyFilters() {
        val selectedCategory = categoryCombo.selectedItem?.toString() ?: "All Categories"
        val query = searchField.text.trim().lowercase()

        val previousName = selectedTool()?.name
        filteredTools = allTools.filter { tool ->
            val categoryOk = selectedCategory == "All Categories" || tool.category == selectedCategory
            val queryOk = query.isEmpty() ||
                tool.name.lowercase().contains(query) ||
                tool.category.lowercase().contains(query) ||
                tool.summary.lowercase().contains(query)
            categoryOk && queryOk
        }

        tableModel.fireTableDataChanged()
        updateCountLabel()

        val restoreIdx = previousName?.let { name -> filteredTools.indexOfFirst { it.name == name } } ?: -1
        if (restoreIdx >= 0) {
            toolTable.setRowSelectionInterval(restoreIdx, restoreIdx)
        } else if (filteredTools.isNotEmpty()) {
            toolTable.setRowSelectionInterval(0, 0)
        } else {
            updateSelectionDetail()
        }
    }

    private fun updateCountLabel() {
        val available = ToolCatalog.toolsForEdition(edition)
        val activeNow = available.count { !it.requiresConfigEdit || config.configEditingTooling }
        val editionLabel = if (edition == BurpSuiteEdition.PROFESSIONAL) "Pro" else "Community"
        countLabel.text = "${filteredTools.size} shown | $activeNow/${available.size} active ($editionLabel)"
    }

    private fun selectedTool(): McpToolInfo? {
        val row = toolTable.selectedRow
        return if (row in filteredTools.indices) filteredTools[row] else null
    }

    private fun updateSelectionDetail() {
        val tool = selectedTool()
        if (tool == null) {
            detailTitleLabel.text = "No matching tools"
            detailTextArea.text = "Adjust the category or filter query to view available MCP tools."
            copyNameButton.isEnabled = false
            return
        }

        val status = statusTextFor(tool)
        detailTitleLabel.text = "${tool.name}  [$status]"
        val extraHint = when {
            tool.proOnly && edition != BurpSuiteEdition.PROFESSIONAL ->
                "\nRequires Burp Suite Professional edition."
            tool.requiresConfigEdit && !config.configEditingTooling ->
                "\nCurrently blocked: enable 'Enable tools that can edit your config' on the left panel to use this tool."
            else -> ""
        }
        detailTextArea.text = tool.summary + extraHint
        copyNameButton.isEnabled = true
    }

    private fun statusTextFor(tool: McpToolInfo): String = when {
        tool.proOnly && edition != BurpSuiteEdition.PROFESSIONAL -> "Pro Only"
        tool.requiresConfigEdit && !config.configEditingTooling -> "Config Off"
        tool.proOnly -> "Active (Pro)"
        else -> "Active"
    }

    private inner class ToolsetTableModel : AbstractTableModel() {
        private val columns = arrayOf("Category", "Tool Name", "Status", "Description")

        override fun getRowCount(): Int = filteredTools.size
        override fun getColumnCount(): Int = columns.size
        override fun getColumnName(column: Int): String = columns[column]

        override fun getValueAt(rowIndex: Int, columnIndex: Int): Any {
            val tool = filteredTools[rowIndex]
            return when (columnIndex) {
                0 -> tool.category
                1 -> tool.name
                2 -> statusTextFor(tool)
                3 -> tool.summary
                else -> ""
            }
        }
    }

    private inner class ToolsetCellRenderer : DefaultTableCellRenderer() {
        override fun getTableCellRendererComponent(
            table: JTable,
            value: Any?,
            isSelected: Boolean,
            hasFocus: Boolean,
            row: Int,
            column: Int
        ): Component {
            val comp = super.getTableCellRendererComponent(table, value, isSelected, false, row, column) as JLabel
            comp.border = BorderFactory.createEmptyBorder(0, 8, 0, 8)
            val tool = filteredTools.getOrNull(row)

            if (isSelected) {
                comp.background = Design.Colors.listSelectionBackground
                comp.foreground = Design.Colors.listSelectionForeground
            } else {
                comp.background = if (row % 2 == 0) Design.Colors.listBackground else Design.Colors.listAlternatingBackground
                comp.foreground = when {
                    tool == null -> Design.Colors.onSurface
                    column == 1 -> Design.Colors.onSurface
                    column == 2 && tool.requiresConfigEdit && !config.configEditingTooling -> Design.Colors.warning
                    column == 2 && tool.proOnly && edition != BurpSuiteEdition.PROFESSIONAL -> Design.Colors.onSurfaceVariant
                    column == 2 -> Design.Colors.primary
                    column == 0 -> Design.Colors.onSurfaceVariant
                    else -> Design.Colors.onSurface
                }
            }

            comp.font = if (column == 1 || column == 2) Design.Typography.labelMedium else Design.Typography.bodyMedium
            return comp
        }
    }
}
