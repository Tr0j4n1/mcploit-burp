package io.mcploit.burp.ui

import io.mcploit.burp.mcp.HeaderAction
import io.mcploit.burp.mcp.HeaderOverrides
import io.mcploit.burp.mcp.HeaderRule
import io.mcploit.burp.mcp.McpSession
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.BorderFactory
import javax.swing.DefaultCellEditor
import javax.swing.JButton
import javax.swing.JComboBox
import javax.swing.JLabel
import javax.swing.JMenuItem
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane
import javax.swing.JSplitPane
import javax.swing.JTable
import javax.swing.ListSelectionModel
import javax.swing.table.DefaultTableModel

private const val COL_USE = 0
private const val COL_ACTION = 1
private const val COL_NAME = 2
private const val COL_VALUE = 3

private const val ACTION_SET = "Set"
private const val ACTION_REMOVE = "Remove"

/**
 * The Headers tab of one connection: header rules applied to every request from the
 * next one on, without reconnecting, beside what the session sends and what
 * the server sends back.
 *
 * Rules take effect as soon as a cell edit is committed. The two tables below
 * are read-only views, refreshed when the rules change, when a call completes
 * and when the tab is opened. Either one's right-click menu turns a row into a
 * rule, which is the quickest way to tamper with a value the server assigned.
 */
class HeadersPanel(
    private val overrides: HeaderOverrides,
    private val session: () -> McpSession?,
    private val status: (String) -> Unit,
) {

    private val rulesModel = object : DefaultTableModel(arrayOf("Use", "Action", "Header", "Value"), 0) {
        override fun getColumnClass(column: Int): Class<*> =
            if (column == COL_USE) java.lang.Boolean::class.java else String::class.java
    }
    private val rulesTable = JTable(rulesModel)

    private val nextModel = readOnlyModel()
    private val nextTable = JTable(nextModel)
    private val seenModel = readOnlyModel()
    private val seenTable = JTable(seenModel)

    val component: JPanel = build()

    private fun build(): JPanel {
        rulesTable.columnModel.getColumn(COL_ACTION).cellEditor =
            DefaultCellEditor(JComboBox(arrayOf(ACTION_SET, ACTION_REMOVE)))
        rulesTable.columnModel.getColumn(COL_USE).maxWidth = 50
        rulesTable.columnModel.getColumn(COL_ACTION).maxWidth = 90
        rulesTable.columnModel.getColumn(COL_NAME).preferredWidth = 180
        rulesTable.columnModel.getColumn(COL_VALUE).preferredWidth = 420
        // Without this a typed value sits in the editor, unapplied, until
        // Enter is pressed, and a Send in between goes out without it.
        rulesTable.putClientProperty("terminateEditOnFocusLost", true)
        rulesTable.selectionModel.selectionMode = ListSelectionModel.MULTIPLE_INTERVAL_SELECTION
        rulesModel.addTableModelListener { pushRules() }

        val add = JButton("Add")
        val delete = JButton("Delete")
        val clear = JButton("Clear all")
        add.addActionListener { addRule(HeaderAction.SET, "", "", edit = true) }
        delete.addActionListener { deleteSelectedRules() }
        clear.addActionListener {
            stopEditing()
            rulesModel.rowCount = 0
        }

        val help = JLabel(
            "<html>Rules apply to every request from the next one on, without reconnecting, including " +
                "requests sent to Repeater, Intruder and Organizer. The handshake (initialize) is sent without " +
                "them, and Disconnect still ends the real session.<br>" +
                "In a value, <b>{session}</b> is the Mcp-Session-Id the server assigned and " +
                "<b>{response:Name}</b> is the latest value of response header Name, so " +
                "<b>Mcp-Session-Id: {session}-x</b> follows the server even if it rotates the id. " +
                "A rule whose placeholder has no value yet is skipped. Later rules win. " +
                "Rules last across reconnects until cleared, but not across Burp restarts.</html>"
        )
        help.border = BorderFactory.createEmptyBorder(6, 8, 6, 8)

        val ruleButtons = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        ruleButtons.add(add)
        ruleButtons.add(delete)
        ruleButtons.add(clear)

        val rulesPanel = JPanel(BorderLayout())
        rulesPanel.border = BorderFactory.createTitledBorder("Header rules")
        rulesPanel.minimumSize = Dimension(0, 0)
        rulesPanel.add(JScrollPane(rulesTable), BorderLayout.CENTER)
        rulesPanel.add(ruleButtons, BorderLayout.SOUTH)

        val nextScroll = JScrollPane(nextTable)
        nextScroll.border = BorderFactory.createTitledBorder("Sent on the next request")
        nextScroll.minimumSize = Dimension(0, 0)
        val seenScroll = JScrollPane(seenTable)
        seenScroll.border = BorderFactory.createTitledBorder("Seen in responses (latest value)")
        seenScroll.minimumSize = Dimension(0, 0)

        attachMenu(nextTable) { name, value ->
            listOf(
                item("Override this header") { addRule(HeaderAction.SET, name, value, edit = true) },
                item("Remove this header from every request") { addRule(HeaderAction.REMOVE, name, "", edit = false) },
                item("Copy value") { copy(value) },
            )
        }
        attachMenu(seenTable) { name, value ->
            listOf(
                item("Send it on every request, following the server") {
                    addRule(HeaderAction.SET, name, "{response:$name}", edit = false)
                },
                item("Copy value") { copy(value) },
            )
        }

        val views = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, nextScroll, seenScroll)
        views.resizeWeight = 0.5
        views.minimumSize = Dimension(0, 0)

        val split = JSplitPane(JSplitPane.VERTICAL_SPLIT, rulesPanel, views)
        split.resizeWeight = 0.4

        val root = JPanel(BorderLayout())
        root.add(help, BorderLayout.NORTH)
        root.add(split, BorderLayout.CENTER)
        return root
    }

    /** Re-reads what the session would send and what it has seen. */
    fun refresh() {
        nextModel.rowCount = 0
        seenModel.rowCount = 0
        val active = session() ?: return
        active.nextHeaders().forEach { (name, value) -> nextModel.addRow(arrayOf(name, value)) }
        active.capturedHeaders().toSortedMap().forEach { (name, value) -> seenModel.addRow(arrayOf(name, value)) }
    }

    private fun pushRules() {
        val rules = (0 until rulesModel.rowCount).map { row ->
            HeaderRule(
                enabled = rulesModel.getValueAt(row, COL_USE) as? Boolean ?: true,
                action = if (rulesModel.getValueAt(row, COL_ACTION) == ACTION_REMOVE) HeaderAction.REMOVE else HeaderAction.SET,
                name = (rulesModel.getValueAt(row, COL_NAME) as? String).orEmpty().trim(),
                value = (rulesModel.getValueAt(row, COL_VALUE) as? String).orEmpty(),
            )
        }
        overrides.rules = rules
        refresh()
        val active = rules.count { it.enabled && it.name.isNotEmpty() }
        status(
            when (active) {
                0 -> "No header rules in effect"
                1 -> "1 header rule applied to every request"
                else -> "$active header rules applied to every request"
            }
        )
    }

    private fun addRule(action: HeaderAction, name: String, value: String, edit: Boolean) {
        stopEditing()
        rulesModel.addRow(arrayOf(true, if (action == HeaderAction.REMOVE) ACTION_REMOVE else ACTION_SET, name, value))
        val row = rulesModel.rowCount - 1
        rulesTable.setRowSelectionInterval(row, row)
        rulesTable.scrollRectToVisible(rulesTable.getCellRect(row, 0, true))
        if (edit) {
            val column = if (name.isEmpty()) COL_NAME else COL_VALUE
            rulesTable.editCellAt(row, column)
            rulesTable.editorComponent?.requestFocusInWindow()
        }
    }

    private fun deleteSelectedRules() {
        stopEditing()
        rulesTable.selectedRows.sortedDescending().forEach { rulesModel.removeRow(it) }
    }

    private fun stopEditing() {
        if (rulesTable.isEditing) rulesTable.cellEditor?.stopCellEditing()
    }

    private fun attachMenu(table: JTable, items: (String, String) -> List<JMenuItem>) {
        table.addMouseListener(object : MouseAdapter() {
            override fun mousePressed(e: MouseEvent) = maybeShow(e)
            override fun mouseReleased(e: MouseEvent) = maybeShow(e)

            private fun maybeShow(e: MouseEvent) {
                if (!e.isPopupTrigger) return
                val row = table.rowAtPoint(e.point)
                if (row < 0) return
                table.setRowSelectionInterval(row, row)
                val name = table.model.getValueAt(row, 0) as String
                val value = table.model.getValueAt(row, 1) as String
                val menu = JPopupMenu()
                items(name, value).forEach { menu.add(it) }
                menu.show(e.component, e.x, e.y)
            }
        })
    }

    private fun item(label: String, action: () -> Unit): JMenuItem {
        val item = JMenuItem(label)
        item.addActionListener { action() }
        return item
    }

    private fun copy(text: String) {
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
    }

    private fun readOnlyModel() = object : DefaultTableModel(arrayOf("Header", "Value"), 0) {
        override fun isCellEditable(row: Int, column: Int): Boolean = false
    }
}
