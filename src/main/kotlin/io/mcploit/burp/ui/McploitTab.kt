package io.mcploit.burp.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.persistence.Preferences
import io.mcploit.burp.mcp.ConnectionConfig
import io.mcploit.burp.mcp.ConnectionRouter
import io.mcploit.burp.mcp.CustomCatalog
import java.awt.BorderLayout
import java.awt.FlowLayout
import java.awt.Insets
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JTabbedPane
import javax.swing.SwingUtilities

/**
 * The MCPloit suite tab: one tab per MCP connection, as Repeater has one per
 * request, and a `+` tab that opens another.
 *
 * Each connection is a [ConnectionPanel] with its own session, so several
 * servers, or several sessions to one server, stay connected side by side.
 * Closing a tab disconnects only that connection. There is always at least
 * one tab.
 */
class McploitTab(private val api: MontoyaApi) {

    /** Shared by every connection and saved in Burp's preferences. */
    private val custom = CustomCatalog(preferences()) { line ->
        api.logging().logToOutput(line)
    }.also { it.load() }

    private val strip = JTabbedPane()

    /** Stands in for the `+` tab, which is never shown as content. */
    private val plusTab = JPanel()

    private val panels = mutableListOf<ConnectionPanel>()
    private val titles = HashMap<ConnectionPanel, JLabel>()
    private var nextNumber = 1

    /** The connection tab last in front, which a new tab copies its settings from. */
    private var lastSelected: ConnectionPanel? = null

    /** Set while tabs are added or removed in code, so the `+` tab is not taken for a click. */
    private var rearranging = false

    val component: JPanel = JPanel(BorderLayout())

    init {
        component.add(strip, BorderLayout.CENTER)
        strip.addTab("+", plusTab)
        strip.setToolTipTextAt(0, "New connection")
        addConnection(openDialog = false)

        strip.addChangeListener {
            if (rearranging) return@addChangeListener
            val selected = strip.selectedComponent
            if (selected === plusTab) {
                addConnection(openDialog = true)
            } else {
                lastSelected = panels.firstOrNull { it.component === selected }
            }
        }
    }

    // ------------------------------------------------------------- tabs

    private fun addConnection(openDialog: Boolean): ConnectionPanel {
        val template = lastSelected?.currentConfig() ?: ConnectionConfig()
        val panel = ConnectionPanel(api, custom, nextNumber++, template) { updateTitle(it) }
        panels.add(panel)

        rearranging = true
        try {
            val index = strip.indexOfComponent(plusTab)
            strip.insertTab(panel.title(), null, panel.component, null, index)
            strip.setTabComponentAt(index, tabHeader(panel))
            strip.selectedIndex = index
        } finally {
            rearranging = false
        }
        lastSelected = panel

        // After this event, so the new tab is on screen behind the dialog.
        if (openDialog) SwingUtilities.invokeLater { panel.openNewConnectionDialog() }
        return panel
    }

    private fun closeConnection(panel: ConnectionPanel) {
        val index = strip.indexOfComponent(panel.component)
        if (index < 0) return
        panel.close()

        rearranging = true
        try {
            strip.removeTabAt(index)
            panels.remove(panel)
            titles.remove(panel)
            if (lastSelected === panel) lastSelected = null

            // The neighbour to the left, or failing that the right: never `+`.
            if (panels.isNotEmpty()) {
                val neighbour = panels[(index - 1).coerceIn(0, panels.size - 1)]
                strip.selectedComponent = neighbour.component
                lastSelected = neighbour
            }
        } finally {
            rearranging = false
        }

        if (panels.isEmpty()) addConnection(openDialog = false)
    }

    /**
     * The tab's label plus a close button. The label has no listeners of its
     * own, so a click on it still reaches the tabbed pane and selects the tab.
     */
    private fun tabHeader(panel: ConnectionPanel): JPanel {
        val header = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0))
        header.isOpaque = false

        val label = JLabel(panel.title())
        label.border = BorderFactory.createEmptyBorder(0, 0, 0, 6)
        titles[panel] = label

        val close = JButton("×")
        close.toolTipText = "Close this connection"
        close.isBorderPainted = false
        close.isContentAreaFilled = false
        close.isFocusable = false
        close.margin = Insets(0, 2, 0, 2)
        close.addActionListener { closeConnection(panel) }

        header.add(label)
        header.add(close)
        return header
    }

    private fun updateTitle(panel: ConnectionPanel) {
        val title = panel.title()
        titles[panel]?.text = title
        val index = strip.indexOfComponent(panel.component)
        if (index >= 0) strip.setTitleAt(index, title)
        strip.revalidate()
        strip.repaint()
    }

    // ------------------------------------------------------------ routing

    /**
     * The connection a request from elsewhere in Burp belongs to, by its
     * Mcp-Session-Id header and URL. When nothing identifies one, the tab in
     * front gets it.
     */
    fun connectionFor(sessionId: String?, url: String?): ConnectionPanel {
        val selected = panels.indexOfFirst { it.component === strip.selectedComponent }
            .let { if (it >= 0) it else panels.indexOf(lastSelected).coerceAtLeast(0) }
        val index = ConnectionRouter.pick(panels.map { it.routingTarget() }, sessionId, url, selected)
        return panels[index]
    }

    /** Every open connection, in tab order. */
    fun connections(): List<ConnectionPanel> = panels.toList()

    fun shutdown() {
        panels.forEach { it.shutdown() }
    }

    /**
     * Burp's preferences, which outlive the project, so custom entries are
     * there for every server and after a restart. Null where they cannot be
     * reached, and the entries then last until the extension unloads.
     */
    private fun preferences(): Preferences? = try {
        api.persistence()?.preferences()
    } catch (e: Exception) {
        null
    }
}
