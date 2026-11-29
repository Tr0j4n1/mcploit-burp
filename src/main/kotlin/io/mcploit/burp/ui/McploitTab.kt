package io.mcploit.burp.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.persistence.Preferences
import io.mcploit.burp.mcp.ConnectionConfig
import io.mcploit.burp.mcp.ConnectionRouter
import io.mcploit.burp.mcp.CustomCatalog
import java.awt.BorderLayout
import java.awt.CardLayout
import java.awt.event.MouseEvent
import javax.swing.JMenuItem
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.SwingUtilities

/**
 * The MCPloit suite tab: one tab per MCP connection, in a strip drawn and
 * handled the way Repeater's is (see [ConnectionTabStrip]).
 *
 *  - A fresh tab is just its number; once connected, the server's name follows.
 *  - The close cross shows on the selected tab and the one under the mouse.
 *  - Double-click a tab, or right-click it, to rename it.
 *  - `+` after the last tab opens another.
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

    private val panels = mutableListOf<ConnectionPanel>()
    private var selectedIndex = -1
    private var nextNumber = 1

    /** The connection tab last in front, which a new tab copies its settings from. */
    private var lastSelected: ConnectionPanel? = null

    private val cards = CardLayout()
    private val content = JPanel(cards)

    private val strip = ConnectionTabStrip(object : ConnectionTabStrip.Listener {
        override fun tabSelected(index: Int) = select(index)
        override fun tabClosed(index: Int) = closeConnection(panels[index])
        override fun tabRenamed(index: Int, name: String) = panels[index].rename(name)
        override fun tabMenu(index: Int, event: MouseEvent) = showMenu(panels[index], event)
        override fun addPressed() {
            addConnection(openDialog = true)
        }
    }, burpFont = {
        try {
            api.userInterface().currentDisplayFont()
        } catch (e: Exception) {
            null
        }
    })

    val component: JPanel = JPanel(BorderLayout())

    init {
        component.add(strip, BorderLayout.NORTH)
        component.add(content, BorderLayout.CENTER)
        addConnection(openDialog = false)
    }

    // ------------------------------------------------------------- tabs

    private fun addConnection(openDialog: Boolean): ConnectionPanel {
        val template = lastSelected?.currentConfig() ?: ConnectionConfig()
        val panel = ConnectionPanel(
            api = api,
            custom = custom,
            number = nextNumber++,
            initialConfig = template,
            onTitleChanged = { refreshStrip() },
            onReveal = { select(panels.indexOf(it)) },
        )
        panels.add(panel)
        content.add(panel.component, cardKey(panel))
        select(panels.size - 1)

        // After this event, so the new tab is on screen behind the dialog.
        if (openDialog) SwingUtilities.invokeLater { panel.openNewConnectionDialog() }
        return panel
    }

    private fun closeConnection(panel: ConnectionPanel) {
        val index = panels.indexOf(panel)
        if (index < 0) return
        panel.close()
        content.remove(panel.component)
        panels.removeAt(index)
        if (lastSelected === panel) lastSelected = null

        if (panels.isEmpty()) {
            addConnection(openDialog = false)
            return
        }
        // The neighbour to the left, or failing that the right.
        select((index - 1).coerceIn(0, panels.size - 1))
    }

    private fun select(index: Int) {
        if (index !in panels.indices) return
        selectedIndex = index
        val panel = panels[index]
        lastSelected = panel
        cards.show(content, cardKey(panel))
        refreshStrip()
    }

    private fun refreshStrip() {
        strip.titles = panels.map { it.title() }
        strip.selectedIndex = selectedIndex
    }

    private fun cardKey(panel: ConnectionPanel): String = "connection-${panel.number}"

    private fun showMenu(panel: ConnectionPanel, event: MouseEvent) {
        val menu = JPopupMenu()
        menu.add(menuItem("Rename tab") { strip.startRename(panels.indexOf(panel)) })
        menu.add(menuItem("Close tab") { closeConnection(panel) })
        menu.add(
            menuItem("Close other tabs", panels.size > 1) {
                panels.filter { it !== panel }.forEach { closeConnection(it) }
            }
        )
        menu.show(event.component, event.x, event.y)
    }

    private fun menuItem(label: String, enabled: Boolean = true, action: () -> Unit): JMenuItem {
        val item = JMenuItem(label)
        item.isEnabled = enabled
        item.addActionListener { action() }
        return item
    }

    // ------------------------------------------------------------ routing

    /**
     * The connection a request from elsewhere in Burp belongs to, by its
     * Mcp-Session-Id header and URL. When nothing identifies one, the tab in
     * front gets it.
     */
    fun connectionFor(sessionId: String?, url: String?): ConnectionPanel {
        val front = if (selectedIndex in panels.indices) selectedIndex else panels.indexOf(lastSelected).coerceAtLeast(0)
        val index = ConnectionRouter.pick(panels.map { it.routingTarget() }, sessionId, url, front)
        return panels[index]
    }

    /** Every open connection, in tab order. */
    fun connections(): List<ConnectionPanel> = panels.toList()

    /** The connection whose tab is in front. */
    fun selectedConnection(): ConnectionPanel? = panels.getOrNull(selectedIndex)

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
