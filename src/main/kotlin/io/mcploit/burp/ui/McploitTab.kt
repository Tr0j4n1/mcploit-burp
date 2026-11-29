package io.mcploit.burp.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.persistence.Preferences
import io.mcploit.burp.mcp.ConnectionConfig
import io.mcploit.burp.mcp.ConnectionRouter
import io.mcploit.burp.mcp.CustomCatalog
import java.awt.BorderLayout
import java.awt.Color
import java.awt.EventQueue
import java.awt.FlowLayout
import java.awt.Insets
import java.awt.event.FocusAdapter
import java.awt.event.FocusEvent
import java.awt.event.KeyEvent
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JComponent
import javax.swing.JLabel
import javax.swing.JMenuItem
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JTabbedPane
import javax.swing.JTextField
import javax.swing.KeyStroke
import javax.swing.SwingUtilities
import javax.swing.UIManager

/**
 * The MCPloit suite tab: one tab per MCP connection, laid out and handled the
 * way Repeater handles its request tabs.
 *
 *  - A fresh tab is just its number; once connected, the server's name follows.
 *  - The close button shows on the selected tab and the one under the mouse.
 *  - Double-click a tab, or right-click it, to rename it.
 *  - `+` at the end opens another tab.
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
    private val headers = HashMap<ConnectionPanel, TabHeader>()
    private var nextNumber = 1

    /** The connection tab last in front, which a new tab copies its settings from. */
    private var lastSelected: ConnectionPanel? = null

    /** The tab under the mouse, whose close button shows as the selected tab's does. */
    private var hovered: ConnectionPanel? = null

    /** Set while tabs are added or removed in code, so the `+` tab is not taken for a click. */
    private var rearranging = false

    val component: JPanel = JPanel(BorderLayout())

    init {
        component.add(strip, BorderLayout.CENTER)

        strip.addTab("+", plusTab)
        val plus = JLabel("+")
        plus.font = plus.font.deriveFont(plus.font.size2D + 3f)
        plus.border = BorderFactory.createEmptyBorder(0, 2, 0, 2)
        strip.setTabComponentAt(0, plus)
        strip.setToolTipTextAt(0, "New connection")

        addConnection(openDialog = false)

        strip.addChangeListener {
            if (rearranging) return@addChangeListener
            val selected = strip.selectedComponent
            if (selected === plusTab) {
                // Swing selects a tab on a press of any mouse button. Repeater's
                // `+` answers only a left click, so a right or middle click on it
                // puts the selection back instead of opening a connection.
                val event = EventQueue.getCurrentEvent()
                if (event is MouseEvent && !SwingUtilities.isLeftMouseButton(event)) {
                    rearranging = true
                    try {
                        strip.selectedComponent = (lastSelected ?: panels.first()).component
                    } finally {
                        rearranging = false
                    }
                    return@addChangeListener
                }
                addConnection(openDialog = true)
            } else {
                lastSelected = panels.firstOrNull { it.component === selected }
                updateCloseButtons()
            }
        }

        // On the strip rather than on each tab's label: a listener on the label
        // would take the clicks that select the tab.
        val mouse = object : MouseAdapter() {
            override fun mouseMoved(e: MouseEvent) = hover(panelAt(e))

            override fun mouseExited(e: MouseEvent) {
                // Swing reports moving onto a tab's close button as leaving
                // the strip, though the pointer is still over that tab.
                hover(panelAt(e))
            }

            override fun mouseClicked(e: MouseEvent) {
                if (e.clickCount == 2 && SwingUtilities.isLeftMouseButton(e)) {
                    panelAt(e)?.let { headers[it]?.startRename() }
                }
            }

            override fun mousePressed(e: MouseEvent) = maybeShowMenu(e)
            override fun mouseReleased(e: MouseEvent) = maybeShowMenu(e)
        }
        strip.addMouseListener(mouse)
        strip.addMouseMotionListener(mouse)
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
            val header = TabHeader(panel)
            headers[panel] = header
            strip.setTabComponentAt(index, header)
            strip.selectedIndex = index
        } finally {
            rearranging = false
        }
        lastSelected = panel
        updateCloseButtons()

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
            headers.remove(panel)
            if (lastSelected === panel) lastSelected = null
            if (hovered === panel) hovered = null

            // The neighbour to the left, or failing that the right: never `+`.
            if (panels.isNotEmpty()) {
                val neighbour = panels[(index - 1).coerceIn(0, panels.size - 1)]
                strip.selectedComponent = neighbour.component
                lastSelected = neighbour
            }
        } finally {
            rearranging = false
        }

        if (panels.isEmpty()) addConnection(openDialog = false) else updateCloseButtons()
    }

    private fun updateTitle(panel: ConnectionPanel) {
        val title = panel.title()
        headers[panel]?.refresh()
        val index = strip.indexOfComponent(panel.component)
        if (index >= 0) strip.setTitleAt(index, title)
        strip.revalidate()
        strip.repaint()
    }

    /** Repeater shows a tab's close button only on the selected tab and the one under the mouse. */
    private fun updateCloseButtons() {
        val selected = strip.selectedComponent
        headers.values.forEach { header ->
            header.close.isVisible = header.panel.component === selected || header.panel === hovered
        }
        strip.revalidate()
        strip.repaint()
    }

    private fun hover(panel: ConnectionPanel?) {
        if (panel === hovered) return
        hovered = panel
        updateCloseButtons()
    }

    /** The connection whose tab is under the mouse, or null for `+` and the content area. */
    private fun panelAt(e: MouseEvent): ConnectionPanel? {
        val index = strip.indexAtLocation(e.x, e.y)
        if (index < 0) return null
        val component = strip.getComponentAt(index)
        return panels.firstOrNull { it.component === component }
    }

    private fun maybeShowMenu(e: MouseEvent) {
        if (!e.isPopupTrigger) return
        val panel = panelAt(e) ?: return
        val menu = JPopupMenu()
        menu.add(menuItem("Rename tab") { headers[panel]?.startRename() })
        menu.add(menuItem("Close tab") { closeConnection(panel) })
        menu.add(
            menuItem("Close other tabs", panels.size > 1) {
                panels.filter { it !== panel }.forEach { closeConnection(it) }
            }
        )
        menu.show(strip, e.x, e.y)
    }

    private fun menuItem(label: String, enabled: Boolean = true, action: () -> Unit): JMenuItem {
        val item = JMenuItem(label)
        item.isEnabled = enabled
        item.addActionListener { action() }
        return item
    }

    /**
     * One tab's header: its name, which turns into an editor for a rename, and
     * a close button. The name has no listeners of its own, so clicks on it
     * still reach the strip and select the tab.
     */
    private inner class TabHeader(val panel: ConnectionPanel) : JPanel(FlowLayout(FlowLayout.LEFT, 0, 0)) {

        val label = JLabel(panel.title())
        val close = JButton("×")
        private var editor: JTextField? = null

        init {
            isOpaque = false
            label.border = BorderFactory.createEmptyBorder(0, 0, 0, 4)

            close.toolTipText = "Close tab"
            close.isBorderPainted = false
            close.isContentAreaFilled = false
            close.isFocusable = false
            close.margin = Insets(0, 2, 0, 0)
            close.foreground = UIManager.getColor("Label.disabledForeground") ?: Color.GRAY
            close.addActionListener { closeConnection(panel) }

            add(label)
            add(close)
        }

        fun refresh() {
            label.text = panel.title()
            revalidate()
        }

        /** Edits the name in place, as Repeater does: Enter or clicking away keeps it, Esc does not. */
        fun startRename() {
            if (editor != null) return
            val original = panel.title()
            val field = JTextField(original, 12)
            editor = field

            var finished = false
            fun finish(keep: Boolean) {
                if (finished) return
                finished = true
                // Unchanged text is not a rename, or the automatic name would
                // be frozen at what it happened to be when the editor opened.
                if (keep && field.text.trim() != original) panel.rename(field.text)
                remove(field)
                add(label, 0)
                editor = null
                refresh()
                strip.revalidate()
                strip.repaint()
            }

            field.addActionListener { finish(keep = true) }
            field.addFocusListener(object : FocusAdapter() {
                override fun focusLost(e: FocusEvent) = finish(keep = true)
            })
            field.registerKeyboardAction(
                { finish(keep = false) },
                KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_FOCUSED,
            )

            remove(label)
            add(field, 0)
            revalidate()
            strip.revalidate()
            strip.repaint()
            field.selectAll()
            field.requestFocusInWindow()
        }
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
