package io.mcploit.burp.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.ByteArray as BurpByteArray
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.intruder.HttpRequestTemplate
import burp.api.montoya.ui.editor.EditorOptions
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import io.mcploit.burp.mcp.CLIENT_VERSION
import io.mcploit.burp.mcp.Catalog
import io.mcploit.burp.mcp.ConnectionRouter
import io.mcploit.burp.mcp.ConnectionConfig
import io.mcploit.burp.mcp.Json
import io.mcploit.burp.mcp.McpPrompt
import io.mcploit.burp.mcp.McpResource
import io.mcploit.burp.mcp.McpSession
import io.mcploit.burp.mcp.McpTool
import io.mcploit.burp.mcp.PreparedRequest
import io.mcploit.burp.mcp.CustomCatalog
import io.mcploit.burp.mcp.CustomKind
import io.mcploit.burp.mcp.HeaderOverrides
import io.mcploit.burp.mcp.describe
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Point
import java.awt.Toolkit
import java.net.URI
import java.awt.datatransfer.StringSelection
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import javax.swing.BorderFactory
import javax.swing.Box
import javax.swing.DefaultListModel
import javax.swing.JButton
import javax.swing.JComboBox
import javax.swing.JComponent
import javax.swing.JLabel
import javax.swing.JList
import javax.swing.JMenu
import javax.swing.JMenuItem
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane
import javax.swing.JSplitPane
import javax.swing.JTabbedPane
import javax.swing.JTextArea
import javax.swing.JTextField
import javax.swing.ListSelectionModel
import javax.swing.SwingUtilities
import javax.swing.text.JTextComponent

private const val TAB_TOOLS = 0
private const val TAB_RESOURCES = 1
private const val TAB_PROMPTS = 2

private const val REQUEST_TAB_HTTP = 1
private const val RESPONSE_TAB_EXCHANGE = 1

/** Indexes into the HTTP preview's source selector. */
private const val PREVIEW_CATALOG = 0
private const val PREVIEW_RAW = 1

/** Log tab ceiling, and how much to keep when it is hit. */
private const val LOG_MAX_CHARS = 2_000_000
private const val LOG_KEEP_CHARS = 1_500_000

/**
 * One MCP connection: its own session, catalog, request and response panes,
 * header rules and log. [McploitTab] holds one of these per connection tab.
 *
 * Each panel has its own worker thread, so a slow call on one server never
 * holds up another. Custom entries are the one thing shared between panels.
 */
class ConnectionPanel(
    private val api: MontoyaApi,
    /** Shared by every panel, so an entry added in one tab shows in all of them. */
    private val custom: CustomCatalog,
    /** The tab's number in the connection strip, as Repeater numbers its tabs. */
    val number: Int,
    /** What a new connection dialog in this tab starts from. */
    initialConfig: ConnectionConfig,
    /** Called whenever [title] may have changed. */
    private val onTitleChanged: (ConnectionPanel) -> Unit,
    /** Brings this connection's tab to the front of the connection strip. */
    private val onReveal: (ConnectionPanel) -> Unit = {},
) {

    private val worker = Executors.newSingleThreadExecutor { runnable ->
        val thread = Thread(runnable, "mcploit-worker-$number")
        thread.isDaemon = true
        thread
    }

    private var session: McpSession? = null

    /** The URL last connected to, or tried, so a disconnected tab still says which server it was. */
    private var attemptedUrl: String? = null

    // Connection bar. Two states: a single button when idle, a live summary
    // plus session controls once connected.
    private var pendingConfig = initialConfig
    private val newConnectionButton = JButton("New Connection")
    private val urlLabel = JLabel()
    private val serverLabel = JLabel()
    private val editButton = JButton("Edit")
    private val reconnectButton = JButton("Reconnect")
    private val disconnectButton = JButton("Disconnect")
    private val pingButton = JButton("Ping")
    private val refreshButton = JButton("Refresh")
    private val serverInfoButton = JButton("Server info")
    private val statusLabel = JLabel("Not connected")
    private lateinit var connectionRow: JPanel

    // Catalog
    private val toolsModel = DefaultListModel<McpTool>()
    private val resourcesModel = DefaultListModel<McpResource>()
    private val promptsModel = DefaultListModel<McpPrompt>()
    private val toolsList = JList(toolsModel)
    private val resourcesList = JList(resourcesModel)
    private val promptsList = JList(promptsModel)
    private val catalogTabs = JTabbedPane()
    private val customNewButton = JButton("New custom tool...")
    private val customEditButton = JButton("Edit")
    private val customDeleteButton = JButton("Delete")

    // Request and response
    private val detailArea = JTextArea()
    private val argumentLabel = JLabel("Arguments")
    private val argumentArea = JTextArea()
    private val responseArea = JTextArea()
    private val sendButton = JButton("Send")
    private val rawMethodField = JTextField("", 22)
    private val rawSendButton = JButton("Send raw method")

    private val logArea = JTextArea()
    private val outerTabs = JTabbedPane()

    /** What the server listed at the last enumeration; null while disconnected. */
    private var listed: Catalog? = null

    /** Header rules, shared by every session this tab opens so they survive a reconnect. Not shared with other tabs. */
    private val overrides = HeaderOverrides()
    private val headersPanel = HeadersPanel(overrides, { session }, { statusLabel.text = it })

    // Burp's own message editors rather than text areas, for their right-click
    // menu: it is Burp's full one, with Send to Repeater, Intruder, Comparer and
    // Organizer, Scanner where the edition has it, and the Extensions submenu
    // where every other installed extension adds its actions.
    private val requestTabs = JTabbedPane()
    private val previewEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY)
    private val previewSource = JComboBox(arrayOf("Catalog selection", "Raw method"))
    private val previewRefreshButton = JButton("Refresh")
    private val previewLabel = JLabel(" ")
    private val responseTabs = JTabbedPane()
    private val exchangeRequestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY)
    private val exchangeResponseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY)

    val component: JPanel = build()

    /** Re-renders the lists when any tab adds, edits or deletes a custom entry. */
    private val customListener: () -> Unit = { showCatalog(listed) }

    init {
        custom.addListener(customListener)
    }

    // ---------------------------------------------------------------- layout

    private fun build(): JPanel {
        val mono = Font(Font.MONOSPACED, Font.PLAIN, 12)

        listOf(detailArea, argumentArea, responseArea, logArea).forEach {
            it.font = mono
        }
        detailArea.isEditable = false
        responseArea.isEditable = false
        logArea.isEditable = false
        argumentArea.lineWrap = false
        responseArea.lineWrap = true
        responseArea.wrapStyleWord = true

        toolsList.selectionMode = ListSelectionModel.SINGLE_SELECTION
        resourcesList.selectionMode = ListSelectionModel.SINGLE_SELECTION
        promptsList.selectionMode = ListSelectionModel.SINGLE_SELECTION

        toolsList.addListSelectionListener {
            if (!it.valueIsAdjusting) {
                onToolSelected()
                refreshPreviewIfShown()
                updateCustomButtons()
            }
        }
        resourcesList.addListSelectionListener {
            if (!it.valueIsAdjusting) {
                onResourceSelected()
                refreshPreviewIfShown()
                updateCustomButtons()
            }
        }
        promptsList.addListSelectionListener {
            if (!it.valueIsAdjusting) {
                onPromptSelected()
                refreshPreviewIfShown()
                updateCustomButtons()
            }
        }

        catalogTabs.addTab("Tools", JScrollPane(toolsList))
        catalogTabs.addTab("Resources", JScrollPane(resourcesList))
        catalogTabs.addTab("Prompts", JScrollPane(promptsList))
        catalogTabs.addChangeListener {
            clearRequestPanes()
            refreshPreviewIfShown()
            updateCustomButtons()
        }

        newConnectionButton.addActionListener { onNewConnectionPressed() }
        editButton.addActionListener { onEditPressed() }
        reconnectButton.addActionListener { onReconnectPressed() }
        disconnectButton.addActionListener { onDisconnectPressed() }
        pingButton.addActionListener { onPingPressed() }
        refreshButton.addActionListener { onRefreshPressed() }
        serverInfoButton.addActionListener { onServerInfoPressed() }
        customNewButton.addActionListener { onNewCustom(currentKind(), null) }
        customEditButton.addActionListener { onEditCustom() }
        customDeleteButton.addActionListener { onDeleteCustom() }
        sendButton.addActionListener { onSendPressed() }
        sendButton.toolTipText = "Right-click the editor or a catalog entry for Send to Intruder, Repeater, Comparer and Organizer"
        rawSendButton.toolTipText = "Right-click the method field for Send to Intruder, Repeater, Comparer and Organizer"
        // Burp's own orange, as on Repeater's Send button, so the one control
        // that actually sends stands out from the rest of the row.
        sendButton.background = Color(0xFF, 0x66, 0x33)
        sendButton.foreground = Color.WHITE
        sendButton.font = sendButton.font.deriveFont(Font.BOLD)
        rawSendButton.addActionListener { onRawSendPressed() }
        attachContextMenus()

        setConnected(false)

        // Two columns, split half and half. Every scroll pane gets a zero minimum
        // so each divider can travel the whole range and any region can be
        // collapsed to hand its space to another.

        // Selected-item details, which sit under the catalog in the left column.
        val detailPane = JScrollPane(detailArea)
        detailPane.border = BorderFactory.createTitledBorder("Selected item")
        detailPane.minimumSize = Dimension(0, 0)
        detailPane.preferredSize = Dimension(420, 240)

        // Arguments (the request), the top half of the right column.
        val argumentPane = JScrollPane(argumentArea)
        argumentPane.minimumSize = Dimension(0, 0)
        argumentPane.preferredSize = Dimension(500, 220)

        val argumentHeader = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        argumentHeader.add(argumentLabel)
        argumentHeader.add(sendButton)

        val argumentBlock = JPanel(BorderLayout())
        argumentBlock.minimumSize = Dimension(0, 0)
        argumentBlock.preferredSize = Dimension(500, 260)
        argumentBlock.border = BorderFactory.createTitledBorder("Request")
        argumentBlock.add(argumentHeader, BorderLayout.NORTH)
        requestTabs.minimumSize = Dimension(0, 0)
        requestTabs.addTab("Arguments", argumentPane)
        requestTabs.addTab("HTTP", previewPanel())
        requestTabs.addChangeListener { refreshPreviewIfShown() }
        argumentBlock.add(requestTabs, BorderLayout.CENTER)

        val rawRow = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        rawRow.add(JLabel("Raw method"))
        rawRow.add(rawMethodField)
        rawRow.add(rawSendButton)
        rawRow.add(JLabel("uses the params below verbatim"))
        argumentBlock.add(rawRow, BorderLayout.SOUTH)

        // Response, the bottom half of the right column.
        val responseScroll = JScrollPane(responseArea)
        responseScroll.minimumSize = Dimension(0, 0)

        val responsePane = JPanel(BorderLayout())
        responsePane.border = BorderFactory.createTitledBorder("Response")
        responsePane.minimumSize = Dimension(0, 0)
        responsePane.preferredSize = Dimension(500, 260)
        val exchangeSplit = JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            exchangeRequestEditor.uiComponent(),
            exchangeResponseEditor.uiComponent(),
        )
        exchangeSplit.resizeWeight = 0.5
        exchangeSplit.minimumSize = Dimension(0, 0)

        responseTabs.minimumSize = Dimension(0, 0)
        responseTabs.addTab("Decoded", responseScroll)
        responseTabs.addTab("HTTP exchange", exchangeSplit)
        responsePane.add(responseTabs, BorderLayout.CENTER)

        // Left column: catalog table on top, selected-item details below it.
        val catalogPane = JPanel(BorderLayout())
        catalogPane.minimumSize = Dimension(0, 0)
        catalogPane.preferredSize = Dimension(420, 300)
        catalogPane.add(catalogTabs, BorderLayout.CENTER)
        val catalogActions = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        catalogActions.add(customNewButton)
        catalogActions.add(customEditButton)
        catalogActions.add(customDeleteButton)
        catalogPane.add(catalogActions, BorderLayout.SOUTH)

        val leftSplit = JSplitPane(JSplitPane.VERTICAL_SPLIT, catalogPane, detailPane)
        leftSplit.resizeWeight = 0.5
        leftSplit.isOneTouchExpandable = true

        // Right column: request over response, half and half.
        val rightSplit = JSplitPane(JSplitPane.VERTICAL_SPLIT, argumentBlock, responsePane)
        rightSplit.resizeWeight = 0.5
        rightSplit.isOneTouchExpandable = true

        // The two columns, half and half.
        val mainSplit = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftSplit, rightSplit)
        mainSplit.resizeWeight = 0.5
        mainSplit.isOneTouchExpandable = true

        val clientPanel = JPanel(BorderLayout())
        clientPanel.add(connectionBar(), BorderLayout.NORTH)
        clientPanel.add(mainSplit, BorderLayout.CENTER)

        val logPanel = JPanel(BorderLayout())
        val logScroll = JScrollPane(logArea)
        logScroll.border = BorderFactory.createTitledBorder("JSON-RPC traffic")
        logPanel.add(logScroll, BorderLayout.CENTER)
        val clearLog = JButton("Clear")
        clearLog.addActionListener { logArea.text = "" }
        val logButtons = JPanel(FlowLayout(FlowLayout.LEFT))
        logButtons.add(clearLog)
        logPanel.add(logButtons, BorderLayout.SOUTH)

        outerTabs.addTab("Client", clientPanel)
        outerTabs.addTab("Headers", headersPanel.component)
        outerTabs.addTab("Log", logPanel)
        outerTabs.addChangeListener {
            if (outerTabs.selectedComponent === headersPanel.component) headersPanel.refresh()
        }
        outerTabs.addTab("About", aboutPanel(mono))

        showCatalog(null)

        val root = JPanel(BorderLayout())
        root.add(outerTabs, BorderLayout.CENTER)
        return root
    }

    private fun aboutPanel(mono: Font): JPanel {
        val text = JTextArea(
            """
            MCPloit Client for Burp Suite $CLIENT_VERSION
            https://github.com/Tr0j4n1/mcploit-burp

            Credits

            Built from MCPloit by Heisenbergg4, the MCP security testing
            toolkit this extension was made from:
            https://github.com/Heisenbergg4/mcploit
            """.trimIndent()
        )
        text.font = mono
        text.isEditable = false
        text.border = BorderFactory.createEmptyBorder(12, 12, 12, 12)

        val panel = JPanel(BorderLayout())
        panel.add(JScrollPane(text), BorderLayout.CENTER)
        return panel
    }

    private fun connectionBar(): JPanel {
        val row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 6))
        connectionRow = row

        urlLabel.font = urlLabel.font.deriveFont(Font.BOLD)
        serverLabel.foreground = Color(0x9A, 0x9A, 0x9A)

        row.add(newConnectionButton)
        row.add(urlLabel)
        row.add(serverLabel)
        row.add(editButton)
        row.add(reconnectButton)
        row.add(disconnectButton)
        row.add(pingButton)
        row.add(refreshButton)
        row.add(serverInfoButton)
        row.add(Box.createHorizontalStrut(12))
        row.add(statusLabel)
        return row
    }

    // ------------------------------------------------------------- lifecycle

    private fun onNewConnectionPressed() {
        val dialog = ConnectionDialog(component, "New Connection", pendingConfig)
        dialog.isVisible = true
        val chosen = dialog.result ?: return
        pendingConfig = chosen
        openSession(chosen)
    }

    private fun onEditPressed() {
        val dialog = ConnectionDialog(component, "Edit Connection", pendingConfig)
        dialog.isVisible = true
        val chosen = dialog.result ?: return
        pendingConfig = chosen
        // Editing implies you want the change to take effect, so reconnect.
        closeSession { openSession(chosen) }
    }

    private fun onReconnectPressed() {
        closeSession { openSession(pendingConfig) }
    }

    private fun onDisconnectPressed() {
        closeSession(null)
    }

    private fun closeSession(then: (() -> Unit)?) {
        val closing = session
        session = null
        worker.submit {
            closing?.disconnect()
            SwingUtilities.invokeLater {
                setConnected(false)
                statusLabel.text = "Not connected"
                onTitleChanged(this)
                showCatalog(null)
                clearRequestPanes()
                headersPanel.refresh()
                showExchange(null)
                previewEditor.request = HttpRequest.httpRequest()
                previewLabel.text = " "
                then?.invoke()
            }
        }
    }

    private fun openSession(config: ConnectionConfig) {
        newConnectionButton.isEnabled = false
        statusLabel.text = "Connecting..."
        attemptedUrl = config.url
        onTitleChanged(this)

        worker.submit {
            val candidate = McpSession(api, config, this::log, overrides)
            try {
                val info = candidate.connect()
                val catalog = candidate.enumerate()
                SwingUtilities.invokeLater {
                    session = candidate
                    showCatalog(catalog)
                    setConnected(true)
                    urlLabel.text = config.url
                    serverLabel.text =
                        "${info.name} ${info.version}  |  ${candidate.transportName}  |  " +
                            "protocol ${info.protocolVersion}  |  ${config.summary()}"
                    statusLabel.text = catalogSummary(catalog)
                    if (info.instructions.isNotEmpty()) {
                        detailArea.text = "Server instructions:\n\n${info.instructions}"
                    }
                    showServerInfo(candidate)
                    headersPanel.refresh()
                    onTitleChanged(this)
                }
            } catch (e: Exception) {
                candidate.disconnect()
                SwingUtilities.invokeLater {
                    setConnected(false)
                    statusLabel.text = "Connect failed: ${firstLine(e.message)}"
                    responseArea.text = e.message ?: "Connection failed"
                    responseArea.caretPosition = 0
                }
            }
        }
    }

    private fun onRefreshPressed() {
        val active = session ?: return
        statusLabel.text = "Enumerating..."
        worker.submit {
            try {
                val catalog = active.enumerate()
                SwingUtilities.invokeLater {
                    showCatalog(catalog)
                    statusLabel.text = catalogSummary(catalog)
                }
            } catch (e: Exception) {
                SwingUtilities.invokeLater { statusLabel.text = "Refresh failed: ${e.message}" }
            }
        }
    }

    private fun onPingPressed() {
        val active = session ?: return
        worker.submit {
            val before = active.lastExchange()
            val text = try {
                ResponseView.render(active.ping())
            } catch (e: Exception) {
                "ping failed: ${e.message}"
            }
            val exchange = active.lastExchange().takeIf { it !== before }
            SwingUtilities.invokeLater {
                responseArea.text = text
                showExchange(exchange)
                headersPanel.refresh()
            }
        }
    }

    private fun setConnected(connected: Boolean) {
        newConnectionButton.isVisible = !connected
        newConnectionButton.isEnabled = true

        urlLabel.isVisible = connected
        serverLabel.isVisible = connected
        editButton.isVisible = connected
        reconnectButton.isVisible = connected
        disconnectButton.isVisible = connected
        pingButton.isVisible = connected
        refreshButton.isVisible = connected
        serverInfoButton.isVisible = connected

        sendButton.isEnabled = connected
        rawSendButton.isEnabled = connected

        if (!connected) {
            urlLabel.text = ""
            serverLabel.text = ""
        }

        // build() calls this before the panel fields exist, so guard rather
        // than touch a lateinit that is not assigned yet.
        if (::connectionRow.isInitialized) {
            connectionRow.revalidate()
            connectionRow.repaint()
        }
    }

    /**
     * Fills the three lists: what the server listed, when connected, then the
     * custom entries, which show whether or not a session is open.
     */
    private fun showCatalog(catalog: Catalog?) {
        listed = catalog
        toolsModel.clear()
        resourcesModel.clear()
        promptsModel.clear()
        catalog?.tools?.forEach { toolsModel.addElement(it) }
        catalog?.resources?.forEach { resourcesModel.addElement(it) }
        catalog?.prompts?.forEach { promptsModel.addElement(it) }
        custom.tools.forEach { toolsModel.addElement(it) }
        custom.resources.forEach { resourcesModel.addElement(it) }
        custom.prompts.forEach { promptsModel.addElement(it) }
        catalogTabs.setTitleAt(TAB_TOOLS, catalogTitle("Tools", catalog?.tools?.size, custom.tools.size))
        catalogTabs.setTitleAt(TAB_RESOURCES, catalogTitle("Resources", catalog?.resources?.size, custom.resources.size))
        catalogTabs.setTitleAt(TAB_PROMPTS, catalogTitle("Prompts", catalog?.prompts?.size, custom.prompts.size))
        updateCustomButtons()
    }

    private fun catalogTitle(label: String, listedCount: Int?, customCount: Int): String = when {
        listedCount == null && customCount == 0 -> label
        listedCount == null -> "$label ($customCount custom)"
        customCount == 0 -> "$label ($listedCount)"
        else -> "$label ($listedCount + $customCount custom)"
    }

    private fun catalogSummary(catalog: Catalog): String {
        val customCount = custom.tools.size + custom.resources.size + custom.prompts.size
        val extra = if (customCount > 0) ", plus $customCount custom" else ""
        return "${catalog.tools.size} tools, ${catalog.resources.size} resources, " +
            "${catalog.prompts.size} prompts$extra"
    }

    // -------------------------------------------------------------- selection

    private fun clearRequestPanes() {
        detailArea.text = ""
        argumentArea.text = ""
        argumentLabel.text = "Arguments"
    }

    private fun onToolSelected() {
        val tool = toolsList.selectedValue ?: return

        if (tool.custom) {
            detailArea.text = buildString {
                append("tools/call  ->  ").append(tool.name).append("\n\n")
                append("Custom tool: sent as tools/call under this name, whether or\n")
                append("not the server lists it.\n\n")
                if (tool.description.isNotEmpty()) append(tool.description).append("\n\n")
                append("Definition:\n")
                append(Json.show(tool.raw))
            }
            detailArea.caretPosition = 0
            argumentLabel.text = "Arguments (JSON object)"
            argumentArea.text = Json.show(CustomCatalog.arguments(tool.raw))
            return
        }

        detailArea.text = buildString {
            append("tools/call  ->  ").append(tool.name).append("\n\n")
            if (tool.description.isNotEmpty()) append(tool.description).append("\n\n")
            append("Parameters:\n")
            append(SchemaSkeleton.describeProperties(tool.inputSchema)).append("\n\n")
            append("Raw declaration:\n")
            append(Json.show(tool.raw))
        }
        detailArea.caretPosition = 0
        argumentLabel.text = "Arguments (JSON object)"
        argumentArea.text = SchemaSkeleton.forSchema(tool.inputSchema)
    }

    private fun onResourceSelected() {
        val resource = resourcesList.selectedValue ?: return
        detailArea.text = buildString {
            append("resources/read  ->  ").append(resource.uri).append("\n\n")
            if (resource.custom) append("Custom resource, defined here rather than listed by the server.\n\n")
            if (resource.name.isNotEmpty()) append("Name: ").append(resource.name).append("\n")
            if (resource.mimeType.isNotEmpty()) append("MIME: ").append(resource.mimeType).append("\n")
            if (resource.isTemplate) {
                append("\nThis is a URI template. Substitute the placeholders below before sending.\n")
            }
            if (resource.description.isNotEmpty()) append("\n").append(resource.description).append("\n")
            append("\nRaw declaration:\n")
            append(Json.show(resource.raw))
        }
        detailArea.caretPosition = 0
        argumentLabel.text = "Resource URI"
        argumentArea.text = resource.uri
    }

    private fun onPromptSelected() {
        val prompt = promptsList.selectedValue ?: return
        detailArea.text = buildString {
            append("prompts/get  ->  ").append(prompt.name).append("\n\n")
            if (prompt.custom) {
                append("Custom prompt: fetched with prompts/get under this name,\n")
                append("whether or not the server lists it.\n\n")
            }
            if (prompt.description.isNotEmpty()) append(prompt.description).append("\n\n")
            append("Raw declaration:\n")
            append(Json.show(prompt.raw))
        }
        detailArea.caretPosition = 0
        argumentLabel.text = "Arguments (JSON object)"
        argumentArea.text = if (prompt.custom) {
            Json.show(CustomCatalog.arguments(prompt.raw))
        } else {
            SchemaSkeleton.forPromptArguments(prompt.arguments)
        }
    }

    // ----------------------------------------------------------------- send

    private fun onSendPressed() {
        val active = session ?: return
        val call = catalogSpec() ?: return
        dispatch(active) { active.rawCallAllowingError(call.method, call.params) }
    }

    private fun onRawSendPressed() {
        val active = session ?: return
        val call = rawSpec() ?: return
        dispatch(active) { active.rawCallAllowingError(call.method, call.params) }
    }

    /** One call as the editor currently describes it, not yet sent anywhere. */
    private class CallSpec(
        val method: String,
        val params: JsonObject?,
        /** Subtree of [params] whose leaf values become Intruder positions. */
        val markUnder: JsonElement?,
        /** Short name for status lines and Repeater tab titles. */
        val label: String,
    )

    /** The call for whatever is selected in the catalog, or null with the reason shown. */
    private fun catalogSpec(): CallSpec? {
        when (catalogTabs.selectedIndex) {
            TAB_TOOLS -> {
                val tool = toolsList.selectedValue ?: return refuse("Select a tool first")
                val arguments = parseArguments() ?: return null
                val params = JsonObject()
                params.addProperty("name", tool.name)
                params.add("arguments", arguments)
                return CallSpec("tools/call", params, arguments, tool.name)
            }
            TAB_RESOURCES -> {
                // Only the line structure is stripped, not the spaces. A trailing
                // space is significant in a payload such as `price://x'--%20` typed
                // literally, and trimming it turns a working SQL comment into a
                // broken one with nothing on screen to explain the difference.
                val uri = argumentArea.text.trim('\n', '\r')
                if (uri.isBlank()) return refuse("Enter a resource URI")
                val params = JsonObject()
                params.addProperty("uri", uri)
                return CallSpec("resources/read", params, params, uri)
            }
            TAB_PROMPTS -> {
                val prompt = promptsList.selectedValue ?: return refuse("Select a prompt first")
                val arguments = parseArguments() ?: return null
                val params = JsonObject()
                params.addProperty("name", prompt.name)
                params.add("arguments", arguments)
                return CallSpec("prompts/get", params, arguments, prompt.name)
            }
        }
        return null
    }

    /** The call described by the raw method row, or null with the reason shown. */
    private fun rawSpec(): CallSpec? {
        val method = rawMethodField.text.trim()
        if (method.isEmpty()) return refuse("Enter a method name, for example resources/templates/list")

        // An empty box means "send no params at all"; a typed {} means "send an
        // empty params object". Collapsing the two removes the only way to test
        // the difference, and servers do treat an absent params differently from
        // an empty one.
        val body = argumentArea.text.trim()
        val params: JsonObject? = if (body.isEmpty()) {
            null
        } else {
            try {
                Json.parseObject(body)
            } catch (e: Exception) {
                return refuse("params is not a JSON object: ${e.message}")
            }
        }

        return CallSpec(method, params, params, method)
    }

    /**
     * Runs a call off the event thread and renders whatever comes back. JSON-RPC
     * errors are rendered rather than thrown, since an error envelope is often
     * exactly the interesting result.
     */
    private fun dispatch(active: McpSession, call: () -> JsonObject) {
        responseArea.text = "Sending..."
        sendButton.isEnabled = false
        rawSendButton.isEnabled = false

        worker.submit {
            // Compared by identity afterwards: a call that failed before any
            // HTTP went out leaves the previous exchange in place, and showing
            // that as this call's traffic would be wrong.
            val before = active.lastExchange()
            val rendered = try {
                ResponseView.render(call())
            } catch (e: Exception) {
                "Transport error: ${e.message}"
            }
            val exchange = active.lastExchange().takeIf { it !== before }

            SwingUtilities.invokeLater {
                responseArea.text = rendered
                responseArea.caretPosition = 0
                showExchange(exchange)
                headersPanel.refresh()
                sendButton.isEnabled = session != null
                rawSendButton.isEnabled = session != null
            }
        }
    }

    private fun onRepeaterPressed() {
        val request = session?.lastRequest()
        if (request == null) {
            warn("Nothing sent yet on this session")
            return
        }
        api.repeater().sendToRepeater(request, "${title()}: last request")
        statusLabel.text = "Sent last request to Repeater"
    }

    // ------------------------------------------------------------ burp tools

    /**
     * The Send-to menu. It acts on what the editor holds now, not on what was
     * last sent, so a call can go to Repeater or Intruder without first being
     * fired from here.
     */
    /**
     * The Send to items for one call source, in the order and wording of
     * Burp's own Proxy history menu. Enabled only while connected, because the
     * request carries the live session's id.
     */
    private fun addSendItems(menu: JComponent, spec: () -> CallSpec?) {
        val connected = session != null
        val intruder = menuItem("Send to Intruder", connected) { toIntruder(spec) }
        intruder.toolTipText = "Argument values are marked as payload positions"
        menu.add(intruder)
        menu.add(menuItem("Send to Repeater", connected) { toRepeater(spec) })
        menu.add(menuItem("Send to Comparer (request)", connected) { toComparer(spec) })
        menu.add(menuItem("Send to Organizer", connected) { toOrganizer(spec) })
    }

    /** The exact request of the most recent exchange, rather than the editor's call. */
    private fun lastRequestItem(): JMenuItem =
        menuItem("Send last sent request to Repeater", session?.lastRequest() != null) { onRepeaterPressed() }

    private fun menuItem(label: String, enabled: Boolean = true, action: () -> Unit): JMenuItem {
        val item = JMenuItem(label)
        item.isEnabled = enabled
        item.addActionListener { action() }
        return item
    }

    /**
     * Builds the editor's call as an HTTP request on the live session. Null,
     * with the reason in the status bar, when it cannot be built.
     *
     * Needs a session because the request carries its Mcp-Session-Id: a copy
     * built without one is refused by every stateful server.
     */
    private fun prepare(spec: () -> CallSpec?): Pair<CallSpec, PreparedRequest>? {
        val active = session ?: return refuse("Connect first")
        val call = spec() ?: return null
        return try {
            Pair(call, active.prepare(call.method, call.params, call.markUnder))
        } catch (e: Exception) {
            refuse("Could not build the request: ${describe(e)}")
        }
    }

    private fun toRepeater(spec: () -> CallSpec?) {
        val (call, prepared) = prepare(spec) ?: return
        api.repeater().sendToRepeater(prepared.request, "${title()}: ${shortLabel(call)}")
        statusLabel.text = "Sent ${describeCall(call)} to Repeater"
    }

    private fun toIntruder(spec: () -> CallSpec?) {
        val (call, prepared) = prepare(spec) ?: return
        val template = HttpRequestTemplate.httpRequestTemplate(prepared.request, prepared.insertionPoints)
        api.intruder().sendToIntruder(prepared.request.httpService(), template)
        statusLabel.text = when (val count = prepared.insertionPoints.size) {
            0 -> "Sent ${describeCall(call)} to Intruder. It has no argument values, so no positions are marked"
            1 -> "Sent ${describeCall(call)} to Intruder with 1 position marked"
            else -> "Sent ${describeCall(call)} to Intruder with $count positions marked"
        }
    }

    private fun toOrganizer(spec: () -> CallSpec?) {
        val (call, prepared) = prepare(spec) ?: return
        api.organizer().sendToOrganizer(prepared.request)
        statusLabel.text = "Sent ${describeCall(call)} to Organizer"
    }

    private fun toComparer(spec: () -> CallSpec?) {
        val (call, prepared) = prepare(spec) ?: return
        api.comparer().sendToComparer(prepared.request.toByteArray())
        statusLabel.text = "Sent ${describeCall(call)} to Comparer"
    }

    /**
     * Comparer keeps every item it is sent, so two presses on two responses
     * line them up for a diff: the same tool with two arguments, or the same
     * call before and after a header change.
     */
    private fun onComparerPressed() {
        val text = responseArea.text
        if (text.isBlank()) return warn("No response to compare yet")
        api.comparer().sendToComparer(BurpByteArray.byteArray(*text.toByteArray(StandardCharsets.UTF_8)))
        statusLabel.text = "Response sent to Comparer. Send another one to diff the pair"
    }

    /**
     * Loads a JSON-RPC call picked up elsewhere in Burp into the editor.
     *
     * A call naming a tool or prompt in the current catalog selects it, so the
     * detail pane, Send and Send to all apply to it; a resources/read goes to
     * the Resources tab, which needs only the URI. Anything else lands in the
     * raw method row with its params.
     */
    fun loadCall(method: String, params: JsonObject?, source: String) {
        val name = Json.str(params, "name")
        val arguments = Json.obj(params, "arguments") ?: JsonObject()
        val uri = Json.str(params, "uri")

        val inCatalog = when (method) {
            "tools/call" -> selectInCatalog(TAB_TOOLS, toolsList, toolsModel) { it.name == name }
                .also { if (it) argumentArea.text = Json.show(arguments) }
            "prompts/get" -> selectInCatalog(TAB_PROMPTS, promptsList, promptsModel) { it.name == name }
                .also { if (it) argumentArea.text = Json.show(arguments) }
            "resources/read" -> if (uri.isEmpty()) {
                false
            } else {
                // A concrete URI expanded from a template matches no catalog
                // entry, and the Resources tab sends without a selection anyway.
                if (!selectInCatalog(TAB_RESOURCES, resourcesList, resourcesModel) { it.uri == uri }) {
                    catalogTabs.selectedIndex = TAB_RESOURCES
                    resourcesList.clearSelection()
                    argumentLabel.text = "Resource URI"
                }
                argumentArea.text = uri
                true
            }
            else -> false
        }

        if (!inCatalog) {
            rawMethodField.text = method
            argumentArea.text = if (params == null) "" else Json.show(params)
        }
        argumentArea.caretPosition = 0

        reveal()
        val where = if (inCatalog) "" else " into the raw method row"
        val hint = if (session == null) ". Connect to send it" else ""
        statusLabel.text = "Loaded $method from $source$where$hint"
    }

    private fun <T> selectInCatalog(
        tab: Int,
        list: JList<T>,
        model: DefaultListModel<T>,
        matches: (T) -> Boolean,
    ): Boolean {
        val index = (0 until model.size()).firstOrNull { matches(model.getElementAt(it)) } ?: return false
        catalogTabs.selectedIndex = tab
        // Cleared first so the selection listener fires, and refills the detail
        // pane, even when this entry was already the selected one.
        list.clearSelection()
        list.selectedIndex = index
        list.ensureIndexIsVisible(index)
        return true
    }

    /**
     * Brings this tab to the front. Burp has no API for selecting a suite tab,
     * so this walks up the Swing hierarchy selecting each enclosing tab. Best
     * effort: if Burp's layout differs, the call is still loaded, just unseen.
     */
    private fun reveal() {
        onReveal(this)
        outerTabs.selectedIndex = 0
        try {
            var child: Component = component
            var parent = child.parent
            while (parent != null) {
                if (parent is JTabbedPane) {
                    val index = parent.indexOfComponent(child)
                    if (index >= 0) parent.selectedIndex = index
                }
                child = parent
                parent = parent.parent
            }
        } catch (ignored: Exception) {
            // Purely cosmetic.
        }
    }

    private fun shortLabel(call: CallSpec): String =
        if (call.label.length <= 40) call.label else call.label.take(37) + "..."

    private fun describeCall(call: CallSpec): String =
        if (call.label == call.method) call.method else "${call.method} ${shortLabel(call)}"

    // ------------------------------------------------------- burp editors

    private fun previewPanel(): JPanel {
        previewSource.addActionListener { refreshPreviewIfShown() }
        previewRefreshButton.addActionListener { refreshPreview() }

        val header = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        header.add(JLabel("Build from"))
        header.add(previewSource)
        header.add(previewRefreshButton)
        header.add(previewLabel)

        val panel = JPanel(BorderLayout())
        panel.minimumSize = Dimension(0, 0)
        panel.add(header, BorderLayout.NORTH)
        panel.add(previewEditor.uiComponent(), BorderLayout.CENTER)
        return panel
    }

    /**
     * Rebuilds the HTTP tab only while it is on screen and a session exists.
     * Selection events also fire while the catalog is being emptied on
     * disconnect, and a rebuild then would only put "Connect first" over the
     * status bar's real message.
     */
    private fun refreshPreviewIfShown() {
        if (requestTabs.selectedIndex != REQUEST_TAB_HTTP) return
        if (session == null) {
            previewEditor.request = HttpRequest.httpRequest()
            previewLabel.text = "Connect to build the request"
            return
        }
        refreshPreview()
    }

    /**
     * Rebuilds the HTTP tab from the editor: the exact request Send to would
     * hand over, in a Burp editor whose right-click menu reaches every Burp
     * tool and every installed extension.
     *
     * On demand rather than per keystroke. A half-typed body fails to parse on
     * most keystrokes, and each build takes a fresh request id.
     */
    private fun refreshPreview() {
        val spec: () -> CallSpec? = if (previewSource.selectedIndex == PREVIEW_RAW) ::rawSpec else ::catalogSpec
        val built = prepare(spec)
        if (built == null) {
            previewEditor.request = HttpRequest.httpRequest()
            previewLabel.text = statusLabel.text
            return
        }
        val (call, prepared) = built
        previewEditor.request = prepared.request
        previewLabel.text = "${describeCall(call)}. Right-click the request for Burp's tools and extensions"
    }

    private fun showPreview(source: Int) {
        previewSource.selectedIndex = source
        if (requestTabs.selectedIndex == REQUEST_TAB_HTTP) refreshPreview()
        else requestTabs.selectedIndex = REQUEST_TAB_HTTP
    }

    /** Fills the HTTP exchange tab, or empties it when there is nothing to show. */
    private fun showExchange(exchange: HttpRequestResponse?) {
        exchangeRequestEditor.request = exchange?.request() ?: HttpRequest.httpRequest()
        exchangeResponseEditor.response =
            exchange?.takeIf { it.hasResponse() }?.response() ?: HttpResponse.httpResponse()
    }

    // ----------------------------------------------------------- server info

    private fun onServerInfoPressed() {
        val active = session ?: return
        showServerInfo(active)
        statusLabel.text = "Showing the initialize response"
    }

    /**
     * Puts the initialize response in the response pane: decoded instructions
     * first, then the whole envelope, with its HTTP exchange in the Burp
     * editors. It is often the most revealing thing a server sends, and the
     * detail pane loses it on the first click anywhere in the catalog.
     */
    private fun showServerInfo(active: McpSession) {
        val info = active.serverInfo ?: return
        responseArea.text = buildString {
            append("initialize  ->  ").append(info.name)
            if (info.version.isNotEmpty()) append(' ').append(info.version)
            append("  |  protocol ").append(info.protocolVersion)
            append("  |  ").append(active.transportName).append("\n\n")
            if (info.instructions.isEmpty()) append("The server sent no instructions.\n\n")
            append(ResponseView.render(info.raw))
        }
        responseArea.caretPosition = 0
        responseTabs.selectedIndex = 0
        showExchange(info.exchange)
    }

    // -------------------------------------------------------- custom entries

    private fun currentKind(): CustomKind = when (catalogTabs.selectedIndex) {
        TAB_RESOURCES -> CustomKind.RESOURCE
        TAB_PROMPTS -> CustomKind.PROMPT
        else -> CustomKind.TOOL
    }

    /** The selected entry on the current tab and its index in [custom], when it is a custom one. */
    private fun selectedCustom(): Pair<CustomKind, Int>? {
        val kind = currentKind()
        val index = when (kind) {
            CustomKind.TOOL -> toolsList.selectedValue?.takeIf { it.custom }
                ?.let { selected -> custom.tools.indexOfFirst { it === selected } }
            CustomKind.RESOURCE -> resourcesList.selectedValue?.takeIf { it.custom }
                ?.let { selected -> custom.resources.indexOfFirst { it === selected } }
            CustomKind.PROMPT -> promptsList.selectedValue?.takeIf { it.custom }
                ?.let { selected -> custom.prompts.indexOfFirst { it === selected } }
        } ?: return null
        return if (index >= 0) Pair(kind, index) else null
    }

    private fun updateCustomButtons() {
        customNewButton.text = "New custom ${currentKind().noun}..."
        val selected = selectedCustom() != null
        customEditButton.isEnabled = selected
        customDeleteButton.isEnabled = selected
    }

    private fun onNewCustom(kind: CustomKind, prefill: JsonObject?) {
        val dialog = CustomEntryDialog(component, kind, prefill, editing = false)
        dialog.isVisible = true
        val raw = dialog.result ?: return
        if (!custom.add(kind, raw)) return
        custom.save()
        custom.notifyChanged()
        val index = custom.size(kind) - 1
        selectCustom(kind, index)
        statusLabel.text = "Saved custom ${kind.noun} ${custom.label(kind, index)}"
    }

    private fun onEditCustom() {
        val (kind, index) = selectedCustom() ?: return
        val dialog = CustomEntryDialog(component, kind, custom.raw(kind, index), editing = true)
        dialog.isVisible = true
        val raw = dialog.result ?: return
        if (!custom.set(kind, index, raw)) return
        custom.save()
        custom.notifyChanged()
        selectCustom(kind, index)
        statusLabel.text = "Updated custom ${kind.noun} ${custom.label(kind, index)}"
    }

    private fun onDeleteCustom() {
        val (kind, index) = selectedCustom() ?: return
        val label = custom.label(kind, index)
        val answer = JOptionPane.showConfirmDialog(
            component,
            "Delete the custom ${kind.noun} \"$label\"?",
            "Delete custom ${kind.noun}",
            JOptionPane.OK_CANCEL_OPTION,
        )
        if (answer != JOptionPane.OK_OPTION) return
        custom.remove(kind, index)
        custom.save()
        custom.notifyChanged()
        clearRequestPanes()
        statusLabel.text = "Deleted custom ${kind.noun} $label"
    }

    /** Opens New custom filled in from whatever the editor holds now. */
    private fun onSaveAsCustom() {
        val kind = currentKind()
        val prefill = JsonObject()
        if (kind == CustomKind.RESOURCE) {
            prefill.addProperty("uri", argumentArea.text.trim('\n', '\r'))
        } else {
            val name = if (kind == CustomKind.TOOL) toolsList.selectedValue?.name else promptsList.selectedValue?.name
            prefill.addProperty("name", name.orEmpty())
            val arguments = try {
                Json.parseObject(argumentArea.text.trim().ifEmpty { "{}" })
            } catch (e: Exception) {
                JsonObject()
            }
            prefill.add("arguments", arguments)
        }
        onNewCustom(kind, prefill)
    }

    private fun selectCustom(kind: CustomKind, index: Int) {
        when (kind) {
            CustomKind.TOOL -> {
                val entry = custom.tools[index]
                selectInCatalog(TAB_TOOLS, toolsList, toolsModel) { it === entry }
            }
            CustomKind.RESOURCE -> {
                val entry = custom.resources[index]
                selectInCatalog(TAB_RESOURCES, resourcesList, resourcesModel) { it === entry }
            }
            CustomKind.PROMPT -> {
                val entry = custom.prompts[index]
                selectInCatalog(TAB_PROMPTS, promptsList, promptsModel) { it === entry }
            }
        }
        updateCustomButtons()
    }

    /** New, Edit and Delete for one catalog list's right-click menu. */
    private fun <T> customMenuItems(kind: CustomKind, isCustom: (T) -> Boolean): (JPopupMenu, T?) -> Unit =
        { menu, item ->
            val selected = item != null && isCustom(item)
            menu.addSeparator()
            menu.add(menuItem("New custom ${kind.noun}...") { onNewCustom(kind, null) })
            menu.add(menuItem("Edit custom ${kind.noun}...", selected) { onEditCustom() })
            menu.add(menuItem("Delete custom ${kind.noun}", selected) { onDeleteCustom() })
        }

    // ------------------------------------------------------- right-click menus

    /**
     * Right-click menus for the tab's own Swing components. The HTTP tabs are
     * Burp editors and bring Burp's menu with them, so they are left alone.
     * Every menu is built as it opens, so what is enabled matches the session
     * and the selection at that moment.
     */
    private fun attachContextMenus() {
        attachCatalogMenu(
            toolsList, "Copy tool name", { it.name }, { it.raw }, ::onToolSelected,
            customMenuItems<McpTool>(CustomKind.TOOL) { it.custom },
        )
        attachCatalogMenu(
            resourcesList, "Copy URI", { it.uri }, { it.raw }, null,
            customMenuItems<McpResource>(CustomKind.RESOURCE) { it.custom },
        )
        attachCatalogMenu(
            promptsList, "Copy prompt name", { it.name }, { it.raw }, ::onPromptSelected,
            customMenuItems<McpPrompt>(CustomKind.PROMPT) { it.custom },
        )

        onRightClick(argumentArea) {
            val menu = JPopupMenu()
            addSendItems(menu, ::catalogSpec)

            val raw = JMenu("Send as raw method")
            raw.isEnabled = rawMethodField.text.isNotBlank()
            addSendItems(raw, ::rawSpec)
            raw.addSeparator()
            raw.add(menuItem("Show as HTTP request") { showPreview(PREVIEW_RAW) })
            menu.add(raw)
            menu.add(lastRequestItem())

            menu.addSeparator()
            menu.add(menuItem("Show as HTTP request") { showPreview(PREVIEW_CATALOG) })
            menu.add(menuItem("Save as custom ${currentKind().noun}...") { onSaveAsCustom() })
            // Enabled only for something that looks like JSON. On the Resources
            // tab this box holds a bare URI, which Gson's lenient parser would
            // happily turn into a quoted string.
            val looksLikeJson = argumentArea.text.trimStart().let { it.startsWith("{") || it.startsWith("[") }
            menu.add(menuItem("Format JSON", looksLikeJson) { formatArguments() })
            menu.addSeparator()
            textMenu(argumentArea, menu)
        }

        onRightClick(responseArea) {
            val menu = JPopupMenu()
            menu.add(menuItem("Send to Comparer (response)", responseArea.text.isNotBlank()) { onComparerPressed() })
            menu.add(lastRequestItem())
            menu.addSeparator()
            menu.add(menuItem("Show HTTP exchange") { responseTabs.selectedIndex = RESPONSE_TAB_EXCHANGE })
            menu.addSeparator()
            textMenu(responseArea, menu)
        }

        onRightClick(detailArea) {
            val menu = textMenu(detailArea)
            menu.addSeparator()
            menu.add(menuItem("Show server info", session != null) { onServerInfoPressed() })
            menu
        }
        onRightClick(rawMethodField) {
            val menu = JPopupMenu()
            addSendItems(menu, ::rawSpec)
            menu.add(lastRequestItem())
            menu.addSeparator()
            menu.add(menuItem("Show as HTTP request", rawMethodField.text.isNotBlank()) { showPreview(PREVIEW_RAW) })
            menu.addSeparator()
            textMenu(rawMethodField, menu)
        }

        onRightClick(logArea) {
            val menu = textMenu(logArea)
            menu.addSeparator()
            menu.add(menuItem("Clear log") { logArea.text = "" })
            menu
        }
    }

    private fun <T> attachCatalogMenu(
        list: JList<T>,
        copyLabel: String,
        copyValue: (T) -> String,
        declaration: (T) -> JsonObject,
        reset: (() -> Unit)?,
        extras: (JPopupMenu, T?) -> Unit = { _, _ -> },
    ) {
        onRightClick(list, before = { point -> selectRowAt(list, point) }) {
            val item: T? = list.selectedValue
            val menu = JPopupMenu()
            addSendItems(menu, ::catalogSpec)
            menu.add(menuItem("Show as HTTP request", item != null) { showPreview(PREVIEW_CATALOG) })
            menu.addSeparator()
            menu.add(menuItem(copyLabel, item != null) { item?.let { copyToClipboard(copyValue(it)) } })
            menu.add(
                menuItem("Copy declaration as JSON", item != null) {
                    item?.let { copyToClipboard(Json.show(declaration(it))) }
                }
            )
            if (reset != null) {
                menu.addSeparator()
                menu.add(menuItem("Reset arguments to the schema skeleton", item != null) { reset() })
            }
            extras(menu, item)
            menu
        }
    }

    /**
     * Swing does not move a list's selection on right-click, so without this
     * the menu would act on whichever row was selected before, not the one
     * under the pointer.
     */
    private fun <T> selectRowAt(list: JList<T>, point: Point) {
        val index = list.locationToIndex(point)
        if (index < 0) return
        val bounds = list.getCellBounds(index, index) ?: return
        if (bounds.contains(point) && list.selectedIndex != index) list.selectedIndex = index
    }

    /**
     * Opens [menu] on a right-click. Checked on both press and release because
     * the popup trigger is a press on macOS and Linux and a release on Windows.
     */
    private fun onRightClick(target: JComponent, before: (Point) -> Unit = {}, menu: () -> JPopupMenu) {
        target.addMouseListener(object : MouseAdapter() {
            override fun mousePressed(e: MouseEvent) = maybeShow(e)
            override fun mouseReleased(e: MouseEvent) = maybeShow(e)

            private fun maybeShow(e: MouseEvent) {
                if (!e.isPopupTrigger) return
                before(e.point)
                menu().show(e.component, e.x, e.y)
            }
        })
    }

    /** Cut, copy, paste and select all, added to [menu] or to a new one. */
    private fun textMenu(field: JTextComponent, menu: JPopupMenu = JPopupMenu()): JPopupMenu {
        val selected = field.selectionStart != field.selectionEnd
        if (field.isEditable) menu.add(menuItem("Cut", selected) { field.cut() })
        menu.add(menuItem("Copy", selected) { field.copy() })
        if (field.isEditable) menu.add(menuItem("Paste") { field.paste() })
        menu.add(menuItem("Copy all", field.document.length > 0) { copyToClipboard(field.text) })
        menu.add(
            menuItem("Select all") {
                field.requestFocusInWindow()
                field.selectAll()
            }
        )
        return menu
    }

    private fun formatArguments() {
        val body = argumentArea.text.trim()
        if (body.isEmpty()) return
        try {
            argumentArea.text = Json.show(Json.parse(body))
            argumentArea.caretPosition = 0
        } catch (e: Exception) {
            warn("Not valid JSON: ${e.message}")
        }
    }

    private fun copyToClipboard(text: String) {
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
    }

    // ---------------------------------------------------------------- helpers

    /** Shows [message] in the status bar and yields null, for early returns. */
    private fun <T> refuse(message: String): T? {
        warn(message)
        return null
    }

    private fun parseArguments(): JsonObject? {
        val body = argumentArea.text.trim()
        if (body.isEmpty()) return JsonObject()
        return try {
            Json.parseObject(body)
        } catch (e: Exception) {
            warn("Arguments are not a JSON object: ${e.message}")
            null
        }
    }

    /** JLabel has no notion of line breaks, so keep the status bar to one. */
    private fun firstLine(message: String?): String {
        if (message.isNullOrBlank()) return "connection failed"
        val line = message.lineSequence().first().trim()
        return if (line.length <= 160) line else line.take(157) + "..."
    }

    private fun warn(message: String) {
        statusLabel.text = message
    }

    private fun log(line: String) {
        SwingUtilities.invokeLater {
            logArea.append(line)
            logArea.append("\n")
            trimLog()
            logArea.caretPosition = logArea.document.length
        }
        api.logging().logToOutput("[${title()}] $line")
    }

    /**
     * Keeps the Log tab bounded.
     *
     * A long engagement against a chatty server otherwise grows this document
     * without limit inside Burp's own heap. Nothing is lost that matters: every
     * line went to the extension output stream on the way in.
     */
    private fun trimLog() {
        val document = logArea.document
        if (document.length <= LOG_MAX_CHARS) return
        try {
            document.remove(0, document.length - LOG_KEEP_CHARS)
        } catch (ignored: Exception) {
            // A failed trim is not worth interrupting the log for.
        }
    }

    // ---------------------------------------------------- connection strip

    /** A name the operator gave this tab, which replaces the automatic one. */
    private var customName: String? = null

    /**
     * The strip's name for this tab. As in Repeater, a fresh tab is just its
     * number; once it has a server, the server's name follows, so two tabs
     * on one server stay told apart. A name the operator gave wins outright.
     */
    fun title(): String {
        customName?.let { return it }
        val name = session?.serverInfo?.name?.takeIf { it.isNotBlank() && it != "unknown" }
            ?: attemptedUrl?.let { hostOf(it) }
            ?: return number.toString()
        return "$number · $name"
    }

    /** Renames the tab. Blank goes back to the automatic name. */
    fun rename(name: String?) {
        customName = name?.trim()?.takeIf { it.isNotEmpty() }
        onTitleChanged(this)
    }

    val isConnected: Boolean
        get() = session != null

    /**
     * The configuration a new tab opened from this one should start from: the
     * live session's when there is one, since that is what actually connected.
     */
    fun currentConfig(): ConnectionConfig = session?.config ?: pendingConfig

    fun openNewConnectionDialog() {
        if (session == null) onNewConnectionPressed()
    }

    /** What identifies this tab's live session, for [ConnectionRouter]; null while disconnected. */
    fun routingTarget(): ConnectionRouter.Target? {
        val active = session ?: return null
        return ConnectionRouter.Target(
            sessionId = active.currentSessionId(),
            endpoints = listOfNotNull(active.messageEndpoint(), active.config.url),
        )
    }

    private fun hostOf(url: String): String? = try {
        val uri = URI(url)
        uri.host?.let { host -> if (uri.port != -1) "$host:${uri.port}" else host }
    } catch (e: Exception) {
        null
    }

    /**
     * Closes this tab's connection without holding up the event thread: the
     * worker is interrupted, so an in-flight call does not delay the close,
     * and the teardown runs on a thread of its own.
     */
    fun close() {
        custom.removeListener(customListener)
        val closing = session
        session = null
        worker.shutdownNow()
        if (closing != null) {
            val thread = Thread({ closing.disconnect() }, "mcploit-close-$number")
            thread.isDaemon = true
            thread.start()
        }
    }

    /** Extension unload: disconnect now, on the calling thread. */
    fun shutdown() {
        custom.removeListener(customListener)
        session?.disconnect()
        session = null
        worker.shutdownNow()
    }
}
