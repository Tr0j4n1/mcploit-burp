package io.mcploit.burp.ui

import com.google.gson.JsonObject
import io.mcploit.burp.mcp.CustomCatalog
import io.mcploit.burp.mcp.CustomKind
import io.mcploit.burp.mcp.Json
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Insets
import java.awt.event.KeyEvent
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JComponent
import javax.swing.JDialog
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JTextArea
import javax.swing.JTextField
import javax.swing.KeyStroke
import javax.swing.SwingUtilities

/**
 * Creates or edits one custom tool, resource or prompt.
 *
 * [initial] is a definition in [CustomCatalog]'s shape, or null for an empty
 * form. [result] holds the edited definition once OK is pressed, and stays
 * null when the dialog is cancelled.
 */
class CustomEntryDialog(
    parent: Component,
    private val kind: CustomKind,
    initial: JsonObject?,
    editing: Boolean,
) : JDialog(
    SwingUtilities.getWindowAncestor(parent),
    (if (editing) "Edit custom " else "New custom ") + kind.noun,
    java.awt.Dialog.ModalityType.APPLICATION_MODAL,
) {

    private val primaryField = JTextField(
        Json.str(initial, if (kind == CustomKind.RESOURCE) "uri" else "name"),
        40,
    )
    private val nameField = JTextField(Json.str(initial, "name"), 40)
    private val descriptionField = JTextField(Json.str(initial, "description"), 40)
    private val mimeField = JTextField(Json.str(initial, "mimeType"), 20)
    private val argumentsArea = JTextArea(
        Json.show(if (initial == null) JsonObject() else CustomCatalog.arguments(initial)),
        10,
        50,
    )
    private val errorLabel = JLabel(" ")

    /** Null when the user cancelled. */
    var result: JsonObject? = null
        private set

    init {
        argumentsArea.font = Font(Font.MONOSPACED, Font.PLAIN, 12)
        errorLabel.foreground = Color(0xC0, 0x30, 0x30)

        val form = JPanel(GridBagLayout())
        form.border = BorderFactory.createEmptyBorder(10, 12, 4, 12)
        var row = 0

        val help = JLabel(
            when (kind) {
                CustomKind.TOOL ->
                    "<html>Sent as <b>tools/call</b> under this name, whether or not the server lists it.<br>" +
                        "The arguments are what the editor starts with; change them before each send.</html>"
                CustomKind.RESOURCE ->
                    "<html>Read with <b>resources/read</b>. Write <b>{placeholders}</b> for parts you will<br>" +
                        "fill in before sending.</html>"
                CustomKind.PROMPT ->
                    "<html>Fetched with <b>prompts/get</b> under this name, whether or not the server<br>" +
                        "lists it. MCP prompt arguments are strings.</html>"
            }
        )
        form.add(help, constraints(0, row++, width = 2))

        form.add(JLabel(if (kind == CustomKind.RESOURCE) "URI" else "Name"), constraints(0, row))
        form.add(primaryField, constraints(1, row++, fill = true))

        if (kind == CustomKind.RESOURCE) {
            form.add(JLabel("Name"), constraints(0, row))
            form.add(nameField, constraints(1, row++, fill = true))
        }

        form.add(JLabel("Description"), constraints(0, row))
        form.add(descriptionField, constraints(1, row++, fill = true))

        if (kind == CustomKind.RESOURCE) {
            form.add(JLabel("MIME type"), constraints(0, row))
            form.add(mimeField, constraints(1, row++))
        } else {
            form.add(JLabel("Arguments"), constraints(0, row, anchorTop = true))
            val scroll = JScrollPane(argumentsArea)
            scroll.preferredSize = Dimension(480, 200)
            form.add(scroll, constraints(1, row++, fill = true, grow = true))
        }

        val ok = JButton("Save")
        val cancel = JButton("Cancel")
        ok.addActionListener { onSave() }
        cancel.addActionListener { dispose() }

        val buttons = JPanel(FlowLayout(FlowLayout.RIGHT))
        buttons.add(errorLabel)
        buttons.add(ok)
        buttons.add(cancel)

        contentPane.layout = BorderLayout()
        contentPane.add(form, BorderLayout.CENTER)
        contentPane.add(buttons, BorderLayout.SOUTH)

        rootPane.defaultButton = ok
        rootPane.registerKeyboardAction(
            { dispose() },
            KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
            JComponent.WHEN_IN_FOCUSED_WINDOW,
        )

        pack()
        setLocationRelativeTo(parent)
    }

    private fun onSave() {
        val raw = JsonObject()

        if (kind == CustomKind.RESOURCE) {
            // Only line breaks are stripped. A trailing space can be the point
            // of the URI, as it is in a payload typed out literally.
            val uri = primaryField.text.trim('\n', '\r')
            if (uri.isBlank()) return fail("Enter a URI")
            raw.addProperty("uri", uri)
            raw.addProperty("name", nameField.text.trim())
            raw.addProperty("description", descriptionField.text.trim())
            raw.addProperty("mimeType", mimeField.text.trim())
        } else {
            val name = primaryField.text.trim()
            if (name.isEmpty()) return fail("Enter a name")
            val text = argumentsArea.text.trim()
            val arguments = if (text.isEmpty()) {
                JsonObject()
            } else {
                try {
                    Json.parseObject(text)
                } catch (e: Exception) {
                    return fail("Arguments must be a JSON object")
                }
            }
            raw.addProperty("name", name)
            raw.addProperty("description", descriptionField.text.trim())
            raw.add("arguments", arguments)
        }

        result = raw
        dispose()
    }

    private fun fail(message: String) {
        errorLabel.text = message
    }

    private fun constraints(
        x: Int,
        y: Int,
        width: Int = 1,
        fill: Boolean = false,
        grow: Boolean = false,
        anchorTop: Boolean = false,
    ): GridBagConstraints {
        val c = GridBagConstraints()
        c.gridx = x
        c.gridy = y
        c.gridwidth = width
        c.insets = Insets(4, 4, 4, 4)
        c.anchor = if (anchorTop) GridBagConstraints.NORTHWEST else GridBagConstraints.WEST
        c.fill = when {
            grow -> GridBagConstraints.BOTH
            fill -> GridBagConstraints.HORIZONTAL
            else -> GridBagConstraints.NONE
        }
        c.weightx = if (fill || grow) 1.0 else 0.0
        c.weighty = if (grow) 1.0 else 0.0
        return c
    }
}
