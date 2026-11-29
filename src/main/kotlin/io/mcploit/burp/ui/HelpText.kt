package io.mcploit.burp.ui

import javax.swing.BorderFactory
import javax.swing.JTextArea
import javax.swing.UIManager

/**
 * Explanatory text for a panel or dialog, one argument per line.
 *
 * Deliberately not an `<html>` label. Burp switches off HTML rendering in
 * Swing components, as a guard against markup injected into labels, so HTML
 * text shows its tags verbatim inside Burp. The lines are laid out as written
 * instead, in the theme's label font and colour, and cannot be selected or
 * edited.
 */
internal fun helpText(vararg lines: String): JTextArea {
    val area = JTextArea(lines.joinToString("\n"))
    area.isEditable = false
    area.isFocusable = false
    area.isOpaque = false
    area.lineWrap = false
    area.highlighter = null
    area.border = BorderFactory.createEmptyBorder()
    UIManager.getFont("Label.font")?.let { area.font = it }
    UIManager.getColor("Label.foreground")?.let { area.foreground = it }
    return area
}
