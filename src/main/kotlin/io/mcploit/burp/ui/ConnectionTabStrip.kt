package io.mcploit.burp.ui

import java.awt.BasicStroke
import java.awt.Color
import java.awt.Dimension
import java.awt.Font
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.Rectangle
import java.awt.RenderingHints
import java.awt.Toolkit
import java.awt.event.FocusAdapter
import java.awt.event.FocusEvent
import java.awt.event.KeyEvent
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.awt.geom.Area
import java.awt.geom.Line2D
import java.awt.geom.RoundRectangle2D
import javax.swing.JComponent
import javax.swing.JTextField
import javax.swing.KeyStroke
import javax.swing.SwingUtilities
import javax.swing.ToolTipManager
import javax.swing.UIManager

/**
 * Repeater's tab strip, drawn to match it rather than left to Swing's tab
 * pane, which cannot draw boxed tabs.
 *
 * Every measurement below was taken from Repeater itself, in pixels: boxed
 * tabs 26 tall with 4px corners and 6px gaps, at least 46 wide, an orange
 * underline 3px deep on the selected tab, the close cross on the selected and
 * hovered tab only, a 13px `+` 11px after the last tab, and a 1px separator
 * along the bottom. In Burp's dark theme the colours are Repeater's own; in
 * the light theme the same steps are taken from the theme's own colours.
 *
 * The strip only draws and reports clicks. What a click does is up to
 * [Listener], which [McploitTab] implements.
 */
class ConnectionTabStrip(
    private val listener: Listener,
    /** Burp's own interface font, so tab names are set exactly as Repeater's are. */
    private val burpFont: () -> Font? = { null },
) : JComponent() {

    interface Listener {
        fun tabSelected(index: Int)
        fun tabClosed(index: Int)
        fun tabRenamed(index: Int, name: String)
        fun tabMenu(index: Int, event: MouseEvent)
        fun addPressed()
    }

    var titles: List<String> = emptyList()
        set(value) {
            field = value
            relayout()
        }

    var selectedIndex: Int = -1
        set(value) {
            field = value
            relayout()
        }

    private var hovered = -1
    private var hoveredClose = -1
    private var hoveredPlus = false
    private var pressedClose = -1
    private var editor: JTextField? = null

    private class Tab(val box: Rectangle, val close: Rectangle?, val text: Rectangle)

    private var tabs: List<Tab> = emptyList()
    private var plus = Rectangle()

    init {
        layout = null
        isOpaque = true
        isFocusable = false
        ToolTipManager.sharedInstance().registerComponent(this)

        val mouse = object : MouseAdapter() {
            override fun mouseMoved(e: MouseEvent) = track(e)
            override fun mouseDragged(e: MouseEvent) = track(e)

            override fun mouseExited(e: MouseEvent) {
                setHover(-1, -1, false)
            }

            override fun mousePressed(e: MouseEvent) {
                if (e.isPopupTrigger) return showMenu(e)
                if (!SwingUtilities.isLeftMouseButton(e)) return
                if (plus.contains(e.point)) return listener.addPressed()
                val index = tabAt(e.x, e.y)
                if (index < 0) return
                if (tabs[index].close?.contains(e.point) == true) {
                    pressedClose = index
                    repaint()
                    return
                }
                // As in Repeater, a press selects; the click need not finish.
                if (index != selectedIndex) listener.tabSelected(index)
            }

            override fun mouseReleased(e: MouseEvent) {
                if (e.isPopupTrigger) return showMenu(e)
                val index = pressedClose
                pressedClose = -1
                if (index >= 0 && index < tabs.size && tabs[index].close?.contains(e.point) == true) {
                    listener.tabClosed(index)
                } else {
                    repaint()
                }
            }

            override fun mouseClicked(e: MouseEvent) {
                if (e.clickCount != 2 || !SwingUtilities.isLeftMouseButton(e)) return
                val index = tabAt(e.x, e.y)
                if (index >= 0 && tabs[index].close?.contains(e.point) != true) startRename(index)
            }
        }
        addMouseListener(mouse)
        addMouseMotionListener(mouse)
    }

    // ---------------------------------------------------------- queries

    /** Where tab [index] is drawn, for tests and for placing the rename editor. */
    fun tabBounds(index: Int): Rectangle? = tabs.getOrNull(index)?.box?.let { Rectangle(it) }

    /** Where tab [index]'s close cross is, or null while it is hidden. */
    fun closeBounds(index: Int): Rectangle? = tabs.getOrNull(index)?.close?.let { Rectangle(it) }

    fun plusBounds(): Rectangle = Rectangle(plus)

    fun isRenaming(): Boolean = editor != null

    /** The rename editor while one is open, for tests. */
    fun renameEditor(): JTextField? = editor

    override fun getToolTipText(event: MouseEvent): String? = when {
        plus.contains(event.point) -> "New connection"
        tabs.any { it.close?.contains(event.point) == true } -> "Close tab"
        else -> null
    }

    // ----------------------------------------------------------- layout

    /**
     * Places every tab for the current width. Tabs that do not fit wrap onto
     * another row, so none is ever out of reach.
     */
    private fun relayout() {
        val metrics = getFontMetrics(tabFont())
        val available = if (width > 0) width else Int.MAX_VALUE
        val placed = ArrayList<Tab>(titles.size)
        var x = MARGIN_LEFT
        var y = TOP

        titles.forEachIndexed { index, title ->
            val textWidth = metrics.stringWidth(title)
            val withClose = index == selectedIndex || index == hovered
            val w = if (withClose) {
                maxOf(MIN_WIDTH, CLOSE_TEXT_PAD + textWidth + CLOSE_GAP + CLOSE_SIZE + CLOSE_RIGHT)
            } else {
                maxOf(MIN_WIDTH, PAD + textWidth + PAD)
            }
            if (x > MARGIN_LEFT && x + w > available - MARGIN_LEFT) {
                x = MARGIN_LEFT
                y += TAB_HEIGHT + ROW_GAP
            }
            val box = Rectangle(x, y, w, TAB_HEIGHT)
            val close = if (withClose) {
                Rectangle(x + w - CLOSE_RIGHT - CLOSE_SIZE, y + (TAB_HEIGHT - CLOSE_SIZE) / 2, CLOSE_SIZE, CLOSE_SIZE)
            } else {
                null
            }
            val textRight = close?.let { it.x - CLOSE_GAP } ?: (x + w)
            placed.add(Tab(box, close, Rectangle(x, y, textRight - x, TAB_HEIGHT)))
            x += w + GAP
        }

        var plusX = if (placed.isEmpty()) MARGIN_LEFT else placed.last().box.let { it.x + it.width } + PLUS_GAP
        var plusRowY = y
        if (plusX + PLUS_SIZE > available - MARGIN_LEFT && placed.isNotEmpty()) {
            plusX = MARGIN_LEFT
            plusRowY += TAB_HEIGHT + ROW_GAP
        }
        plus = Rectangle(plusX, plusRowY + (TAB_HEIGHT - PLUS_SIZE) / 2, PLUS_SIZE, PLUS_SIZE)
        tabs = placed

        val height = plusRowY + TAB_HEIGHT + BOTTOM_GAP + 2
        if (preferredSize.height != height) {
            preferredSize = Dimension(0, height)
            revalidate()
        }
        editor?.let { field -> tabs.getOrNull(editingIndex)?.let { field.bounds = it.box } }
        repaint()
    }

    override fun setBounds(x: Int, y: Int, width: Int, height: Int) {
        val resized = width != this.width
        super.setBounds(x, y, width, height)
        if (resized) relayout()
    }

    // -------------------------------------------------------------- mouse

    private fun tabAt(x: Int, y: Int): Int = tabs.indexOfFirst { it.box.contains(x, y) }

    private fun track(e: MouseEvent) {
        val index = tabAt(e.x, e.y)
        val onClose = if (index >= 0 && tabs[index].close?.contains(e.point) == true) index else -1
        setHover(index, onClose, plus.contains(e.point))
    }

    private fun setHover(index: Int, close: Int, onPlus: Boolean) {
        if (index == hovered && close == hoveredClose && onPlus == hoveredPlus) return
        val widthMayChange = index != hovered
        hovered = index
        hoveredClose = close
        hoveredPlus = onPlus
        if (widthMayChange) relayout() else repaint()
    }

    private fun showMenu(e: MouseEvent) {
        val index = tabAt(e.x, e.y)
        if (index >= 0) listener.tabMenu(index, e)
    }

    // ------------------------------------------------------------- rename

    private var editingIndex = -1

    /** Edits tab [index]'s name in place, as Repeater does: Enter or clicking away keeps it, Esc does not. */
    fun startRename(index: Int) {
        if (editor != null || index !in titles.indices) return
        val original = titles[index]
        val field = JTextField(original)
        editor = field
        editingIndex = index

        var finished = false
        fun finish(keep: Boolean) {
            if (finished) return
            finished = true
            remove(field)
            editor = null
            editingIndex = -1
            repaint()
            // Unchanged text is not a rename, or the automatic name would be
            // frozen at whatever it happened to be when the editor opened.
            if (keep && field.text.trim() != original) listener.tabRenamed(index, field.text)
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

        add(field)
        tabs.getOrNull(index)?.let { field.bounds = it.box }
        field.selectAll()
        field.requestFocusInWindow()
        repaint()
    }

    // ------------------------------------------------------------ painting

    override fun paintComponent(graphics: Graphics) {
        val g = graphics.create() as Graphics2D
        try {
            val colours = palette()
            g.color = colours.background
            g.fillRect(0, 0, width, height)

            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE)
            (Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints") as? Map<*, *>)
                ?.let { g.addRenderingHints(it) }

            g.font = tabFont()
            val metrics = g.fontMetrics

            tabs.forEachIndexed { index, tab ->
                val box = tab.box
                val shape = RoundRectangle2D.Float(
                    box.x.toFloat(), box.y.toFloat(), box.width.toFloat(), box.height.toFloat(), ARC, ARC,
                )
                g.color = if (index == hovered && index != selectedIndex) colours.tabHover else colours.tab
                g.fill(shape)

                if (index == selectedIndex) {
                    // The underline is the bottom of the tab's own rounded
                    // shape, filled rather than clipped so its corners are
                    // antialiased like the rest of the tab.
                    val underline = Area(shape)
                    underline.intersect(
                        Area(Rectangle(box.x, box.y + box.height - UNDERLINE, box.width, UNDERLINE))
                    )
                    g.color = ACCENT
                    g.fill(underline)
                }

                if (index != editingIndex) {
                    val title = titles[index]
                    val textX = tab.text.x + (tab.text.width - metrics.stringWidth(title)) / 2
                    val textY = box.y + (box.height - metrics.height) / 2 + metrics.ascent
                    g.color = colours.text
                    g.drawString(title, textX, textY)
                }

                tab.close?.let { cross ->
                    g.color = if (index == hoveredClose || index == pressedClose) colours.textHover else colours.text
                    g.stroke = BasicStroke(CROSS_STROKE, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER)
                    val near = CROSS_INSET
                    val far = CLOSE_SIZE - CROSS_INSET
                    g.draw(Line2D.Double(cross.x + near, cross.y + near, cross.x + far, cross.y + far))
                    g.draw(Line2D.Double(cross.x + far, cross.y + near, cross.x + near, cross.y + far))
                }
            }

            g.color = if (hoveredPlus) colours.textHover else colours.text
            g.stroke = BasicStroke(PLUS_STROKE, BasicStroke.CAP_ROUND, BasicStroke.JOIN_MITER)
            val centreX = plus.x + PLUS_SIZE / 2.0
            val centreY = plus.y + PLUS_SIZE / 2.0
            g.draw(Line2D.Double(centreX - PLUS_ARM, centreY, centreX + PLUS_ARM, centreY))
            g.draw(Line2D.Double(centreX, centreY - PLUS_ARM, centreX, centreY + PLUS_ARM))

            g.color = colours.separator
            g.fillRect(0, height - 2, width, 1)
        } finally {
            g.dispose()
        }
    }

    private fun tabFont(): Font = burpFont() ?: UIManager.getFont("Label.font") ?: font ?: Font(Font.DIALOG, Font.PLAIN, 12)

    private class Palette(
        val background: Color,
        val tab: Color,
        val tabHover: Color,
        val separator: Color,
        val text: Color,
        val textHover: Color,
    )

    /**
     * Repeater's own colours in Burp's dark theme. In a light theme the same
     * steps are taken from the theme's background toward its text colour, the
     * proportions the dark colours stand in.
     */
    private fun palette(): Palette {
        val background = UIManager.getColor("Panel.background") ?: DARK_BACKGROUND
        if (luminance(background) < 0.5) {
            return Palette(DARK_BACKGROUND, DARK_TAB, DARK_TAB_HOVER, DARK_SEPARATOR, DARK_TEXT, Color.WHITE)
        }
        val text = UIManager.getColor("Label.foreground") ?: Color.BLACK
        return Palette(
            background = background,
            tab = mix(background, text, 0.109),
            tabHover = mix(background, text, 0.16),
            separator = mix(background, text, 0.218),
            text = text,
            textHover = Color.BLACK,
        )
    }

    private fun luminance(c: Color): Double = (0.2126 * c.red + 0.7152 * c.green + 0.0722 * c.blue) / 255.0

    private fun mix(from: Color, to: Color, amount: Double): Color = Color(
        (from.red + (to.red - from.red) * amount).toInt(),
        (from.green + (to.green - from.green) * amount).toInt(),
        (from.blue + (to.blue - from.blue) * amount).toInt(),
    )

    private companion object {
        // Geometry, in pixels, as measured from Repeater.
        const val TOP = 10
        const val TAB_HEIGHT = 26
        const val MARGIN_LEFT = 9
        const val GAP = 6
        const val ROW_GAP = 6
        const val MIN_WIDTH = 46
        const val PAD = 18
        const val CLOSE_TEXT_PAD = 17
        const val CLOSE_GAP = 4
        const val CLOSE_SIZE = 8
        const val CLOSE_RIGHT = 9
        const val UNDERLINE = 3
        const val ARC = 8f
        const val PLUS_GAP = 11
        const val PLUS_SIZE = 13
        const val BOTTOM_GAP = 10

        // The cross and plus strokes, fitted to Repeater's pixels.
        const val CROSS_STROKE = 1.1f
        const val CROSS_INSET = 0.3
        const val PLUS_STROKE = 1.6f
        const val PLUS_ARM = 5.5

        // Repeater's colours in Burp's dark theme.
        val DARK_BACKGROUND = Color(0x32, 0x33, 0x34)
        val DARK_TAB = Color(0x42, 0x42, 0x44)
        val DARK_TAB_HOVER = Color(0x4B, 0x4C, 0x4E)
        val DARK_SEPARATOR = Color(0x52, 0x52, 0x55)
        val DARK_TEXT = Color(0xC5, 0xC7, 0xC8)

        /** Burp's orange, the selected tab's underline. */
        val ACCENT = Color(0xFF, 0x66, 0x33)
    }
}
