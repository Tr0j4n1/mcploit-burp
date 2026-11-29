package io.mcploit.burp.mcp

import burp.api.montoya.persistence.Preferences
import com.google.gson.JsonArray
import com.google.gson.JsonObject

/** The three kinds of catalog entry an operator can define. */
enum class CustomKind(val noun: String) {
    TOOL("tool"),
    RESOURCE("resource"),
    PROMPT("prompt"),
}

/**
 * Tools, resources and prompts the operator defines, shown alongside what the
 * server lists.
 *
 * A server does not have to list everything it will serve. A tool left out of
 * tools/list may still run when called by name, a resource may be readable at
 * a URI no listing mentions, and a prompt may answer to a name nobody
 * advertised. A custom entry is sent exactly like a listed one, so Send, Send
 * to and the HTTP preview all work on it.
 *
 * Entries are saved in Burp's preferences rather than the project, so they
 * survive reconnects and restarts and are offered for every server.
 *
 * Each entry's `raw` object is its definition, in the shape the dialog edits:
 *   tool      {"name", "description", "arguments": {...}}
 *   resource  {"uri", "name", "description", "mimeType"}
 *   prompt    {"name", "description", "arguments": {...}}
 */
class CustomCatalog(
    private val store: Preferences?,
    private val log: (String) -> Unit,
) {

    val tools = mutableListOf<McpTool>()
    val resources = mutableListOf<McpResource>()
    val prompts = mutableListOf<McpPrompt>()

    /** One per open connection, so an edit in one tab shows in all of them. */
    private val listeners = mutableListOf<() -> Unit>()

    fun addListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    fun removeListener(listener: () -> Unit) {
        listeners.remove(listener)
    }

    /** Tells every open connection to re-render after an add, edit or delete. */
    fun notifyChanged() {
        listeners.toList().forEach { it() }
    }

    fun load() {
        val text = try {
            store?.getString(KEY)
        } catch (e: Exception) {
            log("[custom] could not read saved entries: ${describe(e)}")
            null
        } ?: return

        val root = try {
            Json.parseObject(text)
        } catch (e: Exception) {
            log("[custom] ignoring unreadable saved entries: ${describe(e)}")
            return
        }

        for (kind in CustomKind.values()) {
            val array = root.get(key(kind)) as? JsonArray ?: continue
            array.forEach { element ->
                if (element.isJsonObject) add(kind, element.asJsonObject)
            }
        }
    }

    fun save() {
        val root = JsonObject()
        for (kind in CustomKind.values()) {
            val array = JsonArray()
            for (index in 0 until size(kind)) array.add(raw(kind, index).deepCopy())
            root.add(key(kind), array)
        }
        try {
            store?.setString(KEY, Json.compact.toJson(root))
        } catch (e: Exception) {
            // Losing persistence costs the entries at the next restart, not
            // now, so say so rather than fail the edit that triggered it.
            log("[custom] could not save entries: ${describe(e)}")
        }
    }

    fun size(kind: CustomKind): Int = when (kind) {
        CustomKind.TOOL -> tools.size
        CustomKind.RESOURCE -> resources.size
        CustomKind.PROMPT -> prompts.size
    }

    fun raw(kind: CustomKind, index: Int): JsonObject = when (kind) {
        CustomKind.TOOL -> tools[index].raw
        CustomKind.RESOURCE -> resources[index].raw
        CustomKind.PROMPT -> prompts[index].raw
    }

    /** The name, or for a resource the URI, that the entry is listed under. */
    fun label(kind: CustomKind, index: Int): String = when (kind) {
        CustomKind.TOOL -> tools[index].name
        CustomKind.RESOURCE -> resources[index].uri
        CustomKind.PROMPT -> prompts[index].name
    }

    /** Adds a definition; false when it lacks the name or URI it needs. */
    fun add(kind: CustomKind, raw: JsonObject): Boolean {
        when (kind) {
            CustomKind.TOOL -> tools.add(tool(raw) ?: return false)
            CustomKind.RESOURCE -> resources.add(resource(raw) ?: return false)
            CustomKind.PROMPT -> prompts.add(prompt(raw) ?: return false)
        }
        return true
    }

    fun set(kind: CustomKind, index: Int, raw: JsonObject): Boolean {
        when (kind) {
            CustomKind.TOOL -> tools[index] = tool(raw) ?: return false
            CustomKind.RESOURCE -> resources[index] = resource(raw) ?: return false
            CustomKind.PROMPT -> prompts[index] = prompt(raw) ?: return false
        }
        return true
    }

    fun remove(kind: CustomKind, index: Int) {
        when (kind) {
            CustomKind.TOOL -> tools.removeAt(index)
            CustomKind.RESOURCE -> resources.removeAt(index)
            CustomKind.PROMPT -> prompts.removeAt(index)
        }
    }

    companion object {
        private const val KEY = "mcploit.custom.v1"

        private fun key(kind: CustomKind): String = kind.noun + "s"

        /** The arguments a custom tool or prompt starts the editor with. */
        fun arguments(raw: JsonObject): JsonObject = Json.obj(raw, "arguments") ?: JsonObject()

        private fun tool(raw: JsonObject): McpTool? {
            val name = Json.str(raw, "name").trim()
            if (name.isEmpty()) return null
            return McpTool(name, Json.str(raw, "description"), null, raw, custom = true)
        }

        private fun resource(raw: JsonObject): McpResource? {
            val uri = Json.str(raw, "uri")
            if (uri.isBlank()) return null
            return McpResource(
                uri = uri,
                name = Json.str(raw, "name"),
                description = Json.str(raw, "description"),
                mimeType = Json.str(raw, "mimeType"),
                isTemplate = uri.contains('{'),
                raw = raw,
                custom = true,
            )
        }

        private fun prompt(raw: JsonObject): McpPrompt? {
            val name = Json.str(raw, "name").trim()
            if (name.isEmpty()) return null
            return McpPrompt(name, Json.str(raw, "description"), null, raw, custom = true)
        }
    }
}
