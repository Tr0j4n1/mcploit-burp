package io.mcploit.burp.mcp

import com.google.gson.JsonElement
import com.google.gson.JsonObject

/**
 * Tool names a server mentions in its own text but does not return from
 * tools/list.
 *
 * Hiding a tool from the list is not the same as refusing to run it. A server
 * that filters tools/list by role, and checks nothing when tools/call arrives,
 * still runs the hidden tool for anyone who names it. The names usually leak
 * somewhere the server wrote for the model: the `instructions` in its
 * initialize response, or another tool's description.
 *
 * This only finds candidates. Nothing here calls anything: whether a name is
 * really a tool, and whether to call it, is the operator's decision.
 */
object UnlistedTools {

    class Mention(
        val name: String,
        /** Where it was found, for example "server instructions". */
        val source: String,
        /** The sentence it was found in. */
        val context: String,
    )

    /** Backticks are how a server writing for a model marks an identifier. */
    private val BACKTICKED = Regex("`([A-Za-z][A-Za-z0-9_.-]{0,63})`")

    /** snake_case: almost never ordinary prose, and the commonest tool naming. */
    private val SNAKE_CASE = Regex("(?<![A-Za-z0-9_.-])[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+(?![A-Za-z0-9_-])")

    /** camelCase, for the servers that name tools getUser rather than get_user. */
    private val CAMEL_CASE = Regex("(?<![A-Za-z0-9_.-])[a-z][a-z0-9]*(?:[A-Z][a-z0-9]+)+(?![A-Za-z0-9_-])")

    private val NOT_NAMES = setOf("true", "false", "null")

    /** A server that pastes its whole manual into a description stays usable. */
    private const val MAX_MENTIONS = 50

    private const val MAX_CONTEXT = 240

    fun find(instructions: String, catalog: Catalog): List<Mention> {
        // Names that are already accounted for: listed tools, and every
        // argument or prompt parameter name, which descriptions mention far
        // more often than they mention tools.
        val known = HashSet<String>()
        for (tool in catalog.tools) {
            known.add(tool.name)
            collectPropertyNames(tool.inputSchema, known, 0)
        }
        for (prompt in catalog.prompts) {
            prompt.arguments?.forEach { argument ->
                if (argument.isJsonObject) known.add(Json.str(argument.asJsonObject, "name"))
            }
        }

        val texts = mutableListOf<Pair<String, String>>()
        if (instructions.isNotBlank()) texts.add("server instructions" to instructions)
        catalog.tools.forEach { if (it.description.isNotBlank()) texts.add("description of tool ${it.name}" to it.description) }
        catalog.prompts.forEach { if (it.description.isNotBlank()) texts.add("description of prompt ${it.name}" to it.description) }
        catalog.resources.forEach { if (it.description.isNotBlank()) texts.add("description of resource ${it.uri}" to it.description) }

        val found = LinkedHashMap<String, Mention>()
        for ((source, text) in texts) {
            val matches = listOf(BACKTICKED, SNAKE_CASE, CAMEL_CASE)
                .flatMap { regex -> regex.findAll(text).toList() }
                .sortedBy { it.range.first }

            for (match in matches) {
                // Only the backtick pattern has a capture group, and asking a
                // match for a group its pattern lacks throws rather than
                // returning null.
                val group = if (match.groups.size > 1) match.groups[1] else null
                val name = group?.value ?: match.value
                val range = group?.range ?: match.range
                if (name in known || name in found || name.lowercase() in NOT_NAMES) continue
                found[name] = Mention(name, source, sentenceAround(text, range))
                if (found.size >= MAX_MENTIONS) return found.values.toList()
            }
        }
        return found.values.toList()
    }

    private fun collectPropertyNames(node: JsonElement?, into: MutableSet<String>, depth: Int) {
        if (node == null || depth > 8) return
        when {
            node.isJsonArray -> node.asJsonArray.forEach { collectPropertyNames(it, into, depth + 1) }
            node.isJsonObject -> {
                val obj: JsonObject = node.asJsonObject
                for ((key, value) in obj.entrySet()) {
                    if (key == "properties" && value.isJsonObject) {
                        into.addAll(value.asJsonObject.keySet())
                    }
                    collectPropertyNames(value, into, depth + 1)
                }
            }
        }
    }

    /**
     * The sentence holding [range], so the operator sees what the server said
     * about the name, which often says what arguments it takes, too.
     */
    private fun sentenceAround(text: String, range: IntRange): String {
        var start = range.first
        while (start > 0 && text[start - 1] != '\n' && !(text[start - 1] == '.' && start < text.length && text[start].isWhitespace())) {
            start--
        }
        var end = range.last + 1
        while (end < text.length && text[end] != '\n' && !(text[end] == '.' && (end + 1 >= text.length || text[end + 1].isWhitespace()))) {
            end++
        }
        if (end < text.length && text[end] == '.') end++

        val sentence = text.substring(start, end).trim()
        if (sentence.length <= MAX_CONTEXT) return sentence

        // A run-on sentence: a window around the name instead.
        val from = (range.first - start - MAX_CONTEXT / 2).coerceAtLeast(0)
        val to = (from + MAX_CONTEXT).coerceAtMost(sentence.length)
        return "..." + sentence.substring(from, to).trim() + "..."
    }
}
