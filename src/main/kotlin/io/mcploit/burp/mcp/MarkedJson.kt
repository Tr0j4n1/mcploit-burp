package io.mcploit.burp.mcp

import com.google.gson.JsonElement
import com.google.gson.JsonPrimitive
import java.nio.charset.StandardCharsets

/**
 * Compact JSON serialisation that remembers where chosen values landed.
 *
 * Intruder wants payload positions as byte offsets into the request, and the
 * only way to know where a value sits in the body is to be the thing that wrote
 * the body. Searching the finished text for the value instead goes wrong as
 * soon as two arguments share a value, or a value also appears as a key.
 *
 * Literals are written by the same Gson instance that serialises calls sent
 * from the tab, so escaping is identical. Only the structure is written here.
 */
object MarkedJson {

    class Result(
        val text: String,
        /** Start inclusive, end exclusive, as UTF-8 byte offsets into [text]. */
        val byteSpans: List<Pair<Int, Int>>,
    )

    /**
     * Serialises [root], marking every leaf value at or below [markUnder].
     *
     * [markUnder] is matched by identity, not equality: two arguments holding
     * the same value are equal, and only one of them is the one asked for.
     * A string is marked between its quotes, so a payload lands inside the
     * string; a number, boolean or null is marked whole, so a payload replaces it.
     */
    fun serialize(root: JsonElement, markUnder: JsonElement?): Result {
        val out = StringBuilder()
        val charSpans = mutableListOf<Pair<Int, Int>>()
        write(root, markUnder, false, out, charSpans)
        val text = out.toString()
        return Result(text, toByteSpans(text, charSpans))
    }

    private fun write(
        element: JsonElement,
        target: JsonElement?,
        inherited: Boolean,
        out: StringBuilder,
        spans: MutableList<Pair<Int, Int>>,
    ) {
        val marking = inherited || (target != null && element === target)

        when {
            element.isJsonObject -> {
                out.append('{')
                var first = true
                for ((key, value) in element.asJsonObject.entrySet()) {
                    if (!first) out.append(',')
                    first = false
                    out.append(Json.compact.toJson(JsonPrimitive(key))).append(':')
                    write(value, target, marking, out, spans)
                }
                out.append('}')
            }
            element.isJsonArray -> {
                out.append('[')
                var first = true
                for (value in element.asJsonArray) {
                    if (!first) out.append(',')
                    first = false
                    write(value, target, marking, out, spans)
                }
                out.append(']')
            }
            else -> {
                val literal = Json.compact.toJson(element)
                if (marking) {
                    val isString = element.isJsonPrimitive && element.asJsonPrimitive.isString
                    spans.add(
                        if (isString) Pair(out.length + 1, out.length + literal.length - 1)
                        else Pair(out.length, out.length + literal.length)
                    )
                }
                out.append(literal)
            }
        }
    }

    /**
     * Character offsets to UTF-8 byte offsets.
     *
     * Gson leaves non-ASCII text unescaped, so an argument holding "café" puts
     * every later offset one byte further along than its character index.
     */
    private fun toByteSpans(text: String, spans: List<Pair<Int, Int>>): List<Pair<Int, Int>> {
        if (spans.isEmpty()) return emptyList()
        val byteAt = IntArray(text.length + 1)
        var bytes = 0
        var i = 0
        while (i < text.length) {
            byteAt[i] = bytes
            val c = text[i]
            if (Character.isHighSurrogate(c) && i + 1 < text.length && Character.isLowSurrogate(text[i + 1])) {
                // Spans never start or end between the halves of a pair, so the
                // low half can share the offset of the high one.
                byteAt[i + 1] = bytes
                bytes += 4
                i += 2
                continue
            }
            bytes += String(charArrayOf(c)).toByteArray(StandardCharsets.UTF_8).size
            i++
        }
        byteAt[text.length] = bytes
        return spans.map { (start, end) -> Pair(byteAt[start], byteAt[end]) }
    }
}
