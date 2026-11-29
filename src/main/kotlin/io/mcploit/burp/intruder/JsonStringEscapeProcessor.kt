package io.mcploit.burp.intruder

import burp.api.montoya.core.ByteArray as BurpByteArray
import burp.api.montoya.intruder.PayloadData
import burp.api.montoya.intruder.PayloadProcessingResult
import burp.api.montoya.intruder.PayloadProcessor
import com.google.gson.JsonPrimitive
import io.mcploit.burp.mcp.Json
import java.nio.charset.StandardCharsets

/**
 * Intruder payload processor that makes a payload safe inside a JSON string.
 *
 * MCP arguments travel as JSON, and the positions MCPloit marks for Intruder
 * sit between a string's quotes. A payload carrying a quote, a backslash or a
 * newline, dropped in raw, breaks the envelope: the server answers with a parse
 * error and the tool behind it never runs, so the result says nothing about
 * the tool. Burp's own payload encoding only knows URL encoding.
 *
 * Add it under Intruder > Payloads > Payload processing > Invoke Burp extension.
 */
class JsonStringEscapeProcessor : PayloadProcessor {

    override fun displayName(): String = "MCPloit: JSON string escape"

    override fun processPayload(payloadData: PayloadData): PayloadProcessingResult {
        val raw = String(payloadData.currentPayload().bytes, StandardCharsets.UTF_8)
        // Same Gson as the wire, so the escaping matches what the tab sends.
        val quoted = Json.compact.toJson(JsonPrimitive(raw))
        val escaped = quoted.substring(1, quoted.length - 1)
        return PayloadProcessingResult.usePayload(
            BurpByteArray.byteArray(*escaped.toByteArray(StandardCharsets.UTF_8))
        )
    }
}
