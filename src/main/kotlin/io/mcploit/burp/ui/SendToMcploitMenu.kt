package io.mcploit.burp.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.ByteArray as BurpByteArray
import burp.api.montoya.core.Range
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.intruder.HttpRequestTemplate
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import io.mcploit.burp.mcp.Json
import io.mcploit.burp.mcp.MarkedJson
import java.awt.Component
import java.nio.charset.StandardCharsets
import javax.swing.JMenuItem

/**
 * MCPloit's entries in Burp's right-click Extensions menu, offered on any
 * request whose body is a JSON-RPC call: in Repeater, Proxy history, the site
 * map, Intruder results, and the Burp editors inside the MCPloit tab itself.
 *
 * Closes the loop with the Send-to menus in the tab: a call can go out to
 * Burp's tools, be edited there, and come back.
 */
class SendToMcploitMenu(
    private val api: MontoyaApi,
    private val tab: McploitTab,
) : ContextMenuItemsProvider {

    private class Call(val envelope: JsonObject, val method: String, val params: JsonObject?)

    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val request: HttpRequest = event.messageEditorRequestResponse()
            .map { it.requestResponse().request() }
            .orElse(null)
            ?: event.selectedRequestResponses().firstOrNull()?.request()
            ?: return emptyList()

        val call = parseCall(request) ?: return emptyList()

        // Chosen now, so the menu says where the call will land: with several
        // connections open, the tab that can send it is not always the one in
        // front.
        val target = tab.connectionFor(
            sessionId = readOrNull { request.headerValue("Mcp-Session-Id") },
            url = readOrNull { request.url() },
        )
        val load = JMenuItem("Send to MCPloit: ${target.title()} (${call.method})")
        load.addActionListener {
            target.loadCall(call.method, call.params, event.toolType().toolName())
        }

        val intruder = JMenuItem("Send to Intruder with argument values marked")
        intruder.addActionListener { sendToIntruder(request, call) }

        return listOf(load, intruder)
    }

    /** A request read that may fail on an odd message, which must not cost the whole menu. */
    private fun readOrNull(read: () -> String?): String? = try {
        read()
    } catch (e: Exception) {
        null
    }

    /**
     * Rewrites the body compactly with every argument value marked, the same
     * positions the tab's own Send to Intruder marks. Headers, including the
     * session id the request already carries, are left exactly as they were.
     */
    private fun sendToIntruder(request: HttpRequest, call: Call) {
        val marked = MarkedJson.serialize(call.envelope, markTarget(call))
        val rebuilt = request.withBody(BurpByteArray.byteArray(*marked.text.toByteArray(StandardCharsets.UTF_8)))
        val base = rebuilt.bodyOffset()
        val positions = marked.byteSpans.map { (start, end) -> Range.range(base + start, base + end) }
        api.intruder().sendToIntruder(rebuilt.httpService(), HttpRequestTemplate.httpRequestTemplate(rebuilt, positions))
    }

    /**
     * The arguments object for a tool or prompt call, so the name of the tool
     * is not itself a position; the whole params for anything else, which for
     * resources/read is just the URI.
     */
    private fun markTarget(call: Call): JsonElement? {
        if (call.method == "tools/call" || call.method == "prompts/get") {
            call.params?.get("arguments")?.let { return it }
        }
        return call.params
    }

    /**
     * The call in a single JSON-RPC request body, or null when the body is
     * anything else. Runs on every right-click anywhere in Burp, so it bails
     * on the cheap checks before parsing.
     */
    private fun parseCall(request: HttpRequest): Call? {
        val body = try {
            request.bodyToString().trim()
        } catch (e: Exception) {
            return null
        }
        if (!body.startsWith("{") || !body.contains("\"method\"")) return null

        val envelope = try {
            Json.parseObject(body)
        } catch (e: Exception) {
            return null
        }

        val method = envelope.get("method")
        if (method == null || !method.isJsonPrimitive || !method.asJsonPrimitive.isString) return null

        // Positional (array) params are valid JSON-RPC but MCP never uses them,
        // and the editor only takes an object.
        val params = envelope.get("params")
        return when {
            params == null || params.isJsonNull -> Call(envelope, method.asString, null)
            params.isJsonObject -> Call(envelope, method.asString, params.asJsonObject)
            else -> null
        }
    }
}
