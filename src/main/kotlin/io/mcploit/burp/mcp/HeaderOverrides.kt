package io.mcploit.burp.mcp

enum class HeaderAction { SET, REMOVE }

data class HeaderRule(
    val enabled: Boolean,
    val action: HeaderAction,
    val name: String,
    /** For SET, the value to send; may contain {session} and {response:Name}. */
    val value: String,
)

/**
 * Header rules the operator changes mid-session, applied to every message
 * from the next one on without reconnecting.
 *
 * The connection's own header table is fixed for the life of a session:
 * changing it means a reconnect, which ends the session whose id the operator
 * wanted to tamper with. These rules sit on top instead. One instance lives as
 * long as the tab and is shared by every session it opens, so the rules
 * survive a reconnect.
 *
 * The handshake is never touched (see [HANDSHAKE_METHODS]), so a rule that
 * breaks the session id cannot also stop the session from being created.
 *
 * Written from the event thread and read by the worker thread, so the rule
 * list is swapped whole rather than edited in place.
 */
class HeaderOverrides {

    @Volatile
    var rules: List<HeaderRule> = emptyList()

    /**
     * Applies the enabled rules to [headers] in order, so a later rule for the
     * same header wins. Names match case-insensitively, as HTTP does: without
     * that, a rule for `mcp-session-id` would be sent alongside the
     * transport's own `Mcp-Session-Id` instead of replacing it.
     *
     * A SET rule whose placeholder has no value yet is skipped and leaves the
     * header as it was, rather than removing it or sending a half-filled value.
     */
    fun apply(headers: MutableMap<String, String>, sessionId: String?, captured: Map<String, String>) {
        for (rule in rules) {
            if (!rule.enabled) continue
            val name = rule.name.trim()
            if (name.isEmpty()) continue

            val value = if (rule.action == HeaderAction.SET) {
                resolve(rule.value, sessionId, captured) ?: continue
            } else {
                null
            }

            headers.keys.filter { it.equals(name, ignoreCase = true) }.forEach { headers.remove(it) }
            if (value != null) headers[name] = value
        }
    }

    /** Names of the enabled rules, for withholding them off-origin like any user header. */
    fun names(): Set<String> =
        rules.filter { it.enabled && it.name.isNotBlank() }.map { it.name.trim() }.toSet()

    /** True when an enabled rule changes or removes the named header. */
    fun touches(name: String): Boolean =
        rules.any { it.enabled && it.name.trim().equals(name, ignoreCase = true) }

    companion object {
        private val PLACEHOLDER = Regex("\\{(session|response:([^}]+))\\}")

        /**
         * Fills in {session} and {response:Name}. Null when any placeholder has
         * no value yet. Anything else in braces is left as typed.
         */
        fun resolve(template: String, sessionId: String?, captured: Map<String, String>): String? {
            var missing = false
            val resolved = PLACEHOLDER.replace(template) { match ->
                val value = if (match.groupValues[1] == "session") {
                    sessionId
                } else {
                    captured[match.groupValues[2].trim().lowercase()]
                }
                if (value == null) missing = true
                value.orEmpty()
            }
            return if (missing) null else resolved
        }
    }
}
