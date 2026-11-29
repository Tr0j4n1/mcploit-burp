package io.mcploit.burp.mcp

import java.net.URI

/**
 * Decides which open connection a JSON-RPC request picked up elsewhere in Burp
 * belongs to, so "Send to MCPloit" lands it in the tab that can actually send
 * it rather than whichever tab happens to be in front.
 */
object ConnectionRouter {

    /** What identifies one live connection. */
    class Target(
        /** The session id the server assigned, on the Streamable HTTP transport. */
        val sessionId: String?,
        /** URLs its messages go to: the message endpoint first, then the configured URL. */
        val endpoints: List<String>,
    )

    /**
     * The index into [targets] that a request with this [sessionId] header and
     * [url] belongs to, or [fallback] when nothing points anywhere. A null
     * target is a connection that is not connected and never matches.
     *
     * Strongest evidence first:
     *  1. the request's Mcp-Session-Id is one connection's live session id;
     *  2. its URL, query included, is a connection's message endpoint, which
     *     is how the SSE transport tells two sessions on one server apart;
     *  3. same origin and path as a connection's endpoint;
     *  4. same origin.
     * Several connections can tie at 3 or 4, two sessions to one server for
     * instance. The tab in front then wins if it is one of them, else the
     * first of them.
     */
    fun pick(targets: List<Target?>, sessionId: String?, url: String?, fallback: Int): Int {
        if (!sessionId.isNullOrBlank()) {
            targets.indexOfFirst { it?.sessionId == sessionId }.let { if (it >= 0) return it }
        }
        if (url.isNullOrBlank()) return fallback

        // Every URL step breaks ties the same way. Two sessions to one
        // Streamable HTTP server share an endpoint exactly, so even an exact
        // match can be a tie.
        val exact = targets.indices.filter { index -> targets[index]?.endpoints?.any { it == url } == true }
        if (exact.isNotEmpty()) return preferring(fallback, exact)

        for (withPath in listOf(true, false)) {
            val wanted = key(url, withPath) ?: break
            val matches = targets.indices.filter { index ->
                targets[index]?.endpoints?.any { key(it, withPath) == wanted } == true
            }
            if (matches.isNotEmpty()) return preferring(fallback, matches)
        }
        return fallback
    }

    private fun preferring(front: Int, matches: List<Int>): Int = if (front in matches) front else matches.first()

    /** Scheme, host and effective port, plus the path without a trailing slash. */
    private fun key(url: String, withPath: Boolean): String? = try {
        val uri = URI(url)
        val scheme = uri.scheme?.lowercase()
        val host = uri.host?.lowercase()
        if (scheme == null || host == null) {
            null
        } else {
            val port = when {
                uri.port != -1 -> uri.port
                scheme == "https" -> 443
                else -> 80
            }
            val origin = "$scheme://$host:$port"
            if (withPath) origin + (uri.rawPath ?: "").trimEnd('/') else origin
        }
    } catch (e: Exception) {
        null
    }
}
