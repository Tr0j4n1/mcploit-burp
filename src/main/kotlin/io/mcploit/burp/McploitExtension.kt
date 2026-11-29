package io.mcploit.burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import io.mcploit.burp.intruder.JsonStringEscapeProcessor
import io.mcploit.burp.ui.McpClientTab
import io.mcploit.burp.ui.SendToMcploitMenu

class McploitExtension : BurpExtension {

    override fun initialize(api: MontoyaApi) {
        api.extension().setName("MCPloit Client")

        val tab = McpClientTab(api)
        api.userInterface().registerSuiteTab("MCPloit", tab.component)

        // Both are deregistered by Burp on unload; nothing to undo by hand.
        api.userInterface().registerContextMenuItemsProvider(SendToMcploitMenu(api, tab))
        api.intruder().registerPayloadProcessor(JsonStringEscapeProcessor())

        api.extension().registerUnloadingHandler {
            tab.shutdown()
            api.logging().logToOutput("MCPloit Client unloaded")
        }

        api.logging().logToOutput(
            "MCPloit Client loaded. Open the MCPloit tab, enter a server URL and connect.\n" +
                "Built from MCPloit by Heisenbergg4: https://github.com/Heisenbergg4/mcploit"
        )
    }
}
