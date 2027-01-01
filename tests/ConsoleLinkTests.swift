// SPDX-License-Identifier: MPL-2.0
import Foundation

@main
struct ConsoleLinkTests {
    static func main() throws {
        func page(_ link: String) -> String? {
            ConsoleLink.approvalPage(from: "{\"link\":\"\(link)\"}")?.absoluteString
        }
        precondition(page("https://console.puddlefs.com/d/ABCD2345") == "https://console.puddlefs.com/d/ABCD2345")
        // The link comes from the service, and opens by itself.
        for bad in ["http://console.puddlefs.com/d/A", "https://console.puddlefs.com.example.org/d/A", "file:///d/A",
                    "https://example.org/d/A", "https://a@console.puddlefs.com/d/A", "https://console.puddlefs.com:8443/d/A",
                    "https://console.puddlefs.com/v1/sign-in", ""] {
            precondition(page(bad) == nil, "Opened \(bad)")
        }
        precondition(ConsoleLink.approvalPage(from: "{\"linked\":true}") == nil)

        func link(_ json: String) throws -> ConsoleLink { try JSONDecoder().decode(ConsoleLink.self, from: Data(json.utf8)) }
        let out = try link("{\"linked\":false,\"pinned_passkeys\":0}")
        precondition(!out.linked && out.ended == nil && out.page == ConsoleLink.console)
        let own = try link("{\"linked\":true,\"url\":\"https://own.example\",\"pinned_passkeys\":1}")
        precondition(own.page.host() == "own.example")
        let ended = try link("{\"linked\":false,\"ended\":true,\"url\":\"file:///etc\",\"pinned_passkeys\":1}")
        precondition(ended.page == ConsoleLink.console)

        precondition(CommandError(output: "Error: no network\n\nCaused by:\n  x").message == "no network")
        precondition(CommandError(output: "").message == "puddle failed")
    }
}
