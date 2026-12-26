// SPDX-License-Identifier: MPL-2.0
import Foundation

@main
struct DiagnosticsTests {
    static func main() throws {
        let data = Data("""
        [{"name":"PRIVATE","error":"PRIVATE"},{"name":"PRIVATE","status":{
          "id":"PRIVATE","device":"PRIVATE","role":"PRIVATE","waiting":"PRIVATE","mount":"/PRIVATE",
          "uptime":90,"files":12,"shared":2,"only_here":1,"peers":[{"name":"PRIVATE","id":"PRIVATE","role":"PRIVATE",
          "online":true,"removable":false,"files":4}]}}]
        """.utf8)
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let report = diagnostics(try decoder.decode([Pool].self, from: data))
        precondition(!report.contains("PRIVATE"))
        precondition(report.contains("Startup failed") && report.contains("Peers online: 1 of 1"))
        precondition(report.contains("Only here: 1") && report.contains("Files: 12"))
    }
}
