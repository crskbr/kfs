// SPDX-License-Identifier: MPL-2.0
import XCTest

#if targetEnvironment(simulator)
@MainActor final class PoolFlow: XCTestCase {
    func testPool() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-test-pool"]
        app.launch()
        func tap(_ button: String) {
            let element = app.buttons[button].firstMatch
            XCTAssertTrue(element.waitForExistence(timeout: 12), button)
            element.tap()
        }
        func capture(_ name: String) {
            let shot = XCTAttachment(screenshot: app.screenshot())
            shot.name = name
            shot.lifetime = .keepAlways
            add(shot)
        }
        XCTAssertTrue(app.buttons["Join a pool"].waitForExistence(timeout: 10))
        capture("empty")
        tap("Join a pool")
        capture("join")
        tap("Cancel")
        tap("Create a pool")
        capture("create")
        let field = app.textFields["Pool name"]
        field.tap()
        field.typeText("Family")
        tap("Create")
        XCTAssertTrue(app.buttons["I’ve saved the code"].waitForExistence(timeout: 10))
        capture("recovery")
        tap("I’ve saved the code")
        capture("confirm")
        let answer = app.secureTextFields.firstMatch
        answer.tap()
        answer.typeText("DEMO")
        tap("Done")
        let family = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Family'")).firstMatch
        XCTAssertTrue(family.waitForExistence(timeout: 12))
        capture("pools")
        family.tap()
        tap("Add")
        capture("add")
        tap("Add sample file")
        let file = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Welcome.txt'")).firstMatch
        XCTAssertTrue(file.waitForExistence(timeout: 20))
        capture("browse")
        tap("Pool details")
        capture("details")
        tap("Leave pool")
        capture("leave")
        app.alerts.buttons["Leave pool"].tap()
        XCTAssertTrue(app.alerts.buttons["Leave anyway"].waitForExistence(timeout: 5))
        capture("risk")
        tap("Cancel")
        tap("Done")
        XCUIDevice.shared.press(.home)
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: 5))
        app.activate()
        XCTAssertTrue(file.wait(for: \.isEnabled, toEqual: true, timeout: 12))
        file.tap()
        XCTAssertTrue(app.buttons["Done"].waitForExistence(timeout: 12))
        capture("preview")
        tap("Done")
        XCTAssertTrue(file.waitForExistence(timeout: 5))
    }
}
#endif
