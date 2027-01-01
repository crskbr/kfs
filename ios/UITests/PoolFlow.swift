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
        XCTAssertTrue(app.buttons["Sign In"].waitForExistence(timeout: 15))
        capture("console-onboarding")
        tap("Settings")
        XCTAssertTrue(app.navigationBars["Settings"].waitForExistence(timeout: 10))
        capture("console-settings")
        app.navigationBars["Settings"].buttons.firstMatch.tap()
        tap("Add pool")
        tap("Join a pool")
        capture("join")
        tap("Cancel")
        tap("Add pool")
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
        let offload = app.switches["Remove files once synced"].firstMatch
        XCTAssertTrue(offload.waitForExistence(timeout: 5))
        offload.switches.firstMatch.tap()
        let on = expectation(for: NSPredicate(format: "value == '1'"), evaluatedWith: offload)
        wait(for: [on], timeout: 5)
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

    /// Reads a pool's file in the Files app, while Puddle is in the background.
    func testFilesApp() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-files-pool"]
        app.launch()
        func tap(_ element: XCUIElement, _ what: String) {
            XCTAssertTrue(element.waitForExistence(timeout: 15), what)
            element.tap()
        }
        func labelled(_ app: XCUIApplication, _ text: String) -> XCUIElement {
            app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", text)).firstMatch
        }
        let name = "Trip\(Int.random(in: 1000...9999))"
        // Pools from an earlier run in the same simulator stay.
        if !app.buttons["Create a pool"].firstMatch.waitForExistence(timeout: 8) { app.buttons["Add pool"].firstMatch.tap() }
        tap(app.buttons["Create a pool"].firstMatch, "create")
        tap(app.textFields["Pool name"], "name")
        app.textFields["Pool name"].typeText(name)
        tap(app.buttons["Create"].firstMatch, "create it")
        tap(app.buttons["I’ve saved the code"], "saved")
        tap(app.secureTextFields.firstMatch, "answer")
        app.secureTextFields.firstMatch.typeText("DEMO")
        tap(app.buttons["Done"].firstMatch, "done")
        tap(labelled(app, name), "pool")
        tap(app.buttons["Add"].firstMatch, "add")
        tap(app.buttons["Add sample file"], "sample")
        XCTAssertTrue(labelled(app, "Welcome.txt").waitForExistence(timeout: 20))
        tap(app.buttons["Pool details"], "details")
        let shown = app.switches["Show in Files app"].firstMatch
        XCTAssertTrue(shown.waitForExistence(timeout: 10))
        shown.switches.firstMatch.tap()
        let on = expectation(for: NSPredicate(format: "value == '1' AND isEnabled == YES"), evaluatedWith: shown)
        wait(for: [on], timeout: 15)
        XCUIDevice.shared.press(.home)

        let files = XCUIApplication(bundleIdentifier: "com.apple.DocumentsApp")
        files.launch()
        // Files opens the file and the folder it showed last.
        let preview = files.buttons["QLOverlayDoneButtonAccessibilityIdentifier"]
        if preview.waitForExistence(timeout: 3) { preview.tap() }
        // The first tap may only show the last folder. The next one leaves it for the list.
        let browse = files.tabBars.buttons["Browse"]
        tap(browse, "browse")
        let places = files.cells["DOC.sidebar.header.Locations"]
        if !places.waitForExistence(timeout: 3) { browse.tap() }
        XCTAssertTrue(places.waitForExistence(timeout: 5), "the list of places")
        // iOS gives an app's only place the name of the app.
        let pool = labelled(files, name)
        tap(pool.waitForExistence(timeout: 5) ? pool : files.cells["DOC.sidebar.item.Puddle"], "the pool in Files")
        // iOS asks once for each place.
        let turnOn = files.buttons["Turn On"]
        if turnOn.waitForExistence(timeout: 5) { turnOn.tap() }
        tap(labelled(files, "Welcome"), "the file in Files")
        XCTAssertTrue(files.staticTexts["Welcome to Puddle."].waitForExistence(timeout: 20)
            || files.buttons["Welcome, Actions Menu"].waitForExistence(timeout: 5))

        app.activate()
        // Below the switch, at the end of a list that only makes the rows it shows.
        if !app.buttons["Edit as another app"].waitForExistence(timeout: 5) { app.swipeUp() }
        tap(app.buttons["Edit as another app"], "edit")
        XCUIDevice.shared.press(.home)
        sleep(25)
        app.activate()
        XCTAssertTrue(labelled(app, "Edited").waitForExistence(timeout: 60), app.debugDescription)
        app.alerts.buttons.firstMatch.tap()
        if app.buttons["Done"].firstMatch.waitForExistence(timeout: 3) { app.buttons["Done"].firstMatch.tap() }
        for item in ["Renamed", "moved.txt, 6 bytes", "Welcome.txt, 16 bytes"] { XCTAssertTrue(labelled(app, item).waitForExistence(timeout: 30), item) }
        XCTAssertFalse(labelled(app, "gone.txt").exists || labelled(app, "Folder").exists)
        XCUIDevice.shared.press(.home)
        files.activate()
        if preview.waitForExistence(timeout: 3) { preview.tap() }
        XCTAssertTrue(labelled(files, "Renamed").waitForExistence(timeout: 15) && labelled(files, "moved").exists)
    }
}
#endif
