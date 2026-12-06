Structured UI surface and interactive-state capture tool for `reverse`. Captures visual screenshots, design tokens, layout outlines, interactive menu/dialog/tab states, native desktop Accessibility trees, and Android UIAutomator trees into `.reverse/blueprint/ui/<surface_id>/`, recording `EvidenceStore` facts and optionally binding directly to `replication_ledger`.

Actions:
- `capture_web`: Opens or reuses a browser tab, captures full-page PNG screenshots across responsive `widths` (default `[1440, 390]`), extracts CSS design tokens (fonts, sizes, colors, radii, shadows, spacing, CSS custom properties, breakpoints), DOM landmarks/headings/controls/forms/images/links, and stylesheet/script asset lists. Never reads form values, cookies, or storage.
- `capture_web_states`: Discovers safe interactive triggers (`aria-expanded`, `aria-haspopup`, unselected tabs, `<details><summary>`, skipping form submit buttons), clicks each one at a time, captures before/after screenshots and DOM/dialog/URL deltas into `states/states.json`, then resets state.
- `capture_desktop`: Captures a native desktop window screenshot and OS Accessibility tree (`ui-tree.json`) via the host computer controller (`app`, `title`, or `window_id`).
- `capture_android`: Captures an attached Android device's current activity, PNG screenshot (`screencap`), and UIAutomator control hierarchy (`ui-tree.xml` + parsed `ui-tree.json`).

<examples>
```
// 1. Capture responsive web page layout, tokens, and bind to replication_ledger
ui_surface_capture(action: "capture_web", surface_id: "login-page", url: "https://app.example.com/login", widths: [1440, 390], feature: "auth.login", bind_item_id: "spec_...")

// 2. Capture interactive menus, dialogs, and tabs on the open web page
ui_surface_capture(action: "capture_web_states", surface_id: "dashboard", tab_name: "ui-capture", max_states: 10)

// 3. Capture native desktop window screenshot and Accessibility tree
ui_surface_capture(action: "capture_desktop", surface_id: "settings-dialog", app: "OfficialApp", title: "Settings")

// 4. Capture Android screen and UIAutomator hierarchy
ui_surface_capture(action: "capture_android", surface_id: "checkout-screen", serial: "emulator-5554", feature: "checkout")
```
</examples>
