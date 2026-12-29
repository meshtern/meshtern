# MeshTern for Windows

An employee needs to know which organization is connected, find an authorized destination and explain a failure to support. Keep the main window compact and leave network management in the service.

## Surfaces

Use a 600 × 660 initial client area, a 4 pt spacing grid, 24 pt margins and a system title bar control area. A 40 pt title row carries the folded tern. The light surface is white with dark ink and a teal action color. Dark mode retains the same hierarchy. All component colors resolve through [theme.json](../../apps/desktop/theme.json). Use the native UI font, 14 pt body, 13 pt secondary lines, 18–20 pt section titles and 26 pt connection status. Use a consistent family of round-ended 24-unit line icons. Reserve filled color for the connection shield, icon wells and primary actions.

- On sign-in, place the account and masked credentials in one column. Enterprise sign-in opens the system browser. Show the scoped network list after authentication. Leave manual enrollment visible until approval.
- On the home screen, put connection state and the main action first. Show the address and, where permitted, the current exit beneath them. Group authorized destinations under My devices, Other devices and Subnet routes in the remaining space. Search by name, DNS label and address. Keep the account, diagnostics and settings controls available at the bottom.
- Destination details show the path, services and target diagnostic. Diagnostics export contains status codes and counts only. Reset all account-specific UI when the active identity changes.
- Settings show startup, automatic connection, language and appearance. An explicit sign-out closes the service session. Closing the window leaves networking running and the tray restores the window.

## Interaction

Keep an obvious focus outline and a 36–44 pt desktop action height. Labels accompany state colors. Put the failure near the operation, clear stale data on service loss and offer a retry. Use native editable controls for keyboard entry. Clamp long names on rows and show full names on the detail screen. Preserve the reading order at increased scaling. Navigation uses one window with a visible back action.

Buttons, account controls and list rows darken on hover and compress to 97% on press for 120 ms. Form focus changes the outline. The connecting action becomes busy without changing width. The switch thumb follows the saved state. Do not animate polling, approvals, diagnostics or sign-out. Respect reduced motion by using instant feedback without scaling. No decorative loops.
