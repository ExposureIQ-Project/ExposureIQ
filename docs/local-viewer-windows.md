# Local web viewer on Windows

`exposureiq web` starts a private, read-only viewer for saved scan JSON. This
page covers Windows 10/11 details. The general safety model is in
[AI safety: local web viewer](ai-safety.md#local-web-viewer).

Examples here use the synthetic `example.com` demo data only. They do not scan
anything.

## It is for this computer only

- The viewer always binds to **127.0.0.1** (loopback). There is no option to
  listen on a LAN or public address, and you should not try to add one with a
  proxy, port forwarding, `netsh interface portproxy`, a tunnel or a firewall
  rule. It is a single-user tool, not a web application for other devices.
- Requests must use the exact `127.0.0.1:<port>` host. `http://localhost:<port>`
  is rejected with HTTP 403, so open the printed URL as it is.
- The printed URL ends with a per-launch `#…` token. Treat it like a password
  for that session and do not paste it into chats, tickets or screenshots.
- Ctrl+C in the terminal stops the viewer. The next launch prints a new token.

## Starting it

`run.bat` does not have a `web` command yet, so call the package from the
virtual environment that `.\run.bat install` created. In PowerShell or Command
Prompt, from the cloned folder:

```powershell
.\run.bat demo --no-report --plain          # optional: saves synthetic example.com JSON
.venv\Scripts\python.exe -m exposureiq web --demo --port 0
```

`--port 0` asks Windows for any free port, which avoids most port conflicts.
The command prints a line such as:

```text
Local read-only viewer: http://127.0.0.1:52344/#<private token>
```

To open a saved report straight away, add a domain and `--open`, for example
`.venv\Scripts\python.exe -m exposureiq web example.com --open`.

## Browser notes

- Copy the **whole** URL, including everything after `#`. Without the fragment
  the page loads but cannot authenticate its requests.
- `--open` asks Windows to open the URL in your default browser. If nothing
  appears, ExposureIQ may print "Browser launch was unavailable"; either way,
  copy the printed URL into the browser yourself.
- Any current browser works. Keep the tab on the same machine; opening the URL
  from another device will not work because the server only listens on
  loopback.
- Browser extensions that rewrite pages or block scripts on local addresses can
  stop the viewer from loading. Try a private window with extensions disabled
  if the page stays blank.

## Firewall notes

These notes depend on your Windows version and any security software, so check
what your own system shows.

- Loopback connections do not normally go through Windows Defender Firewall
  rules, so the viewer should work without any firewall change.
- If Windows asks whether to allow Python through the firewall, choosing
  **Cancel** (or leaving every network type unticked) does not affect the
  viewer. Do not allow it on public or private networks for ExposureIQ.
- Never turn off the firewall or add an inbound rule for the viewer port.
  Nothing in ExposureIQ needs remote connections.
- Third-party security suites sometimes filter loopback traffic too. If the
  browser cannot connect while the terminal shows the viewer running, check that
  product's log rather than disabling it.

## When the port is already in use

If the default port `8765`, or the one you chose, is taken, the command prints:

```text
Cannot start the local viewer. Check the results folder and choose an unused port (0–65535).
```

and exits. Options:

1. Run it again with `--port 0` so Windows picks a free port.
2. Or choose another port, for example `--port 8790`.
3. To see what is using a port, in PowerShell:

   ```powershell
   Get-NetTCPConnection -LocalPort 8765 -State Listen |
     Select-Object LocalAddress, LocalPort, OwningProcess
   Get-Process -Id <OwningProcess>
   ```

   or in Command Prompt: `netstat -ano | findstr :8765`, then
   `tasklist /FI "PID eq <pid>"`. An older ExposureIQ viewer you forgot to stop
   is a common cause; press Ctrl+C in its terminal.

The same error also appears when the results folder cannot be read, so check
`--results-dir` if a free port does not help.

## Saved file reads on Windows

On POSIX systems the viewer reads saved files relative to the results folder and
never follows symlinks. On Windows, where that method is not available, it
instead rejects any path component that is a reparse point (symlink or
junction). Keep the results folder as a normal directory, not a junction or a
link into another drive. If neither check is available on your Python build,
saved files are excluded rather than read unsafely; use the TUI or generated
offline reports instead.
