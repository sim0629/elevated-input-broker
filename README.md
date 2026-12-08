# Elevated Input Broker

Elevated Input Broker lets a local PowerShell client observe and control selected Windows applications. It sends mouse and keyboard input from an elevated app on the interactive desktop.

## Build and start

Run these commands from the repository root on 64-bit Windows with the .NET Framework C# compiler and PowerShell.

```powershell
.\Build.ps1
.\Start-Broker.ps1
```

Approve the Windows UAC prompt and wait for **READY**. Open the target app, then use **Add an app** in the broker to select it. By default, approval lasts until that process or the broker exits. Select **Open test window** to try the client with a built-in text box and click counter.

To keep the approval for future launches, check **Remember this executable** before clicking **Allow app**. The broker saves the full executable path and SHA-256 fingerprint for the current Windows account in the administrator-protected machine registry. A new process in the same Windows account and interactive session is eligible when both the path and fingerprint match. Approve the app again after it moves or its executable changes. Use **Saved apps** to revoke an approval, or **Clear session** to clear temporary approvals.

The broker runs until you exit by default. **Pause input** or **Ctrl+Alt+Pause** pauses input. Resume from the broker window.

## Client usage

```powershell
.\Invoke-Broker.ps1 -Command status
.\Invoke-Broker.ps1 -Command windows
$target = Read-Host 'Enter the hwnd returned by windows'
$frame = .\Invoke-Broker.ps1 -Command observe -Hwnd $target | ConvertFrom-Json
```

Bring the selected window to the foreground before observing it. Open the image at `$frame.screenshotPath` to choose a point in the window. Coordinates use physical pixels relative to the top-left of the client area.

```powershell
.\Invoke-Broker.ps1 -Command click -Hwnd $target -Observation $frame.observation -X 100 -Y 80
```

Take a fresh observation before each input command. After input, inspect the app to confirm the result. `submitted` reports that Windows accepted the events.

| Command | Parameters besides `-Hwnd` and `-Observation` |
| --- | --- |
| `click` | `-X`, `-Y`, optional `-Button left\|right\|middle` and `-Count 1\|2` |
| `move` | `-X`, `-Y` |
| `drag` | `-X`, `-Y`, `-ToX`, `-ToY`, optional `-Button` |
| `scroll` | `-X`, `-Y`, `-Steps` from -12 to 12 excluding zero, optional `-Axis vertical\|horizontal` |
| `type_text` | `-Text`, up to 512 characters |
| `type_saved_key` | `-KeyName` and `-FocusedWindow` from a fresh observation |
| `key` | `-Key`, such as `Ctrl+A`, `Enter`, or `F2` |
| `key_sequence` | `-Keys`, such as `@('Ctrl+A','Backspace')`, up to 12 chords while focus stays on one control, plus optional `-IntervalMs` |

Pass `-IntervalMs 100` to send the chords about 100 ms apart. The default is 80 ms. The interval can be 50–1,500 ms, with at most 4,500 ms of total delay per sequence. Each sequence uses one observation and reports the measured gaps in `intervalsMs`.

Positive scroll steps move up or right. Use `focus` with `-Hwnd` to request foreground activation. If Windows denies it, select the window directly.

If `observe` returns `TARGET_NOT_VISIBLE` because an approved window extends beyond the screen, bring the window to the foreground and run `maximize -Hwnd` with the same handle. Use `restore -Hwnd` to return the foreground window to its previous size and position. Both commands work without an observation and invalidate any previous observation. They submit a Windows window-state request asynchronously. Take a fresh `observe` after the window finishes resizing before sending input.

### Saved keys

Copy `broker-settings.json` to the Git-ignored `broker-settings.local.json` and add `credentialMapFile` and `credentialFile`. Set `credentialMapFile` to a local JSON file and `credentialFile` to the local `.env` file holding Windows user DPAPI ciphertext. Relative paths resolve from `bin`. Build and restart the broker to apply startup settings. The broker reads the current mapping on each request.

Map each alias to the environment key holding its encrypted value. In this example the full key is stored on the line `MY_APP_KEY=<hex DPAPI ciphertext>`. The DPAPI payload must be UTF-16LE, with up to 512 code units and no control characters.

```json
{
  "example-key": "MY_APP_KEY",
  "example-pin": "MY_APP_PIN"
}
```

Existing object entries continue to enforce their configured window restrictions.

Choose a window of an approved app from `windows` and use its `hwnd` as `$target`. Focus its empty password field and take a fresh observation. The broker checks that the focused Edit control reports a masking character. The command fills the field without submitting the form.

```powershell
$frame = .\Invoke-Broker.ps1 -Command observe -Hwnd $target | ConvertFrom-Json
.\Invoke-Broker.ps1 -Command type_saved_key -KeyName 'example-key' -Hwnd $frame.target.hwnd `
    -Observation $frame.observation -FocusedWindow $frame.focusedWindow
```

### Saved four-digit values

The `type_saved_digits` and `type_saved_digits_paced` commands use the same key mapping and send top-row number keys for a stored four-digit value. Focus the password field in the chosen window and take a fresh observation. For an unbound alias, Windows must report either a password masking character or the UI Automation password property. This check applies across approved apps and does not depend on a screen number.

```powershell
.\Invoke-Broker.ps1 -Command type_saved_digits_paced -Hwnd $frame.target.hwnd `
    -Observation $frame.observation -FocusedWindow $frame.focusedWindow `
    -KeyName 'example-pin' -Offset 0 -Count 4 -IntervalMs 100
```

Use `type_saved_digits` with the same parameters except `-IntervalMs` to send the selected digits together. For password-field bindings, `-Offset` must match the current length of the password field.

To use a four-digit alias from any window in an app approved with **Remember this executable**, set `digitScope` to `rememberedApps` on that alias.

```json
{
  "example-pin": {
    "environmentKey": "MY_APP_PIN",
    "digitScope": "rememberedApps"
  }
}
```

This scope applies to `type_saved_digits` and `type_saved_digits_paced`. The broker sends the requested digit range directly to the focused control after verifying the current observation, process, foreground window, focus, and saved executable approval. Check the intended field before running the command. The broker leaves field selection and the starting offset to the caller in this mode.

For an application that masks numeric passwords in its own control, bind the alias to the executable, exact window title, and the specific control on that screen. The broker uses this identity to validate the field before sending saved digits.

```json
{
  "example-pin": {
    "environmentKey": "MY_APP_PIN",
    "executablePath": "C:\\Apps\\Example\\Example.exe",
    "windowTitle": "Example App",
    "passwordControl": {
      "className": "ExamplePasswordInput",
      "controlId": 123,
      "parentControlId": 45,
      "ancestorTitle": "Account Lookup"
    }
  }
}
```

## Runtime

The broker accepts local named-pipe requests from the same Windows user and session. Commands use the interactive Windows desktop. Input actions require a recent single-use observation and the foreground target. The broker captures the visible client area, which can include overlapping content. Runtime state and images are stored under `%LOCALAPPDATA%\ElevatedInputBroker`.

An incomplete or timed-out client connection is closed after eight seconds. The broker accepts a fresh connection in the same session and keeps its current app approvals and pause state. If an input command reports a timeout, observe the target again to verify its outcome before retrying.

`broker-settings.json` controls the startup settings. Set `lifetimeMinutes` to `0` to run until Exit, or to `1`–`120` for a timed session. `observationSeconds` is the observation lifetime, from `5` to `60`. Run `Build.ps1` to copy updated settings to the build directory.

## Tests

```powershell
.\tests\Run-ProtocolTests.ps1
```

With the broker running, `tests\Test-RuntimeGuards.ps1` checks rejected requests. Pass `-TargetHwnd` for an allowed foreground test window to also check coordinates and observation reuse.
