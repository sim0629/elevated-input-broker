# Elevated Input Broker

Elevated Input Broker lets a local PowerShell client observe and control selected Windows applications. It sends mouse and keyboard input from an elevated app on the interactive desktop.

## Build and start

Run these commands from the repository root on 64-bit Windows with the .NET Framework C# compiler and PowerShell.

```powershell
.\Build.ps1
.\Start-Broker.ps1
```

Approve the Windows UAC prompt and wait for **READY**. Open the target app, then use **Add an app** in the broker to select it. The selection lasts until that process exits or you remove it from the broker. Select **Open test window** to try the client with a built-in text box and click counter.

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
| `key` | `-Key`, such as `Ctrl+A`, `Enter`, or `F2` |
| `key_sequence` | `-Keys`, such as `@('Ctrl+A','Backspace')`, up to 12 chords while focus stays on one control, plus optional `-IntervalMs` |

Pass `-IntervalMs 100` to send the chords about 100 ms apart. The default is 80 ms. The interval can be 50–1,500 ms, with at most 4,500 ms of total delay per sequence. Each sequence uses one observation and reports the measured gaps in `intervalsMs`.

Positive scroll steps move up or right. Use `focus` with `-Hwnd` to request foreground activation. If Windows denies it, select the window directly.

## Runtime

The broker accepts local named-pipe requests from the same Windows user and session. Commands use the interactive Windows desktop. Input actions require a recent single-use observation and the foreground target. The broker captures the visible client area, which can include overlapping content. Runtime state and images are stored under `%LOCALAPPDATA%\ElevatedInputBroker`.

`broker-settings.json` controls the startup settings. Set `lifetimeMinutes` to `0` to run until Exit, or to `1`–`120` for a timed session. `observationSeconds` is the observation lifetime, from `5` to `60`. Run `Build.ps1` to copy updated settings to the build directory.

## Tests

```powershell
.\tests\Run-ProtocolTests.ps1
```

With the broker running, `tests\Test-RuntimeGuards.ps1` checks rejected requests. Pass `-TargetHwnd` for an allowed foreground test window to also check coordinates and observation reuse.
