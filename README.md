# AirPulse Windows Live Wi-Fi NIC Bridge (v2.3.0)

Zero-dependency local Node.js bridge service (plus standalone Windows x64 `.exe` executable requiring **no Node.js installation**) that exposes your Windows laptop's real-time connected Wi-Fi adapter telemetry (`adapterName`, `driverVersion`, `pnpDeviceId`, `supportedBands`, `SSID`, `BSSID`, `Band`, `Channel`, `channelWidthMhz`, `phyType`, `RSSI dBm`, `rssiSource`, `scanHostTimestamp`, `scanAgeMs`, `PHY Rate`, `capturedAt`, `instanceId`, `sampleSeq`, `diagnostics`) to the AirPulse SiteSurvey (`https://airpulserf.com`) web application over `http://127.0.0.1:19283`.

## Standalone Executable (`AirPulse-Bridge-v2.3.0-win-x64.exe`, No Node.js Required)

Download the single-file Windows x64 executable from [GitHub Releases](https://github.com/airpulserf/airpulse-bridge/releases):

- **Walk-Test Laptop (Loopback Mode)**: Double-click **`AirPulse-Bridge-v2.3.0-win-x64.exe`** directly (or place it alongside `start-wifi-bridge.bat` and double-click the launcher). Listens on **`127.0.0.1:19283`** and **`UDP 127.0.0.1:19284`** only.
- **Wired Target PC (LAN Target Mode)**: Run **`AirPulse-Bridge-v2.3.0-win-x64.exe --lan-target`** (or place it alongside `start-lan-target.bat` and double-click the launcher, after running `setup-firewall.bat` once as Administrator). Listens on **`0.0.0.0:19283`** and **`UDP 19284`**.
- **Automatic `.bat` Launcher Priority**: Both `start-wifi-bridge.bat` and `start-lan-target.bat` check the same folder for `AirPulse-Bridge*.exe` first (no Node.js required) and fall back smoothly to `node wifi-bridge.mjs` when no `.exe` is present.
- **Automation / Diagnostics Flags**:
  - `--version`: prints JSON metadata (`bridgeVersion`, `runtimeMode`, `platform`) and exits `0`.
  - `--port <n>` / `--udp-port <n>`: override HTTP/UDP ports for side-by-side testing.
  - `--mock`: stream simulated dual-NIC telemetry (`Wi-Fi` & `Wi-Fi 2`).
- **Windows SmartScreen Note**: For unsigned standalone `.exe` releases, verify the published **SHA-256** checksum before clicking **More info → Run anyway**, or audit and execute the plain-text `wifi-bridge.mjs` script directly.

## Included Toolkit Files (5 Files — Which PC & How to Use)

Keep the scripts you use in the same folder (for example `C:\AirPulseBridge`).

| File | Which PC | When / How to Use |
| --- | --- | --- |
| `wifi-bridge.mjs` | Walk-Test Laptop & Wired Target PC | Optional auditable source. Running this script requires Node.js 18+. The standalone executable runs without Node.js. |
| `start-wifi-bridge.bat` | Walk-Test Laptop only | Double-click for single-PC walk testing. Binds **loopback only** (`127.0.0.1:19283` + `UDP 127.0.0.1:19284`) to read the laptop Wi-Fi adapter. |
| `start-lan-target.bat` | Wired Target PC only | Double-click on the second wired PC. Launches with `--lan-target` to listen on `0.0.0.0:19283` and `UDP 19284` for LAN end-to-end probes. |
| `setup-firewall.bat` | Wired Target PC (Run once as Admin) | Right-click → **Run as administrator**. Adds Private/Domain rules allowing inbound `localport` and outbound `remoteport` for `TCP 19283` and `UDP 19284`. |
| `README.md` | Offline Reference | This guide covering CLI flags (`--token`, `--persist-token`, `--lan-target`, `--mock`), Chrome LNA/PNA rules, and troubleshooting. |

## Quick Start (Windows)

1. Download the standalone executable, or install **Node.js 18+** to run the plain-text script.
2. Double-click **`start-wifi-bridge.bat`** (or run `node wifi-bridge.mjs` in a terminal).
3. Copy the **6-digit Pairing Code** (e.g. `482-915`) printed in the Bridge console and paste it into AirPulse (`https://airpulserf.com/app`) → **NIC Bridge** pairing box (stored in `sessionStorage` for your browser session).

> **Default Security Boundary (Single-PC Walk Test)**:
> - By default, `wifi-bridge.mjs` binds **HTTP `127.0.0.1:19283` only** and **UDP G.711 echo `127.0.0.1:19284` only**. No LAN peers can reach the bridge unless LAN target mode is explicitly enabled.
> - `/api/wifi-status` and `/api/probe/*` also enforce a lightweight in-memory per-source-IP rate limit (120 requests/minute, `429 RATE_LIMITED` when exceeded).

> **Frequent Engineer Options (`--token` / `--persist-token`)**:
> - Reuse a fixed code across restarts or wired LAN target setups: `node wifi-bridge.mjs --token 482915`
> - Persist a stable auto-generated code in `~/.airpulse-bridge/token.json`: `node wifi-bridge.mjs --persist-token`

> **Dual-PC LAN Target Mode (Explicit Opt-In)**:
> - Only when you need a second PC as the wired LAN target, run **`start-lan-target.bat`** (passes `--lan-target`) or `node wifi-bridge.mjs --lan-target` / set `AIRPULSE_LAN_TARGET=1`. Only then do HTTP and UDP bind to `0.0.0.0`.

## Chrome 142+ / Edge Local Network Access (LNA / PNA) & Origin Whitelist

When accessing AirPulse from the official production domains (`https://airpulserf.com` or `https://www.airpulserf.com`) or any public `https://` domain:
- Chrome 142+ / Edge will prompt for **Local Network Access** permission before `https://` can reach `http://127.0.0.1:19283`. Click **Allow** (or click the site permission icon to the left of the address bar).
- `wifi-bridge` strictly enforces an `Origin` whitelist (`localhost`, `127.0.0.1`, `https://airpulserf.com`, `https://www.airpulserf.com`, `*.airpulserf.com`, and legacy `*.airpulse.app` / `*.airpulse.io` HTTPS domains) and responds with `Access-Control-Allow-Private-Network: true`.
- Quick origin & token verification:
  - Public liveness + CORS/PNA header check: `curl -i -H "Origin: https://airpulserf.com" http://127.0.0.1:19283/health`
  - Authenticated telemetry check: `curl -i -H "Origin: https://airpulserf.com" -H "X-AirPulse-Token: <6-digit-code>" http://127.0.0.1:19283/api/wifi-status`
- To allow a custom enterprise deployment domain, set `AIRPULSE_ALLOWED_ORIGINS=https://survey.example.com`, pass `--allow-origin=https://survey.example.com`, or create `bridge-config.json` (`{ "allowedOrigins": ["https://survey.example.com"] }`).

## Local LAN-based End-to-End Wi-Fi Performance Validation & One-Click Windows Firewall Setup

- **Walk-Test Laptop (走测端)**: Double-click **`start-wifi-bridge.bat`** (default `127.0.0.1:19283` + `UDP 127.0.0.1:19284` loopback only).
- **Wired LAN Target PC (有线靶机端)**: Place `wifi-bridge.mjs`, `start-lan-target.bat`, and `setup-firewall.bat` in the same folder. Run **`setup-firewall.bat`** once as Administrator (adds Windows Firewall rules on Private & Domain profiles: inbound `localport=19283` / `localport=19284` and outbound `remoteport=19283` / `remoteport=19284` for `TCP 19283` + `UDP 19284`). Then double-click **`start-lan-target.bat`** (explicit `--lan-target`, binds `0.0.0.0:19283` + `UDP 19284`) or run `node wifi-bridge.mjs --lan-target` on the wired target PC, and enter its LAN IP in AirPulse's **LAN Wired Target IP** field. This isolates public ISP fluctuations and reflects end-to-end LAN performance from the client wireless NIC through the AP to the wired target.
- **Downloads**: `GET /api/downloads/bridge?file=script|bat|lan-target|firewall|readme` (also accepts exact filename aliases: `wifi-bridge.mjs`, `start-wifi-bridge.bat`, `start-lan-target.bat`, `setup-firewall.bat`, `README.md`), plus `?file=meta` (JSON release metadata) and `?file=exe` (302 redirect to configured HTTPS standalone `.exe` mirror, or `404 EXE_RELEASE_NOT_CONFIGURED` if unpublished).

> **Testing without Wi-Fi (Simulation Mode)**:
> Run `node wifi-bridge.mjs --mock` to stream simulated Wi-Fi 6E telemetry on `http://127.0.0.1:19283/api/wifi-status`.

## Windows 11 Location Services Permission

Starting with Windows 11 24H2, `netsh wlan show interfaces` requires Windows Location Services to read the AP's `SSID` and `BSSID`:
- Open **Settings → Privacy & security → Location**
- Turn ON **Location services** and **Let desktop apps access your location**.

## What's New in v2.3.0

- **Native Windows Wi-Fi API (`wlanapi.dll`)**: Persistent plain-text PowerShell + C# worker reads real `lRssi` dBm values without the legacy `netsh` `-50 dBm` saturation cap, parses 6 GHz center frequencies accurately, extracts IE channel width (`20/40/80/160/320 MHz`), and reports `scanHostTimestamp` / `scanAgeMs` freshness. Falls back cleanly to `netsh` when needed.
- **Active-Probe Anti-Interference Mutex**: Coordinates `WlanScan` with active HTTP/UDP probes via `POST /api/probe/lease`, `POST /api/wifi-scan`, and `GET /api/wifi-status?passive=1` (with `2.5s` cooldown and `3.5s` minimum scan interval).
- **Non-Destructive Calibration Ready**: Paired with AirPulse `v1.0.6` immutable `rawRssi`, per-band `Device Offset` (`2.4 / 5 / 6 GHz`), optional 3-frame dwell median sampling, and the 1-minute coverage edge calibration wizard.

## API Endpoints

- `GET /health` — Public lightweight liveness & version check (`bridgeVersion`, `minWebSupportedVersion`, `runtimeMode`, `listenMode`, `instanceId`, `platform`, `authRequired`). Leaks zero SSID/BSSID/adapter/LAN/Token data.
- `GET /api/wifi-status[?passive=1]` *(requires `X-AirPulse-Token`, dual-bucket rate limit `3,600/min` auth vs `60/min` unauth)* — Returns `instanceId`, monotonic `sampleSeq`, `runtimeMode`, `capturedAt`, `rssiSource` (`wlanapi` / `netsh`), `scanHostTimestamp`, `scanAgeMs`, `adapterName`, `driverVersion`, `pnpDeviceId`, `supportedBands`, `ssid`, `bssid`, `band`, `channel`, `centerFreqKhz`, `channelWidthMhz`, `phyType`, `rssiDbm`, `nearbyAps`, `defaultGateway`, `lanIps`, and `diagnostics.locationPermissionLikelyBlocked`.
- `POST /api/wifi-scan` *(requires `X-AirPulse-Token`)* — Requests an asynchronous `WlanScan` while respecting active-probe mutex leases and minimum `3.5s` driver scan cooldown.
- `POST /api/probe/lease` *(requires `X-AirPulse-Token`)* — Acquires/refreshes a short-lived anti-scan mutex lease (`durationMs`, `reason`) during active HTTP/UDP probes.
- `GET /api/interfaces` *(requires `X-AirPulse-Token`)* — Enumerates all wireless interfaces detected from `netsh wlan show interfaces` (or 2 simulated adapters in `--mock`) along with `selectedInterface` and `autoMode`.
- `POST /api/interface` *(requires `X-AirPulse-Token`)* — Body `{ "interfaceName": string | null }`. Strictly validates adapter name, switches active NIC override (or resets to auto-select with `null`/`""`), and immediately invalidates the `350 ms` status cache & `10 s` gateway cache.
- `GET /api/probe/target-health?target=<host>` *(requires `X-AirPulse-Token`)* — Probes TCP `19283` (`/health`) and UDP `19284` (`APV1` echo) on the target host.
- `GET /api/probe/icmp`, `GET /api/probe/udp-voip` *(require `X-AirPulse-Token`)*.
- `GET /api/probe/ping`, `GET /api/probe/down`, `POST /api/probe/up` — Origin-gated stateless LAN throughput & liveness probe endpoints (`32 MiB` upload cap; dual-bucket rate limit).

## Documentation & Support

- Online documentation & downloads: `https://airpulserf.com/docs`
- Official support: `support@airpulserf.com`

## Rebuild and verify a release

On Windows x64 with Node.js 20, run `npm ci`, `npm run build:exe`, then `npm run smoke`. The executable is written to `dist/bridge/`. Only the build tools need npm packages.

GitHub Actions builds each main push and version tag on a Windows runner. The workflow runs the executable directly and checks its mock HTTP health endpoint. Releases include the executable, five toolkit files, and `SHA256SUMS.txt`. Download the individual release assets together to preserve their published bytes. Compare the following PowerShell output with the executable entry in the release notes and manifest:

```powershell
(Get-FileHash .\AirPulse-Bridge-v2.3.0-win-x64.exe -Algorithm SHA256).Hash
```

When the workflow publishes a build attestation, verify the binary against this repository:

```powershell
gh attestation verify .\AirPulse-Bridge-v2.3.0-win-x64.exe --repo airpulserf/airpulse-bridge
```

For a manual release run, select the existing version tag in the workflow dispatch dialog.
