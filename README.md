# White Rabbit Onboarding Installer

Generic Windows launcher/template for White Rabbit secure endpoint onboarding.

> **Important:** The EXE in `dist/` is the **generic launcher template**. A working installer is generated per client by the White Rabbit onboarding portal, which appends a per-client payload (WireGuard configuration, client SSH key and generated setup scripts) to this launcher. Running the template on its own reports that no onboarding payload is attached. Per-client installers contain private access keys and are never published or shared here.

## Download

- [`dist/WhiteRabbit-Onboarding-Installer.exe`](dist/WhiteRabbit-Onboarding-Installer.exe)
- [`dist/SHA256SUMS.txt`](dist/SHA256SUMS.txt)

The template is a Windows x64 console application. It requests Administrator access through the Windows UAC prompt when a payload is attached. It is not code-signed, so Windows SmartScreen may require **More info → Run anyway**.

## What the installer does

When a per-client payload is appended by the onboarding portal, the launcher:

1. Extracts the payload to `C:\ProgramData\WhiteRabbitOnboarding\<slug>`.
2. Runs the generated setup steps for that computer:
   - creates the `twr` local administrator account (random password, not recorded);
   - installs and configures OpenSSH Server (key-only, `AllowUsers twr`);
   - installs WireGuard and installs the WireGuard tunnel service;
   - writes the client SSH key/config for the office hosts;
   - applies the **Standard** White Rabbit hardening baseline (curated Windows hardening, finish settings, notices, OEM panel).
3. Reports progress to the White Rabbit onboarding portal and supports **Test & repair**.
4. On later runs, offers **Increase hardening**:
   - **Enhanced** — ASR rules in audit mode, Office macros from the internet blocked, SmartScreen/PUA, PowerShell logging, SMBv1/LLMNR/RDP off;
   - **Strict** — Enhanced plus ASR block mode and Defender Network Protection.
5. Offers **Apply final options**:
   - enable or disable off-site WireGuard access;
   - optionally install the Wazuh agent for ongoing sync, reporting and monitoring.

All hardening steps are backed up on the computer before changes; rollback scripts are included in the payload.

## Repository contents

| Path | What it is |
|---|---|
| `dist/WhiteRabbit-Onboarding-Installer.exe` | Generic launcher template (no client payload, no keys) |
| `dist/SHA256SUMS.txt` | SHA-256 of the template binary |
| `src/main.go` | Launcher, payload extractor, menu, report/test/final-options flow |
| `src/elevate_windows.go` | Windows UAC self-elevation (`ShellExecuteW` verb `runas`) |
| `src/elevate_other.go` | Non-Windows build stub for payload-extraction tests |
| `src/go.mod` | Go module definition |

## Build

Requires Go 1.22+.

```bash
cd src
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
  -o ../dist/WhiteRabbit-Onboarding-Installer.exe .
```

## Security notes

- No client private keys, WireGuard configurations, tokens, or secrets are stored in this repository or in the generic template EXE.
- A real per-client installer payload contains private WireGuard and SSH keys; treat the generated EXE as a secret and deliver it only through the client's tokenised onboarding link.
- The template EXE alone does not install remote access or hardening without a portal-generated payload.
