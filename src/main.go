package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	payloadMagic = "WRONBOARDv1ENDOF"
	appVersion   = "1.0.0"
)

var stdin = bufio.NewReader(os.Stdin)

type Config struct {
	Ref            string `json:"ref"`
	Slug           string `json:"slug"`
	FullName       string `json:"full_name"`
	Firm           string `json:"firm"`
	APIBase        string `json:"api_base"`
	APIToken       string `json:"api_token"`
	PeerIP         string `json:"peer_ip"`
	WGConf         string `json:"wireguard_conf"`
	PostOffsite    string `json:"post_offsite"`
	PostWazuh      string `json:"post_wazuh"`
	WazuhAgentID   string `json:"wazuh_agent_id"`
	WazuhAgentName string `json:"wazuh_agent_name"`
	WazuhAgentKey  string `json:"wazuh_agent_key"`
	ManagerHost    string `json:"manager_host"`
	Status         string `json:"status"`
}

type State struct {
	StandardComplete bool   `json:"standard_complete"`
	HardeningLevel   int    `json:"hardening_level"`
	WazuhInstalled   bool   `json:"wazuh_installed"`
	LastTestPassed   bool   `json:"last_test_passed"`
	LastTestMessage  string `json:"last_test_message"`
}

func nonInteractive() bool {
	return os.Getenv("WR_ONBOARD_NONINTERACTIVE") == "1"
}

func workRoot() string {
	if v := os.Getenv("WR_ONBOARD_WORKDIR"); v != "" {
		return v
	}
	if runtime.GOOS == "windows" {
		if v := os.Getenv("ProgramData"); v != "" {
			return v
		}
		return `C:\ProgramData`
	}
	return "."
}

func safeSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "onboarding"
	}
	return b.String()
}

func readPayload(selfPath string) ([]byte, error) {
	f, err := os.Open(selfPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	tailLen := int64(len(payloadMagic) + 8)
	if st.Size() < tailLen {
		return nil, errors.New("this executable has no White Rabbit onboarding payload attached")
	}
	tail := make([]byte, tailLen)
	if _, err := f.ReadAt(tail, st.Size()-tailLen); err != nil {
		return nil, err
	}
	if string(tail[:len(payloadMagic)]) != payloadMagic {
		return nil, errors.New("this executable has no White Rabbit onboarding payload attached")
	}
	plen := binary.LittleEndian.Uint64(tail[len(payloadMagic):])
	if plen == 0 || int64(plen) > st.Size()-tailLen {
		return nil, errors.New("onboarding payload length is invalid")
	}
	payload := make([]byte, plen)
	if _, err := f.ReadAt(payload, st.Size()-tailLen-int64(plen)); err != nil {
		return nil, err
	}
	return payload, nil
}

func extractPayload(zipBytes []byte) (Config, string, error) {
	var cfg Config
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return cfg, "", fmt.Errorf("payload is not a valid archive: %w", err)
	}
	var configBytes []byte
	for _, f := range zr.File {
		if f.Name == "onboarding.json" {
			rc, err := f.Open()
			if err != nil {
				return cfg, "", err
			}
			configBytes, err = io.ReadAll(rc)
			rc.Close()
			if err != nil {
				return cfg, "", err
			}
			break
		}
	}
	if len(configBytes) == 0 {
		return cfg, "", errors.New("payload is missing onboarding.json")
	}
	if err := json.Unmarshal(configBytes, &cfg); err != nil {
		return cfg, "", fmt.Errorf("invalid onboarding.json: %w", err)
	}
	cfg.Slug = safeSlug(cfg.Slug)
	if cfg.Slug == "" || cfg.Slug == "onboarding" {
		cfg.Slug = "onboarding"
	}
	dir := filepath.Join(workRoot(), "WhiteRabbitOnboarding", cfg.Slug)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return cfg, "", err
	}
	for _, f := range zr.File {
		clean := filepath.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		dest := filepath.Join(dir, filepath.FromSlash(clean))
		if !strings.HasPrefix(dest, dir+string(os.PathSeparator)) && dest != dir {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return cfg, "", err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return cfg, "", err
		}
		rc, err := f.Open()
		if err != nil {
			return cfg, "", err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rc.Close()
			return cfg, "", err
		}
		_, cerr := io.Copy(out, rc)
		rc.Close()
		out.Close()
		if cerr != nil {
			return cfg, "", cerr
		}
	}
	return cfg, dir, nil
}

func loadState(path string) State {
	st := State{}
	b, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func saveState(path string, st State) {
	b, _ := json.MarshalIndent(st, "", "  ")
	_ = os.WriteFile(path, b, 0o644)
}

func levelName(n int) string {
	switch n {
	case 1:
		return "Standard (current White Rabbit laptop baseline)"
	case 2:
		return "Enhanced (ASR audit, macros blocked, SmartScreen/PUA, more logging)"
	case 3:
		return "Strict (Enhanced plus ASR block mode and network protection)"
	default:
		return "Not yet applied"
	}
}

func ask(prompt string) string {
	fmt.Print(prompt)
	line, _ := stdin.ReadString('\n')
	return strings.TrimSpace(line)
}

func askYesNo(prompt string, def bool) bool {
	suffix := "[y/N]"
	if def {
		suffix = "[Y/n]"
	}
	for {
		a := strings.ToLower(ask(prompt + " " + suffix + ": "))
		if a == "" {
			return def
		}
		if a == "y" || a == "yes" {
			return true
		}
		if a == "n" || a == "no" {
			return false
		}
		fmt.Println("Please answer y or n.")
	}
}

func pause() {
	if nonInteractive() {
		return
	}
	fmt.Print("\nPress Enter to continue...")
	_, _ = stdin.ReadString('\n')
}

func apiRequest(cfg *Config, method, path string, body any, timeout time.Duration) (map[string]any, error) {
	if cfg.APIBase == "" {
		return nil, errors.New("onboarding API address is missing")
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	url := strings.TrimRight(cfg.APIBase, "/") + path
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "WhiteRabbitOnboarding/"+appVersion+" ("+runtime.GOOS+")")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("onboarding service returned HTTP %d", resp.StatusCode)
	}
	out := map[string]any{}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &out); err != nil {
			return nil, fmt.Errorf("invalid JSON from onboarding service: %w", err)
		}
	}
	return out, nil
}

func mergeServerConfig(cfg *Config, m map[string]any) {
	get := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				return s
			}
		}
		return ""
	}
	if v := get("post_offsite"); v != "" {
		cfg.PostOffsite = v
	}
	if v := get("post_wazuh"); v != "" {
		cfg.PostWazuh = v
	}
	if v := get("wazuh_agent_id"); v != "" {
		cfg.WazuhAgentID = v
	}
	if v := get("wazuh_agent_name"); v != "" {
		cfg.WazuhAgentName = v
	}
	if v := get("wazuh_agent_key"); v != "" {
		cfg.WazuhAgentKey = v
	}
	if v := get("manager_host"); v != "" {
		cfg.ManagerHost = v
	}
	if v := get("status"); v != "" {
		cfg.Status = v
	}
}

func getServerConfig(cfg *Config) {
	m, err := apiRequest(cfg, "GET", "/api/v1/client/config", nil, 20*time.Second)
	if err != nil {
		return
	}
	mergeServerConfig(cfg, m)
}

func postReport(cfg *Config, phase string, ok bool, message string, hardenLevel int) {
	if cfg == nil || cfg.APIBase == "" || cfg.APIToken == "" {
		return
	}
	_, err := apiRequest(cfg, "POST", "/api/v1/client/report", map[string]any{
		"phase":           phase,
		"ok":              ok,
		"message":         message,
		"hardening_level": hardenLevel,
		"version":         appVersion,
	}, 15*time.Second)
	if err != nil {
		fmt.Println("  (could not reach onboarding service; progress saved locally)")
	}
}

func runPowerShell(dir, script string, extra ...string) (int, string, error) {
	ps := os.Getenv("WR_POWERSHELL")
	if ps == "" {
		if runtime.GOOS != "windows" {
			return 1, "", errors.New("PowerShell steps run on Windows only")
		}
		ps = "powershell.exe"
	}
	scriptPath := filepath.Join(dir, script)
	if _, err := os.Stat(scriptPath); err != nil {
		return 1, "", fmt.Errorf("missing script %s", script)
	}
	args := []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath}
	args = append(args, extra...)
	return runCommand(ps, args, dir)
}

func runPSCommand(dir, command string) (int, string, error) {
	ps := os.Getenv("WR_POWERSHELL")
	if ps == "" {
		if runtime.GOOS != "windows" {
			return 1, "", errors.New("PowerShell steps run on Windows only")
		}
		ps = "powershell.exe"
	}
	return runCommand(ps, []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command}, dir)
}

func runCommand(name string, args []string, dir string) (int, string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	logf, _ := os.OpenFile(filepath.Join(dir, "onboarding.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if logf != nil {
		defer logf.Close()
		fmt.Fprintf(logf, "\n===== %s %v =====\n", time.Now().Format(time.RFC3339), args)
	}
	var buf bytes.Buffer
	w := io.Writer(os.Stdout)
	writers := []io.Writer{w, &buf}
	if logf != nil {
		writers = append(writers, logf)
	}
	mw := io.MultiWriter(writers...)
	cmd.Stdout = mw
	cmd.Stderr = mw
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	return code, buf.String(), err
}

func countLines(out, needle string) int {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, needle) {
			n++
		}
	}
	return n
}

func stepOK(code int, err error, out string, requirePhrase string) bool {
	if err != nil || code != 0 {
		return false
	}
	if requirePhrase != "" && !strings.Contains(out, requirePhrase) {
		return false
	}
	return true
}

func runStandard(cfg *Config, dir string, state *State) {
	fmt.Println("\n=== Step 1 of 4: installing remote access (twr admin, OpenSSH, WireGuard) ===")
	postReport(cfg, "standard_start", true, "Starting standard installation", state.HardeningLevel)
	code, out, err := runPowerShell(dir, "setup.ps1")
	if !stepOK(code, err, out, "") {
		fmt.Printf("\nSetup did not complete cleanly (exit %d). You can choose Test & repair or run the app again.\n", code)
		postReport(cfg, "setup", false, fmt.Sprintf("setup exit %d", code), state.HardeningLevel)
		return
	}
	postReport(cfg, "setup", true, "setup completed", state.HardeningLevel)

	fmt.Println("\n=== Step 2 of 4: checking and repairing the secure connection ===")
	code, out, err = runPowerShell(dir, "check.ps1")
	checkOK := stepOK(code, err, out, "Everything THIS script can check is now in place")
	if !checkOK {
		fmt.Printf("\nCheck/repair reported items needing attention (exit %d, FAIL lines %d).\n", code, countLines(out, "FAIL"))
		postReport(cfg, "check", false, fmt.Sprintf("check exit %d fail_lines %d", code, countLines(out, "FAIL")), state.HardeningLevel)
		// Continue to finish/harden only if the script at least completed with exit 0; otherwise stop.
		if code != 0 {
			return
		}
	}
	postReport(cfg, "check", checkOK, "local check completed", state.HardeningLevel)

	fmt.Println("\n=== Step 3 of 4: applying the standard White Rabbit finish settings ===")
	code, out, err = runPowerShell(dir, "finish.ps1")
	if !stepOK(code, err, out, "") {
		fmt.Printf("\nFinish step did not complete cleanly (exit %d).\n", code)
		postReport(cfg, "finish", false, fmt.Sprintf("finish exit %d", code), state.HardeningLevel)
		return
	}
	postReport(cfg, "finish", true, "finish completed", state.HardeningLevel)

	fmt.Println("\n=== Step 4 of 4: applying Standard hardening (matches the current White Rabbit laptop) ===")
	code, out, err = runPowerShell(dir, "harden.ps1")
	if !stepOK(code, err, out, "") {
		fmt.Printf("\nHardening stopped (exit %d). The connection should still work; use Test & repair and run the app again.\n", code)
		postReport(cfg, "harden", false, fmt.Sprintf("harden exit %d fail_lines %d", code, countLines(out, "FAIL")), state.HardeningLevel)
		return
	}
	postReport(cfg, "harden", true, fmt.Sprintf("standard harden complete; PASS %d FAIL %d", countLines(out, "PASS"), countLines(out, "FAIL")), 1)

	state.StandardComplete = true
	state.HardeningLevel = 1
	saveState(filepath.Join(dir, "state.json"), *state)
	fmt.Println("\nStandard installation and hardening finished.")
}

func runRepair(cfg *Config, dir string, state *State) {
	fmt.Println("\n=== Checking and repairing the secure connection ===")
	code, out, err := runPowerShell(dir, "check.ps1")
	ok := stepOK(code, err, out, "Everything THIS script can check is now in place")
	msg := fmt.Sprintf("check exit %d fail_lines %d", code, countLines(out, "FAIL"))
	postReport(cfg, "repair", ok, msg, state.HardeningLevel)
	if !ok {
		fmt.Println("Some local checks still need attention. Read the red lines above.")
	} else {
		fmt.Println("Local checks passed.")
	}
	if state.StandardComplete && code == 0 {
		fmt.Println("\nRe-checking the finish settings (sshd hardening, notices, OEM) ...")
		code2, out2, err2 := runPowerShell(dir, "finish.ps1")
		ok2 := stepOK(code2, err2, out2, "")
		postReport(cfg, "finish_repair", ok2, fmt.Sprintf("finish repair exit %d", code2), state.HardeningLevel)
	}
}

func increaseHardening(cfg *Config, dir string, state *State) {
	if !state.StandardComplete {
		fmt.Println("Apply Standard first before increasing hardening.")
		return
	}
	fmt.Printf("\nCurrent hardening level: %s\n", levelName(state.HardeningLevel))
	fmt.Println("  [2] Enhanced — ASR rules in audit mode, Office macros from internet blocked,")
	fmt.Println("      PUA protection, SmartScreen, PowerShell module logging, SMB1/LLMNR off.")
	fmt.Println("  [3] Strict — everything in Enhanced, with ASR in block mode and")
	fmt.Println("      Defender Network Protection. Audit-first application control remains operator-led.")
	fmt.Println("  [0] Cancel")
	choice := ask("Choose the level to apply [2]: ")
	if choice == "" {
		choice = "2"
	}
	if choice == "0" {
		return
	}
	if choice != "2" && choice != "3" {
		fmt.Println("Please choose 2, 3 or 0.")
		return
	}
	want := 0
	if choice == "2" {
		want = 2
	} else {
		want = 3
	}
	if state.HardeningLevel >= want {
		fmt.Printf("This computer is already at %s.\n", levelName(state.HardeningLevel))
		return
	}
	fmt.Printf("\n=== Increasing hardening to %s ===\n", levelName(want))
	code, out, err := runPowerShell(dir, "enhance.ps1", "-Level", fmt.Sprintf("%d", want))
	ok := stepOK(code, err, out, "")
	if !ok {
		fmt.Printf("\nHardening increase stopped (exit %d). The previous state is backed up for rollback.\n", code)
		postReport(cfg, "enhance", false, fmt.Sprintf("enhance level %d exit %d", want, code), state.HardeningLevel)
		return
	}
	state.HardeningLevel = want
	saveState(filepath.Join(dir, "state.json"), *state)
	postReport(cfg, "enhance", true, fmt.Sprintf("enhanced to level %d", want), state.HardeningLevel)
	fmt.Printf("\nHardening increased to %s.\n", levelName(want))
}

func askFinalPreferences(cfg *Config) bool {
	fmt.Println("\n=== Before we finish ===")
	offsite := askYesNo("Do you want remote access from outside the office (off-site WireGuard)?", true)
	wazuh := askYesNo("Do you want Wazuh sync, reporting and future monitoring for this computer?", false)
	off := "no"
	if offsite {
		off = "yes"
	}
	waz := "no"
	if wazuh {
		waz = "yes"
	}
	m, err := apiRequest(cfg, "POST", "/api/v1/client/preferences", map[string]any{
		"offsite_access":   off,
		"wazuh_monitoring": waz,
	}, 60*time.Second)
	if err != nil {
		fmt.Println("Could not save your final choices:", err)
		return false
	}
	mergeServerConfig(cfg, m)
	fmt.Println("Final choices saved.")
	return true
}

func applyFinalOptions(cfg *Config, dir string, state *State) bool {
	fmt.Println("\n=== Applying final options ===")
	okAll := true
	if cfg.PostOffsite != "" {
		confBase := filepath.Base(cfg.WGConf)
		confBase = strings.TrimSuffix(confBase, filepath.Ext(confBase))
		if confBase == "" || confBase == "." {
			confBase = "white-rabbit-" + cfg.Slug
		}
		svc := "WireGuardTunnel$" + confBase
		svcEsc := strings.ReplaceAll(svc, "'", "''")
		action := "Automatic"
		startCmd := "Start-Service"
		label := "enabled"
		if strings.ToLower(cfg.PostOffsite) == "no" {
			action = "Disabled"
			startCmd = "Stop-Service -Force"
			label = "disabled (off-site access off)"
		}
		cmd := fmt.Sprintf("$s=Get-Service -Name '%s' -ErrorAction SilentlyContinue; if($s){ Set-Service -Name '%s' -StartupType %s; %s -Name '%s' -ErrorAction SilentlyContinue } else { Write-Host 'WireGuard tunnel service not found yet (setup may not have completed)' }", svcEsc, svcEsc, action, startCmd, svcEsc)
		code, _, err := runPSCommand(dir, cmd)
		if err != nil || code != 0 {
			fmt.Println("Could not update the WireGuard tunnel service.")
			postReport(cfg, "offsite", false, "could not update WireGuard service", state.HardeningLevel)
			okAll = false
		} else {
			fmt.Println("Off-site remote access:", label)
			postReport(cfg, "offsite", true, "offsite "+label, state.HardeningLevel)
		}
	}

	if strings.ToLower(cfg.PostWazuh) == "yes" && !state.WazuhInstalled {
		if cfg.WazuhAgentID == "" || cfg.WazuhAgentKey == "" {
			fmt.Println("Wazuh monitoring was selected, but the office has not issued the agent credentials yet. Re-run this app after the office confirms.")
			postReport(cfg, "wazuh", false, "missing Wazuh agent credentials", state.HardeningLevel)
			return false
		}
		agentName := cfg.WazuhAgentName
		if agentName == "" {
			agentName = "onboarded-" + cfg.Slug
		}
		id := cfg.WazuhAgentID
		if len(id) < 3 {
			id = strings.Repeat("0", 3-len(id)) + id
		}
		keysPath := filepath.Join(dir, "wazuh.keys")
		line := fmt.Sprintf("%s %s any %s\n", id, agentName, cfg.WazuhAgentKey)
		if err := os.WriteFile(keysPath, []byte(line), 0o600); err != nil {
			fmt.Println("Could not write temporary Wazuh key file.")
			postReport(cfg, "wazuh", false, "temp key write failed", state.HardeningLevel)
			return false
		}
		manager := cfg.ManagerHost
		if manager == "" {
			manager = "manager.wazuh.com.au"
		}
		fmt.Println("\n=== Installing Wazuh agent for sync, reporting and future monitoring ===")
		code, out, err := runPowerShell(dir, "install-wazuh.ps1", "-Manager", manager, "-KeysFile", keysPath)
		_ = os.Remove(keysPath)
		ok := stepOK(code, err, out, "WAZUH_INSTALL_OK")
		if ok {
			state.WazuhInstalled = true
			saveState(filepath.Join(dir, "state.json"), *state)
			fmt.Println("Wazuh monitoring installed and running.")
			postReport(cfg, "wazuh", true, "wazuh agent installed", state.HardeningLevel)
		} else {
			fmt.Printf("Wazuh agent install did not complete cleanly (exit %d).\n", code)
			postReport(cfg, "wazuh", false, fmt.Sprintf("wazuh install exit %d", code), state.HardeningLevel)
			okAll = false
		}
	}
	if strings.ToLower(cfg.PostWazuh) == "yes" && state.WazuhInstalled {
		fmt.Println("Wazuh monitoring: already installed.")
	}
	if okAll && cfg.PostOffsite != "" {
		postReport(cfg, "finalize", true, "final options applied", state.HardeningLevel)
		fmt.Println("Final options applied and recorded.")
	}
	return okAll
}

func testConnection(cfg *Config, dir string, state *State) bool {
	fmt.Println("\n=== Testing the secure connection ===")
	code, out, err := runPowerShell(dir, "check.ps1")
	locOK := stepOK(code, err, out, "Everything THIS script can check is now in place")
	postReport(cfg, "local_check", locOK, fmt.Sprintf("check exit %d", code), state.HardeningLevel)
	m, err := apiRequest(cfg, "POST", "/api/v1/client/test", map[string]any{"local_check_ok": locOK}, 70*time.Second)
	if err != nil {
		fmt.Println("Office connectivity test is not available yet:", err)
		fmt.Println("If the computer is on the office network, move it off-site or use a phone hotspot, then Test again.")
		state.LastTestPassed = false
		saveState(filepath.Join(dir, "state.json"), *state)
		return false
	}
	passed, _ := m["passed"].(bool)
	msg, _ := m["message"].(string)
	if msg == "" {
		if passed {
			msg = "WireGuard and OpenSSH test passed."
		} else {
			msg = "WireGuard and OpenSSH test did not pass yet."
		}
	}
	fmt.Println("Office test:", msg)
	state.LastTestPassed = passed
	state.LastTestMessage = msg
	saveState(filepath.Join(dir, "state.json"), *state)
	postReport(cfg, "office_test", passed, msg, state.HardeningLevel)
	if passed {
		getServerConfig(cfg)
		if cfg.PostOffsite == "" || cfg.PostWazuh == "" {
			if !askFinalPreferences(cfg) {
				return passed
			}
		}
		applyFinalOptions(cfg, dir, state)
	} else {
		fmt.Println("Repair suggestions:")
		fmt.Println("  - Run this app again and choose Test & repair.")
		fmt.Println("  - If on the office LAN, WireGuard cannot handshake (NAT reflection is off by design).")
		fmt.Println("    Move the computer off-site or onto a phone hotspot and test again.")
		fmt.Println("  - From the onboarding page you can also press Test now / Repair secure connection.")
	}
	return passed
}

func banner(cfg Config, st State) {
	fmt.Println("============================================================")
	fmt.Println("  White Rabbit Australia - Secure Onboarding")
	fmt.Printf("  Ref: %s   Computer: %s\n", cfg.Ref, cfg.Slug)
	if cfg.Firm != "" {
		fmt.Printf("  For: %s (%s)\n", cfg.FullName, cfg.Firm)
	}
	fmt.Printf("  WireGuard peer: %s   Standard hardening: %s\n", cfg.PeerIP, map[bool]string{true: "applied", false: "not yet"}[st.StandardComplete])
	fmt.Printf("  Current hardening: %s\n", levelName(st.HardeningLevel))
	if st.WazuhInstalled {
		fmt.Println("  Wazuh monitoring: installed")
	}
	fmt.Println("============================================================")
}

func main() {
	self, err := os.Executable()
	if err != nil {
		fmt.Println("Could not find this application's path:", err)
		return
	}
	zipBytes, err := readPayload(self)
	if err != nil {
		fmt.Println("White Rabbit Onboarding:", err)
		return
	}
	cfg, dir, err := extractPayload(zipBytes)
	if err != nil {
		fmt.Println("Could not unpack the onboarding payload:", err)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--extract-only" || os.Getenv("WR_ONBOARD_EXTRACT_ONLY") == "1" {
		fmt.Printf("WORKDIR=%s\nREF=%s\nSLUG=%s\nPEER=%s\n", dir, cfg.Ref, cfg.Slug, cfg.PeerIP)
		return
	}
	if !isElevated() {
		fmt.Println("Requesting administrator access...")
		if err := relaunchElevated(); err != nil {
			fmt.Println("Administrator access is required:", err)
			pause()
		}
		return
	}
	statePath := filepath.Join(dir, "state.json")
	state := loadState(statePath)
	getServerConfig(&cfg)
	banner(cfg, state)

	for {
		fmt.Println()
		var choice string
		if !state.StandardComplete {
			fmt.Println("[1] Install remote access + apply Standard hardening (recommended)")
			fmt.Println("[2] Test and repair the secure connection")
			fmt.Println("[3] Exit")
			choice = ask("Choose [1]: ")
			if choice == "" {
				choice = "1"
			}
			switch choice {
			case "1":
				runStandard(&cfg, dir, &state)
				if state.StandardComplete {
					testConnection(&cfg, dir, &state)
				}
				pause()
			case "2":
				testConnection(&cfg, dir, &state)
				pause()
			case "3":
				return
			default:
				fmt.Println("Please choose 1, 2 or 3.")
			}
		} else {
			fmt.Println("[1] Test and repair the secure connection")
			fmt.Println("[2] Increase hardening")
			fmt.Println("[3] Apply final options (off-site access / Wazuh monitoring)")
			fmt.Println("[4] Re-run Standard repair (check + finish)")
			fmt.Println("[5] Exit")
			choice = ask("Choose [1]: ")
			if choice == "" {
				choice = "1"
			}
			switch choice {
			case "1":
				testConnection(&cfg, dir, &state)
				pause()
			case "2":
				increaseHardening(&cfg, dir, &state)
				pause()
			case "3":
				getServerConfig(&cfg)
				if cfg.PostOffsite == "" || cfg.PostWazuh == "" {
					if !askFinalPreferences(&cfg) {
						pause()
						break
					}
				}
				applyFinalOptions(&cfg, dir, &state)
				pause()
			case "4":
				runRepair(&cfg, dir, &state)
				pause()
			case "5":
				return
			default:
				fmt.Println("Please choose 1 to 5.")
			}
		}
	}
}
