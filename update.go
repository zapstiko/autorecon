package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Self-update
//
// Checks the latest GitHub release, downloads the prebuilt binary for the
// current platform and atomically replaces the running executable — no
// matter where it lives (./autorecon, ~/go/bin, /usr/local/bin, ...).
//
//   autorecon -update
//
// Safety: size verification against release metadata, .old backup with
// automatic rollback, and clear sudo guidance for system-owned locations.
// ---------------------------------------------------------------------------

const latestReleaseAPI = "https://api.github.com/repos/zapstiko/autorecon/releases/latest"

var updateHTTP = &http.Client{Timeout: 120 * time.Second}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func assetName() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("autorecon-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
}

func fetchLatestRelease() (*ghRelease, error) {
	req, err := http.NewRequest(http.MethodGet, latestReleaseAPI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "autorecon/"+version)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := updateHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}

	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// currentExecutable resolves the real binary path, warning about
// environments where self-update cannot work.
func currentExecutable() (string, error) {
	execPath, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(execPath); err == nil {
		execPath = real
	}
	if strings.Contains(execPath, "go-build") {
		return "", fmt.Errorf("running via 'go run' — self-update unavailable; install with: go install github.com/zapstiko/autorecon@latest")
	}
	return execPath, nil
}

// updatePermissionError explains permission failures for global locations
// and prints the exact command to fix them.
func updatePermissionError(execPath string, err error) {
	if os.IsPermission(err) {
		fmt.Printf("[-] Permission denied writing to %s\n", filepath.Dir(execPath))
		fmt.Println("[i] This binary lives in a system-wide location.")
		fmt.Println("[i] Update it with elevated privileges:")
		fmt.Printf("    sudo %s -update\n", execPath)
		fmt.Println("[i] Or install to a user-writable location instead:")
		fmt.Println("    go install github.com/zapstiko/autorecon@latest")
		return
	}
	fmt.Printf("[-] Update failed: %v\n", err)
}

func selfUpdate() {
	fmt.Printf("[*] Current version: v%s\n", version)
	fmt.Printf("[*] Platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)

	execPath, err := currentExecutable()
	if err != nil {
		fmt.Printf("[-] %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[*] Binary location: %s\n", execPath)

	latest, err := fetchLatestRelease()
	if err != nil {
		fmt.Printf("[-] Could not check latest release: %v\n", err)
		os.Exit(1)
	}

	latestVer := strings.TrimPrefix(latest.TagName, "v")
	if latestVer == version {
		fmt.Printf("[+] Already up to date (v%s)\n", version)
		return
	}

	name := assetName()
	var asset *ghAsset
	for i := range latest.Assets {
		if latest.Assets[i].Name == name {
			asset = &latest.Assets[i]
			break
		}
	}
	if asset == nil {
		fmt.Printf("[-] No prebuilt binary for %s/%s in %s\n", runtime.GOOS, runtime.GOARCH, latest.TagName)
		fmt.Println("[i] Update manually: go install github.com/zapstiko/autorecon@latest")
		os.Exit(1)
	}

	fmt.Printf("[*] Latest version: %s\n", latest.TagName)
	fmt.Printf("[*] Downloading %s ...\n", asset.Name)

	resp, err := updateHTTP.Get(asset.BrowserDownloadURL)
	if err != nil {
		fmt.Printf("[-] Download failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Printf("[-] Download failed: HTTP %d\n", resp.StatusCode)
		os.Exit(1)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Printf("[-] Download failed: %v\n", err)
		os.Exit(1)
	}

	// Verify the download against the release metadata.
	if asset.Size > 0 && int64(len(data)) != asset.Size {
		fmt.Printf("[-] Download integrity check failed: got %d bytes, expected %d — aborting\n", len(data), asset.Size)
		os.Exit(1)
	}
	if len(data) < 1024*1024 {
		fmt.Printf("[-] Download looks truncated (%d bytes) — aborting\n", len(data))
		os.Exit(1)
	}

	// Stage the new binary in the same directory as the target so the
	// final rename is atomic (same filesystem) and works for global
	// installs like /usr/local/bin, /opt/homebrew/bin, ~/go/bin, etc.
	dir := filepath.Dir(execPath)
	tmp, err := os.CreateTemp(dir, ".autorecon-update-*")
	if err != nil {
		updatePermissionError(execPath, err)
		os.Exit(1)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		updatePermissionError(execPath, err)
		os.Exit(1)
	}
	if err := tmp.Close(); err != nil {
		updatePermissionError(execPath, err)
		os.Exit(1)
	}
	if err := os.Chmod(tmp.Name(), 0755); err != nil {
		updatePermissionError(execPath, err)
		os.Exit(1)
	}

	// Backup the current binary, swap in the new one, roll back on failure.
	old := execPath + ".old"
	_ = os.Remove(old)
	if err := os.Rename(execPath, old); err != nil {
		updatePermissionError(execPath, err)
		os.Exit(1)
	}
	if err := os.Rename(tmp.Name(), execPath); err != nil {
		_ = os.Rename(old, execPath) // roll back
		updatePermissionError(execPath, err)
		os.Exit(1)
	}
	_ = os.Remove(old)

	fmt.Printf("[+] Updated to %s (%s)\n", latest.TagName, execPath)
	fmt.Println("[+] Restart autorecon to use the new version")

	if strings.Contains(execPath, "/go/bin/") || strings.Contains(execPath, "/go/pkg/") {
		fmt.Println("[i] This location is managed by 'go install' — updating via")
		fmt.Println("    'go install github.com/zapstiko/autorecon@latest' also works")
	}
}
