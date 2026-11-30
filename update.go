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
// current platform and atomically replaces the running executable.
//
//   ./autorecon -update
// ---------------------------------------------------------------------------

const latestReleaseAPI = "https://api.github.com/repos/zapstiko/autorecon/releases/latest"

var updateHTTP = &http.Client{Timeout: 120 * time.Second}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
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

func selfUpdate() {
	fmt.Printf("[*] Current version: v%s\n", version)
	fmt.Printf("[*] Platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)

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

	execPath, err := os.Executable()
	if err != nil {
		fmt.Printf("[-] Could not locate current binary: %v\n", err)
		os.Exit(1)
	}
	if real, err := filepath.EvalSymlinks(execPath); err == nil {
		execPath = real
	}
	if strings.Contains(execPath, "go-build") {
		fmt.Println("[-] Running via 'go run' — self-update unavailable.")
		fmt.Println("[i] Install instead: go install github.com/zapstiko/autorecon@latest")
		os.Exit(1)
	}

	tmp := execPath + ".new"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		fmt.Printf("[-] Failed to write update: %v\n", err)
		os.Exit(1)
	}
	if err := os.Rename(tmp, execPath); err != nil {
		os.Remove(tmp)
		fmt.Printf("[-] Failed to replace binary: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("[+] Updated to %s — restart autorecon to use the new version\n", latest.TagName)
}
