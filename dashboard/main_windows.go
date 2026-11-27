package main

import (
	_ "embed"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	webview "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
)

//go:embed index.html
var dashboard string

//go:embed THIRD-PARTY-NOTICES.txt
var notices string

func showError(message string) {
	title, _ := syscall.UTF16PtrFromString("NetSwarm")
	detail, _ := syscall.UTF16PtrFromString(message)
	messageBox := syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
	messageBox.Call(0, uintptr(unsafe.Pointer(detail)), uintptr(unsafe.Pointer(title)), 0x10)
}

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	version, err := webviewloader.GetInstalledVersion()
	if err != nil {
		showError("Не удалось проверить Microsoft Edge WebView2 Runtime. " + err.Error())
		return
	}
	if version == "" {
		showError("Для запуска NetSwarm установи Microsoft Edge WebView2 Runtime.")
		return
	}

	cache, err := os.UserCacheDir()
	if err != nil {
		showError("Не удалось открыть папку данных NetSwarm. " + err.Error())
		return
	}

	view := webview.NewWithOptions(webview.WebViewOptions{
		DataPath:  filepath.Join(cache, "NetSwarm", "WebView2"),
		AutoFocus: true,
		WindowOptions: webview.WindowOptions{
			Title:  "NetSwarm — сетевой симулятор",
			Width:  1100,
			Height: 790,
			Center: true,
		},
	})
	if view == nil {
		showError("Не удалось открыть окно. Проверь установку Microsoft Edge WebView2 Runtime.")
		return
	}
	defer view.Destroy()

	// The desktop simulation opens from an embedded document without a lab server.
	html := strings.Replace(dashboard, `<div class="mode" role="group"`, `<div style="display:none" class="mode" role="group"`, 1)
	view.SetHtml(html + "\n<!--\n" + notices + "\n-->\n")
	view.Run()
}
