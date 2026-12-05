package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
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

//go:embed macos/mac-vendors.json
var vendorData []byte

var appVersion = "0.18.0"

type windowsRequest struct {
	ID     string            `json:"id"`
	Action string            `json:"action"`
	Data   map[string]string `json:"data"`
}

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
	cache = filepath.Join(cache, "NetSwarm")
	if len(os.Args) > 1 && os.Args[1] == "--router-window" {
		if err := runRouterView(cache, os.Args[2:]); err != nil {
			showError(err.Error())
		}
		return
	}
	var vendors map[string]string
	if err := json.Unmarshal(vendorData, &vendors); err != nil {
		showError("Не удалось прочитать список производителей устройств. " + err.Error())
		return
	}

	view := webview.NewWithOptions(webview.WebViewOptions{
		DataPath:  filepath.Join(cache, "WebView2"),
		AutoFocus: true,
		WindowOptions: webview.WindowOptions{
			Title:  "NetSwarm " + appVersion + " — Windows",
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	controller := &windowsController{ctx: ctx, cache: cache, vendors: vendors}
	var key [24]byte
	if _, err := rand.Read(key[:]); err != nil {
		showError("Не удалось открыть локальный интерфейс NetSwarm.")
		return
	}
	capability := hex.EncodeToString(key[:])
	reply := func(id string, result map[string]any, err error) {
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			result = map[string]any{"error": err.Error()}
		}
		payload, marshalErr := json.Marshal([]any{id, result})
		if marshalErr == nil {
			view.Dispatch(func() { view.Eval("window.receiveNative(..." + string(payload) + ")") })
		}
	}
	if err := view.Bind("netSwarmSubmit", func(token string, request windowsRequest) bool {
		if token != capability || len(request.ID) == 0 || len(request.ID) > 24 {
			return false
		}
		var lookup *routerLookup
		switch request.Action {
		case "routerSetup":
			lookup = controller.beginRouterLookup()
		case "cancelRouterSetup":
			controller.clearRouter()
			reply(request.ID, map[string]any{"ok": true}, nil)
			return true
		}
		go func() {
			result, err := controller.request(request.Action, request.Data, lookup)
			reply(request.ID, result, err)
		}()
		return true
	}); err != nil {
		showError("Не удалось подключить функции Windows. " + err.Error())
		return
	}
	// The capability is available only to the embedded dashboard, never to the router window.
	bridge := `<script>(()=>{const key="` + capability + `";window.netSwarmWindowsRequest=request=>window.netSwarmSubmit(key,request);})();</script>`
	html := strings.Replace(dashboard, "<script>\nconst native", bridge+"\n<script>\nconst native", 1)
	view.SetHtml(html + "\n<!--\n" + notices + "\n-->\n")
	view.Run()
}
