package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	webview "github.com/jchv/go-webview2"
)

type routerSelection struct {
	Host string `json:"host"`
	URL  string `json:"url"`
	routerIdentity
	Path directPath `json:"path"`
}

type windowsController struct {
	ctx     context.Context
	cache   string
	vendors map[string]string
	mu      sync.Mutex
	lookup  context.CancelFunc
	epoch   uint64
	router  *routerSelection
	plan    *descriptionPlan
	busy    bool
}

type routerLookup struct {
	ctx    context.Context
	cancel context.CancelFunc
	epoch  uint64
}

func (controller *windowsController) request(action string, data map[string]string, lookup *routerLookup) (map[string]any, error) {
	switch action {
	case "discover":
		return windowsLAN(controller.vendors)
	case "pingNeighbor":
		return windowsPing(controller.ctx, data["host"])
	case "routerSetup":
		return controller.findRouter(data["host"], lookup)
	case "routerAssistantSSH":
		return controller.openRouterSSH(data)
	case "routerAssistantPlan":
		return controller.planRouterTask(data)
	case "routerAssistantApply":
		return controller.applyRouterTask(data["plan"])
	case "routerAssistantDiscard":
		controller.mu.Lock()
		if controller.plan != nil && controller.plan.ID == data["plan"] {
			controller.plan = nil
		}
		controller.mu.Unlock()
	case "loadSimulation":
		return controller.loadSimulation()
	case "saveSimulation":
		if err := controller.saveSimulation(data["model"]); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("эта операция недоступна в версии Windows")
	}
	return map[string]any{"ok": true}, nil
}

func (controller *windowsController) clearRouterLocked() {
	if controller.lookup != nil {
		controller.lookup()
		controller.lookup = nil
	}
	controller.epoch++
	controller.router, controller.plan = nil, nil
}

func (controller *windowsController) clearRouter() {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	controller.clearRouterLocked()
}

func (controller *windowsController) beginRouterLookup() *routerLookup {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	controller.clearRouterLocked()
	ctx, cancel := context.WithTimeout(controller.ctx, 10*time.Second)
	controller.lookup = cancel
	return &routerLookup{ctx: ctx, cancel: cancel, epoch: controller.epoch}
}

func (controller *windowsController) findRouter(input string, lookup *routerLookup) (map[string]any, error) {
	defer lookup.cancel()
	host, err := routerIPv4(input)
	if err != nil {
		return nil, err
	}

	path, err := directWindowsPath(host)
	if err != nil {
		return nil, err
	}
	if path.Kind != "Ethernet" {
		return nil, fmt.Errorf("Windows ведёт к %s через %s. Для настройки по кабелю подключи ПК к LAN и проверь подсеть Ethernet", host, path.Name)
	}
	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(path.Local)}}
	transport := &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 4 * time.Second, Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	identity, address, err := probeKeenetic(lookup.ctx, client, host)
	if err != nil {
		return nil, fmt.Errorf("%s · IPv4 ПК %s. %w", path.Name, path.Local, err)
	}
	selected := &routerSelection{Host: host.String(), URL: address.String(), routerIdentity: identity, Path: path}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if controller.epoch != lookup.epoch || lookup.ctx.Err() != nil {
		return nil, fmt.Errorf("проверка маршрутизатора прервана")
	}
	controller.lookup = nil
	if err := startRouterView(selected); err != nil {
		return nil, err
	}
	controller.router = selected
	return map[string]any{"ok": true, "router": selected}, nil
}

func startRouterView(router *routerSelection) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	window := exec.Command(executable, "--router-window", router.Host, router.URL, router.Model,
		strconv.FormatUint(uint64(router.Path.Index), 10), router.Path.Local)
	if err := window.Start(); err != nil {
		return fmt.Errorf("не удалось открыть окно Keenetic: %w", err)
	}
	_ = window.Process.Release()
	return nil
}

func runRouterView(cache string, arguments []string) error {
	if len(arguments) != 5 {
		return fmt.Errorf("параметры окна Keenetic неполные")
	}
	host, err := routerIPv4(arguments[0])
	if err != nil {
		return err
	}
	address, err := url.Parse(arguments[1])
	if err != nil || !localRouterURL(address, host) {
		return fmt.Errorf("не удалось подтвердить адрес окна Keenetic")
	}
	index, err := strconv.ParseUint(arguments[3], 10, 32)
	if err != nil {
		return fmt.Errorf("номер кабельного интерфейса некорректен")
	}
	path, err := directWindowsPath(host)
	if err != nil || uint64(path.Index) != index || path.Local != arguments[4] || path.Kind != "Ethernet" {
		return fmt.Errorf("маршрут к Keenetic изменился. Запусти проверку ещё раз")
	}
	title := "Настройки Keenetic · " + host.String() + " · " + path.Name
	if keeneticID.FindString(arguments[2]) == arguments[2] && arguments[2] != "" {
		title = "Настройки Keenetic " + arguments[2] + " · " + host.String() + " · " + path.Name
	}
	// The router page has its own WebView2 profile and no NetSwarm bindings.
	view := webview.NewWithOptions(webview.WebViewOptions{
		DataPath: filepath.Join(cache, "RouterWebView2", host.String()), AutoFocus: true,
		WindowOptions: webview.WindowOptions{Title: title, Width: 1040, Height: 790, Center: true},
	})
	if view == nil {
		return fmt.Errorf("не удалось создать окно Keenetic. Проверь Microsoft Edge WebView2 Runtime")
	}
	defer view.Destroy()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		watch := time.NewTicker(3 * time.Second)
		defer watch.Stop()
		for {
			select {
			case <-finished:
				return
			case <-watch.C:
				current, err := directWindowsPath(host)
				if err != nil || path.Index != current.Index || path.Local != current.Local {
					view.Dispatch(view.Terminate)
					return
				}
			}
		}
	}()
	view.Navigate(address.String())
	view.Run()
	return nil
}

func (controller *windowsController) loadSimulation() (map[string]any, error) {
	data, err := os.ReadFile(filepath.Join(controller.cache, "simulation.json"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return map[string]any{"model": string(data)}, nil
}

func (controller *windowsController) saveSimulation(model string) error {
	if len(model) >= 200000 || !json.Valid([]byte(model)) {
		return fmt.Errorf("не удалось сохранить схему симуляции")
	}
	if err := os.MkdirAll(controller.cache, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(controller.cache, "simulation-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(model)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), filepath.Join(controller.cache, "simulation.json"))
}
