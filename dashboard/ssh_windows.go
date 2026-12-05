package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

type routerCredentials struct {
	User string
	Port uint16
}

type descriptionPlan struct {
	ID          string       `json:"id"`
	Description string       `json:"description"`
	Before      keeneticInfo `json:"before"`
	credentials routerCredentials
	expires     time.Time
}

var (
	sshLogin  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	sshCodes  = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	sshPrompt = regexp.MustCompile(`(?:^|\n)\(config\)>[ \t]*$`)
)

func parseRouterCredentials(data map[string]string) (routerCredentials, error) {
	user := strings.TrimSpace(data["user"])
	port, err := strconv.ParseUint(strings.TrimSpace(data["port"]), 10, 16)
	if err != nil || port == 0 || !sshLogin.MatchString(user) {
		return routerCredentials{}, fmt.Errorf("проверь SSH-логин и порт от 1 до 65535")
	}
	return routerCredentials{User: user, Port: uint16(port)}, nil
}

func routerSSHPath() (string, error) {
	path := windowsSystemExecutable("OpenSSH", "ssh.exe")
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("для помощника установи компонент OpenSSH Client в Windows")
	}
	return path, nil
}

func verifyWindowsRouter(router *routerSelection) error {
	path, err := directWindowsPath(netip.MustParseAddr(router.Host))
	if err != nil || path.Local != router.Path.Local || path.Index != router.Path.Index {
		return fmt.Errorf("маршрут к Keenetic изменился. Открой его настройки заново")
	}
	return nil
}

func sshArguments(router *routerSelection, credentials routerCredentials, interactive bool) []string {
	trust := "yes"
	arguments := []string{"-tt", "-o", "ConnectTimeout=6", "-o", "ConnectionAttempts=1", "-o", "ClearAllForwardings=yes"}
	if interactive {
		trust = "ask"
	} else {
		arguments = append(arguments, "-o", "BatchMode=yes")
	}
	return append(arguments, "-o", "StrictHostKeyChecking="+trust, "-b", router.Path.Local,
		"-p", strconv.Itoa(int(credentials.Port)), "-l", credentials.User, "--", router.Host)
}

func (controller *windowsController) openRouterSSH(data map[string]string) (map[string]any, error) {
	credentials, err := parseRouterCredentials(data)
	if err != nil {
		return nil, err
	}
	controller.mu.Lock()
	router := controller.router
	controller.mu.Unlock()
	if router == nil {
		return nil, fmt.Errorf("сначала открой настройки Keenetic")
	}
	if err := verifyWindowsRouter(router); err != nil {
		return nil, err
	}
	path, err := routerSSHPath()
	if err != nil {
		return nil, err
	}
	command := exec.Command(path, sshArguments(router, credentials, true)...)
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
	if err := command.Start(); err != nil {
		return nil, err
	}
	_ = command.Process.Release()
	return map[string]any{"ok": true}, nil
}

type sshPacket struct {
	data []byte
	err  error
}

type windowsConsole struct {
	ctx    context.Context
	input  io.WriteCloser
	output <-chan sshPacket
}

func withKeeneticConsole(ctx context.Context, router *routerSelection, credentials routerCredentials,
	work func(keeneticConsole) (keeneticInfo, error)) (keeneticInfo, error) {
	if err := verifyWindowsRouter(router); err != nil {
		return keeneticInfo{}, err
	}
	path, err := routerSSHPath()
	if err != nil {
		return keeneticInfo{}, err
	}
	limit, cancel := context.WithTimeout(ctx, 34*time.Second)
	command := exec.CommandContext(limit, path, sshArguments(router, credentials, false)...)
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	input, err := command.StdinPipe()
	if err != nil {
		cancel()
		return keeneticInfo{}, err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		cancel()
		_ = input.Close()
		return keeneticInfo{}, err
	}
	command.Stderr = command.Stdout
	if err := command.Start(); err != nil {
		cancel()
		_ = input.Close()
		_ = output.Close()
		return keeneticInfo{}, err
	}
	defer func() {
		cancel()
		_ = input.Close()
		_ = command.Wait()
	}()
	packets := make(chan sshPacket, 4)
	go func() {
		defer close(packets)
		buffer := make([]byte, 32768)
		for {
			count, readErr := output.Read(buffer)
			select {
			case packets <- sshPacket{data: bytes.Clone(buffer[:count]), err: readErr}:
			case <-limit.Done():
				return
			}
			if readErr != nil {
				return
			}
		}
	}()
	console := &windowsConsole{ctx: limit, input: input, output: packets}
	if _, err := console.awaitPrompt(9 * time.Second); err != nil {
		return keeneticInfo{}, err
	}
	return work(console)
}

func (console *windowsConsole) awaitPrompt(wait time.Duration) (string, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var received bytes.Buffer
	for {
		select {
		case packet, more := <-console.output:
			received.Write(packet.data)
			if received.Len() > 1024*1024 {
				return "", fmt.Errorf("ответ Keenetic превышает 1 МиБ")
			}
			text := strings.ReplaceAll(sshCodes.ReplaceAllString(received.String(), ""), "\r", "\n")
			if prompt := sshPrompt.FindStringIndex(text); prompt != nil {
				return strings.TrimSpace(text[:prompt[0]]), nil
			}
			if !more || packet.err != nil {
				return "", sshConnectionError(text)
			}
		case <-console.ctx.Done():
			return "", fmt.Errorf("проверка SSH отменена или истёк срок ожидания")
		case <-timer.C:
			return "", fmt.Errorf("Keenetic не завершил ответ по SSH вовремя")
		}
	}
}

func (console *windowsConsole) command(instruction string) (string, error) {
	if _, err := io.WriteString(console.input, instruction+"\n"); err != nil {
		return "", fmt.Errorf("SSH-сессия закрылась до ответа Keenetic")
	}
	return console.awaitPrompt(6 * time.Second)
}

func sshConnectionError(output string) error {
	text := strings.ToLower(output)
	switch {
	case strings.Contains(text, "host identification has changed"):
		return fmt.Errorf("SSH-ключ Keenetic изменился. Сверь отпечаток устройства")
	case strings.Contains(text, "host key verification failed") || strings.Contains(text, "no host key is known"):
		return fmt.Errorf("ключ Keenetic ещё неизвестен. Открой SSH и сверь отпечаток")
	case strings.Contains(text, "permission denied"):
		return fmt.Errorf("SSH не принял учётную запись. Проверь логин и открытый ключ ПК в Keenetic")
	case strings.Contains(text, "connection refused"):
		return fmt.Errorf("Keenetic отклонил соединение. Проверь компонент SSH-сервера и порт")
	default:
		return fmt.Errorf("SSH-сессия завершилась до ответа Keenetic")
	}
}

func (controller *windowsController) planRouterTask(data map[string]string) (map[string]any, error) {
	credentials, err := parseRouterCredentials(data)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(strings.TrimSpace(data["modelPort"]), 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("укажи порт локальной модели от 1 до 65535")
	}
	controller.mu.Lock()
	router := controller.router
	if router == nil || controller.busy {
		controller.mu.Unlock()
		return nil, fmt.Errorf("открой настройки Keenetic и дождись завершения текущей задачи")
	}
	controller.busy, controller.plan = true, nil
	controller.mu.Unlock()
	defer controller.finishRouterTask()

	ctx, cancel := context.WithTimeout(controller.ctx, 80*time.Second)
	defer cancel()
	action, err := localRouterPlan(ctx, uint16(port), data["task"])
	if err != nil {
		return nil, err
	}
	info, err := withKeeneticConsole(ctx, router, credentials, readKeeneticInfo)
	if err != nil {
		return nil, err
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if controller.router != router {
		return nil, fmt.Errorf("устройство сменилось. Открой его настройки заново")
	}
	result := map[string]any{"info": info}
	if action.Action == "set_description" && action.Description != info.Description {
		var token [16]byte
		if _, err := rand.Read(token[:]); err != nil {
			return nil, err
		}
		controller.plan = &descriptionPlan{ID: hex.EncodeToString(token[:]), Description: action.Description,
			Before: info, credentials: credentials, expires: time.Now().Add(2 * time.Minute)}
		result["plan"] = controller.plan
	}
	return result, nil
}

func (controller *windowsController) applyRouterTask(id string) (map[string]any, error) {
	controller.mu.Lock()
	plan, router := controller.plan, controller.router
	if controller.busy || router == nil || plan == nil || plan.ID != id || time.Now().After(plan.expires) {
		controller.mu.Unlock()
		return nil, fmt.Errorf("план больше не доступен. Разбери задачу заново")
	}
	controller.busy, controller.plan = true, nil
	controller.mu.Unlock()
	defer controller.finishRouterTask()

	info, err := withKeeneticConsole(controller.ctx, router, plan.credentials, func(console keeneticConsole) (keeneticInfo, error) {
		controller.mu.Lock()
		current := controller.router == router
		controller.mu.Unlock()
		if !current {
			return keeneticInfo{}, fmt.Errorf("устройство сменилось. Изменение отменено")
		}
		return changeKeeneticDescription(console, plan.Before, plan.Description)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"info": info}, nil
}

func (controller *windowsController) finishRouterTask() {
	controller.mu.Lock()
	controller.busy = false
	controller.mu.Unlock()
}
