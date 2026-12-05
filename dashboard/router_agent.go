package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type routerAction struct {
	Action      string `json:"action"`
	Description string `json:"description"`
}

type keeneticInfo struct {
	Model       string `json:"model"`
	Device      string `json:"device"`
	Firmware    string `json:"firmware"`
	Description string `json:"description"`
	Changed     bool   `json:"changed,omitempty"`
}

var (
	keeneticDescription = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()\-]{0,63}$`)
	keeneticModel       = regexp.MustCompile(`(?i)^KN-[0-9]{4}$`)
	keeneticError       = regexp.MustCompile(`(?im)^\s*(?:Command::Base error|Core::Configurator error|Error:|Access denied)`)
	keeneticSaving      = regexp.MustCompile(`(?im)^\s*(?:Core::ConfigurationSaver:\s*)?(?:Saving configuration|Configuration (?:saved|has been saved)|The system configuration (?:is|has been) saved)\b`)
)

func localRouterPlan(ctx context.Context, port uint16, request string) (routerAction, error) {
	request = strings.TrimSpace(request)
	if request == "" || utf8.RuneCountInString(request) > 800 {
		return routerAction{}, fmt.Errorf("укажи задачу длиной до 800 символов")
	}
	address := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))) + "/v1"
	client := &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

	var models struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := requestLocalModel(ctx, client, http.MethodGet, address+"/models", nil, &models); err != nil {
		return routerAction{}, fmt.Errorf("локальная модель на порту %d недоступна. Проверь сервер LM Studio или llama-server: %w", port, err)
	}
	if len(models.Data) == 0 || models.Data[0].ID == "" {
		return routerAction{}, fmt.Errorf("локальный сервер не вернул загруженную модель")
	}
	schema := map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"info", "set_description", "unsupported"}},
			"description": map[string]any{"type": "string"},
		},
		"required": []string{"action", "description"},
	}
	const instructions = `Classify one Russian or English request for a Keenetic router. Use info to read model, firmware or description.
Use set_description only for an explicit request to change the device description to a given value. Copy the value exactly.
Use unsupported for other operations, including hostname and Wi-Fi SSID. For info and unsupported use an empty description.
Return only JSON. "Покажи модель роутера" => {"action":"info","description":""}.
"Задай описание Lab-Router" => {"action":"set_description","description":"Lab-Router"}.`
	payload := map[string]any{
		"model": models.Data[0].ID, "temperature": 0, "max_tokens": 256,
		"messages": []map[string]string{{"role": "system", "content": instructions}, {"role": "user", "content": request}},
		"response_format": map[string]any{"type": "json_schema",
			"json_schema": map[string]any{"name": "keenetic_action", "schema": schema, "strict": true}},
	}
	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := requestLocalModel(ctx, client, http.MethodPost, address+"/chat/completions", payload, &result); err != nil {
		return routerAction{}, fmt.Errorf("локальная модель не разобрала задачу: %w", err)
	}
	if len(result.Choices) == 0 {
		return routerAction{}, fmt.Errorf("локальная модель вернула пустой ответ")
	}
	return validateRouterAction(result.Choices[0].Message.Content, request)
}

func requestLocalModel(ctx context.Context, client *http.Client, method, address string, payload any, result any) error {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(result)
}

func validateRouterAction(raw, request string) (routerAction, error) {
	if !json.Valid([]byte(raw)) {
		return routerAction{}, fmt.Errorf("локальная модель вернула непонятный план")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var result routerAction
	if err := decoder.Decode(&result); err != nil {
		return routerAction{}, fmt.Errorf("локальная модель вернула непонятный план")
	}
	if result.Action == "set_description" && strings.TrimSpace(result.Description) == result.Description &&
		keeneticDescription.MatchString(result.Description) && strings.Contains(request, result.Description) {
		return result, nil
	}
	if result.Action == "info" && result.Description == "" {
		return result, nil
	}
	return routerAction{}, fmt.Errorf("помощник читает модель, версию и описание Keenetic и меняет описание длиной до 64 символов латиницей")
}

type keeneticConsole interface {
	command(string) (string, error)
}

func routerCommand(console keeneticConsole, instruction string) (string, error) {
	output, err := console.command(instruction)
	if err == nil && keeneticError.MatchString(output) {
		return "", fmt.Errorf("Keenetic отклонил штатную команду. Проверь версию KeeneticOS и права SSH")
	}
	return output, err
}

func readKeeneticInfo(console keeneticConsole) (keeneticInfo, error) {
	output, err := routerCommand(console, "show version")
	if err != nil {
		return keeneticInfo{}, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if found {
			fields[key] = strings.TrimSpace(value)
		}
	}
	if !strings.EqualFold(fields["vendor"], "Keenetic") || !keeneticModel.MatchString(fields["hw_id"]) || fields["description"] == "" {
		return keeneticInfo{}, fmt.Errorf("ответ SSH не подтвердил модель и описание Keenetic")
	}
	return keeneticInfo{Model: strings.ToUpper(fields["hw_id"]), Device: fields["device"], Firmware: fields["release"],
		Description: fields["description"]}, nil
}

func changeKeeneticDescription(console keeneticConsole, original keeneticInfo, description string) (keeneticInfo, error) {
	if !keeneticDescription.MatchString(description) || strings.TrimSpace(description) != description {
		return keeneticInfo{}, fmt.Errorf("укажи описание длиной до 64 символов латиницей")
	}
	current, err := readKeeneticInfo(console)
	if err != nil {
		return keeneticInfo{}, err
	}
	if current.Model != original.Model || current.Description != original.Description {
		return keeneticInfo{}, fmt.Errorf("модель или описание изменились после чтения. Повтори проверку")
	}
	if current.Description == description {
		return current, nil
	}
	if _, err = routerCommand(console, `system description "`+description+`"`); err != nil {
		return keeneticInfo{}, err
	}
	updated, err := readKeeneticInfo(console)
	if err != nil {
		return keeneticInfo{}, err
	}
	if updated.Description != description {
		return keeneticInfo{}, fmt.Errorf("Keenetic не подтвердил новое описание. Прочитай данные заново")
	}
	response, err := routerCommand(console, "system configuration save")
	if err != nil || !keeneticSaving.MatchString(response) {
		return keeneticInfo{}, fmt.Errorf("новое описание прочитано через SSH. Keenetic не подтвердил команду сохранения")
	}
	updated.Changed = true
	return updated, nil
}
