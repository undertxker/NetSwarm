package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

type routerTestTransport func(*http.Request) (*http.Response, error)

func (transport routerTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestKeeneticIdentityAndRedirect(t *testing.T) {
	host := netip.MustParseAddr("192.0.2.1")
	var paths []string
	client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	client.Transport = routerTestTransport(func(request *http.Request) (*http.Response, error) {
		paths = append(paths, request.URL.String())
		if request.URL.Host != host.String() {
			t.Fatalf("unexpected request to %s", request.URL.Host)
		}
		response := &http.Response{StatusCode: 200, Header: make(http.Header), Request: request}
		page := "<title>Keenetic (KN-1810)</title>"
		if request.URL.Path == "/" {
			response.StatusCode, page = 302, ""
			response.Header.Set("Location", "http://my.keenetic.net/wizard")
		}
		response.Body = io.NopCloser(strings.NewReader(page))
		return response, nil
	})
	got, address, err := probeKeenetic(context.Background(), client, host)
	if err != nil || got.Model != "KN-1810" || address.Path != "/wizard" {
		t.Fatalf("unexpected identity %v, %v, %v", got, address, err)
	}
	if !reflect.DeepEqual(paths, []string{"http://192.0.2.1/", "http://192.0.2.1/wizard"}) {
		t.Fatalf("unexpected requests: %v", paths)
	}
	if _, confirmed := identifyKeenetic(nil, []byte("<title>Router</title><p>Keenetic</p>")); confirmed {
		t.Fatal("body text should not identify a vendor")
	}
	if next := routerRedirect(address, "https://my.keenetic.net.example/wizard", host); next != nil {
		t.Fatalf("followed unapproved host %s", next)
	}
}

func TestRouterActionAndDescription(t *testing.T) {
	action, err := validateRouterAction(`{"action":"set_description","description":"Lab-Router"}`, "Задай описание Lab-Router")
	if err != nil || action.Description != "Lab-Router" {
		t.Fatalf("valid request: %v %v", action, err)
	}
	for _, reply := range []string{
		`{"action":"set_description","description":"Other-Router"}`,
		`{"action":"set_description","description":"Lab-Router\nexit"}`,
		`{"action":"info","description":"","command":"exit"}`,
	} {
		if _, err := validateRouterAction(reply, "Задай описание Lab-Router"); err == nil {
			t.Fatalf("accepted invalid plan %s", reply)
		}
	}
}

type testKeeneticConsole struct {
	commands []string
	replies  []string
}

func (console *testKeeneticConsole) command(instruction string) (string, error) {
	console.commands = append(console.commands, instruction)
	if len(console.replies) == 0 {
		return "", fmt.Errorf("unexpected command %s", instruction)
	}
	output := console.replies[0]
	console.replies = console.replies[1:]
	return output, nil
}

func TestKeeneticWritesOnlyAfterReadingCurrentState(t *testing.T) {
	identity := func(description string) string {
		return "vendor: Keenetic\nhw_id: KN-1810\ndescription: " + description
	}
	before := keeneticInfo{Model: "KN-1810", Description: "Previous"}
	console := &testKeeneticConsole{replies: []string{identity("Previous"), "Description saved.", identity("Lab-Router"), "Saving configuration."}}
	updated, err := changeKeeneticDescription(console, before, "Lab-Router")
	if err != nil || !updated.Changed || updated.Description != "Lab-Router" {
		t.Fatalf("unexpected result %v: %v", updated, err)
	}
	if want := []string{"show version", `system description "Lab-Router"`, "show version", "system configuration save"}; !reflect.DeepEqual(console.commands, want) {
		t.Fatalf("unexpected commands %v", console.commands)
	}
	stale := &testKeeneticConsole{replies: []string{identity("Changed after reading")}}
	if _, err := changeKeeneticDescription(stale, before, "Lab-Router"); err == nil || len(stale.commands) != 1 {
		t.Fatalf("stale description allowed a write: %v %v", stale.commands, err)
	}
	unconfirmed := &testKeeneticConsole{replies: []string{identity("Previous"), "Done", identity("Previous")}}
	if _, err := changeKeeneticDescription(unconfirmed, before, "Lab-Router"); err == nil || len(unconfirmed.commands) != 3 {
		t.Fatalf("unconfirmed change allowed saving: %v %v", unconfirmed.commands, err)
	}
}
