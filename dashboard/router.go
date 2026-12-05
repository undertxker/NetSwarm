package main

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

type routerIdentity struct {
	Model    string `json:"model,omitempty"`
	Evidence string `json:"evidence"`
}

var (
	routerTitle = regexp.MustCompile(`(?is)<title(?:\s[^>]*)?>\s*([^<>]{1,160})</title\s*>`)
	keeneticTag = regexp.MustCompile(`(?i)\bkeenetic(?:os)?\b`)
	keeneticID  = regexp.MustCompile(`(?i)\bKN-[0-9]{4}\b`)
)

func identifyKeenetic(header http.Header, page []byte) (routerIdentity, bool) {
	title := routerTitle.FindSubmatch(page)
	if len(title) > 0 {
		label := html.UnescapeString(string(title[1]))
		if keeneticTag.MatchString(label) {
			return routerIdentity{Model: strings.ToUpper(keeneticID.FindString(label)), Evidence: "Заголовок веб-панели"}, true
		}
	}
	if keeneticTag.MatchString(header.Get("Server")) || keeneticTag.MatchString(header.Get("Www-Authenticate")) {
		return routerIdentity{Evidence: "Заголовок HTTP"}, true
	}
	if redirect, err := url.Parse(header.Get("Location")); err == nil && strings.EqualFold(redirect.Hostname(), "my.keenetic.net") {
		return routerIdentity{Evidence: "Адрес мастера Keenetic"}, true
	}
	return routerIdentity{}, false
}

func localRouterURL(address *url.URL, host netip.Addr) bool {
	return address != nil && (address.Scheme == "http" || address.Scheme == "https") &&
		address.User == nil && address.Hostname() == host.String()
}

func routerIPv4(input string) (netip.Addr, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(input))
	if err != nil || !address.Is4() || address.IsLoopback() || !(address.IsGlobalUnicast() || address.IsLinkLocalUnicast()) {
		return netip.Addr{}, fmt.Errorf("укажи IPv4 маршрутизатора, например 192.168.1.1")
	}
	return address, nil
}

// Only a redirect to the same IP is probed. The factory alias is mapped to that IP.
func routerRedirect(from *url.URL, location string, host netip.Addr) *url.URL {
	if location == "" {
		return nil
	}
	to, err := from.Parse(location)
	if err != nil || to.User != nil {
		return nil
	}
	if strings.EqualFold(to.Hostname(), "my.keenetic.net") {
		port := to.Port()
		to.Host = host.String()
		if port != "" {
			to.Host += ":" + port
		}
	}
	if !localRouterURL(to, host) || from.String() == to.String() {
		return nil
	}
	return to
}

func probeKeenetic(ctx context.Context, client *http.Client, host netip.Addr) (routerIdentity, *url.URL, error) {
	address := &url.URL{Scheme: "http", Host: host.String(), Path: "/"}
	var detected routerIdentity
	for attempts := 0; attempts < 3; attempts++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
		if err != nil {
			return routerIdentity{}, nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			// A confirmed HTTP panel can still be opened when its HTTPS certificate needs user review.
			if detected.Evidence != "" {
				return detected, address, nil
			}
			return routerIdentity{}, nil, fmt.Errorf("веб-панель %s не ответила: %w", address.Host, err)
		}
		page, _ := io.ReadAll(io.LimitReader(response.Body, 256*1024))
		response.Body.Close()
		if identity, found := identifyKeenetic(response.Header, page); found {
			if detected.Model != "" && identity.Model == "" {
				identity.Model = detected.Model
			}
			detected = identity
		}
		next := routerRedirect(address, response.Header.Get("Location"), host)
		if response.StatusCode < 300 || response.StatusCode >= 400 || next == nil {
			break
		}
		address = next
	}
	if detected.Evidence == "" {
		return routerIdentity{}, nil, fmt.Errorf("веб-панель %s ответила. По ответу не удалось подтвердить Keenetic", host)
	}
	return detected, address, nil
}
