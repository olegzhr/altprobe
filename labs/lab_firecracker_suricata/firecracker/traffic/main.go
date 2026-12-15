package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	dnsAddress  = "172.29.0.20"
	tlsAddress  = "172.29.0.30:443"
	httpAddress = "172.29.0.40"
	agentDomain = "api.anthropic.com"
	otherDomain = "example.org"
	waitLimit   = 90 * time.Second
)

func main() {
	runID := "manual"
	if len(os.Args) > 1 {
		runID = os.Args[1]
	}
	fmt.Printf("firecracker traffic generator run_id=%s dns=%s tls=%s http=%s\n",
		runID, dnsAddress, tlsAddress, httpAddress)

	runName := fmt.Sprintf("run-%s.%s", runID, agentDomain)
	names := []string{runName, agentDomain, otherDomain}
	retry("dns", waitLimit, func() error {
		for _, name := range names {
			if _, err := net.LookupHost(name); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	})

	for _, name := range []string{agentDomain, otherDomain} {
		target := name + ":443"
		retry("tls "+name, waitLimit, func() error {
			conn, err := tls.DialWithDialer(
				&net.Dialer{Timeout: 5 * time.Second},
				"tcp",
				tlsAddress,
				&tls.Config{ServerName: name, InsecureSkipVerify: true}, // lab-only self-signed endpoint
			)
			if err != nil {
				return err
			}
			fmt.Printf("tls %s handshake ok target=%s version=%s\n", name, target, tlsVersionName(conn.ConnectionState().Version))
			_ = conn.Close()
			return nil
		})
	}

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`
	retry("http POST /mcp", waitLimit, func() error {
		req, err := http.NewRequest("POST", "http://"+httpAddress+"/mcp", strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Host = agentDomain
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		fmt.Printf("http POST /mcp status=%d host=%s\n", resp.StatusCode, req.Host)
		return nil
	})
	retry("http GET /health", waitLimit, func() error {
		req, err := http.NewRequest("GET", "http://"+httpAddress+"/health", nil)
		if err != nil {
			return err
		}
		req.Host = agentDomain
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		fmt.Printf("http GET /health status=%d host=%s\n", resp.StatusCode, req.Host)
		return nil
	})

	fmt.Println("firecracker traffic generator done")
}

func retry(description string, timeout time.Duration, operation func() error) {
	deadline := time.Now().Add(timeout)
	for {
		err := operation()
		if err == nil {
			fmt.Printf("%s ok\n", description)
			return
		}
		if time.Now().After(deadline) {
			fmt.Printf("%s failed: %v\n", description, err)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%x", version)
	}
}
