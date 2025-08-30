package requester

import (
	"crypto/tls"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"time"
)

type AdvancedRequestEngine struct {
	client     *http.Client
	userAgents []string
}

func NewAdvancedRequestEngine() *AdvancedRequestEngine {
	return &AdvancedRequestEngine{
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
		userAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
			"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
		},
	}
}

func (are *AdvancedRequestEngine) SendRequest(method, url string, payload string, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, url, strings.NewReader(payload))
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", are.getRandomUserAgent())
	are.addEvasionHeaders(req)

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	return are.client.Do(req)
}

func (are *AdvancedRequestEngine) addEvasionHeaders(req *http.Request) {
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("X-Forwarded-For", generateRandomIP())
}

func (are *AdvancedRequestEngine) getRandomUserAgent() string {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	return are.userAgents[r.Intn(len(are.userAgents))]
}

func generateRandomIP() string {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	return fmt.Sprintf("%d.%d.%d.%d", r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256))
}
