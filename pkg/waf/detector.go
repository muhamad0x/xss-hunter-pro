package waf

import (
	"net/http"
	"regexp"
	"strings"
)

type WAFSignature struct {
	Headers map[string]string
	Body    []string
	Cookies []string
}

type WAFDetector struct {
	signatures map[string]WAFSignature
}

func NewWAFDetector() *WAFDetector {
	return &WAFDetector{
		signatures: initWAFSignatures(),
	}
}

func initWAFSignatures() map[string]WAFSignature {
	// Signatures for various WAFs
	signatures := make(map[string]WAFSignature)

	signatures["cloudflare"] = WAFSignature{
		Headers: map[string]string{"server": "cloudflare", "cf-ray": ".*"},
		Body:    []string{"Attention Required! | Cloudflare", "cf-browser-verification"},
	}
	signatures["akamai"] = WAFSignature{
		Headers: map[string]string{"server": "AkamaiGHost"},
		Body:    []string{"ak_bmsc"},
	}
	signatures["imperva"] = WAFSignature{
		Headers: map[string]string{"x-iinfo": ".*"},
		Cookies: []string{"incap_ses", "visid_incap"},
	}

	return signatures
}

func (wd *WAFDetector) Detect(resp *http.Response, body string) (string, float64) {
	for wafName, sig := range wd.signatures {
		score := 0.0
		checks := 0.0

		// Check headers
		for header, pattern := range sig.Headers {
			checks++
			if value := resp.Header.Get(header); value != "" {
				if matched, _ := regexp.MatchString(pattern, value); matched {
					score++
				}
			}
		}

		// Check body
		for _, pattern := range sig.Body {
			checks++
			if strings.Contains(strings.ToLower(body), strings.ToLower(pattern)) {
				score++
			}
		}

		// Check cookies
		for _, cookie := range resp.Cookies() {
			for _, cookiePattern := range sig.Cookies {
				checks++
				if strings.Contains(cookie.Name, cookiePattern) {
					score++
				}
			}
		}

		if checks > 0 && score > 0 {
			confidence := (score / checks) * 100
			return wafName, confidence
		}
	}
	return "", 0.0
}
