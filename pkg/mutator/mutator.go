package mutator

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

type PayloadMutator struct {
	originalPayload string
	mutations       []string
}

func NewPayloadMutator(payload string) *PayloadMutator {
	return &PayloadMutator{
		originalPayload: payload,
		mutations:       []string{},
	}
}

func (pm *PayloadMutator) GenerateAllMutations() []string {
	pm.mutations = []string{pm.originalPayload}

	pm.addHTMLEntityMutations()
	pm.addURLEncodingMutations()
	// The following functions need full implementation to be effective
	// pm.addUnicodeMutations()
	// pm.addCaseVariations()
	pm.addWhitespaceMutations()
	pm.addConcatenationBypass()
	// pm.addCommentInjection()
	// pm.addMixedEncodings()

	return pm.mutations
}

func (pm *PayloadMutator) addHTMLEntityMutations() {
	decimal := pm.toDecimalEntities(pm.originalPayload)
	pm.mutations = append(pm.mutations, decimal)

	hex := pm.toHexEntities(pm.originalPayload)
	pm.mutations = append(pm.mutations, hex)

	noSemi := strings.ReplaceAll(decimal, ";", "")
	pm.mutations = append(pm.mutations, noSemi)
}

func (pm *PayloadMutator) addURLEncodingMutations() {
	single := url.QueryEscape(pm.originalPayload)
	pm.mutations = append(pm.mutations, single)

	double := url.QueryEscape(single)
	pm.mutations = append(pm.mutations, double)
}

func (pm *PayloadMutator) addWhitespaceMutations() {
	whitespaces := []string{
		"\t", "\n", "\r", "/**/",
	}
	for _, ws := range whitespaces {
		mutated := strings.ReplaceAll(pm.originalPayload, " ", ws)
		pm.mutations = append(pm.mutations, mutated)
	}
}

func (pm *PayloadMutator) addConcatenationBypass() {
	if strings.Contains(pm.originalPayload, "alert") {
		concat := strings.ReplaceAll(pm.originalPayload, "alert", "al"+"ert")
		pm.mutations = append(pm.mutations, concat)

		b64 := base64.StdEncoding.EncodeToString([]byte("alert"))
		evalB64 := strings.ReplaceAll(pm.originalPayload, "alert",
			fmt.Sprintf("eval(atob('%s'))", b64))
		pm.mutations = append(pm.mutations, evalB64)
	}
}

func (pm *PayloadMutator) toDecimalEntities(s string) string {
	var result strings.Builder
	for _, r := range s {
		result.WriteString(fmt.Sprintf("&#%d;", r))
	}
	return result.String()
}

func (pm *PayloadMutator) toHexEntities(s string) string {
	var result strings.Builder
	for _, r := range s {
		result.WriteString(fmt.Sprintf("&#x%x;", r))
	}
	return result.String()
}
