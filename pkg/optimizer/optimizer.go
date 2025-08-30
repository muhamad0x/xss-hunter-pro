package optimizer

import (
	"encoding/json"
	"io/ioutil"
	"math"
	"sort"

	"github.com/muhamad0x/xss-hunter-pro/pkg/types"
)

// PayloadStats tracks the performance of a single payload vector.
type PayloadStats struct {
	Attempts    int
	Successes   int
	Contexts    map[string]int // Tracks success count per context
	WAFBypassed map[string]int // Tracks success count per WAF
}

// MLOptimizer is the core struct for the learning engine.
type MLOptimizer struct {
	successHistory map[string]PayloadStats
}

// NewMLOptimizer creates and initializes a new optimizer instance.
func NewMLOptimizer() *MLOptimizer {
	opt := &MLOptimizer{
		successHistory: make(map[string]PayloadStats),
	}
	opt.loadHistory() // Load previous learnings from file
	return opt
}

// RankPayloads sorts a slice of payloads based on their historical success.
func (ml *MLOptimizer) RankPayloads(payloads []types.XSSPayload, context string, waf string) []types.XSSPayload {
	// Assign a calculated confidence score to each payload
	for i := range payloads {
		score := ml.calculateScore(payloads[i], context, waf)
		payloads[i].Confidence = int(score * 100)
	}

	// Sort the slice from highest confidence to lowest
	sort.Slice(payloads, func(i, j int) bool {
		return payloads[i].Confidence > payloads[j].Confidence
	})

	return payloads
}

// calculateScore determines the effectiveness of a payload based on history.
func (ml *MLOptimizer) calculateScore(payload types.XSSPayload, context string, waf string) float64 {
	stats, exists := ml.successHistory[payload.Vector]
	// If a payload has no history or attempts, give it a default neutral score
	if !exists || stats.Attempts == 0 {
		return 0.5
	}

	// Base score is the overall success rate
	successRate := float64(stats.Successes) / float64(stats.Attempts)

	// Bonus for shorter payloads (often more effective)
	lengthPenalty := 1.0 / (1.0 + math.Log(float64(len(payload.Vector))))

	// Final score is a combination of success rate and other factors
	return successRate + (lengthPenalty * 0.1) // length penalty has a small impact
}

// RecordResult updates the history with the outcome of a payload test.
func (ml *MLOptimizer) RecordResult(payload string, context string, waf string, success bool) {
	// Retrieve current stats or create new ones
	stats := ml.successHistory[payload]
	stats.Attempts++

	if success {
		stats.Successes++
	}

	ml.successHistory[payload] = stats
	ml.saveHistory() // Persist learnings to disk
}

// saveHistory writes the current success history to a JSON file.
func (ml *MLOptimizer) saveHistory() {
	data, err := json.MarshalIndent(ml.successHistory, "", "  ")
	if err != nil {
		// In a real-world scenario, you might want to log this error
		return
	}
	// The underscore is used to ignore the potential error from WriteFile
	_ = ioutil.WriteFile("payload_history.json", data, 0644)
}

// loadHistory reads the success history from the JSON file on startup.
func (ml *MLOptimizer) loadHistory() {
	data, err := ioutil.ReadFile("payload_history.json")
	if err == nil {
		// The underscore is used to ignore the potential error from Unmarshal
		_ = json.Unmarshal(data, &ml.successHistory)
	}
}

