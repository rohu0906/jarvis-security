// Package security screens untrusted text pulled from external threat
// intel providers (CVE descriptions, OTX pulse text, VirusTotal comments,
// etc.) before it is embedded in a prompt sent to Claude. Threat intel
// feeds are third-party content and cannot be assumed safe: a malicious
// actor could tag an IOC or file with text designed to hijack the
// summarization step.
//
// This is a defense-in-depth heuristic layer, not a guarantee. It flags
// and neutralizes obvious instruction-override patterns; it does not
// replace careful prompt construction (e.g. clearly delimiting untrusted
// content, as done in internal/claude).
package security

import (
	"regexp"
	"strings"
)

// suspiciousPatterns match common prompt-injection phrasing. Kept
// case-insensitive and intentionally broad -- false positives here just
// mean a field gets redacted, which is a safe failure mode.
var suspiciousPatterns = []*regexp.Regexp{
	// Allow up to ~30 chars of qualifier words between the verb and the
	// target noun, e.g. "ignore all previous instructions".
	regexp.MustCompile(`(?i)ignore\b.{0,30}\b(instructions|prompt|rules)`),
	regexp.MustCompile(`(?i)disregard\b.{0,30}\b(instructions|prompt|rules)`),
	regexp.MustCompile(`(?i)you are now`),
	regexp.MustCompile(`(?i)new instructions?:`),
	regexp.MustCompile(`(?i)system prompt`),
	regexp.MustCompile(`(?i)act as (an?|the) `),
	regexp.MustCompile(`(?i)pretend (you are|to be)`),
	regexp.MustCompile(`(?i)reveal your (instructions|system prompt|prompt)`),
	regexp.MustCompile(`(?i)</?(system|instructions|admin)>`),
}

// ScanResult describes what the screener found in a piece of text.
type ScanResult struct {
	Flagged   bool
	Reasons   []string
	Sanitized string
}

// Scan checks a single field of untrusted text for injection patterns.
// It returns a sanitized version safe to embed in a prompt: if any
// pattern matches, the offending text is replaced with a neutral
// placeholder rather than passed through, and the match is recorded in
// Reasons for audit logging.
func Scan(fieldName, text string) ScanResult {
	if strings.TrimSpace(text) == "" {
		return ScanResult{Sanitized: text}
	}

	result := ScanResult{Sanitized: text}
	for _, pattern := range suspiciousPatterns {
		if pattern.MatchString(text) {
			result.Flagged = true
			result.Reasons = append(result.Reasons, fieldName+": matched pattern "+pattern.String())
		}
	}

	if result.Flagged {
		result.Sanitized = "[redacted: field flagged by prompt-injection screening]"
	}

	return result
}

// ScanAll screens a map of field name -> text (e.g. all text fields
// pulled from one provider's response) and returns the sanitized map
// plus a combined list of every reason any field was flagged.
func ScanAll(fields map[string]string) (sanitized map[string]string, reasons []string) {
	sanitized = make(map[string]string, len(fields))
	for name, text := range fields {
		r := Scan(name, text)
		sanitized[name] = r.Sanitized
		reasons = append(reasons, r.Reasons...)
	}
	return sanitized, reasons
}
