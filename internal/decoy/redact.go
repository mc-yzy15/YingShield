package decoy

import "strings"

func RedactCanaries(value string) string {
	before, after, found := strings.Cut(value, CanaryPrefix)
	if !found {
		return value
	}
	var redacted strings.Builder
	for found {
		redacted.WriteString(before)
		redacted.WriteString("[redacted-canary]")
		end := 0
		for end < min(len(after), canaryLength-len(CanaryPrefix)) && isCanaryChar(after[end]) {
			end++
		}
		before, after, found = strings.Cut(after[end:], CanaryPrefix)
	}
	redacted.WriteString(before)
	return redacted.String()
}

func isCanaryChar(char byte) bool {
	return char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' ||
		char >= '0' && char <= '9' || char == '-' || char == '_'
}
