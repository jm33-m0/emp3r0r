package promptqueue

const MaxOperatorPromptBytes = maxOperatorPromptBytes

func NormalizeOperatorPrompts(prompts []string) []string {
	return normalizeOperatorPrompts(prompts)
}

func SanitizePrompt(text string) string { return sanitizePrompt(text) }
