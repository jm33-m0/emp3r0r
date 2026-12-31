package sanitize

import (
	"strings"
	"testing"
)

func FuzzSanitizeText(f *testing.F) {
	f.Add("\x1b[31mred\x1b[0m\nline2\r\t")
	f.Add("\x1b]52;c;ZXZpbA==\x07\u202ehidden\x9b31m")
	f.Add("plain ascii 123")
	f.Add("cmd --password=secret --token abc")

	f.Fuzz(func(t *testing.T, input string) {
		one := SanitizeOneLine(input)
		if strings.ContainsAny(one, "\x1b\x00\r\n") {
			t.Fatalf("SanitizeOneLine retained control/ESC byte: %q", one)
		}
		for _, r := range one {
			if (r >= 0x00 && r < 0x20) || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				t.Fatalf("SanitizeOneLine retained disallowed rune U+%04X in %q", r, one)
			}
		}

		multi := SanitizeText(input)
		if strings.ContainsRune(multi, '\x1b') {
			t.Fatalf("SanitizeText retained ESC byte: %q", multi)
		}
		_ = StripANSI(input)
		_ = RedactCommandSecrets(input)
	})
}
