package knowledge

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

var (
	planWordSplit         = regexp.MustCompile(`[^a-z0-9]+`)
	planComponentRE       = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)
	planNegationText      = regexp.MustCompile(`\b(do not|don't|avoid|never|without|not|already measured|known[- ]bad|dead[- ]ends?|blocked|forbidden|lost|loss|regression|regressions|rejected|skip|exclude)\b`)
	planTrailingNegated   = regexp.MustCompile(`\b(?:is|are)\s+(?:all\s+)?(?:already\s+)?(?:measured\s+)?(?:regressions?|known[- ]bad|dead[- ]ends?|rejected|blocked)\b`)
	planSeparatorReplacer = strings.NewReplacer("_", " ", "-", " ", "\n", " ", "\t", " ")
)

var planSlugStopWords = map[string]bool{
	"add": true, "append": true, "blob": true, "coherent": true, "coherence": true,
	"code": true, "data": true, "depth": true, "directory": true, "dll": true,
	"entry": true, "exe": true, "file": true, "header": true, "image": true,
	"layout": true, "path": true, "payload": true, "profile": true, "raw": true,
	"read": true, "resource": true, "section": true, "shape": true, "signed": true,
	"stage": true, "table": true, "tree": true, "view": true, "write": true,
}

func (e *Store) roundTraitMemory(ctx context.Context) []model.MemoryTechnique {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return nil
	}
	activeModel := e.ActiveScoreModel(ctx)
	where := []string{"mechanism = 'round-trait'"}
	var args []any
	if clause, mArgs := scoreModelFilterSQL("score_model", activeModel); clause != "" {
		where = append(where, clause)
		args = append(args, mArgs...)
	}
	rows, err := e.DB.SQL().QueryContext(ctx, `
		SELECT id, mechanism, name, score_model, module, files, commit_sha, commit_loop, note,
		       samples, wins, losses, neutral, avg_score, best_score,
		       last_loop, last_iteration, last_execution,
		       last_ml_score, best_ml_score, '', 0
		FROM loop_memory_techniques
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY losses DESC, last_ml_score DESC, best_score DESC, id DESC
		LIMIT 400`, args...)
	if err != nil {
		return nil
	}
	items, err := scanMemorySearchRows(rows)
	_ = rows.Close()
	if err != nil {
		return nil
	}
	return items
}

// KnownBadTraitBrief returns a compact avoid-list of measured dead-end traits.
// It names only verified regressions so the planner sees the ban list without
// turning the brief into a menu of techniques to test.
func (e *Store) KnownBadTraitBrief(ctx context.Context, limit int) string {
	if limit <= 0 {
		limit = 12
	}
	if limit > 64 {
		limit = 64
	}
	items := e.roundTraitMemory(ctx)
	seen := map[string]bool{}
	lines := make([]string, 0, limit)
	for _, item := range items {
		if item.Losses <= item.Wins {
			continue
		}
		slug := MemoryTraitSlug(item.Name)
		if slug == "" || seen[slug] {
			continue
		}
		seen[slug] = true
		line := slug
		if item.LastMLScore > 0 {
			line += fmt.Sprintf(" (%.3f)", item.LastMLScore)
		} else if item.BestScore > 0 || item.AvgScore > 0 {
			score := item.BestScore
			if score <= 0 {
				score = item.AvgScore
			}
			if item.ScoreModel != "" {
				line += fmt.Sprintf(" (%s %.3f)", item.ScoreModel, score)
			} else {
				line += fmt.Sprintf(" (%.3f)", score)
			}
		}
		lines = append(lines, line)
		if len(lines) >= limit {
			break
		}
	}
	return strings.Join(lines, ", ")
}

// KnownBadPlanMatch reports a known-bad trait whose slug or distinctive
// component is positively mentioned in the planner's technique and brief.
func (e *Store) KnownBadPlanMatch(ctx context.Context, texts ...string) (model.MemoryTechnique, bool) {
	if e == nil || e.DB == nil || e.DB.SQL() == nil {
		return model.MemoryTechnique{}, false
	}
	items := e.roundTraitMemory(ctx)
	if len(items) == 0 {
		return model.MemoryTechnique{}, false
	}
	knownGoodWords := map[string]bool{}
	for _, item := range items {
		if item.Wins > 0 {
			addPlanWords(knownGoodWords, item.Name)
			addPlanWords(knownGoodWords, item.Note)
		}
	}
	parts := make([]string, 0, len(texts))
	for _, text := range texts {
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		parts = append(parts, model.ClipUTF8(text, 8000))
	}
	planText := strings.ToLower(strings.Join(parts, " "))
	if strings.TrimSpace(planText) == "" {
		return model.MemoryTechnique{}, false
	}
	for _, item := range items {
		if item.Losses <= item.Wins {
			continue
		}
		slug := MemoryTraitSlug(item.Name)
		if slug != "" && traitSlugInPlan(slug, planText) {
			return item, true
		}
		for _, token := range knownBadComponents(item.Note, knownGoodWords) {
			if positivePlanMention(planText, token) {
				return item, true
			}
		}
	}
	return model.MemoryTechnique{}, false
}

func addPlanWords(dst map[string]bool, text string) {
	for _, word := range planWordSplit.Split(strings.ToLower(text), -1) {
		if len(word) >= 3 {
			dst[word] = true
		}
	}
}

func knownBadComponents(note string, knownGood map[string]bool) []string {
	matches := planComponentRE.FindAllString(note, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(matches))
	for _, token := range matches {
		lower := strings.ToLower(token)
		if seen[lower] || knownGood[lower] || genericPlanComponent(lower) {
			continue
		}
		parts := strings.Split(lower, "_")
		allowed := true
		for _, part := range parts {
			if len(part) >= 3 && knownGood[part] {
				allowed = false
				break
			}
		}
		if !allowed {
			continue
		}
		seen[lower] = true
		out = append(out, lower)
	}
	return out
}

// genericPlanComponent excludes PE/ELF/OS API constants that describe shared
// binary/OS vocabulary rather than the unique dead-end trait that used them.
func genericPlanComponent(token string) bool {
	upper := strings.ToUpper(token)
	for _, prefix := range []string{
		"IMAGE_", "VFT_", "FILE_", "PAGE_", "MEM_", "PROCESS_", "THREAD_",
		"CREATE_", "SEC_", "ERROR_", "STATUS_", "WINDOWS_", "DLL_",
		"ELF_", "PT_", "PF_", "PROT_", "MAP_", "SYS_", "CLONE_", "PR_",
	} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

func traitSlugInPlan(slug, planText string) bool {
	slugWords := planSlugWords(slug)
	if len(slugWords) == 0 {
		return false
	}
	if positivePlanMention(planText, strings.Join(slugWords, " ")) {
		return true
	}
	distinctive := make([]string, 0, len(slugWords))
	for _, word := range slugWords {
		if !planSlugStopWords[word] && len(word) >= 3 {
			distinctive = append(distinctive, word)
		}
	}
	if len(distinctive) < 2 {
		return false
	}
	for _, word := range distinctive {
		if !positivePlanMention(planText, word) {
			return false
		}
	}
	return true
}

func planSlugWords(slug string) []string {
	raw := planWordSplit.Split(strings.ToLower(strings.TrimSpace(slug)), -1)
	out := make([]string, 0, len(raw))
	for _, word := range raw {
		if word != "" {
			out = append(out, word)
		}
	}
	return out
}

// positivePlanMention checks that at least one occurrence of term is not
// inside a negated/exclusion clause such as "do not touch imports".
func positivePlanMention(text, term string) bool {
	term = strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return false
	}
	normalized := replacePlanSeparators(text)
	needle := replacePlanSeparators(term)
	if needle == "" {
		return false
	}
	for start := 0; start < len(normalized); {
		idx := strings.Index(normalized[start:], needle)
		if idx < 0 {
			return false
		}
		idx += start
		before := normalized[:idx]
		// Restrict the negation window to the current clause/sentence; a
		// negated list can be longer than a hundred bytes.
		if cut := strings.LastIndexAny(before, ".!;"); cut >= 0 {
			before = before[cut+1:]
		}
		if len(before) > 1200 {
			before = before[len(before)-1200:]
		}
		if !planNegationText.MatchString(before) {
			after := normalized[idx+len(needle):]
			if cut := strings.IndexAny(after, ".!;"); cut >= 0 {
				after = after[:cut]
			}
			if !planTrailingNegated.MatchString(after) {
				return true
			}
		}
		start = idx + len(needle)
	}
	return false
}

func replacePlanSeparators(text string) string {
	return strings.Join(strings.Fields(planSeparatorReplacer.Replace(strings.ToLower(text))), " ")
}
