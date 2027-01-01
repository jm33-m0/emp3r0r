package knowledge

import (
	"context"
	"database/sql"
	"strings"

	"github.com/jm33-m0/emp3r0r/core/internal/cc/detection/model"
)

// MemorySearchTechniques runs the filtered or unfiltered technique query and
// returns sanitized rows, partitioned by scoreModel when non-empty.
func (e *Store) MemorySearchTechniques(ctx context.Context, rule, mechanism, query, scoreModel string, limit int) ([]model.MemoryTechnique, error) {
	var rows *sql.Rows
	var err error
	if rule != "" || query != "" {
		statement, args := memorySearchFilteredSQL(rule, mechanism, query, scoreModel, limit)
		rows, err = e.DB.SQL().QueryContext(ctx, statement, args...)
	} else {
		statement, args := memorySearchAllSQLQuery(mechanism, scoreModel, limit)
		rows, err = e.DB.SQL().QueryContext(ctx, statement, args...)
	}
	if err != nil {
		return nil, err
	}
	out, err := scanMemorySearchRows(rows)
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// memorySearchFilteredSQL builds the rule/query filtered technique query.
func memorySearchFilteredSQL(rule, mechanism, query, scoreModel string, limit int) (string, []any) {
	where := []string{}
	args := []any{}
	if rule != "" {
		where = append(where, "(f.rule = ? OR f.indicator = ? OR f.rule LIKE ? OR f.indicator LIKE ?)")
		like := "%" + rule + "%"
		args = append(args, rule, rule, like, like)
	}
	if terms := strings.Fields(query); len(terms) > 0 {
		if len(terms) > 8 {
			terms = terms[:8]
		}
		clauses := make([]string, 0, len(terms))
		for _, term := range terms {
			clauses = append(clauses, "(f.rule LIKE ? OR f.indicator LIKE ? OR t.note LIKE ? OR t.name LIKE ?)")
			like := "%" + term + "%"
			args = append(args, like, like, like, like)
		}
		where = append(where, "("+strings.Join(clauses, " OR ")+")")
	}
	if mechanism != "" {
		where = append(where, "t.mechanism = ?")
		args = append(args, mechanism)
	}
	if clause, mArgs := scoreModelFilterSQL("t.score_model", scoreModel); clause != "" {
		where = append(where, clause)
		args = append(args, mArgs...)
	}
	args = append(args, limit)
	return `
			SELECT t.id, t.mechanism, t.name, t.score_model, t.module, t.files, t.commit_sha, t.commit_loop, t.note,
			       t.samples, t.wins, t.losses, t.neutral, t.avg_score, t.best_score,
			       t.last_loop, t.last_iteration, t.last_execution,
			       t.last_ml_score, t.best_ml_score, l.direction, l.count
			FROM loop_memory_findings f
			JOIN loop_memory_links l ON l.finding_id = f.id
			JOIN loop_memory_techniques t ON t.id = l.technique_id
			WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY CASE WHEN EXISTS (
			             SELECT 1 FROM loop_memory_evidence ev
			             WHERE ev.technique_id = t.id AND ev.execution = 'verified'
			         ) OR t.last_execution = 'verified' THEN 0 ELSE 1 END,
			         (t.wins - t.losses) DESC, t.wins DESC, t.neutral ASC,
			         CASE l.direction WHEN 'removed' THEN 0 ELSE 1 END,
			         CASE WHEN t.best_ml_score > 0 THEN 0 ELSE 1 END,
			         CASE WHEN t.best_ml_score > 0 THEN t.best_ml_score END ASC,
			         t.avg_score DESC, t.updated_at DESC
			LIMIT ?`, args
}

// memorySearchAllSQLQuery builds the unfiltered highest-ranked technique query.
func memorySearchAllSQLQuery(mechanism, scoreModel string, limit int) (string, []any) {
	where := []string{"1=1"}
	args := []any{}
	if mechanism != "" {
		where = append(where, "mechanism = ?")
		args = append(args, mechanism)
	}
	if clause, mArgs := scoreModelFilterSQL("score_model", scoreModel); clause != "" {
		where = append(where, clause)
		args = append(args, mArgs...)
	}
	args = append(args, limit)
	return `
			SELECT id, mechanism, name, score_model, module, files, commit_sha, commit_loop, note,
			       samples, wins, losses, neutral, avg_score, best_score,
			       last_loop, last_iteration, last_execution,
			       last_ml_score, best_ml_score, '', 0
			FROM loop_memory_techniques
			WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY CASE WHEN EXISTS (
			             SELECT 1 FROM loop_memory_evidence ev
			             WHERE ev.technique_id = loop_memory_techniques.id AND ev.execution = 'verified'
			         ) OR last_execution = 'verified' THEN 0 ELSE 1 END,
			         (wins - losses) DESC, wins DESC, neutral ASC,
			         CASE WHEN best_ml_score > 0 THEN 0 ELSE 1 END,
			         CASE WHEN best_ml_score > 0 THEN best_ml_score END ASC,
			         avg_score DESC, updated_at DESC
			LIMIT ?`, args
}

// scanMemorySearchRows scans and sanitizes technique query rows.
func scanMemorySearchRows(rows *sql.Rows) ([]model.MemoryTechnique, error) {
	var out []model.MemoryTechnique
	for rows.Next() {
		var item model.MemoryTechnique
		if err := rows.Scan(&item.ID, &item.Mechanism, &item.Name, &item.ScoreModel, &item.Module, &item.Files, &item.CommitSHA, &item.CommitLoop, &item.Note,
			&item.Samples, &item.Wins, &item.Losses, &item.Neutral, &item.AvgScore, &item.BestScore,
			&item.LastLoop, &item.LastIteration, &item.LastExecution,
			&item.LastMLScore, &item.BestMLScore, &item.Direction, &item.Count); err != nil {
			return nil, err
		}
		sanitizeMemoryTechnique(&item)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// sanitizeMemoryTechnique bounds every stored text column before it is shown.
func sanitizeMemoryTechnique(item *model.MemoryTechnique) {
	item.Mechanism = sanitizeMemoryText(item.Mechanism, 80)
	item.Name = sanitizeMemoryText(item.Name, 300)
	item.ScoreModel = sanitizeMemoryText(item.ScoreModel, 160)
	item.Module = sanitizeMemoryText(item.Module, 200)
	item.Files = sanitizeMemoryText(item.Files, 500)
	item.CommitSHA = sanitizeMemoryCommit(item.CommitSHA)
	item.CommitLoop = sanitizeMemoryLoopID(item.CommitLoop)
	item.Note = sanitizeMemoryText(item.Note, 4000)
	item.LastExecution = sanitizeMemoryText(item.LastExecution, 40)
	item.Direction = sanitizeMemoryText(item.Direction, 20)
}
