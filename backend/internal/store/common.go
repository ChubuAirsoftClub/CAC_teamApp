package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrBadRequest        = errors.New("bad request")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrPasswordChangeReq = errors.New("password change required")
)

func newSessionModel(admin model.AdminMember) (model.Session, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return model.Session{}, fmt.Errorf("セッショントークン生成に失敗しました: %w", err)
	}
	now := time.Now()
	return model.Session{
		Token:          hex.EncodeToString(b),
		MemberID:       admin.ID,
		MemberName:     admin.Name,
		EmployeeNumber: admin.EmployeeNumber,
		Role:           admin.Role,
		ExpiresAt:      now.Add(7 * 24 * time.Hour),
		CreatedAt:      now,
	}, nil
}

func getStr(data map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := data[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func getInt(data map[string]any, keys ...string) int {
	for _, k := range keys {
		switch v := data[k].(type) {
		case int64:
			return int(v)
		case int:
			return v
		case float64:
			return int(v)
		}
	}
	return 0
}

func mapToTacticalData(data map[string]any) model.TacticalData {
	if data == nil {
		return model.TacticalData{
			Players:    []model.Player{},
			Teams:      model.DefaultTeams(),
			GlobalLogs: []model.LogEntry{},
			PointRules: model.DefaultPointRules(),
			GameRules:  []model.GameRule{},
		}
	}

	res := model.TacticalData{
		Players:    []model.Player{},
		Teams:      []model.Team{},
		GlobalLogs: []model.LogEntry{},
		PointRules: []model.PointRule{},
		GameRules:  []model.GameRule{},
		UpdatedAt:  getStr(data, "updatedAt"),
	}

	if rawPlayers, ok := data["players"].([]any); ok {
		for _, item := range rawPlayers {
			if pm, ok := item.(map[string]any); ok {
				active := true
				if rawActive, exists := pm["active"]; exists {
					if b, ok := rawActive.(bool); ok {
						active = b
					}
				}
				id := getStr(pm, "id")
				source := getStr(pm, "source")
				if source == "" {
					if strings.HasPrefix(id, "p_sync_") {
						id = strings.TrimPrefix(id, "p_sync_")
						source = model.PlayerSourceBase
					} else {
						source = model.PlayerSourceGuest
					}
				}
				res.Players = append(res.Players, model.Player{
					ID:     id,
					Source: source,
					Name:   getStr(pm, "name"),
					Level:  model.NormalizeLevel(getInt(pm, "level")),
					TeamID: getStr(pm, "teamId"),
					Points: getInt(pm, "points"),
					Active: active,
				})
			}
		}
	}

	if _, hasTeams := data["teams"]; !hasTeams {
		res.Teams = model.DefaultTeams()
	} else if rawTeams, ok := data["teams"].([]any); ok {
		for _, item := range rawTeams {
			if tm, ok := item.(map[string]any); ok {
				res.Teams = append(res.Teams, model.Team{
					ID:    getStr(tm, "id"),
					Name:  getStr(tm, "name"),
					Color: getStr(tm, "color"),
				})
			}
		}
	}

	if rawLogs, ok := data["globalLogs"].([]any); ok {
		for _, item := range rawLogs {
			if lm, ok := item.(map[string]any); ok {
				res.GlobalLogs = append(res.GlobalLogs, model.LogEntry{
					TargetName: getStr(lm, "targetName"),
					Reason:     getStr(lm, "reason"),
					Pts:        getInt(lm, "pts"),
				})
			}
		}
	}

	if _, hasRules := data["pointRules"]; !hasRules {
		res.PointRules = model.DefaultPointRules()
	} else if rawRules, ok := data["pointRules"].([]any); ok {
		for _, item := range rawRules {
			if rm, ok := item.(map[string]any); ok {
				res.PointRules = append(res.PointRules, model.PointRule{
					ID:     getStr(rm, "id"),
					Target: getStr(rm, "target"),
					Name:   getStr(rm, "name"),
					Pts:    getInt(rm, "pts"),
					Icon:   getStr(rm, "icon"),
					Color:  getStr(rm, "color"),
				})
			}
		}
	}

	if rawGameRules, ok := data["gameRules"].([]any); ok {
		for _, item := range rawGameRules {
			if grm, ok := item.(map[string]any); ok {
				res.GameRules = append(res.GameRules, model.GameRule{
					ID:    getStr(grm, "id"),
					Title: getStr(grm, "title"),
					Desc:  getStr(grm, "desc"),
				})
			}
		}
	}

	res.NormalizeSlices()
	return res
}

func prepareStateForSave(state *model.TacticalData) map[string]any {
	state.NormalizeSlices()
	if len(state.GlobalLogs) > model.MaxGlobalLogs {
		// shortcut: globalLogs capped at 100 in sabage/mainData, move to subcollection if full history archive is needed
		state.GlobalLogs = state.GlobalLogs[:model.MaxGlobalLogs]
	}
	state.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return map[string]any{
		"players":    state.Players,
		"teams":      state.Teams,
		"globalLogs": state.GlobalLogs,
		"pointRules": state.PointRules,
		"gameRules":  state.GameRules,
		"updatedAt":  state.UpdatedAt,
	}
}
