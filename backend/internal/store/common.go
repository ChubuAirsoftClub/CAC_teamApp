package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ChubuAirsoftClub/CAC_teamApp/backend/internal/model"
)

var (
	ErrNotFound            = errors.New("not found")
	ErrBadRequest          = errors.New("bad request")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrForbidden           = errors.New("forbidden")
	ErrPasswordChangeReq   = errors.New("password change required")
	dummyBcryptHash        = []byte("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
)

func verifyPasswordHash(hash, password string) bool {
	if hash == "" || password == "" {
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func newSessionModel(memberID, role string) (model.Session, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return model.Session{}, fmt.Errorf("セッショントークン生成に失敗しました: %w", err)
	}
	now := time.Now()
	return model.Session{
		Token:     hex.EncodeToString(b),
		MemberID:  memberID,
		Role:      role,
		ExpiresAt: now.Add(30 * 24 * time.Hour),
		CreatedAt: now,
	}, nil
}

func findMemberByIdentifier(members []model.AdminMember, identifier string) (model.AdminMember, bool) {
	clean := strings.TrimSpace(identifier)
	if clean == "" {
		return model.AdminMember{}, false
	}
	var empFallback *model.AdminMember
	for _, m := range members {
		if m.DeletedAt != nil && !m.DeletedAt.IsZero() {
			continue
		}
		if m.EmployeeNumber != "" && strings.EqualFold(m.EmployeeNumber, clean) {
			if m.PasswordHash != "" {
				return m, true
			}
			if empFallback == nil {
				cp := m
				empFallback = &cp
			}
		}
	}
	if empFallback != nil {
		return *empFallback, true
	}
	var nameFallback *model.AdminMember
	for _, m := range members {
		if m.DeletedAt != nil && !m.DeletedAt.IsZero() {
			continue
		}
		if strings.EqualFold(m.Name, clean) {
			if m.PasswordHash != "" {
				return m, true
			}
			if nameFallback == nil {
				cp := m
				nameFallback = &cp
			}
		}
	}
	if nameFallback != nil {
		return *nameFallback, true
	}
	return model.AdminMember{}, false
}

func authenticateMembersList(members []model.AdminMember, identifier, password string) (model.AdminMember, error) {
	m, ok := findMemberByIdentifier(members, identifier)
	if !ok {
		_ = verifyPasswordHash("", password)
		return model.AdminMember{}, ErrUnauthorized
	}
	if !verifyPasswordHash(m.PasswordHash, password) {
		return model.AdminMember{}, ErrUnauthorized
	}
	if m.Role != model.RoleAdmin {
		return model.AdminMember{}, ErrForbidden
	}
	if m.MustChangePassword {
		return model.AdminMember{}, ErrPasswordChangeReq
	}
	return m, nil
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

func getTime(data map[string]any, keys ...string) time.Time {
	for _, k := range keys {
		if v, ok := data[k].(time.Time); ok && !v.IsZero() {
			return v
		}
	}
	return time.Time{}
}

func getBool(data map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := data[k].(bool); ok {
			return v
		}
	}
	return false
}

func mapToAdminMember(data map[string]any, fallbackID string) model.AdminMember {
	m := model.AdminMember{
		ID:                 getStr(data, "id", "ID"),
		Name:               getStr(data, "name", "Name"),
		EmployeeNumber:     getStr(data, "employee_number", "EmployeeNumber", "student_number", "StudentNumber"),
		Role:               getStr(data, "role", "Role"),
		PasswordHash:       getStr(data, "password_hash", "PasswordHash"),
		MustChangePassword: getBool(data, "must_change_password", "MustChangePassword"),
	}
	if deletedAt := getTime(data, "deleted_at", "DeletedAt"); !deletedAt.IsZero() {
		m.DeletedAt = &deletedAt
	}
	if m.ID == "" {
		m.ID = fallbackID
	}
	return m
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
				res.Players = append(res.Players, model.Player{
					ID:     getStr(pm, "id"),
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
