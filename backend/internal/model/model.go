package model

import "time"

const (
	RoleAdmin          = "admin"
	PlayerSourceBase   = "base"
	PlayerSourceGuest  = "guest"
	MinMemberLevel     = 1
	MaxMemberLevel     = 10
	DefaultMemberLevel = 1
	MaxGlobalLogs      = 100
)

// IsValidTeamColor は許可されたチームカラーかどうかを返します
func IsValidTeamColor(color string) bool {
	switch color {
	case "red", "yellow", "emerald", "blue", "purple", "none":
		return true
	default:
		return false
	}
}

// IsValidLevel はレベルが許容範囲内（1〜10）かどうかを返します
func IsValidLevel(level int) bool {
	return level >= MinMemberLevel && level <= MaxMemberLevel
}

// NormalizeLevel は不正なレベルのときにデフォルト値（1）へ正規化します
func NormalizeLevel(level int) int {
	if IsValidLevel(level) {
		return level
	}
	return DefaultMemberLevel
}

// Player は管理者・内部ストア用のプレイヤー情報です
type Player struct {
	ID             string     `json:"id" firestore:"id"`
	Source         string     `json:"source,omitempty" firestore:"source,omitempty"` // "base" | "guest"
	Name           string     `json:"name" firestore:"name"`
	Level          int        `json:"level" firestore:"level"`
	Role           string     `json:"role,omitempty" firestore:"-"`
	CheckedInToday bool       `json:"checkedInToday,omitempty" firestore:"-"`
	ScannedAt      *time.Time `json:"scannedAt,omitempty" firestore:"-"`
	TeamID         string     `json:"teamId" firestore:"teamId"`
	Points         int        `json:"points" firestore:"points"`
	Active         bool       `json:"active" firestore:"active"`
}

// PublicPlayer は一般閲覧API向けに内部レベルを除外したプレイヤー情報です
type PublicPlayer struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	TeamID string `json:"teamId"`
	Points int    `json:"points"`
	Active bool   `json:"active"`
}

// Team はチーム情報です
type Team struct {
	ID    string `json:"id" firestore:"id"`
	Name  string `json:"name" firestore:"name"`
	Color string `json:"color" firestore:"color"`
}

// PointRule はポイント項目定義です
type PointRule struct {
	ID     string `json:"id" firestore:"id"`
	Target string `json:"target" firestore:"target"` // "team" または "indiv"
	Name   string `json:"name" firestore:"name"`
	Pts    int    `json:"pts" firestore:"pts"`
	Icon   string `json:"icon" firestore:"icon"`
	Color  string `json:"color" firestore:"color"`
}

// GameRule はゲームルール定義です
type GameRule struct {
	ID    string `json:"id" firestore:"id"`
	Title string `json:"title" firestore:"title"`
	Desc  string `json:"desc" firestore:"desc"`
}

// LogEntry はポイント獲得履歴エントリです
type LogEntry struct {
	TargetName string `json:"targetName" firestore:"targetName"`
	Reason     string `json:"reason" firestore:"reason"`
	Pts        int    `json:"pts" firestore:"pts"`
}

// TacticalData は sabage/mainData の完全な状態を表します
type TacticalData struct {
	Players    []Player    `json:"players"`
	Teams      []Team      `json:"teams"`
	GlobalLogs []LogEntry  `json:"globalLogs"`
	PointRules []PointRule `json:"pointRules"`
	GameRules  []GameRule  `json:"gameRules"`
	UpdatedAt  string      `json:"updatedAt"`
}

// PublicState は一般閲覧画面向けに機密情報（level・pointRules）を除いた状態です
type PublicState struct {
	Players    []PublicPlayer `json:"players"`
	Teams      []Team         `json:"teams"`
	GlobalLogs []LogEntry     `json:"globalLogs"`
	GameRules  []GameRule     `json:"gameRules"`
	UpdatedAt  string         `json:"updatedAt"`
}

// AdminMember は認証済み管理者情報です
type AdminMember struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	EmployeeNumber string `json:"employee_number"`
	Role           string `json:"role"`
}

// Session は teaming アプリ専用の teaming_sessions コレクション構造です
type Session struct {
	Token          string    `json:"token" firestore:"token"`
	MemberID       string    `json:"member_id" firestore:"member_id"`
	MemberName     string    `json:"member_name" firestore:"member_name"`
	EmployeeNumber string    `json:"employee_number" firestore:"employee_number"`
	Role           string    `json:"role" firestore:"role"`
	ExpiresAt      time.Time `json:"expires_at" firestore:"expires_at"`
	CreatedAt      time.Time `json:"created_at" firestore:"created_at"`
}

// DefaultTeams は初期チーム一覧を返します
func DefaultTeams() []Team {
	return []Team{
		{ID: "team_red", Name: "赤チーム", Color: "red"},
		{ID: "team_yellow", Name: "黄チーム", Color: "yellow"},
	}
}

// DefaultPointRules は初期ポイント項目一覧を返します
func DefaultPointRules() []PointRule {
	return []PointRule{
		{ID: "r1", Target: "team", Name: "チーム勝利", Pts: 10, Icon: "fa-flag", Color: "emerald"},
		{ID: "r2", Target: "indiv", Name: "勝利", Pts: 10, Icon: "fa-trophy", Color: "emerald"},
		{ID: "r3", Target: "indiv", Name: "フラッグGET", Pts: 20, Icon: "fa-bullseye", Color: "amber"},
		{ID: "r4", Target: "indiv", Name: "ラストサバイバー", Pts: 5, Icon: "fa-shield-halved", Color: "blue"},
		{ID: "r5", Target: "indiv", Name: "ファーストヒット", Pts: 5, Icon: "fa-skull", Color: "rose"},
		{ID: "r6", Target: "indiv", Name: "特殊ミッション", Pts: 5, Icon: "fa-star", Color: "purple"},
	}
}

// NormalizeSlices は nil スライスを空スライスに正規化します
func (d *TacticalData) NormalizeSlices() {
	if d.Players == nil {
		d.Players = []Player{}
	}
	if d.Teams == nil {
		d.Teams = []Team{}
	}
	if d.GlobalLogs == nil {
		d.GlobalLogs = []LogEntry{}
	}
	if d.PointRules == nil {
		d.PointRules = []PointRule{}
	}
	if d.GameRules == nil {
		d.GameRules = []GameRule{}
	}
}

// ToPublicState は TacticalData から一般閲覧向けの公開状態を構築します（未参加0pt・機密項目を除外）
func ToPublicState(d TacticalData) PublicState {
	d.NormalizeSlices()
	pubPlayers := make([]PublicPlayer, 0, len(d.Players))
	for _, p := range d.Players {
		if !p.Active && p.Points == 0 {
			continue
		}
		pubPlayers = append(pubPlayers, PublicPlayer{
			ID:     p.ID,
			Name:   p.Name,
			TeamID: p.TeamID,
			Points: p.Points,
			Active: p.Active,
		})
	}
	return PublicState{
		Players:    pubPlayers,
		Teams:      d.Teams,
		GlobalLogs: d.GlobalLogs,
		GameRules:  d.GameRules,
		UpdatedAt:  d.UpdatedAt,
	}
}
