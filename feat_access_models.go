package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"lighthouse/db"
)

func init() {
	db.RegisterModels(&Project{}, &ResourceAssignment{})
}

// Project groups the workloads that make up one service: containers and stacks,
// on any node. Projects are discovered from Compose labels and can be edited by
// administrators, who add the owner team, the runbook and other metadata.
//
// Projects and assignments are configuration, not telemetry: projects are
// bounded by maxProjects and removed by an administrator (deleting one also
// clears its assignments); discovery never deletes a project. Assignments are
// bounded by maxAssignments and expire on their own once the container or
// stack they name has been gone for assignmentRetention.
type Project struct {
	ID              uint   `gorm:"primaryKey" json:"id"`
	Name            string `gorm:"uniqueIndex;not null;size:64" json:"name"`
	Description     string `gorm:"size:500" json:"description"`
	RunbookURL      string `gorm:"size:2048" json:"runbook_url"`
	RunbookMarkdown string `gorm:"type:text" json:"runbook_markdown"`
	RepoURL         string `gorm:"size:2048" json:"repo_url"`
	DashboardURL    string `gorm:"size:2048" json:"dashboard_url"`
	Tier            string `gorm:"size:16" json:"tier"`
	OwnerTeamID     *uint  `gorm:"index" json:"owner_team_id"`
	// AutoDiscovered is true until an administrator edits the project, so a
	// human edit is never overwritten by discovery.
	AutoDiscovered bool      `json:"auto_discovered"`
	CreatedAt      time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt      time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

// ResourceAssignment is a manual override of where one resource belongs. It
// wins over labels, so an administrator can fix a workload without touching its
// Compose file. An empty NodeID applies on every node.
type ResourceAssignment struct {
	ID          uint   `gorm:"primaryKey" json:"id"`
	Kind        string `gorm:"uniqueIndex:idx_resource_assignment;size:16;not null" json:"kind"`
	Name        string `gorm:"uniqueIndex:idx_resource_assignment;size:255;not null" json:"name"`
	NodeID      string `gorm:"uniqueIndex:idx_resource_assignment;size:128" json:"node_id"`
	ProjectID   *uint  `gorm:"index" json:"project_id"`
	Environment string `gorm:"size:32" json:"environment"`
	OwnerTeamID *uint  `gorm:"index" json:"owner_team_id"`
	// LastSeenAt is when discovery last found the container or stack this row
	// names; it drives expiry and is not part of the API.
	LastSeenAt *time.Time `json:"-"`
	UpdatedAt  time.Time  `gorm:"autoUpdateTime" json:"updated_at"`
}

// Resource kinds an assignment can name.
const (
	kindContainer = "container"
	kindStack     = "stack"
	kindVolume    = "volume"
	kindNetwork   = "network"
	kindImage     = "image"
)

var resourceKinds = map[string]bool{kindContainer: true, kindStack: true, kindVolume: true, kindNetwork: true, kindImage: true}

// Labels that carry ownership.
const (
	labelProject        = "lighthouse.project"
	labelEnvironment    = "lighthouse.env"
	labelOwner          = "lighthouse.owner"
	labelComposeProject = "com.docker.compose.project"
)

// Bounds on what the tables and the API accept.
const (
	maxProjects         = 500
	maxAssignments      = 5000
	maxProjectNameLen   = 64
	maxDescriptionLen   = 500
	maxURLLen           = 2048
	maxRunbookLen       = 20000
	maxResourceNameLen  = 255
	maxNodeIDLen        = 128
	maxEnvironmentLen   = 32
	settingEnvFromName  = "access.env_from_name_suffix"
	assignmentBodyLimit = 16 << 10
	projectBodyLimit    = 64 << 10
)

// projectTiers are the criticality levels a project can carry.
var projectTiers = map[string]bool{"": true, "critical": true, "high": true, "medium": true, "low": true}

var (
	projectNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)
	envRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	resourceRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/@+-]*$`)
	nodeIDRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
)

// NormalizeEnvironment maps the ways people write an environment onto one
// spelling: prod|production -> prod, stg|stage|staging -> staging,
// dev|development -> dev. Anything else is lower-cased and trimmed.
func NormalizeEnvironment(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "prod", "production":
		return "prod"
	case "stg", "stage", "staging":
		return "staging"
	case "dev", "development":
		return "dev"
	}
	return v
}

// validEnvironment reports whether v (already normalised) is usable as an
// environment name. The empty string means "no environment".
func validEnvironment(v string) bool {
	return v == "" || (len(v) <= maxEnvironmentLen && envRe.MatchString(v))
}

// environmentFromName reads an environment off a conventional name suffix such
// as "shop-api-prod" or "shop_db.staging". It is only used when the
// administrator turned the heuristic on, because a name is a weak signal.
func environmentFromName(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{"production", "prod", "staging", "stage", "stg", "development", "dev"} {
		for _, sep := range []string{"-", "_", "."} {
			if strings.HasSuffix(lower, sep+suffix) {
				return NormalizeEnvironment(suffix)
			}
		}
	}
	return ""
}

// cleanProjectName trims a project name taken from a label and rejects values
// that are not plausible project names.
func cleanProjectName(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || utf8.RuneCountInString(v) > maxProjectNameLen || !projectNameRe.MatchString(v) {
		return ""
	}
	return v
}

// validateHTTPURL accepts only absolute http(s) URLs without embedded
// credentials, since these links are rendered for other users to click.
func validateHTTPURL(field, raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > maxURLLen {
		return fmt.Errorf("%s is too long", field)
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return fmt.Errorf("%s must not contain whitespace", field)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an http or https URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain credentials", field)
	}
	return nil
}

// projectInput is the writable part of a Project as sent by the API.
type projectInput struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	RunbookURL      string `json:"runbook_url"`
	RunbookMarkdown string `json:"runbook_markdown"`
	RepoURL         string `json:"repo_url"`
	DashboardURL    string `json:"dashboard_url"`
	Tier            string `json:"tier"`
	OwnerTeamID     *uint  `json:"owner_team_id"`
}

// validate checks every field and returns the cleaned input.
func (in projectInput) validate() (projectInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Tier = strings.ToLower(strings.TrimSpace(in.Tier))
	in.RunbookURL = strings.TrimSpace(in.RunbookURL)
	in.RepoURL = strings.TrimSpace(in.RepoURL)
	in.DashboardURL = strings.TrimSpace(in.DashboardURL)

	switch {
	case in.Name == "":
		return in, errors.New("name is required")
	case utf8.RuneCountInString(in.Name) > maxProjectNameLen || !projectNameRe.MatchString(in.Name):
		return in, fmt.Errorf("name must be 1-%d characters: letters, digits, space, dot, dash or underscore, starting with a letter or digit", maxProjectNameLen)
	case utf8.RuneCountInString(in.Description) > maxDescriptionLen:
		return in, fmt.Errorf("description must be at most %d characters", maxDescriptionLen)
	case len(in.RunbookMarkdown) > maxRunbookLen:
		return in, fmt.Errorf("runbook_markdown must be at most %d bytes", maxRunbookLen)
	case !projectTiers[in.Tier]:
		return in, errors.New("tier must be empty, critical, high, medium or low")
	case strings.ContainsRune(in.RunbookMarkdown, 0):
		return in, errors.New("runbook_markdown must not contain NUL characters")
	}
	if !utf8.ValidString(in.Description) || !utf8.ValidString(in.RunbookMarkdown) {
		return in, errors.New("text fields must be valid UTF-8")
	}
	for _, field := range []struct{ name, value string }{{"runbook_url", in.RunbookURL}, {"repo_url", in.RepoURL}, {"dashboard_url", in.DashboardURL}} {
		if err := validateHTTPURL(field.name, field.value); err != nil {
			return in, err
		}
	}
	return in, nil
}

// assignmentInput is the body of PUT /api/resources/assignment.
type assignmentInput struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	NodeID      string `json:"node_id"`
	ProjectID   *uint  `json:"project_id"`
	Environment string `json:"environment"`
	OwnerTeamID *uint  `json:"owner_team_id"`
}

func (in assignmentInput) validate() (assignmentInput, error) {
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Name = strings.TrimSpace(in.Name)
	in.NodeID = strings.TrimSpace(in.NodeID)
	in.Environment = NormalizeEnvironment(in.Environment)

	switch {
	case !resourceKinds[in.Kind]:
		return in, errors.New("kind must be container, stack, volume, network or image")
	case in.Name == "" || len(in.Name) > maxResourceNameLen || !resourceRe.MatchString(in.Name):
		return in, errors.New("name is missing or not a valid resource name")
	case in.NodeID != "" && (len(in.NodeID) > maxNodeIDLen || !nodeIDRe.MatchString(in.NodeID)):
		return in, errors.New("node_id is not a valid node name")
	case !validEnvironment(in.Environment):
		return in, errors.New("environment must be lower-case letters, digits, dot, dash or underscore (at most 32 characters)")
	case in.ProjectID != nil && *in.ProjectID == 0, in.OwnerTeamID != nil && *in.OwnerTeamID == 0:
		return in, errors.New("project_id and owner_team_id must be positive or omitted")
	}
	return in, nil
}

// empty reports whether the assignment overrides nothing, which means the
// stored row (if any) should be removed.
func (in assignmentInput) empty() bool {
	return in.ProjectID == nil && in.Environment == "" && in.OwnerTeamID == nil
}
