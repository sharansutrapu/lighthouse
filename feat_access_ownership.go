package main

import (
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lighthouse/db"

	"gorm.io/gorm"
)

// Where an ownership value came from, most authoritative first.
const (
	ownershipSourceAssignment = "assignment" // set by an administrator
	ownershipSourceLabel      = "label"      // lighthouse.project / .env / .owner
	ownershipSourceCompose    = "compose"    // com.docker.compose.project
	ownershipSourceName       = "name"       // environment read off a name suffix
	ownershipSourceProject    = "project"    // the owner team of the resolved project
	ownershipSourceNone       = "none"
)

var ownershipSourceRank = map[string]int{
	ownershipSourceAssignment: 5,
	ownershipSourceLabel:      4,
	ownershipSourceCompose:    3,
	ownershipSourceName:       2,
	ownershipSourceProject:    1,
}

// Ownership says which project, environment and team a resource belongs to and
// why we think so.
type Ownership struct {
	Project     string `json:"project"`
	ProjectID   uint   `json:"project_id,omitempty"` // 0 while no Project row exists yet
	Environment string `json:"environment"`
	OwnerTeam   string `json:"owner_team"`
	OwnerTeamID uint   `json:"owner_team_id,omitempty"` // 0 when the owner is only named by a label
	// Source is the most authoritative origin of any field; Sources names the
	// origin per field ("project", "environment", "owner").
	Source  string            `json:"source"`
	Sources map[string]string `json:"sources,omitempty"`
}

// ResolveOwnership answers "who owns this?" for one resource. Precedence, per
// field: a manual assignment, then the lighthouse.project / lighthouse.env /
// lighthouse.owner labels, then the Compose project label (the project name
// only; a stack is its own Compose project), then - only when the
// access.env_from_name_suffix setting is on - an environment suffix on the
// name. A project's owner team is the default owner of everything in it.
// Environment values are normalised (see NormalizeEnvironment).
//
// kind is container, stack, volume, network or image; nodeID may be empty. The
// answer is computed from a snapshot of projects, teams and assignments that is
// at most a few seconds old, so it is cheap enough to call per container;
// callers resolving many resources can use it in a loop. Do not call it while
// holding a database transaction (it reads the database).
func ResolveOwnership(kind, name, nodeID string, labels map[string]string) Ownership {
	return currentOwnershipResolver().Resolve(kind, name, nodeID, labels)
}

type assignmentKey struct{ kind, name, node string }

// ownershipResolver is an immutable snapshot of everything ownership depends on
// besides the resource itself, so resolution is a pure function of its inputs.
type ownershipResolver struct {
	projectsByID   map[uint]Project
	projectsByName map[string]Project // keyed by lower-case name
	teamNames      map[uint]string
	teamIDs        map[string]uint // keyed by lower-case name
	assignments    map[assignmentKey]ResourceAssignment
	envFromName    bool
}

func newOwnershipResolver() *ownershipResolver {
	return &ownershipResolver{
		projectsByID:   map[uint]Project{},
		projectsByName: map[string]Project{},
		teamNames:      map[uint]string{},
		teamIDs:        map[string]uint{},
		assignments:    map[assignmentKey]ResourceAssignment{},
	}
}

func (r *ownershipResolver) addProject(p Project) {
	r.projectsByID[p.ID] = p
	key := strings.ToLower(p.Name)
	if _, taken := r.projectsByName[key]; !taken {
		r.projectsByName[key] = p
	}
}

func (r *ownershipResolver) addTeam(id uint, name string) {
	r.teamNames[id] = name
	if _, taken := r.teamIDs[strings.ToLower(name)]; !taken {
		r.teamIDs[strings.ToLower(name)] = id
	}
}

func (r *ownershipResolver) addAssignment(a ResourceAssignment) {
	r.assignments[assignmentKey{a.Kind, a.Name, a.NodeID}] = a
}

// assignment finds the manual override for a resource: the one for its node if
// there is one, else the one that applies on every node.
func (r *ownershipResolver) assignment(kind, name, nodeID string) (ResourceAssignment, bool) {
	if a, ok := r.assignments[assignmentKey{kind, name, nodeID}]; ok {
		return a, true
	}
	a, ok := r.assignments[assignmentKey{kind, name, ""}]
	return a, ok
}

// ownerFromLabel reads the lighthouse.owner label: the name of a known team
// (matched without regard to case), or else a plain team name taken at face
// value with no team ID. Values that are not plausible names are ignored.
func (r *ownershipResolver) ownerFromLabel(value string) (team string, id uint, ok bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "", 0, false
	}
	if id, known := r.teamIDs[strings.ToLower(value)]; known {
		return r.teamNames[id], id, true
	}
	if name := cleanProjectName(value); name != "" {
		return name, 0, true
	}
	return "", 0, false
}

// Resolve implements ResolveOwnership over this snapshot.
func (r *ownershipResolver) Resolve(kind, name, nodeID string, labels map[string]string) Ownership {
	o := Ownership{Source: ownershipSourceNone, Sources: map[string]string{}}
	assign, hasAssign := r.assignment(kind, name, nodeID)

	var project *Project
	useProject := func(p Project, source string) {
		o.Project, o.ProjectID = p.Name, p.ID
		o.Sources["project"] = source
		project = &p
	}
	useProjectName := func(n, source string) {
		if p, ok := r.projectsByName[strings.ToLower(n)]; ok {
			useProject(p, source)
			return
		}
		o.Project = n
		o.Sources["project"] = source
	}
	if hasAssign && assign.ProjectID != nil {
		if p, ok := r.projectsByID[*assign.ProjectID]; ok {
			useProject(p, ownershipSourceAssignment)
		}
	}
	if o.Project == "" {
		if n := cleanProjectName(labels[labelProject]); n != "" {
			useProjectName(n, ownershipSourceLabel)
		}
	}
	if o.Project == "" {
		n := cleanProjectName(labels[labelComposeProject])
		if n == "" && kind == kindStack {
			n = cleanProjectName(name)
		}
		if n != "" {
			useProjectName(n, ownershipSourceCompose)
		}
	}

	if hasAssign && assign.Environment != "" {
		o.Environment, o.Sources["environment"] = NormalizeEnvironment(assign.Environment), ownershipSourceAssignment
	} else if env := NormalizeEnvironment(labels[labelEnvironment]); env != "" && validEnvironment(env) {
		o.Environment, o.Sources["environment"] = env, ownershipSourceLabel
	} else if env := environmentFromName(name); r.envFromName && env != "" {
		o.Environment, o.Sources["environment"] = env, ownershipSourceName
	}

	if hasAssign && assign.OwnerTeamID != nil && r.teamNames[*assign.OwnerTeamID] != "" {
		o.OwnerTeam, o.OwnerTeamID = r.teamNames[*assign.OwnerTeamID], *assign.OwnerTeamID
		o.Sources["owner"] = ownershipSourceAssignment
	} else if team, id, ok := r.ownerFromLabel(labels[labelOwner]); ok {
		o.OwnerTeam, o.OwnerTeamID = team, id
		o.Sources["owner"] = ownershipSourceLabel
	} else if project != nil && project.OwnerTeamID != nil && r.teamNames[*project.OwnerTeamID] != "" {
		o.OwnerTeam, o.OwnerTeamID = r.teamNames[*project.OwnerTeamID], *project.OwnerTeamID
		o.Sources["owner"] = ownershipSourceProject
	}

	for _, source := range o.Sources {
		if ownershipSourceRank[source] > ownershipSourceRank[o.Source] {
			o.Source = source
		}
	}
	if len(o.Sources) == 0 {
		o.Sources = nil
	}
	return o
}

const (
	ownershipCacheTTL  = 10 * time.Second
	maxTeamsInSnapshot = 5000
)

var (
	ownershipMu         sync.Mutex
	ownershipCached     *ownershipResolver
	ownershipCachedAt   time.Time
	ownershipCachedGen  uint64
	ownershipCachedDB   *gorm.DB
	ownershipGeneration atomic.Uint64
)

// invalidateOwnership makes the next ResolveOwnership re-read the database;
// every write to projects, assignments or the heuristic setting calls it.
func invalidateOwnership() { ownershipGeneration.Add(1) }

// currentOwnershipResolver returns the cached snapshot, reloading it when it is
// stale, when something was written, or when the database handle changed. If
// the database cannot be read it keeps serving the last good snapshot (or label
// only resolution) rather than failing callers that cannot handle an error.
func currentOwnershipResolver() *ownershipResolver {
	ownershipMu.Lock()
	defer ownershipMu.Unlock()
	if db.GormDB == nil {
		return newOwnershipResolver()
	}
	gen := ownershipGeneration.Load()
	if ownershipCached != nil && ownershipCachedDB == db.GormDB && ownershipCachedGen == gen && time.Since(ownershipCachedAt) < ownershipCacheTTL {
		return ownershipCached
	}
	r, err := loadOwnershipResolver()
	if err != nil {
		log.Printf("[Access] could not load ownership data: %v", err)
		if ownershipCached != nil && ownershipCachedDB == db.GormDB {
			return ownershipCached
		}
		return newOwnershipResolver()
	}
	ownershipCached, ownershipCachedAt, ownershipCachedGen, ownershipCachedDB = r, time.Now(), gen, db.GormDB
	return r
}

// loadOwnershipResolver reads projects, team names, assignments and the
// heuristic setting. Each query finishes before the next starts (SQLite runs on
// a single connection).
func loadOwnershipResolver() (*ownershipResolver, error) {
	r := newOwnershipResolver()

	var projects []Project
	if err := db.GormDB.Order("id").Limit(maxProjects).Find(&projects).Error; err != nil {
		return nil, err
	}
	for _, p := range projects {
		r.addProject(p)
	}
	var teams []db.Team
	if err := db.GormDB.Select("id", "name").Limit(maxTeamsInSnapshot).Find(&teams).Error; err != nil {
		return nil, err
	}
	for _, t := range teams {
		r.addTeam(t.ID, t.Name)
	}
	var assignments []ResourceAssignment
	if err := db.GormDB.Order("id").Limit(maxAssignments).Find(&assignments).Error; err != nil {
		return nil, err
	}
	for _, a := range assignments {
		r.addAssignment(a)
	}
	r.envFromName = GetFeatureSettingBool(settingEnvFromName, false)
	return r, nil
}
