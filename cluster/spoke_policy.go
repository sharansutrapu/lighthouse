package cluster

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"
)

// Spoke-side policy and audit.
//
// A spoke runs whatever its hub asks, which makes the hub (and every credential
// that can reach it) the only barrier between a stolen token and the Docker
// socket of the node. The spoke therefore applies its own environment's rules
// to every hub-initiated action, exactly as a standalone server applies them to
// its users (ALLOW_START, ALLOW_STOP, ALLOW_RESTART, ALLOW_DELETE, ALLOW_SHELL,
// and no stopping or removing the LightHouse container itself), and keeps its
// own record of what it executed or refused. The record is forwarded to the
// hub, so the hub's audit trail shows what happened on the spoke's side.

// PolicyRequest describes one hub-initiated action the spoke is about to run.
type PolicyRequest struct {
	// Action is one of: start, stop, restart, remove, shell, update, compose_up,
	// compose_down, resource_remove, resource_prune.
	Action string
	// Name and Image identify the target container when the action has one and
	// it could be inspected.
	Name  string
	Image string
}

var policyHooks struct {
	sync.RWMutex
	check  func(PolicyRequest) error
	report func() map[string]bool
}

// SetSpokePolicy installs the spoke's policy. check returns an error to refuse
// an action; report describes what the spoke permits, for the hub to display.
// Without a policy the spoke runs everything (the legacy behaviour).
func SetSpokePolicy(check func(PolicyRequest) error, report func() map[string]bool) {
	policyHooks.Lock()
	policyHooks.check, policyHooks.report = check, report
	policyHooks.Unlock()
}

func hasSpokePolicy() bool {
	policyHooks.RLock()
	defer policyHooks.RUnlock()
	return policyHooks.check != nil
}

func checkSpokePolicy(req PolicyRequest) error {
	policyHooks.RLock()
	check := policyHooks.check
	policyHooks.RUnlock()
	if check == nil {
		return nil
	}
	return check(req)
}

func spokePolicyReport() map[string]bool {
	policyHooks.RLock()
	report := policyHooks.report
	policyHooks.RUnlock()
	if report == nil {
		return nil
	}
	return report()
}

// containerIdentity reads a container's name and image for policy decisions
// and audit text.
func containerIdentity(ctx context.Context, containerID string) (name, image string, err error) {
	if dockerClient == nil {
		return "", "", fmt.Errorf("docker is unavailable")
	}
	inspectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	inspected, err := dockerClient.ContainerInspect(inspectCtx, containerID, client.ContainerInspectOptions{})
	if err != nil {
		return "", "", err
	}
	name = strings.TrimPrefix(inspected.Container.Name, "/")
	if inspected.Container.Config != nil {
		image = inspected.Container.Config.Image
	}
	return name, image, nil
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func containerResource(containerID, name string) string {
	if name == "" {
		return "Container:" + shortID(containerID)
	}
	return fmt.Sprintf("Container:%s (%s)", shortID(containerID), name)
}

// normalizeAction maps the hub's command vocabulary onto policy actions.
func normalizeAction(action string) string {
	if action == "delete" {
		return "remove"
	}
	return action
}

// authorizeContainerAction applies the spoke's policy to one container action
// and audits a refusal. It returns the container's name for the audit line.
func authorizeContainerAction(ctx context.Context, action, containerID string) (string, error) {
	action = normalizeAction(action)
	name, image, identityErr := containerIdentity(ctx, containerID)
	if hasSpokePolicy() && identityErr != nil && (action == "stop" || action == "remove") {
		// The platform-container protection needs the name; without it the
		// only safe answer for a destructive action is no.
		err := fmt.Errorf("refused by spoke policy: could not verify the container before %s (%v)", action, identityErr)
		recordSpokeAudit(action, containerResource(containerID, ""), "Forbidden", err.Error())
		return "", err
	}
	if err := checkSpokePolicy(PolicyRequest{Action: action, Name: name, Image: image}); err != nil {
		recordSpokeAudit(action, containerResource(containerID, name), "Forbidden", err.Error())
		return name, err
	}
	return name, nil
}

// spokeAuditCapacity bounds the local audit buffer; the oldest unsent events
// are dropped (and counted) when the hub stays unreachable that long.
const spokeAuditCapacity = 1000

var spokeAuditLog = struct {
	sync.Mutex
	pending  []spokeAuditEvent
	inflight map[string]bool
	dropped  int
}{inflight: map[string]bool{}}

func newEventID() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw)
}

// recordSpokeAudit notes one executed or refused action locally and forwards it
// to the hub when the hub understands audit events.
func recordSpokeAudit(action, resource, status, message string) {
	event := spokeAuditEvent{ID: newEventID(), Time: time.Now(), Action: action, Resource: resource, Status: status, Message: message}
	log.Printf("[Spoke][audit] %s %s %s: %s", action, resource, status, message)
	spokeAuditLog.Lock()
	if len(spokeAuditLog.pending) >= spokeAuditCapacity {
		delete(spokeAuditLog.inflight, spokeAuditLog.pending[0].ID)
		spokeAuditLog.pending = spokeAuditLog.pending[1:]
		spokeAuditLog.dropped++
	}
	spokeAuditLog.pending = append(spokeAuditLog.pending, event)
	spokeAuditLog.Unlock()
	flushSpokeAudit()
}

// flushSpokeAudit sends the events the hub has not yet acknowledged.
func flushSpokeAudit() {
	if !hubSupports(hubCapAudit) {
		return
	}
	spokeAuditLog.Lock()
	if spokeAuditLog.dropped > 0 {
		// Tell the hub that history is missing, through the normal channel so the
		// notice is acknowledged (or resent) like everything else.
		notice := spokeAuditEvent{
			ID: newEventID(), Time: time.Now(), Action: "audit_overflow", Resource: "Node", Status: "Failed",
			Message: fmt.Sprintf("%d audit events were dropped while the hub was unreachable", spokeAuditLog.dropped),
		}
		spokeAuditLog.pending = append([]spokeAuditEvent{notice}, spokeAuditLog.pending...)
		spokeAuditLog.dropped = 0
	}
	var batch []spokeAuditEvent
	for _, event := range spokeAuditLog.pending {
		if spokeAuditLog.inflight[event.ID] {
			continue
		}
		batch = append(batch, event)
		if len(batch) == maxAuditBatch {
			break
		}
	}
	for _, event := range batch {
		spokeAuditLog.inflight[event.ID] = true
	}
	spokeAuditLog.Unlock()
	if len(batch) == 0 {
		return
	}
	if err := pushToHub("audit", map[string]interface{}{"events": batch}); err != nil {
		spokeAuditLog.Lock()
		for _, event := range batch {
			delete(spokeAuditLog.inflight, event.ID)
		}
		spokeAuditLog.Unlock()
	}
}

// ackSpokeAudit drops events the hub confirmed, then sends any backlog.
func ackSpokeAudit(ids []string) {
	acked := make(map[string]bool, len(ids))
	for _, id := range ids {
		acked[id] = true
	}
	spokeAuditLog.Lock()
	kept := spokeAuditLog.pending[:0]
	for _, event := range spokeAuditLog.pending {
		if acked[event.ID] {
			delete(spokeAuditLog.inflight, event.ID)
			continue
		}
		kept = append(kept, event)
	}
	spokeAuditLog.pending = kept
	spokeAuditLog.Unlock()
	flushSpokeAudit()
}

// resetSpokeAuditInflight makes every unacknowledged event eligible for
// sending again, after a reconnect.
func resetSpokeAuditInflight() {
	spokeAuditLog.Lock()
	spokeAuditLog.inflight = map[string]bool{}
	spokeAuditLog.Unlock()
}

func pendingSpokeAudit() int {
	spokeAuditLog.Lock()
	defer spokeAuditLog.Unlock()
	return len(spokeAuditLog.pending)
}
