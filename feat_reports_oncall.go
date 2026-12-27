package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

type OnCallRotation struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	Name       string    `gorm:"uniqueIndex;size:128;not null" json:"name"`
	Cadence    string    `gorm:"size:16;default:'weekly'" json:"cadence"` // daily, weekly
	MembersCSV string    `gorm:"type:text;not null" json:"members_csv"`
	AnchorTime time.Time `json:"anchor_time"`
	CreatedAt  time.Time `gorm:"autoCreateTime" json:"created_at"`
}

func init() {
	db.RegisterModels(&OnCallRotation{})

	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/oncall/rotations", handleGETOnCallRotations())
		r.POST("/oncall/rotations", handlePOSTOnCallRotation())
		r.DELETE("/oncall/rotations/:id", handleDELETEOnCallRotation())
		r.POST("/oncall/ack-link", handlePOSTOnCallAckLink())
	})

	RegisterFeaturePublicRoutes(func(e *echo.Echo, cli *client.Client) {
		e.GET("/ack/oncall/:token", handleGETPublicOnCallAck())
	})
}

// onCallMembers returns the non-empty, trimmed responders of a rotation's CSV.
func onCallMembers(csv string) []string {
	var members []string
	for _, m := range strings.Split(csv, ",") {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			members = append(members, trimmed)
		}
	}
	return members
}

// resolveCurrentOnCall deterministically computes the active responder from a rotation.
func resolveCurrentOnCall(rot OnCallRotation, at time.Time) string {
	members := onCallMembers(rot.MembersCSV)
	if len(members) == 0 {
		return ""
	}
	anchor := rot.AnchorTime
	if anchor.IsZero() {
		anchor = rot.CreatedAt
	}
	if anchor.IsZero() || at.Before(anchor) {
		return members[0]
	}
	step := 7 * 24 * time.Hour
	if strings.EqualFold(rot.Cadence, "daily") {
		step = 24 * time.Hour
	}
	idx := int(at.Sub(anchor)/step) % len(members)
	return members[idx]
}

const onCallAckTokenDomain = "lh-oncall-ack|"

func onCallAckMAC(payload []byte) []byte {
	mac := hmac.New(sha256.New, SECRET_KEY)
	mac.Write([]byte(onCallAckTokenDomain))
	mac.Write(payload)
	return mac.Sum(nil)
}

func signOnCallAckToken(alertID uint, responder string, expUnix int64) string {
	payload := fmt.Sprintf("%d|%s|%d", alertID, responder, expUnix)
	sig := base64.RawURLEncoding.EncodeToString(onCallAckMAC([]byte(payload)))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func verifyOnCallAckToken(token string, now time.Time) (alertID uint, responder string, ok bool) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return 0, "", false
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, "", false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, "", false
	}
	if !hmac.Equal(gotSig, onCallAckMAC(rawPayload)) {
		return 0, "", false
	}
	fields := strings.SplitN(string(rawPayload), "|", 3)
	if len(fields) != 3 {
		return 0, "", false
	}
	id64, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil || id64 > math.MaxUint {
		return 0, "", false
	}
	expUnix, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return 0, "", false
	}
	return uint(id64), fields[1], true
}

func handleGETOnCallRotations() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return nil
		}
		rots := []OnCallRotation{}
		if err := db.GormDB.Order("id ASC").Find(&rots).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to list rotations")
		}
		now := time.Now().UTC()
		out := make([]map[string]interface{}, 0, len(rots))
		for _, r := range rots {
			out = append(out, map[string]interface{}{
				"id":              r.ID,
				"name":            r.Name,
				"cadence":         r.Cadence,
				"members_csv":     r.MembersCSV,
				"current_on_call": resolveCurrentOnCall(r, now),
			})
		}
		return c.JSON(http.StatusOK, map[string]interface{}{"rotations": out})
	}
}

func handlePOSTOnCallRotation() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req OnCallRotation
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		}
		req.Name = strings.TrimSpace(req.Name)
		req.MembersCSV = strings.TrimSpace(req.MembersCSV)
		if req.Name == "" || req.MembersCSV == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name and members_csv are required"})
		}
		if len(req.Name) > 128 || len(req.MembersCSV) > 2048 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name or members_csv is too long"})
		}
		if len(onCallMembers(req.MembersCSV)) == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "members_csv must name at least one responder"})
		}
		switch req.Cadence = strings.ToLower(strings.TrimSpace(req.Cadence)); req.Cadence {
		case "":
			req.Cadence = "weekly"
		case "daily", "weekly":
		default:
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "cadence must be daily or weekly"})
		}
		req.ID = 0
		req.CreatedAt = time.Time{}
		if req.AnchorTime.IsZero() {
			req.AnchorTime = time.Now().UTC()
		}
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Rotation already exists"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "ONCALL_ROTATION_SAVE", req.Name, "Success", "Created on-call rotation "+req.Name)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEOnCallRotation() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid id"})
		}
		res := db.GormDB.Delete(&OnCallRotation{}, id)
		if res.Error != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to delete rotation")
		}
		if res.RowsAffected == 0 {
			return jsonError(c, http.StatusNotFound, "Rotation not found")
		}
		logAuditCtx(c, admin.ID, admin.Username, "ONCALL_ROTATION_DELETE", fmt.Sprintf("%d", id), "Success", "Deleted on-call rotation")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}

func handlePOSTOnCallAckLink() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var req struct {
			AlertID   uint   `json:"alert_id"`
			Responder string `json:"responder"`
		}
		if err := c.Bind(&req); err != nil || req.AlertID == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "alert_id is required"})
		}
		req.Responder = strings.TrimSpace(req.Responder)
		if req.Responder == "" {
			req.Responder = admin.Username
		}
		if len(req.Responder) > 128 || strings.ContainsAny(req.Responder, "|\r\n") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "responder must be at most 128 characters and contain no '|' or line breaks"})
		}
		var known int64
		if err := db.GormDB.Model(&db.AlertHistory{}).Where("id = ?", req.AlertID).Count(&known).Error; err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to look up the alert")
		}
		if known == 0 {
			return jsonError(c, http.StatusNotFound, "Alert not found")
		}
		tok := signOnCallAckToken(req.AlertID, req.Responder, time.Now().UTC().Add(24*time.Hour).Unix())
		return c.JSON(http.StatusOK, map[string]string{
			"token": tok,
			"path":  "/ack/oncall/" + tok,
		})
	}
}

// handleGETPublicOnCallAck acknowledges the incident behind an alert when the
// signed link is opened. The token is the only credential, so it is signed,
// expires, and every use is audited.
func handleGETPublicOnCallAck() echo.HandlerFunc {
	return func(c echo.Context) error {
		alertID, responder, ok := verifyOnCallAckToken(c.Param("token"), time.Now().UTC())
		if !ok {
			return c.HTML(http.StatusBadRequest, "<h3>Invalid or expired acknowledgement link.</h3>")
		}
		var hist db.AlertHistory
		if err := db.GormDB.First(&hist, alertID).Error; err != nil {
			return c.HTML(http.StatusNotFound, "<h3>This alert no longer exists.</h3>")
		}
		if hist.IncidentID == nil {
			return c.HTML(http.StatusOK, fmt.Sprintf("<h3>Alert #%d has no open incident to acknowledge.</h3>", alertID))
		}
		by := responder + " (on-call link)"
		switch _, err := alerts.AckIncident(*hist.IncidentID, by, time.Now()); {
		case errors.Is(err, alerts.ErrIncidentClosed):
			return c.HTML(http.StatusOK, fmt.Sprintf("<h3>The incident for alert #%d is already resolved.</h3>", alertID))
		case err != nil:
			return c.HTML(http.StatusInternalServerError, "<h3>Could not acknowledge the alert. Please try again.</h3>")
		}
		logAuditCtx(c, 0, responder, "ONCALL_ACK", fmt.Sprintf("%d", alertID), "Success", "Acknowledged incident via signed on-call link")
		return c.HTML(http.StatusOK, fmt.Sprintf("<h3>Alert #%d acknowledged by %s.</h3>", alertID, html.EscapeString(responder)))
	}
}
