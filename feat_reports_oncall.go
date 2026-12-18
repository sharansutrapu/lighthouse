package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"github.com/moby/moby/client"
	"github.com/labstack/echo/v4"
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

// resolveCurrentOnCall deterministically computes the active responder from a rotation.
func resolveCurrentOnCall(rot OnCallRotation, at time.Time) string {
	var members []string
	for _, m := range strings.Split(rot.MembersCSV, ",") {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			members = append(members, trimmed)
		}
	}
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

func signOnCallAckToken(alertID uint, responder string, expUnix int64) string {
	payload := fmt.Sprintf("%d|%s|%d", alertID, responder, expUnix)
	mac := hmac.New(sha256.New, SECRET_KEY)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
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
	mac := hmac.New(sha256.New, SECRET_KEY)
	mac.Write(rawPayload)
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return 0, "", false
	}
	fields := strings.SplitN(string(rawPayload), "|", 3)
	if len(fields) != 3 {
		return 0, "", false
	}
	id64, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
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
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		}
		var rots []OnCallRotation
		_ = db.GormDB.Order("id ASC").Find(&rots).Error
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
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req OnCallRotation
		if err := c.Bind(&req); err != nil || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.MembersCSV) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "name and members_csv are required"})
		}
		req.ID = 0
		if req.AnchorTime.IsZero() {
			req.AnchorTime = time.Now().UTC()
		}
		if err := db.GormDB.Create(&req).Error; err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Rotation already exists"})
		}
		logAuditCtx(c, admin.ID, admin.Username, "ONCALL_ROTATION_SAVE", req.Name, "success", "Created on-call rotation "+req.Name)
		return c.JSON(http.StatusCreated, req)
	}
}

func handleDELETEOnCallRotation() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid id"})
		}
		_ = db.GormDB.Delete(&OnCallRotation{}, id).Error
		logAuditCtx(c, admin.ID, admin.Username, "ONCALL_ROTATION_DELETE", fmt.Sprintf("%d", id), "success", "Deleted on-call rotation")
		return c.JSON(http.StatusOK, map[string]uint{"deleted": id})
	}
}

func handlePOSTOnCallAckLink() echo.HandlerFunc {
	return func(c echo.Context) error {
		admin, ok := liveAdmin(c)
		if !ok {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin access required"})
		}
		var req struct {
			AlertID   uint   `json:"alert_id"`
			Responder string `json:"responder"`
		}
		if err := c.Bind(&req); err != nil || req.AlertID == 0 {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "alert_id is required"})
		}
		if strings.TrimSpace(req.Responder) == "" {
			req.Responder = admin.Username
		}
		tok := signOnCallAckToken(req.AlertID, req.Responder, time.Now().UTC().Add(24*time.Hour).Unix())
		return c.JSON(http.StatusOK, map[string]string{
			"token": tok,
			"path":  "/ack/oncall/" + tok,
		})
	}
}

func handleGETPublicOnCallAck() echo.HandlerFunc {
	return func(c echo.Context) error {
		alertID, responder, ok := verifyOnCallAckToken(c.Param("token"), time.Now().UTC())
		if !ok {
			return c.HTML(http.StatusBadRequest, "<h3>Invalid or expired acknowledgement link.</h3>")
		}
		if db.GormDB != nil {
			_ = db.GormDB.Model(&db.AlertHistory{}).Where("id = ?", alertID).Update("status", "acknowledged").Error
			logAuditCtx(c, 0, responder, "ONCALL_ACK", fmt.Sprintf("%d", alertID), "success", "Acknowledged alert via signed on-call link")
		}
		return c.HTML(http.StatusOK, fmt.Sprintf("<h3>Alert #%d acknowledged by %s.</h3>", alertID, responder))
	}
}
