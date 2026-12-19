package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lighthouse/alerts"
	"lighthouse/db"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client"
	"gorm.io/gorm"
)

// RegisterRegistryRoutes wires up Private Registry Management endpoints.
func RegisterRegistryRoutes(r *echo.Group, cli *client.Client) {
	// GET /registries - list all configured registries
	r.GET("/registries", handleGETRegistries())

	// POST /registries - add a new registry
	r.POST("/registries", handlePOSTRegistries())

	// PUT /registries/:id - update existing registry
	r.PUT("/registries/:id", handlePUTRegistries())

	// DELETE /registries/:id - remove registry
	r.DELETE("/registries/:id", handleDELETERegistries())

	// POST /images/pull - authenticated image pull
	r.POST("/images/pull", handlePOSTImagePull(cli))
}

type RegistryView struct {
	ID          uint      `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Username    string    `json:"username"`
	HasPassword bool      `json:"has_password"`
	IsDefault   bool      `json:"is_default"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// registryView is the only representation of a registry the API returns; it
// never carries the stored password.
func registryView(reg db.Registry) RegistryView {
	return RegistryView{
		ID:          reg.ID,
		Name:        reg.Name,
		URL:         reg.URL,
		Username:    reg.Username,
		HasPassword: reg.Password != "",
		IsDefault:   reg.IsDefault,
		CreatedAt:   reg.CreatedAt,
		UpdatedAt:   reg.UpdatedAt,
	}
}

const (
	maxRegistryFieldLen    = 255
	maxRegistryPasswordLen = 4096
)

// validateRegistryFields checks the name, URL and credentials of a registry.
// The URL must name a host and must not embed credentials: they belong in the
// username/password fields, where they are encrypted and never echoed.
func validateRegistryFields(name, rawURL, username, password string) string {
	if name == "" || rawURL == "" {
		return "Name and registry URL are required"
	}
	if len(name) > maxRegistryFieldLen || len(rawURL) > maxRegistryFieldLen || len(username) > maxRegistryFieldLen {
		return "Name, URL and username must be at most 255 characters"
	}
	if len(password) > maxRegistryPasswordLen {
		return "Password is too long"
	}
	if strings.ContainsAny(rawURL, " \t\r\n") || updatesNormalizeRegistryHost(rawURL) == "" {
		return "Registry URL must be a valid host name, e.g. ghcr.io or https://registry.example.com"
	}
	toParse := rawURL
	if !strings.Contains(toParse, "://") {
		toParse = "https://" + toParse
	}
	if u, err := url.Parse(toParse); err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "Registry URL must be an http(s) address without embedded credentials"
	}
	return ""
}

// saveRegistry stores reg and, when it is the default, clears the flag on every
// other registry so there is only ever one default.
func saveRegistry(reg *db.Registry, create bool) error {
	return db.GormDB.Transaction(func(tx *gorm.DB) error {
		var err error
		if create {
			err = tx.Create(reg).Error
		} else {
			err = tx.Save(reg).Error
		}
		if err != nil {
			return err
		}
		if reg.IsDefault {
			return tx.Model(&db.Registry{}).Where("id <> ?", reg.ID).Update("is_default", false).Error
		}
		return nil
	})
}

func handleGETRegistries() echo.HandlerFunc {
	return func(c echo.Context) error {
		// Same audience as image pulls, the only thing registries are used for.
		claims := claimsFromContext(c)
		if claims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !claims.IsAdmin && !claims.CanStart && !claims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		var registries []db.Registry
		if err := db.GormDB.Order("created_at asc").Find(&registries).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to fetch registries"})
		}

		views := make([]RegistryView, 0, len(registries))
		for _, reg := range registries {
			views = append(views, registryView(reg))
		}
		return c.JSON(http.StatusOK, views)
	}
}

func handlePOSTRegistries() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !userClaims.IsAdmin {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin permission required"})
		}

		var req struct {
			Name      string `json:"name"`
			URL       string `json:"url"`
			Username  string `json:"username"`
			Password  string `json:"password"`
			IsDefault bool   `json:"is_default"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}

		req.Name = strings.TrimSpace(req.Name)
		req.URL = strings.TrimSpace(req.URL)
		if msg := validateRegistryFields(req.Name, req.URL, req.Username, req.Password); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}

		reg := db.Registry{
			Name:      req.Name,
			URL:       req.URL,
			Username:  req.Username,
			Password:  req.Password,
			IsDefault: req.IsDefault,
		}

		if err := saveRegistry(&reg, true); err != nil {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Registry with this name already exists"})
		}

		logAudit(userClaims.ID, userClaims.Username, "CREATE", "Registry:"+reg.Name, "Success", "Added private registry")
		return c.JSON(http.StatusCreated, registryView(reg))
	}
}

func handlePUTRegistries() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !userClaims.IsAdmin {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin permission required"})
		}

		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Registry not found"})
		}
		var reg db.Registry
		if err := db.GormDB.First(&reg, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Registry not found"})
		}

		// Omitted fields keep their stored value.
		var req struct {
			Name          string  `json:"name"`
			URL           string  `json:"url"`
			Username      *string `json:"username"`
			Password      string  `json:"password"`
			ClearPassword bool    `json:"clear_password"`
			IsDefault     *bool   `json:"is_default"`
		}
		if err := c.Bind(&req); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid payload"})
		}

		if req.Name != "" {
			reg.Name = strings.TrimSpace(req.Name)
		}
		if req.URL != "" {
			reg.URL = strings.TrimSpace(req.URL)
		}
		if req.Username != nil {
			reg.Username = *req.Username
		}
		if msg := validateRegistryFields(reg.Name, reg.URL, reg.Username, req.Password); msg != "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": msg})
		}
		// A blank password keeps the stored one; only an explicit clear removes it.
		if value, changed := vaultSecretChange(vaultSecretInput{Value: req.Password, Clear: req.ClearPassword}); changed {
			reg.Password = value
		}
		if req.IsDefault != nil {
			reg.IsDefault = *req.IsDefault
		}

		var sameName int64
		db.GormDB.Model(&db.Registry{}).Where("name = ? AND id <> ?", reg.Name, reg.ID).Count(&sameName)
		if sameName > 0 {
			return c.JSON(http.StatusConflict, map[string]string{"error": "Registry with this name already exists"})
		}

		if err := saveRegistry(&reg, false); err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to update registry"})
		}

		logAudit(userClaims.ID, userClaims.Username, "UPDATE", "Registry:"+reg.Name, "Success", "Updated registry credentials")
		return c.JSON(http.StatusOK, registryView(reg))
	}
}

func handleDELETERegistries() echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !userClaims.IsAdmin {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Admin permission required"})
		}

		id, ok := parseUintParam(c.Param("id"))
		if !ok {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Registry not found"})
		}
		var reg db.Registry
		if err := db.GormDB.First(&reg, id).Error; err != nil {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "Registry not found"})
		}

		if err := db.GormDB.Delete(&reg).Error; err != nil {
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": "Failed to delete registry"})
		}

		logAudit(userClaims.ID, userClaims.Username, "DELETE", "Registry:"+reg.Name, "Success", "Deleted registry")
		return c.JSON(http.StatusOK, map[string]string{"message": "Registry deleted successfully"})
	}
}

// findRegistryForImage returns the stored registry whose host exactly matches
// the image's registry host (never a prefix match like ghcr.io matching
// ghcr.io.evil.net), or nil.
func findRegistryForImage(image string) *db.Registry {
	var registries []db.Registry
	if err := db.GormDB.Find(&registries).Error; err != nil {
		return nil
	}
	return updatesMatchRegistry(image, registries)
}

// encodeRegistryAuth builds the X-Registry-Auth value for reg, or "" when the
// registry has no credentials.
func encodeRegistryAuth(reg *db.Registry) string {
	if reg == nil || reg.Username == "" {
		return ""
	}
	encoded, err := json.Marshal(registry.AuthConfig{
		Username:      reg.Username,
		Password:      reg.Password,
		ServerAddress: reg.URL,
	})
	if err != nil {
		return ""
	}
	return base64.URLEncoding.EncodeToString(encoded)
}

const maxPullOutputLines = 200

// summarizePullStream turns Docker's JSON progress stream into readable lines
// and returns the error the daemon reported inside the stream, if any. Docker
// answers 200 for a pull that later fails, so the stream is the only place the
// failure shows.
func summarizePullStream(r io.Reader) (output, streamErr string) {
	dec := json.NewDecoder(io.LimitReader(r, 32<<20))
	var lines []string
	for {
		var msg struct {
			ID       string `json:"id"`
			Status   string `json:"status"`
			Progress string `json:"progress"`
			Error    string `json:"error"`
		}
		if err := dec.Decode(&msg); err != nil {
			break
		}
		if msg.Error != "" {
			streamErr = msg.Error
			lines = append(lines, "Error: "+msg.Error)
			break
		}
		if msg.Status == "" || msg.Progress != "" {
			continue
		}
		line := msg.Status
		if msg.ID != "" {
			line = msg.ID + ": " + msg.Status
		}
		lines = append(lines, line)
		if len(lines) > maxPullOutputLines {
			lines = lines[len(lines)-maxPullOutputLines:]
		}
	}
	return strings.Join(lines, "\n"), streamErr
}

func handlePOSTImagePull(cli *client.Client) echo.HandlerFunc {
	return func(c echo.Context) error {
		userClaims := claimsFromContext(c)
		if userClaims == nil {
			return c.JSON(http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		}
		if !userClaims.IsAdmin && !userClaims.CanStart && !userClaims.CanCreateDeployments {
			return c.JSON(http.StatusForbidden, map[string]string{"error": "Permission denied"})
		}

		var req struct {
			Image      string `json:"image"`
			RegistryID uint   `json:"registry_id"`
		}
		if err := c.Bind(&req); err != nil || strings.TrimSpace(req.Image) == "" {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Image name is required"})
		}
		req.Image = strings.TrimSpace(req.Image)
		if len(req.Image) > 512 || strings.ContainsAny(req.Image, " \t\r\n") {
			return c.JSON(http.StatusBadRequest, map[string]string{"error": "Invalid image name"})
		}

		ctx, cancel := context.WithTimeout(c.Request().Context(), 5*time.Minute)
		defer cancel()

		pullOptions := client.ImagePullOptions{}

		var targetReg *db.Registry
		if req.RegistryID > 0 {
			var r db.Registry
			if err := db.GormDB.First(&r, req.RegistryID).Error; err != nil {
				return c.JSON(http.StatusNotFound, map[string]string{"error": "Registry not found"})
			}
			// The daemon sends the credentials to whichever registry hosts the image,
			// so they are only released for an image on the registry they belong to.
			if updatesMatchRegistry(req.Image, []db.Registry{r}) == nil {
				return c.JSON(http.StatusBadRequest, map[string]string{"error": "The image is not hosted on the selected registry"})
			}
			targetReg = &r
		} else {
			targetReg = findRegistryForImage(req.Image)
		}
		pullOptions.RegistryAuth = encodeRegistryAuth(targetReg)

		reader, err := cli.ImagePull(ctx, req.Image, pullOptions)
		if err != nil {
			logAudit(userClaims.ID, userClaims.Username, "PULL_FAILED", "Image:"+req.Image, "Failed", err.Error())
			alerts.Global.TriggerSystemAlert("image_pull_error", fmt.Sprintf("Failed to pull image %s: %v", req.Image, err))
			return c.JSON(http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("Failed to pull image: %v", err)})
		}
		defer reader.Close()

		output, streamErr := summarizePullStream(reader)
		if streamErr != "" {
			log.Printf("[Registries] pull of %s failed: %s", req.Image, streamErr)
			logAudit(userClaims.ID, userClaims.Username, "PULL_FAILED", "Image:"+req.Image, "Failed", streamErr)
			alerts.Global.TriggerSystemAlert("image_pull_error", fmt.Sprintf("Failed to pull image %s: %s", req.Image, streamErr))
			return c.JSON(http.StatusInternalServerError, map[string]interface{}{
				"error":  "Failed to pull image: " + streamErr,
				"output": output,
			})
		}

		logAudit(userClaims.ID, userClaims.Username, "PULL", "Image:"+req.Image, "Success", "Pulled image successfully")
		return c.JSON(http.StatusOK, map[string]interface{}{
			"message": "Image pulled successfully",
			"image":   req.Image,
			"output":  output,
			"details": output,
		})
	}
}
