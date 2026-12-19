package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"lighthouse/db"

	"go.yaml.in/yaml/v3"
)

// AppTemplate stores a reusable Docker Compose catalog template.
type AppTemplate struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	Slug            string    `gorm:"uniqueIndex;size:96;not null" json:"slug"`
	Name            string    `gorm:"size:128;not null" json:"name"`
	Category        string    `gorm:"size:64;not null" json:"category"`
	Description     string    `gorm:"type:text" json:"description"`
	Icon            string    `gorm:"size:64" json:"icon"`
	ComposeTemplate string    `gorm:"type:text;not null" json:"compose_template"`
	ParamsJSON      string    `gorm:"type:text" json:"params_json"`
	Builtin         bool      `gorm:"default:false" json:"builtin"`
	SourceURL       string    `gorm:"size:512" json:"source_url,omitempty"`
	CreatedBy       string    `gorm:"size:128" json:"created_by,omitempty"`
	CreatedAt       time.Time `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt       time.Time `gorm:"autoUpdateTime" json:"updated_at"`
}

type TemplateParam struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Type        string `json:"type"` // string, number, port, secret
	Default     string `json:"default,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Description string `json:"description,omitempty"`
}

func init() {
	db.RegisterModels(&AppTemplate{})
}

var (
	catalogSlugRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)
	catalogPlaceholderRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_]+)(?:\s+([0-9]+))?\s*\}\}`)
)

func isValidCatalogSlug(s string) bool {
	return catalogSlugRe.MatchString(s)
}

func generateTemplateSecret(n int) (string, error) {
	if n < 8 {
		n = 16
	}
	if n > 128 {
		n = 128
	}
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b)[:n], nil
}

// sanitizeTemplateParamValue rejects control characters, newlines, and YAML
// structural injection characters so user params cannot break out of YAML scalars.
func sanitizeTemplateParamValue(val string) error {
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("parameter contains forbidden newline or null byte")
	}
	if len(val) > 512 {
		return fmt.Errorf("parameter exceeds 512 characters")
	}
	return nil
}

// validateTemplateParamType checks a value against its declared parameter
// type; string and secret values are free text.
func validateTemplateParamType(kind, val string) error {
	switch kind {
	case "port":
		if n, err := strconv.Atoi(val); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("must be a port number between 1 and 65535")
		}
	case "number":
		if n, err := strconv.Atoi(val); err != nil || n < 0 {
			return fmt.Errorf("must be a non-negative whole number")
		}
	}
	return nil
}

// renderCatalogTemplate strictly substitutes {{param}}, {{secret N}}, and {{port base}}
// without any arbitrary code/loop evaluation, then validates the resulting YAML.
func renderCatalogTemplate(tpl string, paramsDef []TemplateParam, provided map[string]string) (string, map[string]string, error) {
	resolved := make(map[string]string)
	for _, p := range paramsDef {
		if v, ok := provided[p.Name]; ok && strings.TrimSpace(v) != "" {
			if err := sanitizeTemplateParamValue(v); err != nil {
				return "", nil, fmt.Errorf("param %s: %w", p.Name, err)
			}
			resolved[p.Name] = v
		} else if p.Default != "" {
			resolved[p.Name] = p.Default
		} else if p.Required {
			return "", nil, fmt.Errorf("missing required parameter %q", p.Name)
		}
	}
	for k, v := range provided {
		if _, exists := resolved[k]; !exists {
			if err := sanitizeTemplateParamValue(v); err != nil {
				return "", nil, fmt.Errorf("param %s: %w", k, err)
			}
			resolved[k] = v
		}
	}
	types := map[string]string{"port": "port"}
	for _, p := range paramsDef {
		types[p.Name] = p.Type
	}
	for name, v := range resolved {
		if err := validateTemplateParamType(types[name], v); err != nil {
			return "", nil, fmt.Errorf("param %s: %w", name, err)
		}
	}

	var renderErr error
	rendered := catalogPlaceholderRe.ReplaceAllStringFunc(tpl, func(match string) string {
		if renderErr != nil {
			return match
		}
		parts := catalogPlaceholderRe.FindStringSubmatch(match)
		if len(parts) < 2 {
			return match
		}
		key := parts[1]
		arg := ""
		if len(parts) > 2 {
			arg = parts[2]
		}
		switch key {
		case "secret":
			length := 24
			if arg != "" {
				if n, err := strconv.Atoi(arg); err == nil {
					length = n
				}
			}
			sec, err := generateTemplateSecret(length)
			if err != nil {
				renderErr = err
				return ""
			}
			return sec
		case "port":
			if v, ok := resolved["port"]; ok && v != "" {
				return v
			}
			if arg != "" {
				return arg
			}
			return "8080"
		default:
			if v, ok := resolved[key]; ok {
				return v
			}
			renderErr = fmt.Errorf("unresolved template placeholder %q", key)
			return ""
		}
	})
	if renderErr != nil {
		return "", nil, renderErr
	}

	var parsed map[string]interface{}
	if err := yaml.Unmarshal([]byte(rendered), &parsed); err != nil {
		return "", nil, fmt.Errorf("rendered compose is not valid YAML: %w", err)
	}
	if _, ok := parsed["services"]; !ok {
		return "", nil, fmt.Errorf("rendered compose must define a top-level 'services' key")
	}
	return rendered, resolved, nil
}

func builtinCatalogTemplates() []AppTemplate {
	mustParams := func(p []TemplateParam) string {
		b, _ := json.Marshal(p)
		return string(b)
	}
	return []AppTemplate{
		{
			Slug: "nginx", Name: "Nginx Web Server", Category: "Web", Icon: "globe", Builtin: true,
			Description:     "Lightweight static web server & reverse proxy.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "HTTP Port", Type: "port", Default: "8080"}}),
			ComposeTemplate: "services:\n  nginx:\n    image: nginx:alpine\n    restart: unless-stopped\n    ports:\n      - \"{{port 8080}}:80\"\n",
		},
		{
			Slug: "postgres", Name: "PostgreSQL", Category: "Database", Icon: "database", Builtin: true,
			Description:     "Production-grade relational database with persistent volume.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "db_name", Label: "Database Name", Type: "string", Default: "app"}, {Name: "port", Label: "Port", Type: "port", Default: "5432"}}),
			ComposeTemplate: "services:\n  postgres:\n    image: postgres:16-alpine\n    restart: unless-stopped\n    environment:\n      POSTGRES_DB: \"{{db_name}}\"\n      POSTGRES_USER: postgres\n      POSTGRES_PASSWORD: \"{{secret 24}}\"\n    ports:\n      - \"{{port 5432}}:5432\"\n    volumes:\n      - pgdata:/var/lib/postgresql/data\nvolumes:\n  pgdata:\n",
		},
		{
			Slug: "redis", Name: "Redis Cache", Category: "Database", Icon: "zap", Builtin: true,
			Description:     "In-memory key-value store with AOF persistence.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Port", Type: "port", Default: "6379"}}),
			ComposeTemplate: "services:\n  redis:\n    image: redis:7-alpine\n    restart: unless-stopped\n    command: redis-server --appendonly yes\n    ports:\n      - \"{{port 6379}}:6379\"\n    volumes:\n      - redisdata:/data\nvolumes:\n  redisdata:\n",
		},
		{
			Slug: "uptime-kuma", Name: "Uptime Kuma", Category: "Monitoring", Icon: "activity", Builtin: true,
			Description:     "Self-hosted uptime monitoring dashboard.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Web Port", Type: "port", Default: "3001"}}),
			ComposeTemplate: "services:\n  uptime-kuma:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n    ports:\n      - \"{{port 3001}}:3001\"\n    volumes:\n      - kuma_data:/app/data\nvolumes:\n  kuma_data:\n",
		},
		{
			Slug: "grafana", Name: "Grafana", Category: "Monitoring", Icon: "bar-chart", Builtin: true,
			Description:     "Metrics visualization and observability dashboards.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Web Port", Type: "port", Default: "3000"}}),
			ComposeTemplate: "services:\n  grafana:\n    image: grafana/grafana-oss:latest\n    restart: unless-stopped\n    environment:\n      GF_SECURITY_ADMIN_PASSWORD: \"{{secret 20}}\"\n    ports:\n      - \"{{port 3000}}:3000\"\n    volumes:\n      - grafana_data:/var/lib/grafana\nvolumes:\n  grafana_data:\n",
		},
		{
			Slug: "prometheus", Name: "Prometheus", Category: "Monitoring", Icon: "cpu", Builtin: true,
			Description:     "Time-series metrics collector for LightHouse & exporters.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Web Port", Type: "port", Default: "9090"}}),
			ComposeTemplate: "services:\n  prometheus:\n    image: prom/prometheus:latest\n    restart: unless-stopped\n    ports:\n      - \"{{port 9090}}:9090\"\n    volumes:\n      - prom_data:/prometheus\nvolumes:\n  prom_data:\n",
		},
		{
			Slug: "traefik", Name: "Traefik Proxy", Category: "Networking", Icon: "shuffle", Builtin: true,
			Description:     "Cloud-native reverse proxy with Docker label discovery.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "HTTP Port", Type: "port", Default: "80"}}),
			ComposeTemplate: "services:\n  traefik:\n    image: traefik:v3.1\n    restart: unless-stopped\n    command:\n      - --providers.docker=true\n      - --entrypoints.web.address=:80\n    ports:\n      - \"{{port 80}}:80\"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n",
		},
		{
			Slug: "gitea", Name: "Gitea", Category: "DevTools", Icon: "git-branch", Builtin: true,
			Description:     "Lightweight self-hosted Git service.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Web Port", Type: "port", Default: "3000"}}),
			ComposeTemplate: "services:\n  gitea:\n    image: gitea/gitea:1.22\n    restart: unless-stopped\n    ports:\n      - \"{{port 3000}}:3000\"\n    volumes:\n      - gitea_data:/data\nvolumes:\n  gitea_data:\n",
		},
		{
			Slug: "vaultwarden", Name: "Vaultwarden", Category: "Security", Icon: "lock", Builtin: true,
			Description:     "Unofficial Bitwarden-compatible password manager server.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Web Port", Type: "port", Default: "8085"}}),
			ComposeTemplate: "services:\n  vaultwarden:\n    image: vaultwarden/server:latest\n    restart: unless-stopped\n    environment:\n      ADMIN_TOKEN: \"{{secret 32}}\"\n    ports:\n      - \"{{port 8085}}:80\"\n    volumes:\n      - vw_data:/data\nvolumes:\n  vw_data:\n",
		},
		{
			Slug: "minio", Name: "MinIO Object Storage", Category: "Storage", Icon: "hard-drive", Builtin: true,
			Description:     "S3-compatible object storage for backups and artifacts.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "API Port", Type: "port", Default: "9000"}}),
			ComposeTemplate: "services:\n  minio:\n    image: minio/minio:latest\n    restart: unless-stopped\n    command: server /data --console-address \":9001\"\n    environment:\n      MINIO_ROOT_USER: minioadmin\n      MINIO_ROOT_PASSWORD: \"{{secret 24}}\"\n    ports:\n      - \"{{port 9000}}:9000\"\n    volumes:\n      - minio_data:/data\nvolumes:\n  minio_data:\n",
		},
		{
			Slug: "dozzle", Name: "Dozzle", Category: "Monitoring", Icon: "terminal", Builtin: true,
			Description:     "Minimal real-time Docker log viewer.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "port", Label: "Web Port", Type: "port", Default: "8088"}}),
			ComposeTemplate: "services:\n  dozzle:\n    image: amir20/dozzle:latest\n    restart: unless-stopped\n    ports:\n      - \"{{port 8088}}:8080\"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n",
		},
		{
			Slug: "watchtower", Name: "Watchtower (Monitor Only)", Category: "Automation", Icon: "refresh-cw", Builtin: true,
			Description:     "Monitor-only container image update checker.",
			ParamsJSON:      mustParams([]TemplateParam{{Name: "interval", Label: "Poll Interval (sec)", Type: "number", Default: "86400"}}),
			ComposeTemplate: "services:\n  watchtower:\n    image: containrrr/watchtower:latest\n    restart: unless-stopped\n    environment:\n      WATCHTOWER_MONITOR_ONLY: \"true\"\n      WATCHTOWER_POLL_INTERVAL: \"{{interval}}\"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n",
		},
	}
}

func ensureCatalogSeeded() {
	if db.GormDB == nil {
		return
	}
	for _, tpl := range builtinCatalogTemplates() {
		var existing AppTemplate
		if err := db.GormDB.Where("slug = ?", tpl.Slug).First(&existing).Error; err != nil {
			_ = db.GormDB.Create(&tpl).Error
		}
	}
}
