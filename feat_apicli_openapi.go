package main

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/labstack/echo/v4"
	"github.com/moby/moby/client"
)

func init() {
	RegisterFeatureRoutes(func(r *echo.Group, cli *client.Client) {
		r.GET("/openapi.json", handleGETOpenAPI())
	})
}

var echoParamRe = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

func echoPathToOpenAPI(p string) string {
	return echoParamRe.ReplaceAllString(p, `{$1}`)
}

func makeOperationID(method, path string) string {
	clean := strings.NewReplacer("/", "_", ":", "", "{", "", "}", "", "-", "_", ".", "_").Replace(strings.Trim(path, "/"))
	return strings.ToLower(method) + "_" + clean
}

// buildOpenAPIDocument builds an OpenAPI 3.1.0 specification from the route
// annotation registry and core LightHouse resource schemas.
func buildOpenAPIDocument() map[string]interface{} {
	anns := AllRouteAnnotations()
	keys := make([]string, 0, len(anns))
	for k := range anns {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	paths := make(map[string]map[string]interface{})
	seenOpIDs := make(map[string]int)

	for _, k := range keys {
		parts := strings.SplitN(k, " ", 2)
		if len(parts) != 2 {
			continue
		}
		method := strings.ToLower(parts[0])
		rawPath := parts[1]
		if !strings.HasPrefix(rawPath, "/api/") {
			continue
		}
		oaPath := echoPathToOpenAPI(rawPath)
		if paths[oaPath] == nil {
			paths[oaPath] = make(map[string]interface{})
		}
		ann := anns[k]
		opID := makeOperationID(method, rawPath)
		base := opID
		for seenOpIDs[opID] > 0 {
			opID = fmt.Sprintf("%s_%d", base, seenOpIDs[base]+1)
			seenOpIDs[base]++
		}
		seenOpIDs[opID]++

		op := map[string]interface{}{
			"operationId": opID,
			"summary":     defaultString(ann.Summary, k),
			"x-class":     ann.Class,
			"x-risk":      ann.Risk,
			"responses": map[string]interface{}{
				"200": map[string]interface{}{"description": "Success"},
				"401": map[string]interface{}{"description": "Unauthorized"},
				"403": map[string]interface{}{"description": "Forbidden"},
			},
		}
		if ann.Class != RoutePublic {
			op["security"] = []map[string][]string{{"bearerAuth": {}}}
		}
		if matches := echoParamRe.FindAllStringSubmatch(rawPath, -1); len(matches) > 0 {
			params := make([]map[string]interface{}, 0, len(matches))
			for _, m := range matches {
				params = append(params, map[string]interface{}{
					"name":     m[1],
					"in":       "path",
					"required": true,
					"schema":   map[string]string{"type": "string"},
				})
			}
			op["parameters"] = params
		}
		paths[oaPath][method] = op
	}

	schemas := map[string]interface{}{
		"Container": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":    map[string]string{"type": "string"},
				"name":  map[string]string{"type": "string"},
				"image": map[string]string{"type": "string"},
				"state": map[string]string{"type": "string"},
			},
		},
		"Stack": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":     map[string]string{"type": "integer"},
				"name":   map[string]string{"type": "string"},
				"status": map[string]string{"type": "string"},
			},
		},
		"Operation": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":       map[string]string{"type": "string"},
				"title":    map[string]string{"type": "string"},
				"category": map[string]string{"type": "string"},
				"risk":     map[string]string{"type": "string"},
			},
		},
		"AttentionItem": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":       map[string]string{"type": "string"},
				"severity": map[string]string{"type": "string"},
				"title":    map[string]string{"type": "string"},
			},
		},
		"User": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":       map[string]string{"type": "integer"},
				"username": map[string]string{"type": "string"},
				"is_admin": map[string]string{"type": "boolean"},
			},
		},
		"Team": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":   map[string]string{"type": "integer"},
				"name": map[string]string{"type": "string"},
			},
		},
		"AuditLog": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":       map[string]string{"type": "integer"},
				"username": map[string]string{"type": "string"},
				"action":   map[string]string{"type": "string"},
				"resource": map[string]string{"type": "string"},
			},
		},
		"Setting": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"metrics_retention_days": map[string]string{"type": "integer"},
				"backup_enabled":         map[string]string{"type": "boolean"},
			},
		},
		"AlertRule": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":      map[string]string{"type": "integer"},
				"name":    map[string]string{"type": "string"},
				"enabled": map[string]string{"type": "boolean"},
			},
		},
	}

	return map[string]interface{}{
		"openapi": "3.1.0",
		"info": map[string]interface{}{
			"title":   "LightHouse API",
			"version": Version,
		},
		"paths": paths,
		"components": map[string]interface{}{
			"securitySchemes": map[string]interface{}{
				"bearerAuth": map[string]interface{}{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT or PAT",
				},
			},
			"schemas": schemas,
		},
	}
}

func handleGETOpenAPI() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveCaller(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, buildOpenAPIDocument())
	}
}
