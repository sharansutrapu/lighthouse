package main

import (
	"net/http"
	"strconv"

	"github.com/labstack/echo/v4"
)

const settingsBodyLimit = 1 << 10

// accessSettings are the few switches of the projects feature.
type accessSettings struct {
	// EnvFromNameSuffix reads the environment off a name such as "shop-api-prod"
	// when nothing more reliable (an assignment or a lighthouse.env label) says.
	EnvFromNameSuffix bool `json:"env_from_name_suffix"`
}

func currentAccessSettings() accessSettings {
	return accessSettings{EnvFromNameSuffix: GetFeatureSettingBool(settingEnvFromName, false)}
}

func handleGETAccessSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		if _, ok := liveAdmin(c); !ok {
			return nil
		}
		return c.JSON(http.StatusOK, currentAccessSettings())
	}
}

func handlePUTAccessSettings() echo.HandlerFunc {
	return func(c echo.Context) error {
		claims, ok := liveAdmin(c)
		if !ok {
			return nil
		}
		var in struct {
			EnvFromNameSuffix *bool `json:"env_from_name_suffix"`
		}
		if !decodeStrictJSON(c, &in, settingsBodyLimit) {
			return nil
		}
		if in.EnvFromNameSuffix == nil {
			return jsonError(c, http.StatusBadRequest, "env_from_name_suffix is required")
		}
		if err := SetFeatureSetting(settingEnvFromName, strconv.FormatBool(*in.EnvFromNameSuffix)); err != nil {
			return jsonError(c, http.StatusInternalServerError, "Failed to save the setting")
		}
		invalidateOwnership()
		logAudit(claims.ID, claims.Username, "ACCESS_SETTINGS_UPDATE", settingEnvFromName, "Success",
			"Administrator set environment-from-name guessing to "+strconv.FormatBool(*in.EnvFromNameSuffix))
		return c.JSON(http.StatusOK, currentAccessSettings())
	}
}
