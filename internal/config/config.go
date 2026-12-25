package config

import (
	"os"
	"strconv"
	"strings"
)

// Config holds runtime configuration derived from environment variables.
type Config struct {
	DNSAddr        string
	HTTPAddr       string
	DataDir        string
	DBPath         string
	AdminPassword  string
	DefaultUpstreams []string
	RefreshHours   int
}

// Load reads environment variables and applies sensible defaults.
func Load() Config {
	dataDir := getEnv("DATA_DIR", "/data")
	dbPath := getEnv("DB_PATH", dataDir+"/sinkhole.db")

	upstreamsRaw := getEnv("UPSTREAM_DNS", "1.1.1.1:53,9.9.9.9:53")
	var upstreams []string
	for _, u := range strings.Split(upstreamsRaw, ",") {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if !strings.Contains(u, ":") {
			u += ":53"
		}
		upstreams = append(upstreams, u)
	}
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}

	refreshHours := 24
	if v := os.Getenv("BLOCKLIST_REFRESH_HOURS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			refreshHours = n
		}
	}

	return Config{
		DNSAddr:          getEnv("DNS_ADDR", ":53"),
		HTTPAddr:         getEnv("HTTP_ADDR", ":8080"),
		DataDir:          dataDir,
		DBPath:           dbPath,
		AdminPassword:    getEnv("ADMIN_PASSWORD", "admin"),
		DefaultUpstreams: upstreams,
		RefreshHours:     refreshHours,
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
