package bootstrap

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ZitadelBootstrapConfig configures idempotent Zitadel Management API v1 provisioning
// (`Project` -> `7 OpenMSP Role Keys` -> `openmsp-web` OIDC PKCE `S256` Web Application).
type ZitadelBootstrapConfig struct {
	AdminURL       string
	AdminPAT       string
	HostHeader     string
	ProjectName    string
	WebAppName     string
	PublicOrigin   string
	RedirectURIs   []string
	PostLogoutURIs []string
	DevModeHTTP    bool
	TLSConfig      *tls.Config
}

type ZitadelBootstrapResult struct {
	InstanceID  string
	ProjectID   string
	WebAppID    string
	WebClientID string
}

var canonicalOpenMSPRoles = []struct {
	Key         string
	DisplayName string
}{
	{Key: "msp_lead", DisplayName: "OpenMSP Lead SRE & Platform Admin"},
	{Key: "msp_operator", DisplayName: "OpenMSP Triage & NOC Operator"},
	{Key: "client_admin", DisplayName: "Client Organization Administrator"},
	{Key: "client_it_staff", DisplayName: "Client IT & Platform Engineer"},
	{Key: "client_approver", DisplayName: "Client Production Change & Lockbox Approver"},
	{Key: "client_requester", DisplayName: "Client Self-Service Portal Requester"},
	{Key: "compliance_auditor", DisplayName: "NIS2 / DORA Compliance Auditor"},
}

func validateZitadelURLScheme(rawURL, label string, devModeHTTP bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("zitadel bootstrap: invalid %s %q", label, rawURL)
	}
	if !devModeHTTP && parsed.Scheme != "https" {
		return fmt.Errorf("zitadel bootstrap: %s %q must use https:// when DevModeHTTP is false", label, rawURL)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf("zitadel bootstrap: %s %q must use https:// or http://", label, rawURL)
	}
	return nil
}

func cleanNonEmptyURIs(uris []string) []string {
	var out []string
	for _, u := range uris {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func normalizeZitadelBootstrapConfig(cfg ZitadelBootstrapConfig) (ZitadelBootstrapConfig, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.AdminURL), "/")
	pat := strings.TrimSpace(cfg.AdminPAT)
	if baseURL == "" || pat == "" {
		return ZitadelBootstrapConfig{}, errors.New("zitadel bootstrap: AdminURL and AdminPAT are required")
	}
	if err := validateZitadelURLScheme(baseURL, "AdminURL", cfg.DevModeHTTP); err != nil {
		return ZitadelBootstrapConfig{}, err
	}
	projectName := strings.TrimSpace(cfg.ProjectName)
	if projectName == "" {
		projectName = "OpenMSP"
	}
	webAppName := strings.TrimSpace(cfg.WebAppName)
	if webAppName == "" {
		webAppName = "openmsp-web"
	}
	origin := strings.TrimRight(strings.TrimSpace(cfg.PublicOrigin), "/")
	if origin != "" {
		if err := validateZitadelURLScheme(origin, "PublicOrigin", cfg.DevModeHTTP); err != nil {
			return ZitadelBootstrapConfig{}, err
		}
	}

	redirectURIs := cleanNonEmptyURIs(cfg.RedirectURIs)
	if len(redirectURIs) == 0 {
		if origin != "" {
			redirectURIs = []string{origin + "/auth/callback"}
		} else if cfg.DevModeHTTP {
			redirectURIs = []string{"http://localhost:8080/auth/callback"}
		} else {
			return ZitadelBootstrapConfig{}, errors.New("zitadel bootstrap: RedirectURIs are required when DevModeHTTP is false (or set PublicOrigin / OPENMSP_PUBLIC_ORIGIN)")
		}
	}
	for _, u := range redirectURIs {
		if err := validateZitadelURLScheme(u, "redirectUri", cfg.DevModeHTTP); err != nil {
			return ZitadelBootstrapConfig{}, err
		}
	}

	postLogoutURIs := cleanNonEmptyURIs(cfg.PostLogoutURIs)
	if len(postLogoutURIs) == 0 {
		if origin != "" {
			postLogoutURIs = []string{origin + "/"}
		} else if cfg.DevModeHTTP {
			postLogoutURIs = []string{"http://localhost:8080/"}
		} else {
			return ZitadelBootstrapConfig{}, errors.New("zitadel bootstrap: PostLogoutURIs are required when DevModeHTTP is false (or set PublicOrigin / OPENMSP_PUBLIC_ORIGIN)")
		}
	}
	for _, u := range postLogoutURIs {
		if err := validateZitadelURLScheme(u, "postLogoutRedirectUri", cfg.DevModeHTTP); err != nil {
			return ZitadelBootstrapConfig{}, err
		}
	}

	out := cfg
	out.AdminURL = baseURL
	out.AdminPAT = pat
	out.HostHeader = strings.TrimSpace(cfg.HostHeader)
	out.ProjectName = projectName
	out.WebAppName = webAppName
	out.PublicOrigin = origin
	out.RedirectURIs = redirectURIs
	out.PostLogoutURIs = postLogoutURIs
	return out, nil
}

// ValidateZitadelBootstrapConfig validates Zitadel Management API v1 OIDC bootstrap inputs
// (including optional PublicOrigin URI derivation) so misconfigurations fail cleanly in
// preflight before any database migrations execute (`D21`).
func ValidateZitadelBootstrapConfig(cfg ZitadelBootstrapConfig) error {
	_, err := normalizeZitadelBootstrapConfig(cfg)
	return err
}

// BootstrapZitadelOIDC idempotently provisions the OpenMSP Project, 7 role assertions,
// and the zero-secret OIDC + PKCE (S256) Web Application via Zitadel's Management API v1.
func BootstrapZitadelOIDC(ctx context.Context, cfg ZitadelBootstrapConfig) (ZitadelBootstrapResult, error) {
	norm, err := normalizeZitadelBootstrapConfig(cfg)
	if err != nil {
		return ZitadelBootstrapResult{}, err
	}
	baseURL := norm.AdminURL
	pat := norm.AdminPAT
	projectName := norm.ProjectName
	webAppName := norm.WebAppName
	redirectURIs := norm.RedirectURIs
	postLogoutURIs := norm.PostLogoutURIs
	cfg = norm

	tr := &http.Transport{
		TLSClientConfig:   cfg.TLSConfig,
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
		// Never follow redirects so Authorization: Bearer <AdminPAT> cannot leak or downgrade over 30x!
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	doJSON := func(method, path string, reqBody any) (int, []byte, error) {
		var bodyReader io.Reader
		if reqBody != nil {
			b, mErr := json.Marshal(reqBody)
			if mErr != nil {
				return 0, nil, mErr
			}
			bodyReader = bytes.NewReader(b)
		}
		req, rErr := http.NewRequestWithContext(ctx, method, baseURL+path, bodyReader)
		if rErr != nil {
			return 0, nil, rErr
		}
		req.Header.Set("Authorization", "Bearer "+pat)
		req.Header.Set("Accept", "application/json")
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if hostHdr := strings.TrimSpace(cfg.HostHeader); hostHdr != "" {
			req.Host = hostHdr
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			return 0, nil, dErr
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, raw, nil
	}

	var out ZitadelBootstrapResult

	if status, raw, iErr := doJSON(http.MethodGet, "/admin/v1/instances/me", nil); iErr == nil && status >= 200 && status < 300 {
		var instResp struct {
			Instance struct {
				ID string `json:"id"`
			} `json:"instance"`
		}
		if json.Unmarshal(raw, &instResp) == nil {
			out.InstanceID = strings.TrimSpace(instResp.Instance.ID)
		}
	}

	searchProject := func() (string, error) {
		searchProjBody := map[string]any{
			"queries": []map[string]any{
				{
					"nameQuery": map[string]any{
						"name":   projectName,
						"method": "TEXT_QUERY_METHOD_EQUALS",
					},
				},
			},
		}
		status, raw, err := doJSON(http.MethodPost, "/management/v1/projects/_search", searchProjBody)
		if err != nil {
			return "", fmt.Errorf("zitadel search projects: %w", err)
		}
		if status < 200 || status >= 300 {
			return "", fmt.Errorf("zitadel search projects HTTP %d: %s", status, strings.TrimSpace(string(raw)))
		}
		var projSearchResp struct {
			Result []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		_ = json.Unmarshal(raw, &projSearchResp)
		for _, p := range projSearchResp.Result {
			if strings.EqualFold(strings.TrimSpace(p.Name), projectName) && strings.TrimSpace(p.ID) != "" {
				return strings.TrimSpace(p.ID), nil
			}
		}
		return "", nil
	}

	// 1. Search or create OpenMSP Project (handling concurrent 409 Conflict via _search retry)
	projID, err := searchProject()
	if err != nil {
		return ZitadelBootstrapResult{}, err
	}
	out.ProjectID = projID
	if out.ProjectID == "" {
		createProjBody := map[string]any{
			"name":                 projectName,
			"projectRoleAssertion": true,
			"projectRoleCheck":     true,
			"hasProjectCheck":      false,
		}
		cStatus, cRaw, cErr := doJSON(http.MethodPost, "/management/v1/projects", createProjBody)
		if cErr != nil {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel create project: %w", cErr)
		}
		if cStatus == http.StatusConflict {
			reID, reErr := searchProject()
			if reErr != nil || reID == "" {
				return ZitadelBootstrapResult{}, fmt.Errorf("zitadel create project HTTP 409 and re-search failed: %v", reErr)
			}
			out.ProjectID = reID
		} else if cStatus < 200 || cStatus >= 300 {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel create project HTTP %d: %s", cStatus, strings.TrimSpace(string(cRaw)))
		} else {
			var createdProj struct {
				ID string `json:"id"`
			}
			if uErr := json.Unmarshal(cRaw, &createdProj); uErr != nil || strings.TrimSpace(createdProj.ID) == "" {
				return ZitadelBootstrapResult{}, errors.New("zitadel create project returned empty project id")
			}
			out.ProjectID = strings.TrimSpace(createdProj.ID)
		}
	}

	// 2. Idempotently ensure all 7 OpenMSP Role Assertions on the Project
	for _, role := range canonicalOpenMSPRoles {
		roleBody := map[string]any{
			"roleKey":     role.Key,
			"displayName": role.DisplayName,
			"group":       "openmsp",
		}
		rStatus, rRaw, rErr := doJSON(http.MethodPost, fmt.Sprintf("/management/v1/projects/%s/roles", out.ProjectID), roleBody)
		if rErr != nil {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel ensure role %s: %w", role.Key, rErr)
		}
		if rStatus != http.StatusConflict && (rStatus < 200 || rStatus >= 300) {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel ensure role %s HTTP %d: %s", role.Key, rStatus, strings.TrimSpace(string(rRaw)))
		}
	}

	// 3. Search or create the zero-secret PKCE (`S256`) Web OIDC Application
	searchApp := func() (string, string, error) {
		searchAppBody := map[string]any{
			"queries": []map[string]any{
				{
					"nameQuery": map[string]any{
						"name":   webAppName,
						"method": "TEXT_QUERY_METHOD_EQUALS",
					},
				},
			},
		}
		aStatus, aRaw, aErr := doJSON(http.MethodPost, fmt.Sprintf("/management/v1/projects/%s/apps/_search", out.ProjectID), searchAppBody)
		if aErr != nil {
			return "", "", fmt.Errorf("zitadel search apps: %w", aErr)
		}
		if aStatus < 200 || aStatus >= 300 {
			return "", "", fmt.Errorf("zitadel search apps HTTP %d: %s", aStatus, strings.TrimSpace(string(aRaw)))
		}
		var appSearchResp struct {
			Result []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				OIDCConfig struct {
					ClientID string `json:"clientId"`
				} `json:"oidcConfig"`
			} `json:"result"`
		}
		_ = json.Unmarshal(aRaw, &appSearchResp)
		for _, app := range appSearchResp.Result {
			if strings.EqualFold(strings.TrimSpace(app.Name), webAppName) && strings.TrimSpace(app.OIDCConfig.ClientID) != "" {
				return strings.TrimSpace(app.ID), strings.TrimSpace(app.OIDCConfig.ClientID), nil
			}
		}
		return "", "", nil
	}

	appID, clientID, aErr := searchApp()
	if aErr != nil {
		return ZitadelBootstrapResult{}, aErr
	}
	out.WebAppID = appID
	out.WebClientID = clientID

	if out.WebClientID == "" {
		createAppBody := map[string]any{
			"name":                     webAppName,
			"redirectUris":             redirectURIs,
			"responseTypes":            []string{"OIDC_RESPONSE_TYPE_CODE"},
			"grantTypes":               []string{"OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"},
			"appType":                  "OIDC_APP_TYPE_USER_AGENT",
			"authMethodType":           "OIDC_AUTH_METHOD_TYPE_NONE",
			"postLogoutRedirectUris":   postLogoutURIs,
			"version":                  "OIDC_VERSION_1_0",
			"devMode":                  cfg.DevModeHTTP,
			"accessTokenType":          "OIDC_TOKEN_TYPE_JWT",
			"accessTokenRoleAssertion": true,
			"idTokenRoleAssertion":     true,
			"idTokenUserinfoAssertion": true,
		}
		caStatus, caRaw, caErr := doJSON(http.MethodPost, fmt.Sprintf("/management/v1/projects/%s/apps/oidc", out.ProjectID), createAppBody)
		if caErr != nil {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel create OIDC PKCE app: %w", caErr)
		}
		if caStatus == http.StatusConflict {
			reAppID, reClientID, reErr := searchApp()
			if reErr != nil || reClientID == "" {
				return ZitadelBootstrapResult{}, fmt.Errorf("zitadel create OIDC PKCE app HTTP 409 and re-search failed: %v", reErr)
			}
			out.WebAppID = reAppID
			out.WebClientID = reClientID
		} else if caStatus < 200 || caStatus >= 300 {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel create OIDC PKCE app HTTP %d: %s", caStatus, strings.TrimSpace(string(caRaw)))
		} else {
			var createdApp struct {
				AppID    string `json:"appId"`
				ClientID string `json:"clientId"`
			}
			if uErr := json.Unmarshal(caRaw, &createdApp); uErr != nil || strings.TrimSpace(createdApp.ClientID) == "" {
				return ZitadelBootstrapResult{}, errors.New("zitadel create OIDC PKCE app returned empty clientId")
			}
			out.WebAppID = strings.TrimSpace(createdApp.AppID)
			out.WebClientID = strings.TrimSpace(createdApp.ClientID)
		}
	} else if out.WebAppID != "" {
		// Reconcile OIDC configuration redirect URIs & devMode on existing application (failing closed on error!)
		updateCfgBody := map[string]any{
			"redirectUris":             redirectURIs,
			"responseTypes":            []string{"OIDC_RESPONSE_TYPE_CODE"},
			"grantTypes":               []string{"OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"},
			"appType":                  "OIDC_APP_TYPE_USER_AGENT",
			"authMethodType":           "OIDC_AUTH_METHOD_TYPE_NONE",
			"postLogoutRedirectUris":   postLogoutURIs,
			"devMode":                  cfg.DevModeHTTP,
			"accessTokenType":          "OIDC_TOKEN_TYPE_JWT",
			"accessTokenRoleAssertion": true,
			"idTokenRoleAssertion":     true,
			"idTokenUserinfoAssertion": true,
		}
		uStatus, uRaw, uErr := doJSON(http.MethodPut, fmt.Sprintf("/management/v1/projects/%s/apps/%s/oidc_config", out.ProjectID, out.WebAppID), updateCfgBody)
		if uErr != nil {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel reconcile OIDC app config: %w", uErr)
		}
		if uStatus < 200 || uStatus >= 300 {
			return ZitadelBootstrapResult{}, fmt.Errorf("zitadel reconcile OIDC app config HTTP %d: %s", uStatus, strings.TrimSpace(string(uRaw)))
		}
	}

	return out, nil
}
