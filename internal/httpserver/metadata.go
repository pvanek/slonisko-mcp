// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package httpserver

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/pvanek/slonisko-mcp/internal/authn"
)

// metadataPath is where RFC 9728 puts protected resource metadata; the
// resource's own path follows it.
const metadataPath = "/.well-known/oauth-protected-resource"

// resourceMetadata is what tells an MCP client where to sign in: the RFC 9728
// document, and the URL the 401 challenge points to it by.
type resourceMetadata struct {
	url    string
	scopes []string
	doc    *oauthex.ProtectedResourceMetadata
}

// newResourceMetadata describes the server, known to its clients by
// publicURL, as a resource of as. publicURL may have a path, when a proxy
// serves the server under one.
func newResourceMetadata(publicURL string, as authn.AuthorizationServer) (*resourceMetadata, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("the public URL %q is not an absolute URL", publicURL)
	}
	prefix := strings.TrimSuffix(u.Path, "/")
	return &resourceMetadata{
		url:    u.Scheme + "://" + u.Host + metadataPath + prefix + MCPPath,
		scopes: as.Scopes(),
		doc: &oauthex.ProtectedResourceMetadata{
			Resource:               u.Scheme + "://" + u.Host + prefix + MCPPath,
			AuthorizationServers:   []string{as.Issuer()},
			ScopesSupported:        as.Scopes(),
			BearerMethodsSupported: []string{"header"},
			ResourceName:           "slonisko-mcp",
		},
	}, nil
}

// register serves the document at the well-known path, with and without the
// resource's path after it: clients look in both places, and behind a proxy
// the prefix may or may not be what arrives.
func (m *resourceMetadata) register(mux *http.ServeMux) {
	h := auth.ProtectedResourceMetadataHandler(m.doc)
	mux.Handle(metadataPath, h)
	mux.Handle(metadataPath+"/", h)
}

// challenge is the WWW-Authenticate value of a 401, with error the RFC 6750
// error code or "" for none.
func (m *resourceMetadata) challenge(errorCode string) string {
	var params []string
	if errorCode != "" {
		params = append(params, fmt.Sprintf("error=%q", errorCode))
	}
	if m != nil {
		params = append(params, fmt.Sprintf("resource_metadata=%q", m.url))
		if len(m.scopes) > 0 {
			params = append(params, fmt.Sprintf("scope=%q", strings.Join(m.scopes, " ")))
		}
	}
	if len(params) == 0 {
		return "Bearer"
	}
	return "Bearer " + strings.Join(params, ", ")
}
