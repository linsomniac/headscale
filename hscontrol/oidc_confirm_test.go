package hscontrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func newConfirmRequest(t *testing.T, authID types.AuthID, formCSRF, cookieCSRF string) *http.Request {
	t.Helper()

	form := strings.NewReader(registerConfirmCSRFCookie + "=" + formCSRF)
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/register/confirm/"+authID.String(),
		form,
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	//nolint:gosec // G124: test fixture
	req.AddCookie(&http.Cookie{
		Name:  registerConfirmCSRFCookie,
		Value: cookieCSRF,
	})

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("auth_id", authID.String())
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	return req
}

// TestRegisterConfirmHandler_RejectsCSRFMismatch verifies that the
// /register/confirm POST handler refuses to finalise a pending
// registration when the form CSRF token does not match the cookie.
func TestRegisterConfirmHandler_RejectsCSRFMismatch(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	// Mint a pending registration with a stashed pending-confirmation,
	// as the OIDC callback would have done after resolving the user
	// identity but before the user clicked the interstitial form.
	authID := types.MustAuthID()
	regReq := types.NewRegisterAuthRequest(&types.RegistrationData{
		Hostname: "phish-target",
	})
	regReq.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
		UserID: 1,
		CSRF:   "expected-csrf",
	})
	app.state.SetAuthCacheEntry(authID, regReq)

	rec := httptest.NewRecorder()
	provider.RegisterConfirmHandler(rec,
		newConfirmRequest(t, authID, "wrong-csrf", "expected-csrf"),
	)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"CSRF cookie/form mismatch must be rejected with 403")

	// And the registration must still be pending — the rejected POST
	// must not have called [AuthProviderOIDC.handleRegistration].
	cached, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "rejected POST must not evict the cached registration")
	require.NotNil(t, cached.PendingConfirmation(),
		"rejected POST must not clear the pending confirmation")
}

// TestRegisterConfirmHandler_RejectsWithoutPending verifies that
// /register/confirm refuses to finalise a registration that did not
// first complete the OIDC interstitial. Without this check an attacker
// who knew an auth_id could POST directly to the confirm endpoint and
// claim the device.
func TestRegisterConfirmHandler_RejectsWithoutPending(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	authID := types.MustAuthID()
	// Cached registration with NO pending confirmation set — i.e. the
	// OIDC callback has not run yet.
	app.state.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(
		&types.RegistrationData{Hostname: "no-oidc-yet"},
	))

	rec := httptest.NewRecorder()
	provider.RegisterConfirmHandler(rec,
		newConfirmRequest(t, authID, "fake", "fake"),
	)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"confirm without prior OIDC pending state must be rejected with 403")
}

func newConfirmGetRequest(t *testing.T, authID types.AuthID, cookieCSRF string) *http.Request {
	t.Helper()

	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"/register/confirm/"+authID.String(),
		nil,
	)
	if cookieCSRF != "" {
		//nolint:gosec // G124: test fixture
		req.AddCookie(&http.Cookie{
			Name:  registerConfirmCSRFCookie,
			Value: cookieCSRF,
		})
	}

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("auth_id", authID.String())
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	return req
}

// TestRegisterConfirmGetHandler_RendersInterstitial verifies that the GET
// confirmation page renders the pending registration details and, crucially,
// is safe to reload: a second GET returns the same page and leaves the pending
// confirmation intact. No one-time code exchange happens here, which is what
// makes the flow resilient to browsers/extensions that reload the page (e.g.
// Adblock Plus calling window.location.reload()).
func TestRegisterConfirmGetHandler_RendersInterstitial(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	user := app.state.CreateUserForTest("alice")

	authID := types.MustAuthID()
	regReq := types.NewRegisterAuthRequest(&types.RegistrationData{
		Hostname:   "alice-laptop",
		MachineKey: key.NewMachine().Public(),
		Hostinfo:   &tailcfg.Hostinfo{OS: "linux"},
	})
	regReq.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
		UserID: user.ID,
		CSRF:   "confirm-csrf",
	})
	app.state.SetAuthCacheEntry(authID, regReq)

	render := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		provider.RegisterConfirmGetHandler(rec, newConfirmGetRequest(t, authID, "confirm-csrf"))

		return rec
	}

	rec := render()
	assert.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "alice-laptop", "device hostname must be shown")
	assert.Contains(t, body, "confirm-csrf", "form must carry the pending CSRF token")
	assert.Contains(t, body, user.Display(), "the registering user must be shown")

	// Reloading the confirmation page must be idempotent: same 200 page, and the
	// pending confirmation must still be present for the eventual POST.
	rec2 := render()
	assert.Equal(t, http.StatusOK, rec2.Code, "confirmation page must be reloadable")

	cached, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "rendering the page must not evict the cached registration")
	require.NotNil(t, cached.PendingConfirmation(),
		"rendering the page must not consume the pending confirmation")
}

// TestRegisterConfirmGetHandler_RejectsCSRFMismatch verifies the GET
// confirmation page refuses to render for a browser whose confirm cookie does
// not match the pending CSRF token, so the device details are not exposed to
// anyone who merely learns the auth_id URL.
func TestRegisterConfirmGetHandler_RejectsCSRFMismatch(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	user := app.state.CreateUserForTest("bob")

	authID := types.MustAuthID()
	regReq := types.NewRegisterAuthRequest(&types.RegistrationData{Hostname: "bob-laptop"})
	regReq.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
		UserID: user.ID,
		CSRF:   "expected-csrf",
	})
	app.state.SetAuthCacheEntry(authID, regReq)

	rec := httptest.NewRecorder()
	provider.RegisterConfirmGetHandler(rec, newConfirmGetRequest(t, authID, "wrong-csrf"))

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"confirm cookie/pending CSRF mismatch must be rejected with 403")
}

// TestRegisterConfirmGetHandler_RejectsWithoutPending verifies the GET
// confirmation page refuses to render when the OIDC callback has not resolved
// an identity for this auth_id yet.
func TestRegisterConfirmGetHandler_RejectsWithoutPending(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	authID := types.MustAuthID()
	app.state.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(
		&types.RegistrationData{Hostname: "no-oidc-yet"},
	))

	rec := httptest.NewRecorder()
	provider.RegisterConfirmGetHandler(rec, newConfirmGetRequest(t, authID, "whatever"))

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"confirm page without prior OIDC pending state must be rejected with 403")
}

// TestOIDCCallbackHandler_IgnoresSameOriginReload verifies that a same-origin
// request to /oidc/callback — the signature of a page reload rather than the
// genuine cross-site redirect from the IdP — is answered with 204 No Content
// and never attempts the single-use code exchange, so the browser keeps the
// page it is on instead of erroring over it.
func TestOIDCCallbackHandler_IgnoresSameOriginReload(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"/oidc/callback?state=abcdef&code=some-code",
		nil,
	)
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	rec := httptest.NewRecorder()
	provider.OIDCCallbackHandler(rec, req)

	assert.Equal(t, http.StatusNoContent, rec.Code,
		"same-origin reload of /oidc/callback must be a no-op 204")
	assert.Empty(t, rec.Body.String(), "204 response must have no body")
}
