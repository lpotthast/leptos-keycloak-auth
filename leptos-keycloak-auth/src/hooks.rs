use leptos::prelude::*;
use rootcause::Report;

use crate::{
    AccessToken, Authenticated, KeycloakAuth, UseKeycloakAuthOptions, internal,
    internal::token_manager::SessionVersion,
    request::GrantType,
    token_validation::{self, IdTokenClaimsError, JwtValidationError, NonceValidation},
};

/// Get access to the current authentication state.
///
/// Panics when `init_keycloak_auth` was not yet called.
#[must_use]
pub fn use_keycloak_auth() -> KeycloakAuth {
    expect_context::<KeycloakAuth>()
}

/// Get access to the current user data.
///
/// Panics when the user is not currently authenticated.
///
/// Safe to call anywhere under [`Authenticated`](crate::components::Authenticated).
#[must_use]
pub fn use_authenticated() -> Authenticated {
    expect_context::<Authenticated>()
}

/// Get access to the current authentication state without panicking.
///
/// This is only useful in apps where `init_keycloak_auth`/`<AuthProvider>` is not called/used
/// globally on every route.
///
/// # Example
/// ```no_run
/// use leptos_keycloak_auth::try_use_keycloak_auth;
///
/// # use leptos::prelude::*;
/// # #[component]
/// # fn Example() -> impl IntoView {
/// if let Some(auth) = try_use_keycloak_auth() {
///     if auth.is_authenticated.get() {
///         view! { <a href="/account">"My Account"</a> }.into_any()
///     } else {
///         view! { <span>"Not logged in"</span> }.into_any()
///     }
/// } else {
///     view! { <span>"Loading..."</span> }.into_any()
/// }
/// # }
/// ```
#[must_use]
pub fn try_use_keycloak_auth() -> Option<KeycloakAuth> {
    use_context::<KeycloakAuth>()
}

/// Get access to the current user data without panicking.
///
/// Returns `None` when the user is not currently authenticated or when auth is not initialized.
/// This is useful for components that want to adapt their behavior based on authentication status.
///
/// # Example
/// ```no_run
/// use leptos_keycloak_auth::try_use_authenticated;
///
/// # use leptos::prelude::*;
/// # #[component]
/// # fn Example() -> impl IntoView {
/// match try_use_authenticated() {
///     Some(auth) => view! { <p>"Welcome, " { auth.id_token_claims.read().name.clone() }</p> }.into_any(),
///     None => view! { <p>"Welcome, guest!"</p> }.into_any()
/// }
/// # }
/// ```
#[must_use]
pub fn try_use_authenticated() -> Option<Authenticated> {
    use_context::<Authenticated>()
}

/// Initializes a new `KeycloakAuth` instance, the authentication handler responsible for handling
/// user authentication and token management, with the provided authentication parameters.
///
/// This HAS TO BE called from inside a `<Router>` component, as `use_keycloak_auth` requires
/// reactive access to the current url of the page.
///
/// # Panics
///
/// Panics when `keycloak_server_url` is not usable as a base URL.
#[track_caller]
pub fn init_keycloak_auth(options: UseKeycloakAuthOptions) -> KeycloakAuth {
    tracing::trace!("Initializing Keycloak auth...");

    #[cfg(feature = "ssr")]
    {
        let auth = ssr_stub(options);
        provide_context(auth);
        auth
    }

    #[cfg(not(feature = "ssr"))]
    {
        let auth = real(options);
        provide_context(auth);
        auth
    }
}

#[cfg(feature = "ssr")]
#[track_caller]
fn ssr_stub(options: UseKeycloakAuthOptions) -> KeycloakAuth {
    use leptos::prelude::*;

    use crate::{
        KeycloakAuth, KeycloakAuthState, config::Options, internal::derived_urls::DerivedUrls,
    };

    let options = Options::new(options);
    let options = StoredValue::new(options);

    KeycloakAuth {
        options,
        derived_urls: DerivedUrls::new(Signal::from(None)),
        login_url: Signal::from(None),
        logout_url: Signal::from(None),
        state: Signal::from(KeycloakAuthState::Indeterminate),
        is_authenticated: Signal::from(false),
        oidc_config_manager: internal::oidc_config_manager::OidcConfigManager::new(),
        jwk_set_manager: internal::jwk_set_manager::JwkSetManager::new(),
        code_verifier_manager: internal::code_verifier_manager::CodeVerifierManager::new(),
        token_manager: internal::token_manager::TokenManager::new(),
        csrf_token_manager: internal::csrf_token_manager::CsrfTokenManager::new(),
        nonce_manager: internal::nonce_manager::NonceManager::new(),
        suspicious_logout: Signal::from(false),
        dismiss_suspicious_logout_warning: Callback::new(|()| ()),
        hydration_manager: internal::hydration_manager::HydrationManager::new(),
    }
}

#[cfg(not(feature = "ssr"))]
#[expect(
    clippy::too_many_lines,
    reason = "Wires the auth managers, reactive state, and callback effect in one owner."
)]
#[track_caller]
fn real(options: UseKeycloakAuthOptions) -> KeycloakAuth {
    use std::ops::Deref;

    use leptos::{callback::Callback, prelude::*};
    use leptos_router::hooks::{use_navigate, use_query};
    use rootcause::{Report, markers::Cloneable};
    use time::OffsetDateTime;

    use crate::{
        Authenticated, KeycloakAuth, KeycloakAuthState, NotAuthenticated, config::Options,
        error::KeycloakAuthError, internal::derived_urls::DerivedUrls, login, logout,
        response::CallbackResponse, state::RefreshContext, token_claims::KeycloakIdTokenClaims,
    };

    /// A JWK set younger than this is not refetched when a token references an unknown key.
    /// Prevents refetching in a loop when a token keeps referencing a key unknown to Keycloak.
    const MIN_JWK_SET_AGE_FOR_REFETCH: time::Duration = time::Duration::seconds(10);

    let options = Options::new(options);
    let options = StoredValue::new(options);

    let hydration_manager = internal::hydration_manager::HydrationManager::new();

    let (auth_error, set_auth_error) = signal::<Option<Report<KeycloakAuthError, Cloneable>>>(None);
    let handle_error = Callback::new(move |err: Report<KeycloakAuthError>| {
        set_auth_error.set(Some(err.into_cloneable()));
    });

    let oidc_mgr = internal::oidc_config_manager::OidcConfigManager::new(options, handle_error);

    let derived_urls = oidc_mgr.derive_urls();
    let DerivedUrls {
        jwks_endpoint,
        authorization_endpoint,
        token_endpoint,
        end_session_endpoint,
    } = derived_urls;

    // Current state of our url parameters.
    let url_state = use_query::<CallbackResponse>();

    // Keycloak only ever redirects login responses (successful or not) to the
    // `post_login_redirect_url`. `code` or `error` query parameters on any other path belong to the
    // application and must not be interpreted by us.
    let is_at_post_login_redirect_path = move || {
        let expected_path = options
            .read_value()
            .post_login_redirect_url
            .read_untracked()
            .path()
            .to_owned();
        window()
            .location()
            .pathname()
            .is_ok_and(|current_path| current_path == expected_path)
    };

    let (pending_login, set_pending_login) = signal(false);
    let (pending_logout, set_pending_logout) = signal(false);
    let auth_callback_in_progress = Memo::new(move |_| {
        pending_login.get()
            || pending_logout.get()
            || match url_state.read().as_ref() {
                Ok(CallbackResponse::SuccessfulLogin(_)) => is_at_post_login_redirect_path(),
                Ok(CallbackResponse::SuccessfulLogout(_)) => true,
                _ => false,
            }
    });

    let jwk_set_mgr =
        internal::jwk_set_manager::JwkSetManager::new(options, jwks_endpoint, handle_error);

    let token_mgr = internal::token_manager::TokenManager::new(
        options,
        handle_error,
        token_endpoint,
        auth_callback_in_progress.into(),
    );

    let code_mgr = internal::code_verifier_manager::CodeVerifierManager::new();

    let nonce_mgr = internal::nonce_manager::NonceManager::new();

    let csrf_mgr = internal::csrf_token_manager::CsrfTokenManager::new();

    // Rotate this tab's outgoing logout CSRF token if another tab consumed it (for example, when
    // the user opened this tab's logout URL in a new tab and later logged back in).
    Effect::new(move |_| {
        if token_mgr.token.read().is_some() {
            csrf_mgr.ensure_active_token();
        }
    });

    // Allow tracing of suspicious logout attempts (potential CSRF attacks).
    let (suspicious_logout, set_suspicious_logout) = signal(false);
    let dismiss_suspicious_logout_warning = Callback::new(move |()| {
        set_suspicious_logout.set(false);
    });

    let unset_pending_login = Callback::<(), ()>::from(move || {
        set_pending_login.set(false);
        // Reset suspicious logout flag on successful login.
        dismiss_suspicious_logout_warning.run(());
    });

    // Handle changes in our url parameters.
    // THIS EFFECT MAINLY DRIVES THIS SYSTEM!
    Effect::new(move |_| {
        match url_state.get() {
            Ok(state) => match state {
                CallbackResponse::NoCallback => {
                    /* Nothing to do. This is the case for most page loads. */
                }
                CallbackResponse::SuccessfulLogin(_) | CallbackResponse::Error(_)
                    if !is_at_post_login_redirect_path() =>
                {
                    tracing::trace!(
                        "Ignoring login callback parameters outside of the `post_login_redirect_url` path."
                    );
                }
                CallbackResponse::SuccessfulLogin(login_state) => {
                    tracing::trace!(?login_state, "Login successful");
                    set_pending_login.set(true);

                    // We assume that last_code only changes when we receive a "new" / not-seen-before code.
                    // This means we can safely call the token exchange here, as we will do this only once per code we see.
                    token_mgr.exchange_code_for_token(
                        login_state.code.clone(),
                        code_mgr.code_verifier.get_untracked(),
                        login_state.session_state.clone(),
                        unset_pending_login,
                    );

                    // We provide Keycloak with a `post_login_redirect_url`. When the Keycloak
                    // performs this redirect, it extends this url with query parameters,
                    // which we parsed into a `CallbackResponse::SuccessfulLogin`.
                    // We "consumed" this state now and no longer need it as part of our url state.
                    // Consider these query parameters more as function parameters and the
                    // redirect back to us as the function call.
                    // Leaving the parameters might lead to this branch being entered again.
                    // But we already "consumed" the code (by exchanging it to a toke) and can no
                    // longer do something with this data anyway.
                    // It is also cleaner from the users perspective to not leave remaining traces
                    // from the authorization process.
                    // We currently "remove" the query parameters by doing an extra, programmatic
                    // routing to the `post_login_redirect_url`. That will just be handled by the
                    // leptos router and performed on the client itself.
                    let navigate = use_navigate();
                    navigate(
                        options
                            .read_value()
                            .post_login_redirect_url
                            .read_untracked()
                            .as_ref(),
                        callback_cleanup_navigate_options(),
                    );
                }
                CallbackResponse::SuccessfulLogout(logout_response) => {
                    tracing::trace!(?logout_response, "Logout callback received");

                    // Note: This currently ignores the response's `destroy_session`.

                    // Validate CSRF token to detect potentially malicious logouts not controlled
                    // by us.
                    let is_suspicious_logout =
                        if options.read_value().advanced.logout_csrf_detection {
                            !csrf_mgr.validate_logout_token(logout_response.state.as_deref())
                        } else {
                            tracing::debug!("Logout CSRF detection is disabled");
                            false
                        };
                    // Store suspicious logout flag for user notification.
                    set_suspicious_logout.set(is_suspicious_logout);

                    // Guard against the ID token validation effect firing `end_session()` in the
                    // same microtask flush before `request_animation_frame` clears the stale token.
                    set_pending_logout.set(true);

                    // Regardless of state validation, we must clean up local state
                    // because Keycloak has already destroyed the session.
                    // We have to use `request_animation_frame` here, as setting the token to `None` would
                    // otherwise lead to an immediate execution of all reactive primitives depending on this.
                    // This includes our `Authenticated` state (and all component trees rendered under
                    // an `<Authenticated>`). But `Authenticated` expects a token to be present!
                    // We have to make sure that the state is switched to `NotAuthenticated` (by observing that
                    // no token is present) first!
                    request_animation_frame(move || {
                        // forget() handles generation increment to invalidate in-flight refreshes.
                        token_mgr.forget();

                        // We should recreate the code_verifier to have a new one for the next login phase.
                        code_mgr.regenerate();

                        // We should regenerate the nonce to have a new one for the next login phase.
                        nonce_mgr.regenerate();

                        // We should use a new CSRF token in the next logout.
                        csrf_mgr.regenerate();

                        set_pending_logout.set(false);
                    });

                    // We "remove" the auth related query parameters set in the logout process
                    // by doing an extra, programmatic routing to the user supplied
                    // `post_logout_redirect_url`.
                    // That will just be handled by the leptos router and performed on the client
                    // itself.
                    let navigate = use_navigate();
                    navigate(
                        options
                            .read_value()
                            .post_logout_redirect_url
                            .read_untracked()
                            .as_ref(),
                        callback_cleanup_navigate_options(),
                    );
                }
                CallbackResponse::Error(error_response) => {
                    handle_error.run(Report::new_sendsync(
                        KeycloakAuthError::AuthorizationErrorResponse { error_response },
                    ));
                    let navigate = use_navigate();
                    navigate(
                        options
                            .read_value()
                            .post_login_redirect_url
                            .read_untracked()
                            .as_ref(),
                        callback_cleanup_navigate_options(),
                    );
                }
            },
            Err(err) => {
                // Callback parameters are present but could not be parsed.
                handle_error
                    .run(Report::new_sendsync(err).context(KeycloakAuthError::ParseCallbackParams));
            }
        }
    });

    let validate_id_token = move || -> Result<KeycloakIdTokenClaims, Report<IdTokenClaimsError>> {
        let options = options.read_value();
        let expected_audiences = options.id_token_validation.expected_audiences.get();
        let expected_issuers = options.id_token_validation.expected_issuers.get();
        let nonce_validation_requested = options.advanced.nonce_validation;

        let token_data = token_validation::validate_token_data_presence(token_mgr.token.get())?;
        let jwk_set = token_validation::validate_jwk_set_presence(jwk_set_mgr.jwk_set.get())?;

        // Do not require a nonce in the ID token when the token data source was a refresh.
        // As stated in <https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse>,
        // refresh tokens SHOULD NOT have a `nonce` claim, and Keycloak generally respects that.
        // A backwards compatibility claim mapper can be enabled to still include nonce claims in
        // refresh tokens, but this is not required from a security perspective. If the mapper is
        // enabled, also enabling nonce claims in ID tokens returned from a refresh, we again
        // validate against the initial nonce value, as this value is only regenerated on logout.
        let expected_nonce = nonce_mgr.nonce().read_untracked();
        let nonce_validation_required =
            nonce_validation_requested && token_data.grant_type != GrantType::RefreshToken;
        let nonce_validation = match (nonce_validation_requested, nonce_validation_required) {
            (true, true) => NonceValidation::Required {
                expected_nonce: expected_nonce.as_str(),
            },
            (true, false) => NonceValidation::IfPresent {
                expected_nonce: expected_nonce.as_str(),
            },
            (false, _) => NonceValidation::Disabled,
        };

        let validate_with = |jwk_set: &jsonwebtoken::jwk::JwkSet| {
            token_validation::validate(
                &token_data,
                jwk_set,
                expected_audiences.as_deref(),
                expected_issuers.as_deref(),
                nonce_validation,
            )
        };

        // Should validation with the current JWK set fail, the token may have been signed with a
        // key of the previous JWK set. Without a previous set, we keep the first error: retrying
        // would only report a `NoJwkSet` error, hiding why validation failed in the first place.
        let result = validate_with(&jwk_set.jwk_set).or_else(|err| {
            match jwk_set_mgr.jwk_set_old.read().as_ref() {
                Some(jwk_set_old) => validate_with(&jwk_set_old.jwk_set),
                None => Err(err),
            }
        });

        tracing::trace!(?result, "ID token validation result");
        result
    };
    // Reports are not comparable. Every error is propagated as a change, so that effects observing
    // validation failures see each validation attempt, e.g. one made after refetching the JWK set.
    let verified_and_decoded_id_token: Memo<
        Result<KeycloakIdTokenClaims, Report<IdTokenClaimsError, Cloneable>>,
    > = Memo::new_with_compare(
        move |_| validate_id_token().map_err(Report::into_cloneable),
        |prev, next| match (prev, next) {
            (Some(Ok(prev)), Some(Ok(next))) => prev != next,
            _ => true,
        },
    );

    let (last_refresh_from_error, set_last_refresh_from_error) =
        signal::<Option<OffsetDateTime>>(None);
    let on_http_error = Callback::new(move |status_code: http::StatusCode| {
        // Should the user report that a request using the current access token failed,
        // this may mean that the token was revoked.
        // We trigger a background token refresh (the AuthenticatedClient handles retry).
        if status_code == http::StatusCode::UNAUTHORIZED {
            // If we never attempted a refresh before (is_none).
            if last_refresh_from_error.get_untracked().is_none_or(
                // If the last error is old.
                |it| (OffsetDateTime::now_utc() - it).whole_seconds() > 1,
            ) {
                token_mgr.refresh_token();
                set_last_refresh_from_error.set(Some(OffsetDateTime::now_utc()));
            }
        }
    });

    // Create a persistent `Authenticated` state that doesn't get recreated on every evaluation of
    // our `state` memo.
    // We ensure the assumptions made here (`expect`s) are upheld by only providing this
    // `Authenticated` state as context (through `provide_context`) when the user really is
    // authenticated.
    let authenticated = StoredValue::new(Authenticated {
        access_token: Memo::new(move |prev: Option<&AccessToken>| {
            match token_mgr.token.read().as_ref().map(|it| &it.access_token) {
                None => match prev {
                    None => {
                        tracing::error!(
                            "access_token memo evaluated without token data and no previous value. This is a bug in leptos-keycloak-auth."
                        );
                        unreachable!("access_token signal should only be read when authenticated");
                    }
                    Some(prev) => prev.clone(),
                },
                Some(access_token) => access_token.clone(),
            }
        }),
        id_token_claims: Memo::new(move |prev: Option<&KeycloakIdTokenClaims>| {
            match verified_and_decoded_id_token.read().as_ref() {
                Err(err) => match prev {
                    None => {
                        tracing::error!(
                            ?err,
                            "id_token_claims memo evaluated without valid token and no previous value. This is a bug in leptos-keycloak-auth."
                        );
                        unreachable!(
                            "id_token_claims signal should only be read when authenticated"
                        );
                    }
                    Some(prev) => prev.clone(),
                },
                Ok(token) => token.clone(),
            }
        }),
        on_http_error,
        refresh_context: RefreshContext {
            token_data: token_mgr.token,
            token_endpoint,
            options,
            update_token: token_mgr.update_token,
            request_timeout: options.read_value().advanced.request_timeout,
            session_version: token_mgr.session_version,
            handle_error,
            in_flight: StoredValue::new_local(None),
        },
    });

    // Create a persistent `NotAuthenticated` state. Same reasoning as above.
    let not_authenticated = StoredValue::new(NotAuthenticated {
        has_token_data: Signal::derive(move || token_mgr.token.get().is_some()),
        last_id_token_error: Signal::derive(move || verified_and_decoded_id_token.get().err()),
        last_error: auth_error.into(),
    });

    // Auth state derived from token data or potential errors.
    // Using persistent `authenticated` and `not_authenticated` values with inner signals prevents
    // unnecessary rerenders of the children passed to `Authenticated` when tokens refresh.
    let state = Memo::new(move |_| {
        let token = token_mgr.token;

        // Note: The token might have already been set to None but access_token_expired was not yet updated...
        let has_token = token.read().is_some();
        let has_verified_and_decoded_id_token = verified_and_decoded_id_token.read().is_ok();

        // Hydration-safety. Force server and client to render the same initial view.
        if hydration_manager.in_hydration_window.get() || auth_callback_in_progress.get() {
            tracing::trace!("Switching to: KeycloakAuthState::Indeterminate");
            KeycloakAuthState::Indeterminate
        } else if has_token
            && has_verified_and_decoded_id_token
            && !token_mgr.access_token_expired.get()
        {
            tracing::trace!("Switching to: KeycloakAuthState::Authenticated");
            KeycloakAuthState::Authenticated(authenticated.get_value())
        } else {
            tracing::trace!("Switching to: KeycloakAuthState::NotAuthenticated");
            KeycloakAuthState::NotAuthenticated(not_authenticated.get_value())
        }
    });

    let is_authenticated = Signal::derive(move || match state.read().deref() {
        KeycloakAuthState::Authenticated(_) => true,
        KeycloakAuthState::NotAuthenticated { .. } | KeycloakAuthState::Indeterminate => false,
    });

    let auth = KeycloakAuth {
        options,
        derived_urls,
        login_url: login::create_login_url_signal(
            authorization_endpoint,
            options,
            code_mgr.code_challenge,
            nonce_mgr.nonce(),
        )
        .into(),
        logout_url: logout::create_logout_url_signal(
            end_session_endpoint,
            token_mgr.token,
            options,
            csrf_mgr.logout_token(),
        )
        .into(),
        state: state.into(),
        is_authenticated,
        suspicious_logout: suspicious_logout.into(),
        dismiss_suspicious_logout_warning,
        oidc_config_manager: oidc_mgr,
        jwk_set_manager: jwk_set_mgr,
        code_verifier_manager: code_mgr,
        token_manager: token_mgr,
        csrf_token_manager: csrf_mgr,
        nonce_manager: nonce_mgr,
        hydration_manager,
    };

    let expired_token_refresh_state = StoredValue::new(ExpiredTokenRefreshState::Idle);

    // TODO: Make this configurable.
    Effect::new(move |_| {
        let Err(err) = verified_and_decoded_id_token.get() else {
            expired_token_refresh_state.set_value(ExpiredTokenRefreshState::Idle);
            token_mgr.clear_auto_refresh_suppression();
            token_mgr.promote_pending_login_token();
            return;
        };

        if matches!(err.current_context(), IdTokenClaimsError::NoToken) {
            token_mgr.clear_auto_refresh_suppression();
            token_mgr.clear_pending_login_token();
        }

        let jwk_set_age = jwk_set_mgr
            .jwk_set
            .read_untracked()
            .as_ref()
            .map(|it| OffsetDateTime::now_utc() - it.retrieved);

        let (action, next_refresh_state) = decide_id_token_validation_failure(
            &err,
            IdTokenValidationFailureContext {
                auth_callback_in_progress: auth_callback_in_progress.get(),
                is_fresh_login: token_mgr.is_fresh_login(),
                refresh_token_expired: token_mgr.refresh_token_expired.get_untracked(),
                session_version: token_mgr.session_version.get_untracked(),
                expired_refresh_state: expired_token_refresh_state.get_value(),
                jwk_set_age,
                min_jwk_set_age_for_refetch: MIN_JWK_SET_AGE_FOR_REFETCH,
            },
        );

        match action {
            IdTokenValidationFailureAction::Ignore => {
                expired_token_refresh_state.set_value(next_refresh_state);
            }
            IdTokenValidationFailureAction::RefetchJwkSet { token_kid } => {
                expired_token_refresh_state.set_value(next_refresh_state);
                // Keycloak may have rotated its keys since we last fetched the JWK set. Fetch it
                // again before giving up on the token. If the token still references an unknown
                // key once the fresh JWK set arrives, the set is too young for another refetch.
                tracing::debug!(
                    ?token_kid,
                    "ID token references an unknown key. Refetching the JWK set."
                );
                jwk_set_mgr.refetch.run(());
            }
            IdTokenValidationFailureAction::RefreshOrWait => {
                // Keycloak issues a fresh `exp` on refreshed ID tokens. Wait for `TokenManager`'s
                // refresh when access or refresh token expiry already triggers one, or start a
                // refresh when only the ID token expired first.
                if token_mgr.needs_auto_refresh() {
                    expired_token_refresh_state.set_value(next_refresh_state);
                    tracing::debug!(
                        "Cached ID token expired while refresh token is still valid. Waiting for token refresh."
                    );
                } else if token_endpoint.read_untracked().is_err() {
                    // Discovery has not produced a token endpoint yet. Stay in `Idle` and track
                    // `token_endpoint` so this effect dispatches the refresh once discovery ends.
                    token_endpoint.track();
                } else {
                    expired_token_refresh_state.set_value(next_refresh_state);
                    tracing::debug!(
                        "Cached ID token expired before access token expiry. Triggering token refresh."
                    );
                    token_mgr.refresh_token();
                }
            }
            IdTokenValidationFailureAction::KeepError => {
                expired_token_refresh_state.set_value(next_refresh_state);
                token_mgr.suppress_auto_refresh();
                // Keep freshly exchanged tokens and post-refresh expiration failures visible in
                // `NotAuthenticated::last_id_token_error` instead of redirecting away.
                tracing::warn!(
                    ?err,
                    "ID token could not be verified. Keeping error visible instead of ending the session."
                );
            }
            IdTokenValidationFailureAction::EndSession => {
                expired_token_refresh_state.set_value(next_refresh_state);
                // Ending the Keycloak session avoids leaving a broken SSO session behind that
                // would repeatedly issue unvalidatable tokens on subsequent logins.
                tracing::warn!(
                    ?err,
                    "ID token could not be verified. Ending session to force reauthentication."
                );
                auth.end_session();
            }
        }
    });
    auth
}

/// Tracks whether a token refresh is already being awaited for an expired ID token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ExpiredTokenRefreshState {
    /// No refresh has been awaited for an expired ID token since the last valid token.
    #[default]
    Idle,
    /// Waiting for a refresh to replace the expired token belonging to `from_session_version`.
    AwaitingRefresh {
        from_session_version: SessionVersion,
    },
    /// A refresh replaced the expired token, yet the new ID token for `for_session_version` still
    /// failed with expiration.
    Exhausted { for_session_version: SessionVersion },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IdTokenValidationFailureAction {
    /// Ignore missing data, in-progress logins or logouts, or re-evaluations while a refresh is in
    /// flight.
    Ignore,
    /// Refetch the JWK set to recover from Keycloak key rotation.
    RefetchJwkSet { token_kid: Option<String> },
    /// Wait for (or start) a token refresh to replace an expired cached ID token.
    RefreshOrWait,
    /// Leave the error in `NotAuthenticated::last_id_token_error` without redirecting away.
    KeepError,
    /// End the Keycloak session to force reauthentication.
    EndSession,
}

#[derive(Debug, Clone, Copy)]
struct IdTokenValidationFailureContext {
    auth_callback_in_progress: bool,
    is_fresh_login: bool,
    refresh_token_expired: bool,
    session_version: SessionVersion,
    expired_refresh_state: ExpiredTokenRefreshState,
    jwk_set_age: Option<time::Duration>,
    min_jwk_set_age_for_refetch: time::Duration,
}

fn decide_id_token_validation_failure<O: rootcause::markers::ReportOwnershipMarker>(
    err: &Report<IdTokenClaimsError, O>,
    ctx: IdTokenValidationFailureContext,
) -> (IdTokenValidationFailureAction, ExpiredTokenRefreshState) {
    if ctx.auth_callback_in_progress {
        return (
            IdTokenValidationFailureAction::Ignore,
            ctx.expired_refresh_state,
        );
    }

    match err.current_context() {
        IdTokenClaimsError::NoToken => (
            IdTokenValidationFailureAction::Ignore,
            ExpiredTokenRefreshState::Idle,
        ),
        IdTokenClaimsError::NoJwkSet => (
            IdTokenValidationFailureAction::Ignore,
            ctx.expired_refresh_state,
        ),
        IdTokenClaimsError::Validation
        | IdTokenClaimsError::NonceMismatch
        | IdTokenClaimsError::MissingNonce => {
            let unknown_key = err.iter_reports().find_map(|report| {
                match report.downcast_current_context::<JwtValidationError>() {
                    Some(JwtValidationError::NoMatchingJwk { token_kid }) => {
                        Some(token_kid.clone())
                    }
                    _ => None,
                }
            });
            if let Some(token_kid) = unknown_key
                && ctx
                    .jwk_set_age
                    .is_some_and(|age| age > ctx.min_jwk_set_age_for_refetch)
            {
                return (
                    IdTokenValidationFailureAction::RefetchJwkSet { token_kid },
                    ctx.expired_refresh_state,
                );
            }

            if ctx.is_fresh_login {
                return (
                    IdTokenValidationFailureAction::KeepError,
                    ExpiredTokenRefreshState::Idle,
                );
            }

            if token_validation::is_id_token_expired(err) {
                return match ctx.expired_refresh_state {
                    ExpiredTokenRefreshState::AwaitingRefresh {
                        from_session_version,
                    } if from_session_version == ctx.session_version => (
                        IdTokenValidationFailureAction::Ignore,
                        ExpiredTokenRefreshState::AwaitingRefresh {
                            from_session_version,
                        },
                    ),
                    ExpiredTokenRefreshState::AwaitingRefresh { .. } => (
                        IdTokenValidationFailureAction::KeepError,
                        ExpiredTokenRefreshState::Exhausted {
                            for_session_version: ctx.session_version,
                        },
                    ),
                    ExpiredTokenRefreshState::Exhausted {
                        for_session_version,
                    } if for_session_version == ctx.session_version => (
                        IdTokenValidationFailureAction::KeepError,
                        ExpiredTokenRefreshState::Exhausted {
                            for_session_version,
                        },
                    ),
                    ExpiredTokenRefreshState::Idle | ExpiredTokenRefreshState::Exhausted { .. }
                        if !ctx.refresh_token_expired =>
                    {
                        (
                            IdTokenValidationFailureAction::RefreshOrWait,
                            ExpiredTokenRefreshState::AwaitingRefresh {
                                from_session_version: ctx.session_version,
                            },
                        )
                    }
                    ExpiredTokenRefreshState::Idle | ExpiredTokenRefreshState::Exhausted { .. } => {
                        (
                            IdTokenValidationFailureAction::EndSession,
                            ExpiredTokenRefreshState::Idle,
                        )
                    }
                };
            }

            (
                IdTokenValidationFailureAction::EndSession,
                ExpiredTokenRefreshState::Idle,
            )
        }
    }
}

/// Replaces the transient callback URL in browser history so Back never replays spent OIDC
/// query parameters.
fn callback_cleanup_navigate_options() -> leptos_router::NavigateOptions {
    leptos_router::NavigateOptions {
        replace: true,
        ..leptos_router::NavigateOptions::default()
    }
}

#[cfg(test)]
mod tests {
    use assertr::{
        matchers::{IsTrue, eq},
        prelude::*,
    };
    use rootcause::Report;
    use time::Duration;

    use super::*;

    fn base_ctx() -> IdTokenValidationFailureContext {
        IdTokenValidationFailureContext {
            auth_callback_in_progress: false,
            is_fresh_login: false,
            refresh_token_expired: false,
            session_version: SessionVersion::default(),
            expired_refresh_state: ExpiredTokenRefreshState::Idle,
            jwk_set_age: Some(Duration::seconds(30)),
            min_jwk_set_age_for_refetch: Duration::seconds(10),
        }
    }

    fn expired_report() -> Report<IdTokenClaimsError> {
        Report::new_sendsync(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::ExpiredSignature,
        ))
        .context(JwtValidationError::Decode)
        .context(IdTokenClaimsError::Validation)
    }

    fn invalid_signature_report() -> Report<IdTokenClaimsError> {
        Report::new_sendsync(jsonwebtoken::errors::Error::from(
            jsonwebtoken::errors::ErrorKind::InvalidSignature,
        ))
        .context(JwtValidationError::Decode)
        .context(IdTokenClaimsError::Validation)
    }

    fn unknown_key_report(kid: &str) -> Report<IdTokenClaimsError> {
        Report::new_sendsync(JwtValidationError::NoMatchingJwk {
            token_kid: Some(kid.to_owned()),
        })
        .context(IdTokenClaimsError::Validation)
    }

    #[test]
    fn callback_cleanup_navigate_options_replaces_history_entry() {
        // Arrange
        let defaults = leptos_router::NavigateOptions::default();

        // Act
        let options = callback_cleanup_navigate_options();

        // Assert
        assert_that!(options).matches(partial!(leptos_router::NavigateOptions {
            replace: IsTrue,
            resolve: eq(defaults.resolve),
            scroll: eq(defaults.scroll),
            ..
        }));
    }

    #[test]
    fn decide_ignores_all_errors_while_auth_callback_is_in_progress() {
        // Arrange
        let ctx = IdTokenValidationFailureContext {
            auth_callback_in_progress: true,
            ..base_ctx()
        };

        // Act
        let expired = decide_id_token_validation_failure(&expired_report(), ctx);
        let invalid = decide_id_token_validation_failure(&invalid_signature_report(), ctx);
        let nonce = decide_id_token_validation_failure(
            &Report::new_sendsync(IdTokenClaimsError::NonceMismatch),
            ctx,
        );

        // Assert
        assert_that!(expired.0).is_equal_to(IdTokenValidationFailureAction::Ignore);
        assert_that!(invalid.0).is_equal_to(IdTokenValidationFailureAction::Ignore);
        assert_that!(nonce.0).is_equal_to(IdTokenValidationFailureAction::Ignore);
    }

    #[test]
    fn decide_ignores_no_token_and_resets_refresh_state() {
        // Arrange
        let ctx = IdTokenValidationFailureContext {
            expired_refresh_state: ExpiredTokenRefreshState::Exhausted {
                for_session_version: SessionVersion::default(),
            },
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(
            &Report::new_sendsync(IdTokenClaimsError::NoToken),
            ctx,
        );

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::Ignore);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::Idle);
    }

    #[test]
    fn decide_refetches_jwk_set_on_unknown_key_when_set_is_old_even_on_fresh_login() {
        // Arrange
        let ctx = IdTokenValidationFailureContext {
            is_fresh_login: true,
            jwk_set_age: Some(Duration::seconds(11)),
            ..base_ctx()
        };

        // Act
        let (action, _) = decide_id_token_validation_failure(&unknown_key_report("kid-new"), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::RefetchJwkSet {
            token_kid: Some("kid-new".to_owned()),
        });
    }

    #[test]
    fn decide_waits_for_refresh_when_cached_id_token_expired_and_refresh_token_valid() {
        // Arrange
        let v1 = SessionVersion::default().increment();
        let ctx = IdTokenValidationFailureContext {
            session_version: v1,
            refresh_token_expired: false,
            expired_refresh_state: ExpiredTokenRefreshState::Idle,
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(&expired_report(), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::RefreshOrWait);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::AwaitingRefresh {
            from_session_version: v1,
        });
    }

    #[test]
    fn decide_ignores_revalidation_of_same_expired_token_while_refresh_is_in_flight() {
        // Arrange
        let v1 = SessionVersion::default().increment();
        let ctx = IdTokenValidationFailureContext {
            session_version: v1,
            expired_refresh_state: ExpiredTokenRefreshState::AwaitingRefresh {
                from_session_version: v1,
            },
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(&expired_report(), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::Ignore);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::AwaitingRefresh {
            from_session_version: v1,
        });
    }

    #[test]
    fn decide_keeps_error_when_refreshed_token_is_still_expired() {
        // Arrange
        let v1 = SessionVersion::default().increment();
        let v2 = v1.increment();
        let ctx = IdTokenValidationFailureContext {
            session_version: v2,
            expired_refresh_state: ExpiredTokenRefreshState::AwaitingRefresh {
                from_session_version: v1,
            },
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(&expired_report(), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::KeepError);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::Exhausted {
            for_session_version: v2,
        });
    }

    #[test]
    fn decide_ends_session_when_cached_id_token_and_refresh_token_are_both_expired() {
        // Arrange
        let ctx = IdTokenValidationFailureContext {
            refresh_token_expired: true,
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(&expired_report(), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::EndSession);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::Idle);
    }

    #[test]
    fn decide_keeps_error_for_fresh_login_validation_failures() {
        // Arrange
        let ctx = IdTokenValidationFailureContext {
            is_fresh_login: true,
            jwk_set_age: Some(Duration::seconds(2)),
            ..base_ctx()
        };

        // Act
        let expired = decide_id_token_validation_failure(&expired_report(), ctx);
        let invalid = decide_id_token_validation_failure(&invalid_signature_report(), ctx);
        let nonce = decide_id_token_validation_failure(
            &Report::new_sendsync(IdTokenClaimsError::NonceMismatch),
            ctx,
        );
        let missing_nonce = decide_id_token_validation_failure(
            &Report::new_sendsync(IdTokenClaimsError::MissingNonce),
            ctx,
        );
        let fresh_unknown_key =
            decide_id_token_validation_failure(&unknown_key_report("kid-bad"), ctx);

        // Assert
        assert_that!(expired.0).is_equal_to(IdTokenValidationFailureAction::KeepError);
        assert_that!(invalid.0).is_equal_to(IdTokenValidationFailureAction::KeepError);
        assert_that!(nonce.0).is_equal_to(IdTokenValidationFailureAction::KeepError);
        assert_that!(missing_nonce.0).is_equal_to(IdTokenValidationFailureAction::KeepError);
        assert_that!(fresh_unknown_key.0).is_equal_to(IdTokenValidationFailureAction::KeepError);
    }

    #[test]
    fn decide_ends_session_for_non_expired_cached_token_failures() {
        // Arrange
        let ctx = IdTokenValidationFailureContext {
            is_fresh_login: false,
            jwk_set_age: Some(Duration::seconds(2)),
            ..base_ctx()
        };

        // Act
        let invalid = decide_id_token_validation_failure(&invalid_signature_report(), ctx);
        let nonce = decide_id_token_validation_failure(
            &Report::new_sendsync(IdTokenClaimsError::NonceMismatch),
            ctx,
        );
        let fresh_unknown_key =
            decide_id_token_validation_failure(&unknown_key_report("kid-bad"), ctx);

        // Assert
        assert_that!(invalid.0).is_equal_to(IdTokenValidationFailureAction::EndSession);
        assert_that!(nonce.0).is_equal_to(IdTokenValidationFailureAction::EndSession);
        assert_that!(fresh_unknown_key.0).is_equal_to(IdTokenValidationFailureAction::EndSession);
    }

    #[test]
    fn decide_ignores_no_jwk_set_and_preserves_refresh_state() {
        // Arrange
        let v1 = SessionVersion::default().increment();
        let awaiting = ExpiredTokenRefreshState::AwaitingRefresh {
            from_session_version: v1,
        };
        let ctx = IdTokenValidationFailureContext {
            expired_refresh_state: awaiting,
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(
            &Report::new_sendsync(IdTokenClaimsError::NoJwkSet),
            ctx,
        );

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::Ignore);
        assert_that!(next_state).is_equal_to(awaiting);
    }

    #[test]
    fn decide_keeps_error_while_expired_refresh_state_is_exhausted_for_same_session() {
        // Arrange
        let v1 = SessionVersion::default().increment();
        let ctx = IdTokenValidationFailureContext {
            session_version: v1,
            expired_refresh_state: ExpiredTokenRefreshState::Exhausted {
                for_session_version: v1,
            },
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(&expired_report(), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::KeepError);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::Exhausted {
            for_session_version: v1,
        });
    }

    #[test]
    fn decide_waits_for_refresh_when_new_session_replaces_exhausted_token() {
        // Arrange
        let v1 = SessionVersion::default().increment();
        let v2 = v1.increment();
        let ctx = IdTokenValidationFailureContext {
            session_version: v2,
            expired_refresh_state: ExpiredTokenRefreshState::Exhausted {
                for_session_version: v1,
            },
            ..base_ctx()
        };

        // Act
        let (action, next_state) = decide_id_token_validation_failure(&expired_report(), ctx);

        // Assert
        assert_that!(action).is_equal_to(IdTokenValidationFailureAction::RefreshOrWait);
        assert_that!(next_state).is_equal_to(ExpiredTokenRefreshState::AwaitingRefresh {
            from_session_version: v2,
        });
    }
}
