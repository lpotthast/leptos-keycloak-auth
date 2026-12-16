use std::time::Duration as StdDuration;

use codee::string::JsonSerdeCodec;
use leptos::prelude::*;
use leptos_use::storage::StorageType;
use rootcause::Report;

use crate::{
    JwkSetEndpoint, action,
    config::Options,
    error::KeycloakAuthError,
    internal::{JwkSetWithTimestamp, derived_urls::DerivedUrl, track_age_of},
    storage::{UseStorageReturn, use_storage_with_options_and_error_handler},
};

/// Manages JSON Web Key (JWK) sets for token signature verification.
///
/// The `JwkSetManager` is responsible for:
/// - Fetching JWK sets from the Keycloak JWKS endpoint
/// - Caching JWK sets in local storage
/// - Supporting key rotation scenarios
/// - Automatic JWK set refreshes when the known data gets too old
/// - Providing reactive signals for JWK set state
///
/// # Internal Use
/// This is an internal component exposed via the `internals` feature flag for advanced
/// use cases like testing or debugging.
#[derive(Debug, Clone, Copy)]
pub struct JwkSetManager {
    pub jwk_set: Signal<Option<JwkSetWithTimestamp>>,
    pub(crate) set_jwk_set: Callback<Option<JwkSetWithTimestamp>>,

    pub jwk_set_old: Signal<Option<JwkSetWithTimestamp>>,
    pub(crate) set_jwk_set_old: Callback<Option<JwkSetWithTimestamp>>,

    #[allow(
        unused,
        reason = "Exposed for callers inspecting JWK set state via the internals feature."
    )]
    pub jwk_set_age: Signal<StdDuration>,
    #[allow(
        unused,
        reason = "Exposed for callers inspecting JWK set state via the internals feature."
    )]
    pub jwk_set_expires_in: Signal<StdDuration>,
    #[allow(
        unused,
        reason = "Exposed for callers inspecting JWK set state via the internals feature."
    )]
    pub jwk_set_too_old: Signal<bool>,

    /// Immediately fetch the JWK set, regardless of its age. Used when a token references a key
    /// unknown to the current JWK set, which happens after a key rotation in Keycloak.
    pub(crate) refetch: Callback<()>,
}

impl JwkSetManager {
    #[cfg(feature = "ssr")]
    pub(crate) fn new() -> Self {
        Self {
            jwk_set: Signal::default(),
            set_jwk_set: { Callback::new(|_| {}) },
            jwk_set_old: Signal::default(),
            set_jwk_set_old: { Callback::new(|_| {}) },
            jwk_set_age: Signal::default(),
            jwk_set_expires_in: Signal::default(),
            jwk_set_too_old: Signal::default(),
            refetch: Callback::new(|()| {}),
        }
    }

    #[cfg(not(feature = "ssr"))]
    pub(crate) fn new(
        options: StoredValue<Options>,
        jwk_set_endpoint: Signal<DerivedUrl<JwkSetEndpoint>>,
        handle_error: Callback<Report<KeycloakAuthError>>,
    ) -> Self {
        let UseStorageReturn {
            read: jwk_set_old,
            write: set_jwk_set_old,
            remove: _remove_jwk_set_old_from_storage,
            ..
        } = use_storage_with_options_and_error_handler::<Option<JwkSetWithTimestamp>, JsonSerdeCodec>(
            StorageType::Local,
            "leptos_keycloak_auth__jwk_set_old",
            move || None,
        );

        // Immediately forget the previously cached value when the discovery endpoint changed!
        if let Some(source) = jwk_set_old.get_untracked().map(|it| it.source)
            && source != options.read_value().discovery_endpoint()
        {
            tracing::trace!("Current JWK set (old) came from old discovery endpoint. Dropping it.");
            set_jwk_set_old.run(None);
        }

        let UseStorageReturn {
            read: jwk_set,
            write: set_jwk_set,
            remove: _remove_jwk_set_from_storage,
            ..
        } = use_storage_with_options_and_error_handler::<Option<JwkSetWithTimestamp>, JsonSerdeCodec>(
            StorageType::Local,
            "leptos_keycloak_auth__jwk_set",
            move || None,
        );

        // Immediately forget the previously cached value when the discovery endpoint changed!
        if let Some(source) = jwk_set.get_untracked().map(|it| it.source)
            && source != options.read_value().discovery_endpoint()
        {
            tracing::trace!("Current JWK set came from old discovery endpoint. Dropping it.");
            set_jwk_set.run(None);
        }

        // Defaults to `Duration::MAX` if no config is known yet.
        // This leads to a refresh if no config is known yet!
        let jwk_set_age = track_age_of(
            jwk_set,
            options.read_value().advanced.jwk_set_age_check_interval,
        );

        let jwk_set_expires_in = Memo::new(move |_| {
            options
                .read_value()
                .advanced
                .max_jwk_set_age
                .saturating_sub(jwk_set_age.get())
        });

        let jwk_set_too_old =
            Memo::new(move |_| jwk_set_age.get() > options.read_value().advanced.max_jwk_set_age);

        // This callback is called whenever an updated JWK set is available.
        let handle_jwk_set = Callback::new(move |val: Option<JwkSetWithTimestamp>| {
            // If the JWK set changed, the Keycloak realm rolled its keys.
            // Note that this is done automatically in a certain interval.
            // New tokens must be validated against the new JWK set.
            // But old tokens, which may still be relevant because they didn't expire yet,
            // should still be validatable. We therefore need to also track any `previous`
            // JWK set.

            if val.as_ref().map(|it| &it.jwk_set)
                == jwk_set.read_untracked().as_ref().map(|it| &it.jwk_set)
            {
                // If the JWK set itself is still the same, we still have to store the new
                // timestamp stored in our newly received `val`!
                // We would otherwise always have an "outdated" JWK set once it became too old.
                set_jwk_set.run(val);
            } else {
                tracing::trace!("JWK set changed");

                // Rotate currently known JWK set to `jwk_set_old`.
                // Because we only do this if the new JWK set is different, old and current
                // should always be different sets.

                // TODO: With `Callback` types now backing the setters, we are no longer able to
                //  perform an efficient `try_update`. See git logs.
                let old = jwk_set.get_untracked();
                set_jwk_set.run(val);
                set_jwk_set_old.run(old);
            }
        });

        // Fetch a token from the OIDC provider using an authorization code and an optional session state.
        let retrieve_jwk_set_action = action::create_retrieve_jwk_set_action(
            handle_jwk_set,
            handle_error,
            options.read_value().advanced.request_timeout,
        );

        let refetch = Callback::new(move |()| match jwk_set_endpoint.read_untracked().as_ref() {
            Ok(jwk_set_endpoint) => {
                retrieve_jwk_set_action.dispatch((
                    jwk_set_endpoint.clone(),
                    options.read_value().discovery_endpoint(),
                ));
            }
            Err(err) => {
                tracing::trace!(reason = ?err, "JWK set should be updated, but no jwks_endpoint_url is known yet. Skipping update...");
            }
        });

        // Obtain the JWK set. Updating any previously stored config.
        Effect::new(move |_| {
            if jwk_set_too_old.get() {
                // Track the endpoint, so that we fetch as soon as it becomes known.
                jwk_set_endpoint.track();
                refetch.run(());
            }
        });

        Self {
            jwk_set,
            set_jwk_set,
            jwk_set_old,
            set_jwk_set_old,
            jwk_set_age: jwk_set_age.into(),
            jwk_set_expires_in: jwk_set_expires_in.into(),
            jwk_set_too_old: jwk_set_too_old.into(),
            refetch,
        }
    }

    #[expect(
        unused,
        reason = "Retained as a cache-reset helper matching other storage managers."
    )]
    pub(crate) fn forget(&self) {
        self.set_jwk_set_old.run(None);
        self.set_jwk_set.run(None);
    }
}
