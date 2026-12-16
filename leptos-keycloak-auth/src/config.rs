use std::time::Duration as StdDuration;

use leptos::prelude::{Get, Memo, RwSignal, Signal};
use rootcause::{Report, bail};
use thiserror::Error;
use url::{PathSegmentsMut, Url};

use crate::DiscoveryEndpoint;

/// Specifies how much lifetime must remain for a token to not be considered "nearly expired".
///
/// This is used to determine when tokens should be refreshed proactively, before they actually
/// expire.
/// Refreshing tokens before expiration provides a better user experience by avoiding authentication
/// errors during active sessions. (An expired token would still potentially be handled by a retry
/// when our [`AuthenticatedClient`](crate::authenticated_client::AuthenticatedClient) is used.)
///
/// # Variants
/// - **Percentage**: Token is nearly expired if remaining lifetime is ≤ this percentage of total lifetime
///   (e.g., `Percentage(0.25)` means refresh when 25% or less of lifetime remains)
/// - **Duration**: Token is nearly expired if remaining lifetime is ≤ this duration
///   (e.g., `Duration(Duration::from_secs(60))` means refresh when 60 seconds or less remain)
#[derive(Debug, Clone, Copy)]
pub enum LifeLeft {
    /// Token is nearly expired when remaining lifetime ≤ this percentage of total lifetime.
    ///
    /// Value should be between 0.0 and 1.0 (e.g., 0.25 = 25%).
    Percentage(f64),

    /// Token is nearly expired when remaining lifetime ≤ this absolute duration.
    Duration(StdDuration),
}

impl LifeLeft {
    /// Check if a token is nearly expired based on the configured threshold.
    ///
    /// # Parameters
    /// - `lifetime`: The total lifetime of the token (time between issued-at and expiration).
    /// - `left`: The remaining lifetime of the token (time until expiration).
    ///
    /// # Returns
    /// `true` if the token should be considered nearly expired and should be refreshed.
    ///
    /// # Example
    /// ```
    /// use std::time::Duration;
    /// use leptos_keycloak_auth::LifeLeft;
    ///
    /// let lifetime = Duration::from_secs(60 * 60);
    /// let left = Duration::from_secs(10 * 60);
    ///
    /// // Check with percentage threshold (25% = 15 minutes). But 10 min < 15 min!
    /// let by_percentage = LifeLeft::Percentage(0.25);
    /// assert!(by_percentage.nearly_expired(lifetime, left));
    ///
    /// // Check with absolute duration threshold (15 minutes). But 10 min < 15 min!
    /// let by_duration = LifeLeft::Duration(Duration::from_secs(15 * 60));
    /// assert!(by_duration.nearly_expired(lifetime, left));
    /// ```
    #[must_use]
    pub fn nearly_expired(self, lifetime: StdDuration, left: StdDuration) -> bool {
        match self {
            LifeLeft::Percentage(p) => {
                let lifetime = lifetime.as_secs_f64();
                if lifetime == 0.0 {
                    true
                } else {
                    (left.as_secs_f64() / lifetime) <= p
                }
            }
            LifeLeft::Duration(d) => left <= d,
        }
    }
}

/// Configuration for ID token validation.
///
/// These options control how the ID token received from Keycloak is validated.
/// Proper validation ensures that tokens are only accepted from trusted issuers and are intended
/// for your application.
///
/// # Security Note
/// It's recommended to set both `expected_audiences` and `expected_issuers` for production
/// applications to prevent token replay attacks and ensure tokens are only accepted from your
/// Keycloak instance.
#[derive(Debug, Clone)]
pub struct IdTokenValidationOptions {
    /// Expected audience(s) (`aud` claim) in the ID token.
    ///
    /// Set this to your client ID to ensure the token was issued for your application.
    /// If `None`, audience validation is skipped (not recommended for production).
    ///
    /// # Example
    /// ```
    /// use leptos_keycloak_auth::IdTokenValidationOptions;
    ///
    /// let validation = IdTokenValidationOptions {
    ///     expected_audiences: Some(vec!["my-client-id".to_string()]),
    ///     expected_issuers: Some(vec![
    ///         "https://keycloak.example.com/realms/myrealm".to_string()
    ///     ]),
    /// };
    /// ```
    pub expected_audiences: Option<Vec<String>>,

    /// Expected issuer(s) (`iss` claim) in the ID token.
    ///
    /// Set this to your Keycloak realm's issuer URL to ensure the token came from
    /// your Keycloak instance. The issuer URL typically follows the pattern:
    /// `https://your-keycloak.example.com/realms/your-realm`
    ///
    /// If `None`, issuer validation is skipped (not recommended for production).
    ///
    /// # Example
    /// ```
    /// use leptos_keycloak_auth::IdTokenValidationOptions;
    ///
    /// let validation = IdTokenValidationOptions {
    ///     expected_audiences: Some(vec!["my-client-id".to_string()]),
    ///     expected_issuers: Some(vec![
    ///         "https://keycloak.example.com/realms/myrealm".to_string()
    ///     ]),
    /// };
    /// ```
    pub expected_issuers: Option<Vec<String>>,
}

/// Represents authentication parameters required for initializing the `Auth`
/// structure. These parameters include authentication and token endpoints,
/// client ID, and other related data.
#[derive(Debug, Clone)]
pub struct UseKeycloakAuthOptions {
    /// Url of your keycloak instance, E.g. <https://localhost:8443>
    pub keycloak_server_url: Url,

    /// The keycloak realm you want to use.
    pub realm: String,

    /// The name of this client as configured inside your Keycloak admin area.
    pub client_id: String,

    /// Url to which you want to be redirected after a successful login.
    ///
    /// It is MANDATORY that this redirects to a URL where `init_keycloak_auth` is called in order
    /// to be able to complete the login flow.
    ///
    /// The signal is always read under the owner calling `init_keycloak_auth`, so it may use the
    /// context available there (e.g. the router's, through `use_url`).
    pub post_login_redirect_url: Signal<Url>,

    /// Url to which you want to be redirected after a successful logout.
    ///
    /// It is MANDATORY that this redirects to a URL where `init_keycloak_auth` is called in order
    /// to be able to complete the login flow.
    ///
    /// The signal is always read under the owner calling `init_keycloak_auth`, so it may use the
    /// context available there (e.g. the router's, through `use_url`).
    pub post_logout_redirect_url: Signal<Url>,

    /// The additional scopes (permissions / access-levels) requested from Keycloak.
    ///
    /// We will always make sure that the mandatory `openid` scope is present,
    /// so you can use an empty Vec as a starting point.
    pub scope: Vec<String>,

    /// Configuration for the validation of the ID token.
    pub id_token_validation: IdTokenValidationOptions,

    /// It is recommended to just use `Default::default()` here.
    pub advanced: AdvancedOptions,
}

#[derive(Debug, Clone)]
pub struct AdvancedOptions {
    /// Interval after which the access token should be checked for its age.
    /// This has to happen frequently in order to detect an access token becoming expired.
    ///
    /// Defaults to `Duration::from_millis(500)`.
    pub access_token_age_check_interval: StdDuration,

    /// Interval after which the refresh token should be checked for its age.
    /// This has to happen frequently in order to detect a refresh token becoming expired.
    ///
    /// Defaults to `Duration::from_millis(500)`.
    pub refresh_token_age_check_interval: StdDuration,

    /// Describes how much time must be left for the access token to not count as "nearly expired".
    /// If any token is nearly expired, a refresh is triggered.
    ///
    /// Defaults to `LifeLeft::Percentage(0.25)`.
    pub access_token_nearly_expired_having: LifeLeft,

    /// Describes how much time must be left for the refresh token to not count as "nearly expired".
    /// If any token is nearly expired, a refresh is triggered.
    ///
    /// Defaults to `LifeLeft::Percentage(0.25)`.
    pub refresh_token_nearly_expired_having: LifeLeft,

    /// Interval after which the oidc configuration should be checked for its age.
    ///
    /// Defaults to `Duration::from_secs(3)`.
    pub oidc_config_age_check_interval: StdDuration,

    /// Interval after which the jwk set should be checked for its age.
    ///
    /// Defaults to `Duration::from_secs(3)`.
    pub jwk_set_age_check_interval: StdDuration,

    /// Time after which a discovered OIDC config is considered too old.
    ///
    /// Defaults to `Duration::from_secs(60 * 5)`.
    pub max_oidc_config_age: StdDuration,

    /// Time after which the loaded JWK set is considered too old.
    /// After this age is reached, a new set of JWKs is queried for.
    /// If it didn't change, nothing will happen.
    ///
    /// Defaults to `Duration::from_secs(60 * 5)`.
    pub max_jwk_set_age: StdDuration,

    /// Enable CSRF detection for the logout flow.
    ///
    /// When enabled (default), logout URLs will include a `state` parameter that is validated
    /// on the logout callback to detect potential CSRF logout attacks.
    ///
    /// **Note**: This detects CSRF attacks but does not prevent them. Keycloak processes the
    /// logout before returning control to our application. However, detection is valuable for:
    /// - Notifying users about suspicious logouts.
    /// - Security monitoring and incident response.
    ///
    /// Defaults to `true`.
    pub logout_csrf_detection: bool,

    /// Enable nonce validation for ID tokens.
    ///
    /// Nonce validation protects against ID token replay attacks by ensuring each ID token is bound
    /// to a specific authorization request. The nonce is a cryptographically random value that is:
    /// - Generated by the client before redirecting to Keycloak's authorization endpoint.
    /// - Included in the authorization request.
    /// - Returned by Keycloak in the ID token's `nonce` claim.
    /// - Validated by the client to match the original value.
    ///
    /// Defaults to `true`.
    pub nonce_validation: bool,

    /// Timeout for internal HTTP requests (OIDC discovery, JWK set retrieval, token exchange,
    /// token refresh). This does NOT affect requests made through `AuthenticatedClient`, where
    /// the user controls the `reqwest::Client` configuration.
    ///
    /// Defaults to 30 seconds.
    pub request_timeout: StdDuration,
}

impl Default for AdvancedOptions {
    fn default() -> Self {
        Self {
            access_token_age_check_interval: StdDuration::from_millis(500),
            refresh_token_age_check_interval: StdDuration::from_millis(500),
            access_token_nearly_expired_having: LifeLeft::Percentage(0.25),
            refresh_token_nearly_expired_having: LifeLeft::Percentage(0.25),
            oidc_config_age_check_interval: StdDuration::from_secs(3),
            jwk_set_age_check_interval: StdDuration::from_secs(3),
            max_oidc_config_age: StdDuration::from_secs(60 * 5),
            max_jwk_set_age: StdDuration::from_secs(60 * 5),
            logout_csrf_detection: true,
            nonce_validation: true,
            request_timeout: StdDuration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ValidationOptionsInternal {
    pub(crate) expected_audiences: RwSignal<Option<Vec<String>>>,
    pub(crate) expected_issuers: RwSignal<Option<Vec<String>>>,
}

/// Represents authentication parameters required for initializing the `Auth`
/// structure. These parameters include authentication and token endpoints,
/// client ID, and other related data.
#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub(crate) keycloak_server_url: BaseUrl,
    pub(crate) realm: String,
    pub(crate) client_id: String,
    pub(crate) post_login_redirect_url: Signal<Url>,
    pub(crate) post_logout_redirect_url: Signal<Url>,
    pub(crate) scope: Vec<String>,
    pub(crate) id_token_validation: ValidationOptionsInternal,
    pub(crate) advanced: AdvancedOptions,
}

impl Options {
    /// # Panics
    ///
    /// Panics when `keycloak_server_url` is not usable as a base URL.
    #[track_caller]
    pub(crate) fn new(options: UseKeycloakAuthOptions) -> Self {
        // A `match`, not `unwrap_or_else`: a closure would make the panic report its own location
        // instead of the caller's.
        let keycloak_server_url = match options.keycloak_server_url.expect_base_url() {
            Ok(url) => url,
            Err(err) => panic!(
                "Invalid `keycloak_server_url`, expected the URL of your Keycloak server (e.g. \
                'https://keycloak.example.com'): {}",
                err.current_context()
            ),
        };
        Self {
            keycloak_server_url,
            realm: options.realm,
            client_id: options.client_id,
            post_login_redirect_url: owned(options.post_login_redirect_url),
            post_logout_redirect_url: owned(options.post_logout_redirect_url),
            scope: options.scope,
            id_token_validation: ValidationOptionsInternal {
                expected_audiences: RwSignal::new(options.id_token_validation.expected_audiences),
                expected_issuers: RwSignal::new(options.id_token_validation.expected_issuers),
            },
            advanced: options.advanced,
        }
    }

    pub(crate) fn discovery_endpoint(&self) -> DiscoveryEndpoint {
        let mut url = self.keycloak_server_url.clone();
        // `pop_if_empty` drops the empty segment of a trailing slash (e.g. of "https://host/auth/"),
        // which would otherwise lead to a "//" in the path.
        url.path_segments_mut().pop_if_empty().extend(&[
            "realms",
            &self.realm,
            ".well-known",
            "openid-configuration",
        ]);
        url.into_inner()
    }
}

/// Reads `signal` through a memo owned by the current owner (the one calling `init_keycloak_auth`).
///
/// A memo computes under the owner it was created with, so a signal requiring context (e.g. a
/// derived signal calling `use_url`) stays readable where no reactive owner leads to that context
/// (async tasks, callbacks without owner).
fn owned(signal: Signal<Url>) -> Signal<Url> {
    Signal::from(Memo::new(move |_| signal.get()))
}

#[derive(Debug, Clone)]
pub(crate) struct BaseUrl(Url);

impl BaseUrl {
    pub fn path_segments_mut(&mut self) -> PathSegmentsMut<'_> {
        self.0
            .path_segments_mut()
            .expect("Unreachable. This type is only constructed with base URLs.")
    }

    pub fn into_inner(self) -> Url {
        self.0
    }
}

/// A URL that must be usable as a base URL is a cannot-be-a-base URL.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("'{url}' cannot be a base URL, so no paths can be appended to it.")]
pub struct NotABaseUrlError {
    url: Url,
}

trait UrlExt {
    fn expect_base_url(self) -> Result<BaseUrl, Report<NotABaseUrlError>>;
}

impl UrlExt for Url {
    fn expect_base_url(self) -> Result<BaseUrl, Report<NotABaseUrlError>> {
        if self.cannot_be_a_base() {
            bail!(NotABaseUrlError { url: self });
        }
        Ok(BaseUrl(self))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use assertr::prelude::*;

    use crate::LifeLeft;

    mod life_left {
        use super::*;

        #[test]
        fn nearly_expired_can_handle_zero_lifetime_when_computing_percentage() {
            let ll = LifeLeft::Percentage(0.25);
            let result = ll.nearly_expired(Duration::ZERO, Duration::from_secs(10));
            assert_that!(result).is_true();
        }

        #[test]
        fn percentage_not_expired_when_plenty_of_time_left() {
            let ll = LifeLeft::Percentage(0.25);
            // 60 min lifetime, 30 min left = 50% > 25%
            let result = ll.nearly_expired(Duration::from_secs(3600), Duration::from_secs(1800));
            assert_that!(result).is_false();
        }

        #[test]
        fn percentage_expired_when_little_time_left() {
            let ll = LifeLeft::Percentage(0.25);
            // 60 min lifetime, 10 min left = ~16.7% < 25%
            let result = ll.nearly_expired(Duration::from_secs(3600), Duration::from_secs(600));
            assert_that!(result).is_true();
        }

        #[test]
        fn percentage_boundary_at_exactly_threshold() {
            let ll = LifeLeft::Percentage(0.25);
            // 100s lifetime, 25s left = exactly 25% => <=, so it's "nearly expired"
            let result = ll.nearly_expired(Duration::from_secs(100), Duration::from_secs(25));
            assert_that!(result).is_true();
        }

        #[test]
        fn duration_not_expired_when_plenty_of_time_left() {
            let ll = LifeLeft::Duration(Duration::from_secs(60));
            let result = ll.nearly_expired(Duration::from_secs(3600), Duration::from_secs(120));
            assert_that!(result).is_false();
        }

        #[test]
        fn duration_expired_when_little_time_left() {
            let ll = LifeLeft::Duration(Duration::from_secs(60));
            let result = ll.nearly_expired(Duration::from_secs(3600), Duration::from_secs(30));
            assert_that!(result).is_true();
        }

        #[test]
        fn duration_boundary_at_exactly_threshold() {
            let ll = LifeLeft::Duration(Duration::from_secs(60));
            let result = ll.nearly_expired(Duration::from_secs(3600), Duration::from_secs(60));
            assert_that!(result).is_true();
        }

        #[test]
        fn zero_time_left_is_always_nearly_expired() {
            let percentage = LifeLeft::Percentage(0.25);
            assert_that!(percentage.nearly_expired(Duration::from_secs(100), Duration::ZERO))
                .is_true();

            let duration = LifeLeft::Duration(Duration::from_secs(60));
            assert_that!(duration.nearly_expired(Duration::from_secs(100), Duration::ZERO))
                .is_true();
        }
    }

    mod options {
        use assertr::prelude::*;
        use leptos::prelude::Signal;
        use url::Url;

        use crate::{
            AdvancedOptions, IdTokenValidationOptions, UseKeycloakAuthOptions, config::Options,
        };

        fn options(keycloak_server_url: &str) -> UseKeycloakAuthOptions {
            let url = Url::parse("http://localhost:3000").expect("valid url");
            UseKeycloakAuthOptions {
                keycloak_server_url: Url::parse(keycloak_server_url).expect("valid url"),
                realm: "test-realm".to_owned(),
                client_id: "test-client".to_owned(),
                post_login_redirect_url: Signal::stored(url.clone()),
                post_logout_redirect_url: Signal::stored(url),
                scope: vec![],
                id_token_validation: IdTokenValidationOptions {
                    expected_audiences: None,
                    expected_issuers: None,
                },
                advanced: AdvancedOptions::default(),
            }
        }

        #[test]
        fn new_panics_with_clear_message_when_keycloak_server_url_is_not_a_base_url() {
            assert_that!(|| Options::new(options("mailto:admin@example.com")))
                .panics()
                .message()
                .is_equal_to(
                    "Invalid `keycloak_server_url`, expected the URL of your Keycloak server (e.g. 'https://keycloak.example.com'): 'mailto:admin@example.com' cannot be a base URL, so no paths can be appended to it.",
                );
        }

        #[test]
        fn discovery_endpoint_ignores_trailing_slash_of_keycloak_server_url() {
            for (keycloak_server_url, expected) in [
                (
                    "http://localhost:8443",
                    "http://localhost:8443/realms/test-realm/.well-known/openid-configuration",
                ),
                (
                    "http://localhost:8443/",
                    "http://localhost:8443/realms/test-realm/.well-known/openid-configuration",
                ),
                (
                    "http://localhost:8443/auth",
                    "http://localhost:8443/auth/realms/test-realm/.well-known/openid-configuration",
                ),
                (
                    "http://localhost:8443/auth/",
                    "http://localhost:8443/auth/realms/test-realm/.well-known/openid-configuration",
                ),
            ] {
                let options = Options::new(options(keycloak_server_url));
                assert_that!(options.discovery_endpoint().as_str()).is_equal_to(expected);
            }
        }
    }

    mod advanced_options {
        use std::time::Duration;

        use assertr::prelude::*;

        use crate::AdvancedOptions;

        #[test]
        fn default_request_timeout_is_30_seconds() {
            let opts = AdvancedOptions::default();
            assert_that!(opts.request_timeout).is_equal_to(Duration::from_secs(30));
        }
    }
}
