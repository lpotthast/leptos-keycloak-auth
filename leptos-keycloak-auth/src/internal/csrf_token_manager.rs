//! Per-tab logout CSRF token issuance and cross-tab validation via `localStorage`.

use std::collections::VecDeque;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::csrf_token::CsrfToken;

/// Maximum number of active logout CSRF tokens retained in `localStorage` across open tabs.
const MAX_VALID_LOGOUT_TOKENS: usize = 64;

/// `localStorage` key storing the bounded set of valid logout CSRF tokens shared across tabs.
#[cfg(not(feature = "ssr"))]
const VALID_LOGOUT_TOKENS_STORAGE_KEY: &str = "leptos_keycloak_auth__valid_logout_tokens";

/// Legacy `localStorage` key used by versions prior to `0.14.2` for a single logout CSRF token.
///
/// Checked once as a fallback on a validation miss and removed when consumed so an in-flight
/// logout initiated from a pre-upgrade tab does not trigger a false-positive suspicious logout
/// warning after deploying `0.14.2`.
#[cfg(not(feature = "ssr"))]
const LEGACY_LOGOUT_TOKEN_STORAGE_KEY: &str = "leptos_keycloak_auth__logout_token";

/// Bounded ring buffer of recently issued logout CSRF tokens stored in `localStorage`.
///
/// Each tab holds its own outgoing token in memory and registers it in this shared set so
/// concurrent logouts across tabs and logout links opened in a new tab all validate without
/// racing on one shared token, while avoiding `sessionStorage` (which Chrome can serve stale from
/// its back/forward cache).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ValidLogoutTokens {
    tokens: VecDeque<CsrfToken>,
}

impl ValidLogoutTokens {
    fn contains(&self, token: &str) -> bool {
        !token.is_empty()
            && self
                .tokens
                .iter()
                .any(|existing| existing.as_str() == token)
    }

    fn register(&mut self, token: CsrfToken) {
        if self.contains(token.as_str()) {
            return;
        }
        while self.tokens.len() >= MAX_VALID_LOGOUT_TOKENS {
            self.tokens.pop_front();
        }
        self.tokens.push_back(token);
    }

    fn consume(&mut self, received: &str) -> bool {
        if received.is_empty() {
            return false;
        }
        let Some(index) = self
            .tokens
            .iter()
            .position(|existing| existing.as_str() == received)
        else {
            return false;
        };
        self.tokens.remove(index);
        true
    }

    fn remove(&mut self, token: &str) {
        self.tokens.retain(|existing| existing.as_str() != token);
    }
}

#[derive(Debug, Clone, Default)]
struct InMemoryLogoutTokens {
    valid: ValidLogoutTokens,
    legacy: Option<CsrfToken>,
}

/// Synchronous backing store for [`ValidLogoutTokens`].
///
/// Reading and writing `localStorage` synchronously avoids reactive storage-event races where a
/// deferred `set_item` microtask resurrects a token that the logout callback already consumed.
#[derive(Clone, Copy, Debug)]
enum ValidTokensStore {
    #[cfg(not(feature = "ssr"))]
    LocalStorage,
    #[cfg_attr(
        not(any(feature = "ssr", test)),
        expect(
            dead_code,
            reason = "Used under SSR and in native unit tests without browser localStorage."
        )
    )]
    InMemory(RwSignal<InMemoryLogoutTokens>),
}

impl ValidTokensStore {
    fn update<R>(&self, f: impl FnOnce(&mut ValidLogoutTokens) -> R) -> R {
        match self {
            #[cfg(not(feature = "ssr"))]
            Self::LocalStorage => {
                let mut tokens = read_valid_tokens_from_local_storage();
                let result = f(&mut tokens);
                write_valid_tokens_to_local_storage(&tokens);
                result
            }
            Self::InMemory(signal) => {
                let mut state = signal.get_untracked();
                let result = f(&mut state.valid);
                signal.set(state);
                result
            }
        }
    }

    fn update_if<R>(&self, f: impl FnOnce(&mut ValidLogoutTokens) -> (bool, R)) -> R {
        match self {
            #[cfg(not(feature = "ssr"))]
            Self::LocalStorage => {
                let mut tokens = read_valid_tokens_from_local_storage();
                let (changed, result) = f(&mut tokens);
                if changed {
                    write_valid_tokens_to_local_storage(&tokens);
                }
                result
            }
            Self::InMemory(signal) => {
                let mut state = signal.get_untracked();
                let (changed, result) = f(&mut state.valid);
                if changed {
                    signal.set(state);
                }
                result
            }
        }
    }

    fn consume_legacy(&self, received: &str) -> bool {
        if received.is_empty() {
            return false;
        }
        match self {
            #[cfg(not(feature = "ssr"))]
            Self::LocalStorage => consume_legacy_token_from_local_storage(received),
            Self::InMemory(signal) => {
                let mut state = signal.get_untracked();
                if state
                    .legacy
                    .as_ref()
                    .is_some_and(|token| token.as_str() == received)
                {
                    state.legacy = None;
                    signal.set(state);
                    true
                } else {
                    false
                }
            }
        }
    }
}

#[cfg(not(feature = "ssr"))]
fn browser_local_storage(operation: &str) -> Option<leptos::web_sys::Storage> {
    match window().local_storage() {
        Ok(Some(storage)) => Some(storage),
        Ok(None) => {
            tracing::error!("Browser localStorage is unavailable when {operation}.");
            None
        }
        Err(err) => {
            tracing::error!(?err, "Failed to access localStorage when {operation}.");
            None
        }
    }
}

#[cfg(not(feature = "ssr"))]
fn read_valid_tokens_from_local_storage() -> ValidLogoutTokens {
    let Some(storage) = browser_local_storage("reading logout CSRF tokens") else {
        return ValidLogoutTokens::default();
    };

    let raw = match storage.get_item(VALID_LOGOUT_TOKENS_STORAGE_KEY) {
        Ok(Some(raw)) => raw,
        Ok(None) => return ValidLogoutTokens::default(),
        Err(err) => {
            tracing::error!(
                ?err,
                "Failed to read '{}' from localStorage.",
                VALID_LOGOUT_TOKENS_STORAGE_KEY
            );
            return ValidLogoutTokens::default();
        }
    };

    match serde_json::from_str::<ValidLogoutTokens>(&raw) {
        Ok(tokens) => tokens,
        Err(err) => {
            tracing::debug!(
                ?err,
                "Stored '{}' data could not be decoded. Resetting valid logout token set.",
                VALID_LOGOUT_TOKENS_STORAGE_KEY
            );
            ValidLogoutTokens::default()
        }
    }
}

#[cfg(not(feature = "ssr"))]
fn write_valid_tokens_to_local_storage(tokens: &ValidLogoutTokens) {
    let Some(storage) = browser_local_storage("writing logout CSRF tokens") else {
        return;
    };

    let encoded = match serde_json::to_string(tokens) {
        Ok(encoded) => encoded,
        Err(err) => {
            tracing::error!(?err, "Failed to serialize valid logout CSRF tokens.");
            return;
        }
    };

    if let Err(err) = storage.set_item(VALID_LOGOUT_TOKENS_STORAGE_KEY, &encoded) {
        tracing::error!(
            ?err,
            "Failed to persist '{}' to localStorage.",
            VALID_LOGOUT_TOKENS_STORAGE_KEY
        );
    }
}

#[cfg(not(feature = "ssr"))]
fn consume_legacy_token_from_local_storage(received: &str) -> bool {
    let Some(storage) = browser_local_storage("checking legacy logout CSRF token") else {
        return false;
    };

    let raw = match storage.get_item(LEGACY_LOGOUT_TOKEN_STORAGE_KEY) {
        Ok(Some(raw)) => raw,
        Ok(None) => return false,
        Err(err) => {
            tracing::error!(
                ?err,
                "Failed to read '{}' from localStorage.",
                LEGACY_LOGOUT_TOKEN_STORAGE_KEY
            );
            return false;
        }
    };

    let matched = match serde_json::from_str::<Option<CsrfToken>>(&raw) {
        Ok(Some(legacy)) if legacy.as_str() == received => true,
        Ok(Some(_)) => return false,
        Ok(None) => false,
        Err(err) => {
            tracing::debug!(
                ?err,
                "Stored '{}' data could not be decoded. Removing legacy logout token entry.",
                LEGACY_LOGOUT_TOKEN_STORAGE_KEY
            );
            false
        }
    };

    if let Err(err) = storage.remove_item(LEGACY_LOGOUT_TOKEN_STORAGE_KEY) {
        tracing::error!(
            ?err,
            "Failed to remove '{}' from localStorage.",
            LEGACY_LOGOUT_TOKEN_STORAGE_KEY
        );
    }

    matched
}

/// Manages CSRF tokens for operations to detect CSRF attacks.
///
/// This enables detection of CSRF logout attacks. Note though that such attacks cannot be prevented
/// (Keycloak will process the logout before returning control to the application).
///
/// # Internal Use
/// This is an internal component exposed via the `internals` feature flag for advanced
/// use cases like testing or debugging.
#[derive(Clone, Copy, Debug)]
pub struct CsrfTokenManager {
    /// The outgoing logout token for the current tab.
    logout_token: Signal<CsrfToken>,

    /// Setter for the current tab's outgoing logout token.
    set_logout_token: Callback<CsrfToken>,

    /// Bounded set of valid logout tokens shared across tabs through `localStorage`.
    valid_tokens: ValidTokensStore,
}

impl CsrfTokenManager {
    /// Create a new CSRF manager.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(not(feature = "ssr"))]
        let valid_tokens = ValidTokensStore::LocalStorage;
        #[cfg(feature = "ssr")]
        let valid_tokens =
            ValidTokensStore::InMemory(RwSignal::new(InMemoryLogoutTokens::default()));

        let initial_token = CsrfToken::new();
        let (logout_token, set_logout_token) = signal(initial_token.clone());

        valid_tokens.update(|tokens| tokens.register(initial_token));

        Self {
            logout_token: logout_token.into(),
            set_logout_token: Callback::new(move |new| set_logout_token.set(new)),
            valid_tokens,
        }
    }

    #[must_use]
    pub fn logout_token(&self) -> Signal<CsrfToken> {
        self.logout_token
    }

    /// Validates that a received logout CSRF token matches an active issued token and consumes it
    /// so it cannot be replayed.
    ///
    /// # Parameters
    /// - `received_token`: The `state` parameter received in the logout callback.
    ///
    /// # Returns
    /// - `true` if the token matched an active issued token (which is now consumed).
    /// - `false` if no token was present or the token did not match any active token.
    #[must_use]
    pub fn validate_logout_token(&self, received_token: Option<&str>) -> bool {
        let Some(received_token) = received_token else {
            tracing::warn!(
                "Logout CSRF token validation failed. No token was present in logout response. User was logged out via potential CSRF attack."
            );
            return false;
        };

        if received_token.is_empty() {
            tracing::warn!(
                "Logout CSRF token validation failed. Received token does not match any active logout token. User was logged out via potential CSRF attack."
            );
            return false;
        }

        // Constant-time comparison is unnecessary here because attackers have no way to
        // repeatedly probe without triggering a full logout redirect and rotating active
        // tokens.
        let matched = self.valid_tokens.update_if(|tokens| {
            let is_valid = tokens.consume(received_token);
            (is_valid, is_valid)
        });
        if matched {
            tracing::trace!("Validation of the logout CSRF token succeeded.");
            return true;
        }

        if self.valid_tokens.consume_legacy(received_token) {
            tracing::trace!(
                "Validation of the logout CSRF token succeeded using the legacy storage entry."
            );
            return true;
        }

        tracing::warn!(
            "Logout CSRF token validation failed. Received token does not match any active logout token. User was logged out via potential CSRF attack."
        );
        false
    }

    pub fn regenerate(&self) {
        let previous = self.logout_token.get_untracked();
        let next = CsrfToken::new();

        self.valid_tokens.update(|tokens| {
            tokens.remove(previous.as_str());
            tokens.register(next.clone());
        });

        self.set_logout_token.run(next);
    }

    /// Rotates this tab's outgoing logout token if another tab already consumed or evicted it.
    pub(crate) fn ensure_active_token(&self) {
        let current = self.logout_token.get_untracked();
        let replacement = self.valid_tokens.update_if(|tokens| {
            if tokens.contains(current.as_str()) {
                (false, None)
            } else {
                let next = CsrfToken::new();
                tokens.register(next.clone());
                (true, Some(next))
            }
        });
        if let Some(next) = replacement {
            self.set_logout_token.run(next);
        }
    }
}

impl Default for CsrfTokenManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use assertr::prelude::*;

    use super::*;

    fn make_tab(valid_tokens: ValidTokensStore) -> CsrfTokenManager {
        let initial = CsrfToken::new();
        let (logout_token, set_logout_token) = signal(initial.clone());

        valid_tokens.update(|tokens| tokens.register(initial));

        CsrfTokenManager {
            logout_token: logout_token.into(),
            set_logout_token: Callback::new(move |new| set_logout_token.set(new)),
            valid_tokens,
        }
    }

    fn cut_pair() -> (CsrfTokenManager, CsrfTokenManager) {
        let valid_tokens =
            ValidTokensStore::InMemory(RwSignal::new(InMemoryLogoutTokens::default()));
        (make_tab(valid_tokens), make_tab(valid_tokens))
    }

    fn cut() -> CsrfTokenManager {
        let valid_tokens =
            ValidTokensStore::InMemory(RwSignal::new(InMemoryLogoutTokens::default()));
        make_tab(valid_tokens)
    }

    fn cut_with_legacy(legacy: CsrfToken) -> CsrfTokenManager {
        let valid_tokens = ValidTokensStore::InMemory(RwSignal::new(InMemoryLogoutTokens {
            valid: ValidLogoutTokens::default(),
            legacy: Some(legacy),
        }));
        make_tab(valid_tokens)
    }

    #[test]
    fn validate_correct_logout_token() {
        // Arrange
        let manager = cut();
        let token = manager.logout_token().get_untracked();

        // Act
        let valid = manager.validate_logout_token(Some(token.as_str()));

        // Assert
        assert_that!(valid).is_true();
    }

    #[test]
    fn validate_no_logout_token() {
        // Arrange
        let manager = cut();

        // Act
        let valid = manager.validate_logout_token(None);

        // Assert
        assert_that!(valid).is_false();
    }

    #[test]
    fn validate_unknown_logout_token() {
        // Arrange
        let manager = cut();

        // Act
        let valid = manager.validate_logout_token(Some("some_unknown_token"));

        // Assert
        assert_that!(valid).is_false();
    }

    #[test]
    fn validate_consumes_token_preventing_replay() {
        // Arrange
        let manager = cut();
        let token = manager.logout_token().get_untracked();

        // Act
        let first = manager.validate_logout_token(Some(token.as_str()));
        let replay = manager.validate_logout_token(Some(token.as_str()));

        // Assert
        assert_that!(first).is_true();
        assert_that!(replay).is_false();
    }

    #[test]
    fn regenerate_creates_new_logout_token() {
        // Arrange
        let manager = cut();
        let initial_token = manager.logout_token().get_untracked();

        // Act
        let initial_valid = manager.validate_logout_token(Some(initial_token.as_str()));
        manager.regenerate();
        let new_token = manager.logout_token().get_untracked();
        let old_still_valid = manager.validate_logout_token(Some(initial_token.as_str()));
        let new_valid = manager.validate_logout_token(Some(new_token.as_str()));

        // Assert
        assert_that!(initial_valid).is_true();
        assert_that!(old_still_valid).is_false();
        assert_that!(new_valid).is_true();
        assert_that!(initial_token).is_not_equal_to(&new_token);
    }

    #[test]
    fn concurrent_tabs_validate_independent_logout_tokens_without_race() {
        // Arrange
        let (tab_a, tab_b) = cut_pair();
        let token_a = tab_a.logout_token().get_untracked();
        let token_b = tab_b.logout_token().get_untracked();

        // Act
        let a_valid = tab_a.validate_logout_token(Some(token_a.as_str()));
        tab_a.regenerate();
        let b_valid = tab_b.validate_logout_token(Some(token_b.as_str()));
        tab_b.regenerate();

        // Assert
        assert_that!(token_a).is_not_equal_to(&token_b);
        assert_that!(a_valid).is_true();
        assert_that!(b_valid).is_true();
    }

    #[test]
    fn valid_logout_tokens_deduplicates_and_evicts_oldest_past_cap() {
        // Arrange
        let mut set = ValidLogoutTokens::default();
        let first = CsrfToken::new();
        set.register(first.clone());
        set.register(first.clone());
        let dup_len = set.tokens.len();

        // Act
        let mut latest = first.clone();
        for _ in 0..MAX_VALID_LOGOUT_TOKENS {
            latest = CsrfToken::new();
            set.register(latest.clone());
        }

        // Assert
        assert_that!(dup_len).is_equal_to(1);
        assert_that!(set.tokens).has_length(MAX_VALID_LOGOUT_TOKENS);
        assert_that!(set.consume(first.as_str())).is_false();
        assert_that!(set.consume(latest.as_str())).is_true();
    }

    #[test]
    fn validate_empty_logout_token_is_rejected() {
        // Arrange
        let manager = cut();

        // Act
        let valid = manager.validate_logout_token(Some(""));

        // Assert
        assert_that!(valid).is_false();
    }

    #[test]
    fn ensure_active_token_rotates_only_when_consumed_by_another_tab() {
        // Arrange
        let (tab_a, tab_b) = cut_pair();
        let initial_a = tab_a.logout_token().get_untracked();

        // Act
        tab_a.ensure_active_token();
        let after_noop = tab_a.logout_token().get_untracked();
        let consumed_by_b = tab_b.validate_logout_token(Some(initial_a.as_str()));
        tab_a.ensure_active_token();
        let rotated_a = tab_a.logout_token().get_untracked();
        let rotated_valid = tab_a.validate_logout_token(Some(rotated_a.as_str()));

        // Assert
        assert_that!(after_noop).is_equal_to(&initial_a);
        assert_that!(consumed_by_b).is_true();
        assert_that!(rotated_a).is_not_equal_to(&initial_a);
        assert_that!(rotated_valid).is_true();
    }

    #[test]
    fn validate_accepts_and_consumes_legacy_token_once() {
        // Arrange
        let legacy = CsrfToken::new();
        let manager = cut_with_legacy(legacy.clone());
        let current = manager.logout_token().get_untracked();

        // Act
        let unknown_rejected = manager.validate_logout_token(Some("unrelated-token"));
        let current_valid = manager.validate_logout_token(Some(current.as_str()));
        let legacy_first = manager.validate_logout_token(Some(legacy.as_str()));
        let legacy_replay = manager.validate_logout_token(Some(legacy.as_str()));

        // Assert
        assert_that!(unknown_rejected).is_false();
        assert_that!(current_valid).is_true();
        assert_that!(legacy_first).is_true();
        assert_that!(legacy_replay).is_false();
    }
}
