//! Browser integration tests for callback history cleanup, invalid-token logout callbacks,
//! multi-tab and legacy logout CSRF validation, fresh-login validation error handling, and
//! expired cached ID token refreshes.

use std::time::Duration;

use assertr::prelude::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use browser_test::browser_test;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rootcause::Report;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;

use crate::{
    PASSWORD, USERNAME,
    pages::{Page, keycloak_login::KeycloakLogin, my_account::MyAccount, root::Root},
};

/// RFC 8037 Appendix A.1 Ed25519 public test vector key used only to sign a synthetic expired ID
/// token in browser tests.
const TEST_ED25519_KID: &str = "test-expired-id-token-key";
const TEST_ED25519_PRIVATE_SEED_B64URL: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const TEST_ED25519_PUBLIC_X_B64URL: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Callback query parameters are replaced in browser history, logout callbacks with invalid local
/// tokens do not loop or trigger false-positive suspicious logout warnings, concurrent, new-tab,
/// and pre-upgrade legacy logouts validate cleanly across tabs, fresh-login validation errors stay
/// visible without being bypassed by automatic token refreshes, and expired cached ID tokens with
/// a valid refresh token recover via refresh instead of ending the session.
#[browser_test]
pub async fn session_edge_cases(page: &Page<'_>) -> Result<(), Report> {
    let root = Root { page: *page };
    let my_account = MyAccount { page: *page };

    root.goto().await;
    root.wait_for_navigation().await;
    let keycloak = KeycloakLogin {
        page: *page,
        keycloak_server_url: root.read_keycloak_server_url().await,
    };

    verify_callback_history_replace(&root, &my_account, &keycloak).await;
    verify_logout_with_invalid_cached_token(&my_account, &keycloak).await;
    verify_multi_tab_and_new_tab_logout(&my_account, &keycloak).await;
    verify_legacy_logout_csrf_token_upgrade(&my_account).await;
    verify_fresh_login_nonce_error_stays_visible(&my_account, &keycloak).await;
    verify_expired_cached_id_token_refreshes_session(&my_account, &keycloak).await;

    Ok(())
}

async fn verify_callback_history_replace(
    root: &Root<'_>,
    my_account: &MyAccount<'_>,
    keycloak: &KeycloakLogin<'_>,
) {
    let page = my_account.page;

    root.click_my_account().await;
    my_account.expect_not_authenticated().await;
    my_account.click_login().await;
    keycloak.wait_for_navigation().await;
    let history_len_on_keycloak = history_length(&page).await;
    keycloak.sign_in(USERNAME, PASSWORD).await;
    my_account.wait_for_navigation().await;
    my_account.expect_authenticated().await;
    my_account.wait_for_clean_url().await;
    // Cleanup replaced the callback entry in place instead of pushing a second `/my-account` entry.
    assert_that!(history_length(&page).await).is_equal_to(history_len_on_keycloak + 1);

    // Back after login leaves the callback entry behind (never replaying `/?code=...`).
    page.back().await;
    my_account.wait_for_navigation().await;
    my_account.wait_for_clean_url().await;
    my_account.expect_authenticated().await;

    // Navigate to root to clear forward history from the login back-check before measuring
    // `history.length` across logout callback cleanup.
    root.goto().await;
    root.wait_for_navigation().await;
    root.click_my_account().await;
    my_account.expect_authenticated().await;
    let history_len_before_logout = history_length(&page).await;
    my_account.click_logout().await;
    my_account.wait_for_navigation().await;
    my_account.expect_not_authenticated().await;
    my_account.wait_for_clean_url().await;
    my_account.expect_no_suspicious_logout_modal().await;
    assert_that!(history_length(&page).await).is_equal_to(history_len_before_logout + 1);

    page.back().await;
    my_account.wait_for_navigation().await;
    let url_after_logout_back = page
        .driver()
        .current_url()
        .await
        .expect("Reading URL after logout back");
    assert_that!(url_after_logout_back.query().unwrap_or_default())
        .does_not_contain("destroy_session=");
    my_account.expect_no_suspicious_logout_modal().await;

    // Navigate to root to clear forward history from the logout back-check before verifying that
    // the error callback replaces its own history entry in place.
    root.goto().await;
    root.wait_for_navigation().await;
    let history_len_before_error = history_length(&page).await;
    page.goto_path("/my-account?error=access_denied&error_description=cancelled")
        .await;
    my_account.wait_for_clean_url().await;
    my_account.expect_not_authenticated().await;
    my_account
        .expect_debug_state_contains("access_denied")
        .await;
    assert_that!(history_length(&page).await).is_equal_to(history_len_before_error + 1);
    page.back().await;
    root.wait_for_navigation().await;
    let url_after_error_back = page
        .driver()
        .current_url()
        .await
        .expect("Reading URL after error back");
    assert_that!(url_after_error_back.query().unwrap_or_default()).does_not_contain("error=");
}

async fn verify_logout_with_invalid_cached_token(
    my_account: &MyAccount<'_>,
    keycloak: &KeycloakLogin<'_>,
) {
    let page = my_account.page;

    my_account.goto().await;
    my_account.expect_not_authenticated().await;
    log_in(my_account, keycloak).await;
    my_account.expect_authenticated().await;
    let logout_url = my_account.read_logout_url().await;

    // Corrupt the stored `id_token` after capturing the valid `logout_url` so Keycloak accepts
    // `id_token_hint` while client-side ID token validation deterministically fails regardless of
    // refresh timing.
    page.driver()
        .execute(
            r#"
            const raw = localStorage.getItem("leptos_keycloak_auth__token");
            const data = JSON.parse(raw);
            data.id_token = "corrupted.id.token";
            localStorage.setItem("leptos_keycloak_auth__token", JSON.stringify(data));
            "#,
            vec![],
        )
        .await
        .expect("Corrupting cached id_token in localStorage");
    page.goto_url(&logout_url).await;
    my_account.wait_for_navigation().await;
    my_account.expect_not_authenticated().await;
    my_account.wait_for_clean_url().await;
    my_account.expect_no_suspicious_logout_modal().await;
}

async fn verify_multi_tab_and_new_tab_logout(
    my_account: &MyAccount<'_>,
    keycloak: &KeycloakLogin<'_>,
) {
    let page = my_account.page;
    let driver = page.driver();

    log_in(my_account, keycloak).await;
    my_account.expect_authenticated().await;

    let tab_a = driver.window().await.expect("Reading Tab A handle");
    let logout_url_a = my_account.read_logout_url().await;

    let tab_b = driver.new_tab().await.expect("Opening Tab B");
    driver
        .switch_to_window(tab_b.clone())
        .await
        .expect("Switching to Tab B");
    my_account.goto().await;
    my_account.expect_authenticated().await;
    let logout_url_b = my_account.read_logout_url().await;
    assert_that!(logout_url_a).is_not_equal_to(&logout_url_b);

    driver
        .switch_to_window(tab_a.clone())
        .await
        .expect("Switching back to Tab A");
    page.goto_url(&logout_url_a).await;
    my_account.wait_for_navigation().await;
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;

    driver
        .switch_to_window(tab_b)
        .await
        .expect("Switching to Tab B for logout");
    page.goto_url(&logout_url_b).await;
    my_account.wait_for_navigation().await;
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;
    page.expect_healthy().await;
    driver.close_window().await.expect("Closing Tab B");

    // Replaying an already-consumed CSRF state triggers the suspicious logout warning.
    driver
        .switch_to_window(tab_a.clone())
        .await
        .expect("Switching to Tab A for replay check");
    let consumed_state = extract_state_param(&logout_url_a);
    page.goto_path(&format!(
        "/my-account?destroy_session=true&state={consumed_state}"
    ))
    .await;
    my_account.wait_for_clean_url().await;
    my_account.dismiss_suspicious_logout_modal().await;

    // Opening Tab A's logout URL in a new Tab C validates cleanly, and after Tab C logs back in,
    // Tab A rotates its consumed token automatically so Tab A's next logout also succeeds.
    log_in(my_account, keycloak).await;
    my_account.expect_authenticated().await;
    let logout_url_a_first = my_account.read_logout_url().await;

    let tab_c = driver.new_tab().await.expect("Opening Tab C");
    driver
        .switch_to_window(tab_c.clone())
        .await
        .expect("Switching to Tab C");
    page.goto_url(&logout_url_a_first).await;
    my_account.wait_for_navigation().await;
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;

    log_in(my_account, keycloak).await;
    my_account.expect_authenticated().await;
    page.expect_healthy().await;
    driver.close_window().await.expect("Closing Tab C");

    driver
        .switch_to_window(tab_a)
        .await
        .expect("Returning to Tab A after cross-tab re-login");
    my_account.expect_authenticated().await;
    let logout_url_a_rotated = my_account.read_logout_url().await;
    assert_that!(extract_state_param(&logout_url_a_rotated))
        .is_not_equal_to(extract_state_param(&logout_url_a_first));
    my_account.click_logout().await;
    my_account.wait_for_navigation().await;
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;
}

async fn verify_fresh_login_nonce_error_stays_visible(
    my_account: &MyAccount<'_>,
    keycloak: &KeycloakLogin<'_>,
) {
    let page = my_account.page;
    let driver = page.driver();

    my_account.expect_not_authenticated().await;
    let tab_a = driver.window().await.expect("Reading Tab A handle");

    // Keep a second tab open while Tab A receives an unverified fresh-login token so we prove
    // Tab B never observes the invalid token through `localStorage` or calls `end_session()`.
    let tab_b = driver.new_tab().await.expect("Opening background Tab B");
    driver
        .switch_to_window(tab_b.clone())
        .await
        .expect("Switching to background Tab B");
    my_account.goto().await;
    my_account.expect_not_authenticated().await;

    driver
        .switch_to_window(tab_a.clone())
        .await
        .expect("Switching back to Tab A");
    let login_url = my_account.read_login_url().await;

    // Replace the stored nonce after reading `login_url` so the freshly exchanged ID token fails
    // with `NonceMismatch`.
    driver
        .execute(
            r#"localStorage.setItem("leptos_keycloak_auth__nonce", JSON.stringify({"nonce":"mismatched-nonce"}));"#,
            vec![],
        )
        .await
        .expect("Tampering with nonce before fresh login");
    page.goto_url(&login_url).await;
    keycloak.wait_for_navigation().await;
    keycloak.sign_in(USERNAME, PASSWORD).await;

    my_account.wait_for_navigation().await;
    my_account.wait_for_clean_url().await;
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;
    // Keep checking past the test realm's 5-second access token lifespan to verify `TokenManager`
    // does not auto-refresh the rejected token and Tab B does not wipe the session.
    my_account
        .expect_debug_state_consistently_contains(
            "The nonce of the ID token does not match the expected nonce.",
            Duration::from_secs(6),
        )
        .await;
    my_account.expect_not_authenticated().await;

    driver
        .switch_to_window(tab_b.clone())
        .await
        .expect("Switching to background Tab B to verify it stayed unaffected");
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;

    // Retrying login from the kept error state uses the current stored nonce, validates cleanly,
    // and promotes the verified token to `localStorage` so Tab B authenticates too.
    driver
        .switch_to_window(tab_a.clone())
        .await
        .expect("Switching back to Tab A for retry login");
    my_account.click_login().await;
    my_account.expect_authenticated().await;
    my_account.wait_for_clean_url().await;
    my_account.expect_no_suspicious_logout_modal().await;

    driver
        .switch_to_window(tab_b)
        .await
        .expect("Switching to Tab B after Tab A validated");
    my_account.expect_authenticated().await;
    page.expect_healthy().await;
    driver
        .close_window()
        .await
        .expect("Closing background Tab B");
    driver
        .switch_to_window(tab_a)
        .await
        .expect("Returning to Tab A");
}

async fn verify_legacy_logout_csrf_token_upgrade(my_account: &MyAccount<'_>) {
    let page = my_account.page;
    let driver = page.driver();
    let legacy_token = "legacy-0-14-1-logout-csrf-token";

    // Seed the legacy `0.14.1` single-token `localStorage` entry so a logout callback initiated
    // before upgrading to `0.14.2` validates once and cleans up the old key.
    driver
        .execute(
            r#"localStorage.setItem("leptos_keycloak_auth__logout_token", JSON.stringify({ csrf_token: arguments[0] }));"#,
            vec![json!(legacy_token)],
        )
        .await
        .expect("Seeding legacy logout CSRF token");

    page.goto_path(&format!(
        "/my-account?destroy_session=true&state={legacy_token}"
    ))
    .await;
    my_account.wait_for_clean_url().await;
    my_account.expect_not_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;

    let remaining_legacy: Option<String> = driver
        .execute(
            r#"return localStorage.getItem("leptos_keycloak_auth__logout_token");"#,
            vec![],
        )
        .await
        .expect("Checking legacy logout CSRF key removal")
        .convert()
        .expect("Decoding legacy logout CSRF key");
    assert_that!(remaining_legacy).is_none();

    // Replaying the consumed legacy token must trigger the suspicious logout warning.
    page.goto_path(&format!(
        "/my-account?destroy_session=true&state={legacy_token}"
    ))
    .await;
    my_account.wait_for_clean_url().await;
    my_account.dismiss_suspicious_logout_modal().await;
}

async fn verify_expired_cached_id_token_refreshes_session(
    my_account: &MyAccount<'_>,
    keycloak: &KeycloakLogin<'_>,
) {
    let page = my_account.page;
    let driver = page.driver();

    // Start from a fresh Keycloak SSO session so the refresh token stays well within the test
    // realm's 20-second maximum lifespan.
    my_account.click_logout().await;
    my_account.expect_not_authenticated().await;
    log_in(my_account, keycloak).await;
    my_account.expect_authenticated().await;

    let stored_token_raw: String = driver
        .execute(
            r#"return localStorage.getItem("leptos_keycloak_auth__token");"#,
            vec![],
        )
        .await
        .expect("Reading stored token from localStorage")
        .convert()
        .expect("Decoding stored token JSON string");
    let stored_token: Value =
        serde_json::from_str(&stored_token_raw).expect("Parsing stored token JSON");
    let original_id_token = stored_token["id_token"]
        .as_str()
        .expect("Stored token should contain id_token");

    let expired_id_token = build_expired_id_token_from(original_id_token);
    let now = OffsetDateTime::now_utc();
    let time_received = now
        .format(&Rfc3339)
        .expect("Formatting time_received as RFC 3339");
    // Push `access_token_expires_at` far enough into the future that `TokenManager`'s own
    // access-token expiry check does not fire, proving ID-token expiration handling itself
    // triggers the refresh instead of calling `end_session()`.
    let future_access_expiry = (now + time::Duration::seconds(300))
        .format(&Rfc3339)
        .expect("Formatting access_token_expires_at as RFC 3339");
    let test_jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": TEST_ED25519_KID,
        "x": TEST_ED25519_PUBLIC_X_B64URL,
    });

    driver
        .execute(
            r#"
            const jwkEntry = JSON.parse(localStorage.getItem("leptos_keycloak_auth__jwk_set"));
            jwkEntry.jwk_set.keys.push(arguments[0]);
            localStorage.setItem("leptos_keycloak_auth__jwk_set", JSON.stringify(jwkEntry));

            const token = JSON.parse(localStorage.getItem("leptos_keycloak_auth__token"));
            token.id_token = arguments[1];
            token.time_received = arguments[2];
            token.access_token_expires_at = arguments[3];
            localStorage.setItem("leptos_keycloak_auth__token", JSON.stringify(token));
            "#,
            vec![
                test_jwk,
                json!(&expired_id_token),
                json!(time_received),
                json!(future_access_expiry),
            ],
        )
        .await
        .expect("Injecting expired signed ID token and test JWK into localStorage");

    // Reloading must validate the cached ID token as `ExpiredSignature`, refresh via Keycloak
    // using the still-valid refresh token, and return to `Authenticated` without ending the
    // session.
    my_account.goto().await;
    my_account.expect_authenticated().await;
    my_account.expect_no_suspicious_logout_modal().await;

    let refreshed_token_raw: String = driver
        .execute(
            r#"return localStorage.getItem("leptos_keycloak_auth__token");"#,
            vec![],
        )
        .await
        .expect("Reading refreshed token from localStorage")
        .convert()
        .expect("Decoding refreshed token JSON string");
    let refreshed_token: Value =
        serde_json::from_str(&refreshed_token_raw).expect("Parsing refreshed token JSON");
    assert_that!(refreshed_token["id_token"].as_str())
        .some()
        .is_not_equal_to(expired_id_token.as_str());
}

fn build_expired_id_token_from(valid_id_token: &str) -> String {
    let payload_b64 = valid_id_token
        .split('.')
        .nth(1)
        .expect("JWT should have a payload segment");
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("Decoding JWT payload");
    let mut claims: Value =
        serde_json::from_slice(&payload_bytes).expect("Parsing JWT claims JSON");

    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    claims["iat"] = json!(now_unix - 600);
    // Exceed `jsonwebtoken`'s default 60-second leeway so validation fails with `ExpiredSignature`.
    claims["exp"] = json!(now_unix - 300);

    let seed = URL_SAFE_NO_PAD
        .decode(TEST_ED25519_PRIVATE_SEED_B64URL)
        .expect("Decoding test Ed25519 private seed");
    let mut pkcs8_der = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + seed.len());
    pkcs8_der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8_der.extend_from_slice(&seed);

    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(TEST_ED25519_KID.to_owned());

    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ed_der(&pkcs8_der))
        .expect("Signing expired test ID token")
}

async fn history_length(page: &Page<'_>) -> u64 {
    page.driver()
        .execute("return window.history.length;", vec![])
        .await
        .expect("Reading window.history.length")
        .convert::<u64>()
        .expect("Parsing window.history.length")
}

fn extract_state_param(logout_url: &str) -> String {
    Url::parse(logout_url)
        .expect("Parsing logout URL")
        .query_pairs()
        .find_map(|(k, v)| (k == "state").then(|| v.into_owned()))
        .expect("Logout URL should contain state parameter")
}

async fn log_in(my_account: &MyAccount<'_>, keycloak_login: &KeycloakLogin<'_>) {
    my_account.click_login().await;
    keycloak_login.wait_for_navigation().await;
    keycloak_login.sign_in(USERNAME, PASSWORD).await;
    my_account.wait_for_navigation().await;
}
