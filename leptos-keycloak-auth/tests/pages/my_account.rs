use std::time::Duration;

use assertr::{
    matchers::{eq, string},
    prelude::*,
};
use browser_test::thirtyfour::{
    By,
    prelude::{ElementQueryable, WebDriverResult},
};
use url::Url;

use crate::{KEYCLOAK_UUID, USERNAME, pages::Page};

pub const PATH: &str = "/my-account";

pub struct MyAccount<'d> {
    pub page: Page<'d>,
}

impl MyAccount<'_> {
    pub async fn goto(&self) {
        self.page.goto_path(PATH).await;
    }

    /// Wait for the navigation to the 'My Account' page, which may still carry the query
    /// parameters of a login or logout callback.
    pub async fn wait_for_navigation(&self) {
        self.page
            .wait_for_url(string::starts_with(self.page.url(PATH)))
            .await;
        self.page.wait_for_hydration().await;
    }

    /// Wait until the URL is the clean 'My Account' URL without callback query parameters.
    pub async fn wait_for_clean_url(&self) {
        let expected = Url::parse(&self.page.url(PATH)).expect("Parsing the My Account URL");
        self.page.wait_for_url(eq(expected)).await;
    }

    pub async fn expect_not_authenticated(&self) {
        assert_that!(self.page.element_with_id("unauthenticated").await)
            .text()
            .await
            .is_equal_to("Unauthenticated");
    }

    pub async fn expect_authenticated(&self) {
        assert_that!(self.page.element_with_id("greeting").await)
            .text()
            .await
            .is_equal_to("Hello, firstName lastName!");
        assert_that!(self.page.element_with_id("username").await)
            .text()
            .await
            .is_equal_to(USERNAME);
        assert_that!(self.page.element_with_id("keycloak_uuid").await)
            .text()
            .await
            .is_equal_to(KEYCLOAK_UUID);
    }

    pub async fn expect_render_count_consistently(&self, expected: u32, duration: Duration) {
        let element = self.page.element_with_id("render-count").await;
        assert_that!(|| element.text())
            .with_subject_name("text of #render-count")
            .consistently_ok()
            .for_at_least(duration)
            .polling_every(Duration::from_millis(250))
            .matches(eq(format!("render count: {expected}")))
            .await;
    }

    pub async fn read_token_valid_for_whole_seconds(&self) -> u64 {
        self.page
            .element_with_id("token_valid_for_whole_seconds")
            .await
            .text()
            .await
            .expect("Reading the token's remaining validity")
            .parse()
            .expect("Parsing the token's remaining validity")
    }

    pub async fn read_login_url(&self) -> String {
        let driver = self.page.driver();
        assert_that!(|| async {
            let link = driver.query(By::LinkText("Log in")).first().await?;
            WebDriverResult::Ok(link.attr("href").await?.unwrap_or_default())
        })
        .with_subject_name("login link href")
        .eventually_ok()
        .matches(string::starts_with("http"))
        .await
        .unwrap_inner()
    }

    pub async fn read_logout_url(&self) -> String {
        assert_that!(self.page.element_with_id("logout").await)
            .has_attribute("href")
            .await
            .is_not_empty()
            .unwrap_inner()
    }

    pub async fn expect_debug_state_contains(&self, expected: &str) {
        assert_that!(
            self.page
                .element_with_id("leptos-keycloak-auth-debug-state")
                .await
        )
        .text()
        .await
        .contains(expected);
    }

    pub async fn expect_debug_state_consistently_contains(
        &self,
        expected: &str,
        duration: Duration,
    ) {
        let element = self
            .page
            .element_with_id("leptos-keycloak-auth-debug-state")
            .await;
        assert_that!(|| element.text())
            .with_subject_name("text of #leptos-keycloak-auth-debug-state")
            .consistently_ok()
            .for_at_least(duration)
            .polling_every(Duration::from_millis(250))
            .matches(string::contains(expected))
            .await;
    }

    pub async fn dismiss_suspicious_logout_modal(&self) {
        self.page
            .element_with_id("suspicious-logout-detected")
            .await;
        self.page.click_element_with_id("dismiss").await;
    }

    pub async fn expect_no_suspicious_logout_modal(&self) {
        let modals = self
            .page
            .driver()
            .find_all(By::Id("suspicious-logout-detected"))
            .await
            .expect("Checking for suspicious logout modal");
        assert_that!(modals).is_empty();
    }

    pub async fn click_login(&self) {
        self.page.click_link_btn_with_title("Log in").await;
    }

    pub async fn click_logout(&self) {
        self.page.click_link_btn_with_title("Logout").await;
    }

    pub async fn click_programmatic_logout(&self) {
        self.page.click_element_with_id("programmatic-logout").await;
    }

    pub async fn click_forget_auth_state(&self) {
        self.page.click_element_with_id("forget-auth-state").await;
    }

    pub async fn click_force_malicious_logout(&self) {
        self.page
            .click_element_with_id("force-malicious-logout")
            .await;
    }

    pub async fn click_back_to_root(&self) {
        self.page.click_link_btn_with_title("Back to root").await;
    }
}
