//! Logout URL construction and navigation planning.

use leptos::prelude::*;
use url::Url;

use crate::{
    EndSessionEndpoint, config::Options, csrf_token::CsrfToken, internal::derived_urls::DerivedUrl,
    token::TokenData,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LogoutNavigation {
    /// Redirect the browser to Keycloak's end-session endpoint with a full page load.
    EndSessionEndpoint(Url),
    /// Navigate within the app to the post-logout path when no server logout is possible.
    LocalFallback(Url),
}

impl LogoutNavigation {
    pub(crate) fn plan(
        end_session_endpoint: DerivedUrl<EndSessionEndpoint>,
        id_token: Option<&str>,
        post_logout_redirect_url: Url,
        logout_token: &CsrfToken,
    ) -> Self {
        match (end_session_endpoint, id_token) {
            (Ok(end_session_endpoint), Some(id_token)) => {
                Self::EndSessionEndpoint(create_logout_url(
                    end_session_endpoint,
                    post_logout_redirect_url,
                    Some(id_token),
                    logout_token,
                ))
            }
            _ => Self::LocalFallback(post_logout_redirect_url),
        }
    }
}

pub(crate) fn create_logout_url_signal(
    end_session_endpoint: Signal<DerivedUrl<EndSessionEndpoint>>,
    token: Signal<Option<TokenData>>,
    options: StoredValue<Options>,
    csrf_token: Signal<CsrfToken>,
) -> Memo<Option<Url>> {
    Memo::new(move |_| {
        let end_session_endpoint = match end_session_endpoint.read().as_ref() {
            Ok(it) => it.clone(),
            Err(_) => return Option::<Url>::None,
        };

        Some(create_logout_url(
            end_session_endpoint,
            options.read_value().post_logout_redirect_url.get(),
            token.read().as_ref().map(|it| it.id_token.as_str()),
            &csrf_token.read(),
        ))
    })
}

fn create_logout_url(
    mut end_session_endpoint: EndSessionEndpoint,
    mut post_logout_redirect_uri: Url,
    id_token_hint: Option<&str>,
    logout_token: &CsrfToken,
) -> Url {
    post_logout_redirect_uri
        .query_pairs_mut()
        .append_pair("destroy_session", "true");

    {
        let mut query_params = end_session_endpoint.query_pairs_mut();

        query_params.append_pair(
            "post_logout_redirect_uri",
            post_logout_redirect_uri.as_str(),
        );
        query_params.append_pair("destroy_session", "true");

        if let Some(id_token_hint) = id_token_hint {
            query_params.append_pair("id_token_hint", id_token_hint);
        }
        query_params.append_pair("state", logout_token.as_str());
    }
    end_session_endpoint
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use assertr::{
        matchers::{satisfying, showing_actual},
        prelude::*,
    };
    use rootcause::Report;
    use url::Url;

    use super::*;
    use crate::internal::derived_urls::DerivedUrlError;

    #[test]
    fn plan_uses_end_session_endpoint_even_on_same_origin() {
        // Arrange
        let endpoint =
            Url::parse("https://app.example/idm/realms/main/protocol/openid-connect/logout")
                .expect("valid endpoint url");
        let post_logout = Url::parse("https://app.example/account").expect("valid redirect url");
        let csrf_token = CsrfToken::new();

        // Act
        let navigation = LogoutNavigation::plan(
            Ok(endpoint),
            Some("sample-id-token"),
            post_logout,
            &csrf_token,
        );

        // Assert
        let expected_origin = Url::parse("https://app.example/")
            .expect("valid origin url")
            .origin();
        assert_that!(navigation).matches(showing_actual(partial!(
            variant LogoutNavigation::EndSessionEndpoint(satisfying(|url: AssertThat<'_, Url, _, _>| {
                url.derive_owned(Url::origin)
                    .is_equal_to(&expected_origin);
                url.derive_owned(Url::path)
                    .is_equal_to("/idm/realms/main/protocol/openid-connect/logout");
                url.derive_owned(|u| u.query_pairs().into_owned().collect::<HashMap<_, _>>())
                    .contains_entry("id_token_hint", "sample-id-token")
                    .contains_entry("state", csrf_token.as_str());
            }))
        )));
    }

    #[test]
    fn plan_falls_back_when_endpoint_or_token_missing() {
        // Arrange
        let endpoint =
            Url::parse("https://keycloak.example/realms/main/protocol/openid-connect/logout")
                .expect("valid endpoint url");
        let post_logout = Url::parse("https://app.example/").expect("valid redirect url");
        let csrf_token = CsrfToken::new();
        let no_endpoint = Err(Report::new_sendsync(DerivedUrlError::NoConfig).into_cloneable());

        // Act
        let missing_endpoint = LogoutNavigation::plan(
            no_endpoint,
            Some("sample-id-token"),
            post_logout.clone(),
            &csrf_token,
        );
        let missing_token =
            LogoutNavigation::plan(Ok(endpoint), None, post_logout.clone(), &csrf_token);

        // Assert
        let expected = LogoutNavigation::LocalFallback(post_logout);
        assert_that!(missing_endpoint).is_equal_to(&expected);
        assert_that!(missing_token).is_equal_to(&expected);
    }
}
