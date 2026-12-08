use super::*;
use crate::secret_backend::{BackendError, Fetched, SecretBackend, UnreadableVersion, VersionPage};
use kronik_core::env::BoxFuture;

pub(crate) struct Secrets {
    env: Env,
    config: Gcp,
    base: String,
    bearer: BearerCache,
}

fn resource(path: &str) -> Result<(), BackendError> {
    let mut parts = path.split('/');
    let project = parts.next() == Some("projects");
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 255
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if !project
        || !parts.next().is_some_and(valid)
        || parts.next() != Some("secrets")
        || !parts.next().is_some_and(valid)
        || parts.next().is_some()
    {
        return Err(BackendError::Invalid);
    }
    Ok(())
}

fn source_version<'a>(path: &str, name: &'a str) -> Result<&'a str, BackendError> {
    let id = name
        .strip_prefix(path)
        .and_then(|s| s.strip_prefix("/versions/"))
        .filter(|s| config::positive_version(s))
        .ok_or(BackendError::Invalid)?;
    Ok(id)
}

fn expires_in(response: &Value) -> Option<u64> {
    response.get("expires_in").and_then(Value::as_u64)
}

fn fetched(path: &str, expected: Option<&str>, response: &Value) -> Result<Fetched, BackendError> {
    let name = field(response, "name").map_err(|_| BackendError::Invalid)?;
    let id = source_version(path, name)?;
    if expected.is_some_and(|expected| expected != id) {
        return Err(BackendError::Invalid);
    }
    let encoded = response
        .get("payload")
        .and_then(|p| p.get("data"))
        .and_then(Value::as_str)
        .ok_or(BackendError::Invalid)?;
    // Secret Manager limits an individual value to 64 KiB.
    let value = secret_base64(encoded).ok_or(BackendError::Invalid)?;
    Ok(Fetched {
        value,
        source_version: id.into(),
        canonical_ref: path.into(),
    })
}

fn state_word(message: &str, word: &str) -> bool {
    let upper = message.to_ascii_uppercase();
    upper.match_indices(word).any(|(at, _)| {
        let before = at
            .checked_sub(1)
            .and_then(|i| upper.as_bytes().get(i).copied());
        let after = upper.as_bytes().get(at + word.len()).copied();
        !before.is_some_and(|byte| byte.is_ascii_alphanumeric())
            && !after.is_some_and(|byte| byte.is_ascii_alphanumeric())
    })
}

/// HTTP 400 `FAILED_PRECONDITION` for one version. Destroyed is gone; disabled
/// is a denial of that version. Anything else stays the generic status mapping.
fn access_state(status: u16, data: &[u8]) -> Option<BackendError> {
    if status != 400 {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    let failed = value.pointer("/error/status").and_then(Value::as_str)
        == Some("FAILED_PRECONDITION")
        || value.get("code").and_then(Value::as_u64) == Some(9);
    if !failed {
        return None;
    }
    let message = value
        .pointer("/error/message")
        .or_else(|| value.get("message"))
        .and_then(Value::as_str)?;
    match (
        state_word(message, "DESTROYED"),
        state_word(message, "DISABLED"),
    ) {
        (true, false) => Some(BackendError::VersionGone),
        (false, true) => Some(BackendError::Denied),
        _ => None,
    }
}

fn decode_access(status: u16, data: &[u8]) -> Result<SecretJson, BackendError> {
    if let Some(error) = access_state(status, data) {
        return Err(error);
    }
    super::super::decode_secret_json(status, data)
}

fn version_page(
    path: &str,
    cursor: Option<&str>,
    response: &Value,
) -> Result<VersionPage, BackendError> {
    let mut ids = Vec::new();
    let mut unreadable = Vec::new();
    if let Some(versions) = response.get("versions") {
        let versions = versions.as_array().ok_or(BackendError::Invalid)?;
        let mut seen = std::collections::BTreeSet::new();
        for version in versions {
            let name = field(version, "name").map_err(|_| BackendError::Invalid)?;
            let id = source_version(path, name)?;
            // A disabled or destroyed id stays on the page. Dropping it would
            // claim the catalogue held only the enabled versions.
            let error = match version.get("state").and_then(Value::as_str) {
                Some("ENABLED") => None,
                Some("DISABLED") => Some(BackendError::Denied),
                Some("DESTROYED") => Some(BackendError::VersionGone),
                _ => return Err(BackendError::Invalid),
            };
            if !seen.insert(id) {
                return Err(BackendError::Invalid);
            }
            match error {
                None => ids.push(id.into()),
                Some(error) => unreadable.push(UnreadableVersion {
                    id: id.into(),
                    error,
                }),
            }
        }
    }
    let next = match response.get("nextPageToken") {
        None => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => {
            page_token(s)?;
            if Some(s.as_str()) == cursor {
                return Err(BackendError::Invalid);
            }
            Some(s.clone())
        }
        _ => return Err(BackendError::Invalid),
    };
    Ok(VersionPage {
        canonical_ref: path.into(),
        ids,
        next,
        unreadable,
    })
}

impl Secrets {
    pub(crate) fn new(env: Env, config: Gcp) -> Result<Self, BackendError> {
        let base = config
            .endpoint
            .as_deref()
            .unwrap_or("https://secretmanager.googleapis.com");
        config::endpoint(base).map_err(|_| BackendError::Invalid)?;
        for endpoint in [&config.token_endpoint, &config.metadata_endpoint]
            .into_iter()
            .flatten()
        {
            config::local_auth_endpoint(endpoint, false).map_err(|_| BackendError::Invalid)?;
        }
        let base = base.trim_end_matches('/').to_owned();
        Ok(Self {
            env,
            config,
            base,
            bearer: BearerCache::new(),
        })
    }

    async fn get(
        &self,
        url: String,
        original: &AuthLease,
        decode: fn(u16, &[u8]) -> Result<SecretJson, BackendError>,
    ) -> Result<SecretJson, BackendError> {
        let (status, data) = self
            .bearer
            .exchange(
                &self.env,
                self.config.ca_file.as_deref(),
                url,
                original,
                |net| {
                    Box::pin(async move {
                        auth_response(
                            &net,
                            &self.config,
                            "https://www.googleapis.com/auth/cloud-platform",
                            Dispatch::Authorized(original),
                        )
                        .await
                    })
                },
                expires_in,
            )
            .await?;
        decode(status, &data)
    }

    async fn access(
        &self,
        path: &str,
        id: Option<&str>,
        original: &AuthLease,
    ) -> Result<Fetched, BackendError> {
        resource(path)?;
        if id.is_some_and(|id| !config::positive_version(id)) {
            return Err(BackendError::Invalid);
        }
        let result = self
            .get(
                format!(
                    "{}/v1/{path}/versions/{}:access",
                    self.base,
                    id.unwrap_or("latest")
                ),
                original,
                decode_access,
            )
            .await;
        let response = match result {
            Err(BackendError::NotFound) if id.is_some() => return Err(BackendError::VersionGone),
            other => other?,
        };
        fetched(path, id, &response)
    }
}

impl SecretBackend for Secrets {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        version: Option<&'a str>,
        original: AuthLease,
    ) -> BoxFuture<'a, Result<Fetched, BackendError>> {
        Box::pin(async move { self.access(path, version, &original).await })
    }
    fn versions<'a>(
        &'a self,
        path: &'a str,
        cursor: Option<&'a str>,
        original: AuthLease,
    ) -> BoxFuture<'a, Result<VersionPage, BackendError>> {
        Box::pin(async move {
            resource(path)?;
            let mut url = url::Url::parse(&format!("{}/v1/{path}/versions", self.base))
                .map_err(|_| BackendError::Invalid)?;
            url.query_pairs_mut().append_pair("pageSize", "1000");
            if let Some(cursor) = cursor {
                page_token(cursor)?;
                url.query_pairs_mut().append_pair("pageToken", cursor);
            }
            let response = self
                .get(url.into(), &original, super::super::decode_secret_json)
                .await?;
            version_page(path, cursor, &response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PATH: &str = "projects/123/secrets/password";

    #[test]
    fn forged_resources_and_aliases_cannot_rebind_access() {
        for name in [
            "projects/999/secrets/password/versions/2",
            "projects/123/secrets/password2/versions/2",
            "projects/project-alias/secrets/password/versions/2",
            "projects/123/secrets/password/versions/latest",
            "projects/123/secrets/password/versions/02",
            "projects/123/secrets/password/versions/2:access",
        ] {
            assert!(matches!(
                fetched(PATH, None, &json!({"name":name,"payload":{"data":"eA=="}})),
                Err(BackendError::Invalid)
            ));
        }
        let response = json!({"name":format!("{PATH}/versions/2"),"payload":{"data":"eA=="}});
        assert!(matches!(
            fetched(PATH, Some("3"), &response),
            Err(BackendError::Invalid)
        ));
        let result = fetched(PATH, Some("2"), &response).unwrap();
        assert_eq!(result.value.as_slice(), b"x");
        assert_eq!(result.canonical_ref, PATH);
        for bad in [
            "projects/123/secrets/../x",
            "projects/123/secrets/x?alt=json",
            "https://evil",
        ] {
            assert!(resource(bad).is_err());
        }
    }

    #[test]
    fn catalogue_reports_unreadable_versions_and_rejects_cycles() {
        let disabled =
            json!({"versions":[{"name":format!("{PATH}/versions/1"),"state":"DISABLED"}]});
        let page = version_page(PATH, None, &disabled).unwrap();
        assert!(page.ids.is_empty());
        assert_eq!(
            page.unreadable,
            [UnreadableVersion {
                id: "1".into(),
                error: BackendError::Denied,
            }]
        );
        let unknown = json!({"versions":[{"name":format!("{PATH}/versions/1"),"state":"UNKNOWN"}]});
        assert_eq!(
            version_page(PATH, None, &unknown).unwrap_err(),
            BackendError::Invalid
        );
        assert!(version_page(PATH, Some("same"), &json!({"nextPageToken":"same"})).is_err());
        assert!(version_page(PATH, None, &json!({"versions":{}})).is_err());
        assert!(version_page(PATH, None, &json!({"versions":[{"name":"projects/evil/secrets/x/versions/1","state":"ENABLED"}]})).is_err());
        assert!(version_page(PATH, None, &json!({})).unwrap().ids.is_empty());
    }

    #[test]
    fn a_mixed_page_yields_enabled_ids_and_reports_the_rest() {
        let response = json!({
            "versions": [
                {"name":format!("{PATH}/versions/1"),"state":"DESTROYED"},
                {"name":format!("{PATH}/versions/2"),"state":"DISABLED"},
                {"name":format!("{PATH}/versions/3"),"state":"ENABLED"}
            ],
            "nextPageToken":"next-page"
        });
        let page = version_page(PATH, None, &response).unwrap();
        assert_eq!(page.ids, ["3"]);
        assert_eq!(page.next.as_deref(), Some("next-page"));
        assert_eq!(
            page.unreadable,
            [
                UnreadableVersion {
                    id: "1".into(),
                    error: BackendError::VersionGone,
                },
                UnreadableVersion {
                    id: "2".into(),
                    error: BackendError::Denied,
                },
            ]
        );
        assert!(
            version_page(
                PATH,
                None,
                &json!({
                    "versions":[{"name":"projects/evil/secrets/x/versions/1","state":"DESTROYED"}]
                })
            )
            .is_err()
        );
        let only = version_page(
            PATH,
            None,
            &json!({
                "versions":[{"name":format!("{PATH}/versions/1"),"state":"DESTROYED"}]
            }),
        )
        .unwrap();
        assert!(only.ids.is_empty());
        assert_eq!(
            only.unreadable,
            [UnreadableVersion {
                id: "1".into(),
                error: BackendError::VersionGone,
            }]
        );
    }

    fn access_err(status: u16, data: &[u8]) -> BackendError {
        match decode_access(status, data) {
            Err(error) => error,
            Ok(_) => panic!("expected an access error"),
        }
    }

    #[test]
    fn a_pinned_destroyed_access_is_version_gone_and_a_disabled_one_is_denied() {
        let bytes = |value: Value| serde_json::to_vec(&value).unwrap();
        let destroyed = json!({
            "error": {
                "code": 400,
                "message": format!("Secret Version [{PATH}/versions/1] is in DESTROYED state."),
                "status": "FAILED_PRECONDITION"
            }
        });
        assert_eq!(
            access_err(400, &bytes(destroyed)),
            BackendError::VersionGone
        );
        let emulator = json!({
            "code": 9,
            "message": format!("Version [{PATH}/versions/1] is not enabled (state: DESTROYED)"),
            "details": []
        });
        assert_eq!(access_err(400, &bytes(emulator)), BackendError::VersionGone);
        let disabled = json!({
            "error": {
                "code": 400,
                "message": format!("Secret Version [{PATH}/versions/2] is in DISABLED state."),
                "status": "FAILED_PRECONDITION"
            }
        });
        assert_eq!(access_err(400, &bytes(disabled)), BackendError::Denied);
        let emulator_disabled = json!({
            "code": 9,
            "message": format!("Version [{PATH}/versions/2] is not enabled (state: DISABLED)")
        });
        assert_eq!(
            access_err(400, &bytes(emulator_disabled)),
            BackendError::Denied
        );
        // A 400 that is not a version-state precondition stays invalid, as does
        // a body that names both states.
        assert_eq!(
            access_err(
                400,
                br#"{"error":{"code":400,"message":"bad","status":"INVALID_ARGUMENT"}}"#
            ),
            BackendError::Invalid
        );
        assert_eq!(
            access_err(
                400,
                br#"{"code":9,"message":"state: DESTROYED or DISABLED"}"#
            ),
            BackendError::Invalid
        );
    }

    #[test]
    fn value_and_cursor_bounds_fail_closed() {
        // 64 KiB is the largest value.
        let response = json!({"name":format!("{PATH}/versions/1"),"payload":{"data":STANDARD.encode(vec![0; 65_536])}});
        assert_eq!(fetched(PATH, None, &response).unwrap().value.len(), 65_536);
        // `Zh==` carries trailing bits, so it is a second encoding of "f".
        for data in [
            STANDARD.encode(vec![0; 65_537]),
            "Zh==".to_owned(),
            "Zg".to_owned(),
        ] {
            let response = json!({"name":format!("{PATH}/versions/1"),"payload":{"data":data}});
            assert!(matches!(
                fetched(PATH, None, &response),
                Err(BackendError::Invalid)
            ));
        }
    }
}
