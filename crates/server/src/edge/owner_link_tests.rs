//! Owner paths on the anonymous edge, through the real listener router.

use std::sync::Arc;

use http::{Method, Response, StatusCode, header};
use http_body_util::BodyExt;

use crate::db::AccessMode;
use crate::listener::tests::{create_tunnel, request_from, test_state_with};
use crate::state::AppState;
use crate::util::Body;

async fn html(response: Response<Body>) -> String {
    String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn visit(state: &Arc<AppState>, id: &str, path: &str) -> Response<Body> {
    request_from(
        state,
        "203.0.113.1:40000".parse().unwrap(),
        &format!("3000-{id}.previews.example.com"),
        path,
        Method::GET,
        &[],
    )
    .await
}

#[tokio::test]
async fn owner_path_respects_configuration_ownership_and_account_preference() {
    let plain = html(super::pages::unauthorized()).await;
    let missing = html(super::pages::not_found()).await;
    for (global, ui, enabled, owner) in [
        (true, true, true, "cl1"),
        (false, true, true, "cl1"),
        (true, false, true, "cl1"),
        (true, true, false, "cl1"),
        (true, true, true, "sv1"),
        (true, true, true, ""),
    ] {
        let state = test_state_with(&[], |cfg| {
            cfg.gate_owner_link = global;
            cfg.ui_host = ui.then(|| "ui.example.com".into());
        });
        create_tunnel(&state, AccessMode::Link).await;
        state
            .db
            .call(move |c| {
                c.execute_batch(
                    "INSERT INTO users (id, username, password_hash, role, created_at)
                 VALUES ('u1', 'private-owner-name', '!', 'member', 0);
                 INSERT INTO clients (id, name, user_id, created_at) VALUES ('cl1', 'private-machine', 'u1', 0);
                 INSERT INTO services (id, name, token_hash, max_tunnels, created_at)
                 VALUES ('sv1', 'private-service', 'fixture-hash', 8, 0);",
                )?;
                if !owner.is_empty() {
                    c.execute("UPDATE tunnels SET client_id = ?1", [owner])?;
                }
                Ok(())
            })
            .await
            .unwrap();
        if !enabled {
            state
                .db
                .call(|c| {
                    c.execute("INSERT INTO user_settings (user_id, gate_owner_link) VALUES ('u1', 0)", [])?;
                    Ok(())
                })
                .await
                .unwrap();
        }
        let r = visit(&state, "abcdefghij", "/").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            r.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'"
        );
        let text = html(r).await;
        let shown = global && ui && enabled && owner == "cl1";
        assert_eq!(text.contains("Is this your tunnel?"), shown, "{global} {ui} {enabled} {owner}");
        if shown {
            assert!(text.contains(
                r#"href="https://ui.example.com/tunnels#abcdefghij" target="_blank" rel="noopener noreferrer""#
            ));
        } else {
            assert_eq!(text, plain);
        }
        for secret in ["private-owner-name", "private-machine", "private-service"] {
            assert!(!text.contains(secret));
        }
        assert_eq!(html(visit(&state, "zzzzzzzzzz", "/").await).await, missing);
        assert_eq!(html(visit(&state, "abcdefghij", "/__access/bogus").await).await, missing);
        // A bad link on the zone host keeps its existing generic answer.
        let bad_link = request_from(
            &state,
            "203.0.113.1:40000".parse().unwrap(),
            "previews.example.com",
            "/__access/3000-abcdefghij/tna_invalid",
            Method::GET,
            &[],
        )
        .await;
        assert_eq!(bad_link.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(html(bad_link).await, html(super::pages::link_not_valid()).await);
        if shown {
            state
                .db
                .call(|c| {
                    c.execute("UPDATE tunnels SET access_mode = 'password'", [])?;
                    Ok(())
                })
                .await
                .unwrap();
            state.invalidate_tunnel("abcdefghij");
            let r = request_from(
                &state,
                "203.0.113.1:40000".parse().unwrap(),
                "3000-abcdefghij.previews.example.com",
                "/",
                Method::GET,
                &[("accept", "text/html")],
            )
            .await;
            assert_eq!(r.status(), StatusCode::FOUND);
            assert!(
                r.headers()[header::LOCATION].to_str().unwrap().starts_with("https://previews.example.com/__login?")
            );
            assert!(!html(visit(&state, "abcdefghij", "/").await).await.contains("Is this your tunnel?"));
        }
        state
            .db
            .call(|c| {
                c.execute("UPDATE tunnels SET expires_at = 0", [])?;
                Ok(())
            })
            .await
            .unwrap();
        state.invalidate_tunnel("abcdefghij");
        assert_eq!(html(visit(&state, "abcdefghij", "/").await).await, html(super::pages::ended()).await);
    }
}
