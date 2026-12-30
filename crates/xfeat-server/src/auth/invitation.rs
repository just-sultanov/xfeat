//! Shared helpers for invitation token resolution, pending-row locking and
//! initial project role parsing/insertion.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::crypto::sha256_hex;
use super::error::AuthError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedInvitationToken {
    pub token_sha256: String,
    pub organization_uuid: Uuid,
    pub invitation_uuid: Uuid,
}

pub(crate) async fn resolve_invitation_token(
    pool: &PgPool,
    token: &str,
) -> Result<Option<ResolvedInvitationToken>, sqlx::Error> {
    let trimmed = token.trim();
    let token_sha256 = sha256_hex(trimmed.as_bytes());
    let resolved: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT organization_id, invitation_id FROM resolve_invitation_token_organization($1::TEXT)",
    )
    .bind(&token_sha256)
    .fetch_optional(pool)
    .await?;
    Ok(resolved.map(
        |(organization_uuid, invitation_uuid)| ResolvedInvitationToken {
            token_sha256,
            organization_uuid,
            invitation_uuid,
        },
    ))
}

#[derive(sqlx::FromRow)]
pub(crate) struct PendingInvitationRow {
    pub invited_email: String,
    pub role: String,
    pub initial_project_roles: Value,
    pub accepted_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

pub(crate) async fn lock_pending_invitation(
    connection: &mut PgConnection,
    invitation_uuid: Uuid,
    token_sha256: &str,
    organization_uuid: Uuid,
) -> Result<Option<PendingInvitationRow>, sqlx::Error> {
    let row = sqlx::query_as::<_, PendingInvitationRow>(
        "SELECT invited_email, role, initial_project_roles, accepted_at, expires_at \
         FROM organization_invitations \
         WHERE id = $1::UUID AND token_sha256 = $2 AND organization_id = $3::UUID \
         FOR UPDATE",
    )
    .bind(invitation_uuid)
    .bind(token_sha256)
    .bind(organization_uuid)
    .fetch_optional(connection)
    .await?;
    Ok(row.filter(|row| row.accepted_at.is_none() && row.expires_at > Utc::now()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitialProjectRole {
    pub project_id: Uuid,
    pub project_role: String,
}

pub(crate) fn parse_initial_project_role(entry: &Value) -> Result<InitialProjectRole, AuthError> {
    let Some(project_id) = entry
        .get("project_id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
    else {
        return Err(AuthError::validation(
            "initial_project_roles contains an invalid project_id",
        ));
    };
    let Some(project_role) = entry
        .get("project_role")
        .and_then(Value::as_str)
        .filter(|value| {
            matches!(
                *value,
                "project_admin" | "project_member" | "project_viewer"
            )
        })
    else {
        return Err(AuthError::validation(
            "initial_project_roles contains an invalid project_role",
        ));
    };
    Ok(InitialProjectRole {
        project_id,
        project_role: project_role.to_string(),
    })
}

pub(crate) fn parse_initial_project_role_entries(
    entries: &[Value],
) -> Result<Vec<InitialProjectRole>, AuthError> {
    let mut roles = Vec::with_capacity(entries.len());
    for entry in entries {
        roles.push(parse_initial_project_role(entry)?);
    }
    Ok(roles)
}

pub(crate) async fn insert_initial_project_role(
    connection: &mut PgConnection,
    organization_uuid: Uuid,
    user_id: Uuid,
    project_id: Uuid,
    project_role: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO organization_membership_projects \
         (organization_id, user_id, project_id, project_role) \
         VALUES ($1::UUID, $2::UUID, $3::UUID, $4)",
    )
    .bind(organization_uuid)
    .bind(user_id)
    .bind(project_id)
    .bind(project_role)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PROJECT_ID_1: &str = "018f0000-0000-7000-8000-000000000001";
    const PROJECT_ID_2: &str = "018f0000-0000-7000-8000-000000000002";

    #[test]
    fn parse_initial_project_role_parses_a_single_entry() {
        let entry = json!({"project_id": PROJECT_ID_1, "project_role": "project_admin"});
        let Ok(role) = parse_initial_project_role(&entry) else {
            panic!("valid entry must parse");
        };
        let Ok(expected_id) = Uuid::parse_str(PROJECT_ID_1) else {
            panic!("fixture project id must parse");
        };
        assert_eq!(role.project_id, expected_id);
        assert_eq!(role.project_role, "project_admin");
    }

    #[test]
    fn parse_initial_project_role_entries_accepts_entries_in_order() {
        let entries = vec![
            json!({"project_id": PROJECT_ID_1, "project_role": "project_admin"}),
            json!({"project_id": PROJECT_ID_2, "project_role": "project_viewer"}),
            json!({"project_id": PROJECT_ID_1, "project_role": "project_member"}),
        ];
        let Ok(roles) = parse_initial_project_role_entries(&entries) else {
            panic!("valid entries must parse");
        };
        assert_eq!(roles.len(), 3);
        let Ok(expected_id_1) = Uuid::parse_str(PROJECT_ID_1) else {
            panic!("fixture project id must parse");
        };
        let Ok(expected_id_2) = Uuid::parse_str(PROJECT_ID_2) else {
            panic!("fixture project id must parse");
        };
        assert_eq!(roles[0].project_id, expected_id_1);
        assert_eq!(roles[0].project_role, "project_admin");
        assert_eq!(roles[1].project_id, expected_id_2);
        assert_eq!(roles[1].project_role, "project_viewer");
        assert_eq!(roles[2].project_id, expected_id_1);
        assert_eq!(roles[2].project_role, "project_member");
    }

    #[test]
    fn parse_initial_project_role_entries_rejects_invalid_project_ids() {
        for entry in [
            json!({"project_role": "project_admin"}),
            json!({"project_id": 42, "project_role": "project_admin"}),
            json!({"project_id": "not-a-uuid", "project_role": "project_admin"}),
        ] {
            let Err(error) = parse_initial_project_role_entries(&[entry]) else {
                panic!("invalid project_id must be rejected");
            };
            assert_eq!(error.status(), 422);
            assert_eq!(error.code(), "VALIDATION_FAILED");
            assert_eq!(
                error.message(),
                "initial_project_roles contains an invalid project_id"
            );
            assert_eq!(error.reason(), None);
        }
    }

    #[test]
    fn parse_initial_project_role_entries_rejects_invalid_project_roles() {
        for entry in [
            json!({"project_id": PROJECT_ID_1}),
            json!({"project_id": PROJECT_ID_1, "project_role": 7}),
            json!({"project_id": PROJECT_ID_1, "project_role": "organization_owner"}),
        ] {
            let Err(error) = parse_initial_project_role_entries(&[entry]) else {
                panic!("invalid project_role must be rejected");
            };
            assert_eq!(error.status(), 422);
            assert_eq!(error.code(), "VALIDATION_FAILED");
            assert_eq!(
                error.message(),
                "initial_project_roles contains an invalid project_role"
            );
            assert_eq!(error.reason(), None);
        }
    }

    #[test]
    fn parse_initial_project_role_entries_checks_project_id_before_project_role() {
        let entry = json!({"project_id": "not-a-uuid", "project_role": "invalid"});
        let Err(error) = parse_initial_project_role_entries(&[entry]) else {
            panic!("invalid entry must be rejected");
        };
        assert_eq!(
            error.message(),
            "initial_project_roles contains an invalid project_id"
        );
    }

    #[test]
    fn parse_initial_project_role_entries_reports_first_invalid_entry() {
        let entries = vec![
            json!({"project_id": PROJECT_ID_1, "project_role": "invalid"}),
            json!({"project_id": "not-a-uuid", "project_role": "project_admin"}),
        ];
        let Err(error) = parse_initial_project_role_entries(&entries) else {
            panic!("invalid entries must be rejected");
        };
        assert_eq!(
            error.message(),
            "initial_project_roles contains an invalid project_role"
        );
    }
}
