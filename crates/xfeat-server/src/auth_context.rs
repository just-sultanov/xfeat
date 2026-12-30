//! Authorization context (`AuthContext`): the revision-7 organization/project
//! role lattice plus ABAC attributes used by every Control Plane handler.
//!
//! `AuthContext` is always loaded inside a signed `TenantTx` for the target
//! organization, so `FORCE RLS` and the signed tenant context remain the
//! database-level tenant boundary. The lattice itself is enforced here before
//! SQL mutations, and `update_organization_settings()` repeats the
//! `allow_self_approval` owner-only check in PostgreSQL.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;
use xfeat_core::{OrganizationId, OrganizationMemberId, UserId};
use xfeat_pg::{PgPools, TenantPrincipal, TenantSigner, TenantTx};

use crate::auth::AuthError;

/// Placeholder organization used only for signed user-scoped transactions
/// whose SQL functions inspect `app.tenant_user_id()` and never touch tenant
/// tables (same pattern as `LocalAuthProvider`).
const USER_SCOPED_CONTEXT_ORGANIZATION: &str = "01900000-0000-7000-8000-000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationRole {
    OrganizationOwner,
    OrganizationAdmin,
    OrganizationMember,
    OrganizationAuditor,
}

impl OrganizationRole {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "organization_owner" => Some(Self::OrganizationOwner),
            "organization_admin" => Some(Self::OrganizationAdmin),
            "organization_member" => Some(Self::OrganizationMember),
            "organization_auditor" => Some(Self::OrganizationAuditor),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrganizationOwner => "organization_owner",
            Self::OrganizationAdmin => "organization_admin",
            Self::OrganizationMember => "organization_member",
            Self::OrganizationAuditor => "organization_auditor",
        }
    }

    pub const fn is_owner(self) -> bool {
        matches!(self, Self::OrganizationOwner)
    }

    pub const fn is_admin_or_owner(self) -> bool {
        matches!(self, Self::OrganizationOwner | Self::OrganizationAdmin)
    }

    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::OrganizationAuditor)
    }

    pub const fn has_full_project_access(self) -> bool {
        matches!(
            self,
            Self::OrganizationOwner | Self::OrganizationAdmin | Self::OrganizationAuditor
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectRole {
    ProjectViewer,
    ProjectMember,
    ProjectAdmin,
}

impl ProjectRole {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "project_viewer" => Some(Self::ProjectViewer),
            "project_member" => Some(Self::ProjectMember),
            "project_admin" => Some(Self::ProjectAdmin),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProjectViewer => "project_viewer",
            Self::ProjectMember => "project_member",
            Self::ProjectAdmin => "project_admin",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub user_id: UserId,
    pub organization_id: OrganizationId,
    pub organization_member_id: OrganizationMemberId,
    pub organization_role: OrganizationRole,
    pub project_roles: BTreeMap<Uuid, ProjectRole>,
    pub allow_self_approval: bool,
}

impl AuthContext {
    /// Loads the active membership, non-erased profile, project roles and the
    /// organization's `allow_self_approval` policy flag in the current signed
    /// tenant transaction. Default-deny: missing membership/profile rows fail
    /// closed with `403`.
    pub async fn load(
        connection: &mut PgConnection,
        user_id: UserId,
        organization_id: OrganizationId,
    ) -> Result<Self, AuthError> {
        let organization_member_id =
            Self::load_organization_member_id(&mut *connection, user_id, organization_id).await?;
        let organization_role =
            Self::load_organization_role(&mut *connection, user_id, organization_id).await?;
        let project_roles =
            Self::load_project_roles(&mut *connection, user_id, organization_id).await?;
        let allow_self_approval = Self::load_allow_self_approval(&mut *connection).await?;
        Ok(Self {
            user_id,
            organization_id,
            organization_member_id,
            organization_role,
            project_roles,
            allow_self_approval,
        })
    }

    async fn load_organization_member_id(
        connection: &mut PgConnection,
        user_id: UserId,
        organization_id: OrganizationId,
    ) -> Result<OrganizationMemberId, AuthError> {
        let member_id: Option<Option<Uuid>> = sqlx::query_scalar(
            "SELECT organization_member_id FROM organization_user_profiles \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID AND NOT is_erased",
        )
        .bind(organization_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *connection)
        .await?;
        let Some(Some(member_uuid)) = member_id else {
            return Err(AuthError::forbidden(
                "NOT_ORGANIZATION_MEMBER",
                "the authenticated user has no active profile in this organization",
            ));
        };
        OrganizationMemberId::from_uuid(member_uuid)
            .map_err(|error| AuthError::internal(error.to_string()))
    }

    async fn load_organization_role(
        connection: &mut PgConnection,
        user_id: UserId,
        organization_id: OrganizationId,
    ) -> Result<OrganizationRole, AuthError> {
        let role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM organization_memberships \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(organization_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *connection)
        .await?;
        let Some(role) = role.as_deref().and_then(OrganizationRole::parse) else {
            return Err(AuthError::forbidden(
                "NOT_ORGANIZATION_MEMBER",
                "the authenticated user has no active membership in this organization",
            ));
        };
        Ok(role)
    }

    async fn load_project_roles(
        connection: &mut PgConnection,
        user_id: UserId,
        organization_id: OrganizationId,
    ) -> Result<BTreeMap<Uuid, ProjectRole>, AuthError> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT project_id, project_role FROM organization_membership_projects \
             WHERE organization_id = $1::UUID AND user_id = $2::UUID",
        )
        .bind(organization_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(&mut *connection)
        .await?;
        let mut project_roles = BTreeMap::new();
        for (project_id, project_role) in rows {
            let Some(parsed) = ProjectRole::parse(&project_role) else {
                return Err(AuthError::internal(format!(
                    "unexpected project role '{project_role}'"
                )));
            };
            project_roles.insert(project_id, parsed);
        }
        Ok(project_roles)
    }

    async fn load_allow_self_approval(connection: &mut PgConnection) -> Result<bool, AuthError> {
        let policy: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT policy FROM get_organization_summary()")
                .fetch_optional(&mut *connection)
                .await?;
        Ok(policy
            .as_ref()
            .and_then(|policy| policy.get("allow_self_approval"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false))
    }

    fn require_admin_or_owner(&self, denial_message: &'static str) -> Result<(), AuthError> {
        self.require_not_auditor()?;
        if !self.organization_role.is_admin_or_owner() {
            return Err(AuthError::forbidden(
                "ORGANIZATION_ADMIN_REQUIRED",
                denial_message,
            ));
        }
        Ok(())
    }

    pub fn require_not_auditor(&self) -> Result<(), AuthError> {
        if self.organization_role.is_read_only() {
            return Err(AuthError::forbidden(
                "AUDITOR_READ_ONLY",
                "organization_auditor role is strictly read-only",
            ));
        }
        Ok(())
    }

    pub fn require_organization_admin(&self) -> Result<(), AuthError> {
        self.require_admin_or_owner("organization_admin or organization_owner role is required")
    }

    pub fn require_organization_owner(&self) -> Result<(), AuthError> {
        if !self.organization_role.is_owner() {
            return Err(AuthError::forbidden(
                "ORGANIZATION_OWNER_REQUIRED",
                "organization_owner role is required",
            ));
        }
        Ok(())
    }

    /// Assignment/removal of `organization_owner` is owner-only; an
    /// `organization_admin` may manage every other role.
    pub fn require_can_manage_membership_role(
        &self,
        existing_role: Option<OrganizationRole>,
        target_role: OrganizationRole,
    ) -> Result<(), AuthError> {
        self.require_admin_or_owner("organization_admin or organization_owner role is required")?;
        if !self.organization_role.is_owner()
            && (target_role.is_owner() || existing_role.is_some_and(OrganizationRole::is_owner))
        {
            return Err(AuthError::forbidden(
                "ORGANIZATION_OWNER_REQUIRED",
                "only organization_owner may assign or remove the organization_owner role",
            ));
        }
        Ok(())
    }

    pub fn require_can_invite(&self, invited_role: OrganizationRole) -> Result<(), AuthError> {
        self.require_admin_or_owner(
            "organization_admin or organization_owner role is required to invite",
        )?;
        if invited_role.is_owner() && !self.organization_role.is_owner() {
            return Err(AuthError::forbidden(
                "ORGANIZATION_OWNER_REQUIRED",
                "only organization_owner may invite with the organization_owner role",
            ));
        }
        Ok(())
    }

    pub fn can_read_project(&self, project_id: Uuid) -> bool {
        self.organization_role.has_full_project_access()
            || self.project_roles.contains_key(&project_id)
    }

    pub fn project_role(&self, project_id: Uuid) -> Option<ProjectRole> {
        if matches!(
            self.organization_role,
            OrganizationRole::OrganizationOwner | OrganizationRole::OrganizationAdmin
        ) {
            return Some(ProjectRole::ProjectAdmin);
        }
        if self.organization_role == OrganizationRole::OrganizationAuditor {
            return Some(ProjectRole::ProjectViewer);
        }
        self.project_roles.get(&project_id).copied()
    }

    pub fn can_manage_project(&self, project_id: Uuid) -> bool {
        if self.organization_role.is_admin_or_owner() {
            return true;
        }
        self.organization_role == OrganizationRole::OrganizationMember
            && self.project_roles.get(&project_id) == Some(&ProjectRole::ProjectAdmin)
    }

    pub fn require_can_manage_project(&self, project_id: Uuid) -> Result<(), AuthError> {
        self.require_not_auditor()?;
        if !self.can_manage_project(project_id) {
            return Err(AuthError::forbidden(
                "PROJECT_ADMIN_REQUIRED",
                "project_admin role on the target project is required",
            ));
        }
        Ok(())
    }

    /// `run:create`, task authoring and run cancellation are allowed for
    /// `organization_owner`, `organization_admin`, `project_admin` and
    /// `project_member`; `organization_auditor` and `project_viewer` are
    /// strictly read-only.
    pub fn require_can_write_project(&self, project_id: Uuid) -> Result<(), AuthError> {
        self.require_not_auditor()?;
        if self.organization_role.is_admin_or_owner() {
            return Ok(());
        }
        match self.project_roles.get(&project_id) {
            Some(ProjectRole::ProjectAdmin | ProjectRole::ProjectMember) => Ok(()),
            Some(ProjectRole::ProjectViewer) => Err(AuthError::forbidden(
                "PROJECT_READ_ONLY",
                "project_viewer role is read-only on this project",
            )),
            None => Err(AuthError::forbidden(
                "PROJECT_ACCESS_DENIED",
                "the authenticated user has no access to this project",
            )),
        }
    }

    pub fn require_can_read_project(&self, project_id: Uuid) -> Result<(), AuthError> {
        if !self.can_read_project(project_id) {
            return Err(AuthError::forbidden(
                "PROJECT_ACCESS_DENIED",
                "the authenticated user has no access to this project",
            ));
        }
        Ok(())
    }

    /// `run:create` and `run:replay` are allowed for `organization_owner`,
    /// `organization_admin`, `project_admin` and `project_member`;
    /// `organization_auditor` and `project_viewer` are strictly read-only.
    pub fn can_replay_run(&self, project_id: Uuid) -> bool {
        match self.organization_role {
            OrganizationRole::OrganizationOwner | OrganizationRole::OrganizationAdmin => true,
            OrganizationRole::OrganizationAuditor => false,
            OrganizationRole::OrganizationMember => matches!(
                self.project_roles.get(&project_id),
                Some(ProjectRole::ProjectAdmin | ProjectRole::ProjectMember)
            ),
        }
    }

    pub fn require_can_replay_run(&self, project_id: Uuid) -> Result<(), AuthError> {
        if !self.can_replay_run(project_id) {
            return Err(AuthError::forbidden(
                "RUN_REPLAY_FORBIDDEN",
                "the authenticated role is not allowed to replay runs",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserOrganizationEntry {
    pub organization_id: OrganizationId,
    pub role: OrganizationRole,
}

async fn begin_user_scoped_tenant_tx(
    pools: &PgPools,
    signer: &TenantSigner,
    organization_id: OrganizationId,
    user_id: UserId,
) -> Result<TenantTx, AuthError> {
    Ok(pools
        .begin_tenant_tx(
            organization_id,
            TenantPrincipal::InteractiveUser(user_id),
            signer,
        )
        .await?)
}

/// Lists organizations of the authenticated user through the signed
/// user-scoped TenantTx context and `list_user_organizations()`.
pub async fn list_user_organizations(
    pools: &PgPools,
    signer: &TenantSigner,
    user_id: UserId,
) -> Result<Vec<UserOrganizationEntry>, AuthError> {
    let placeholder_uuid = Uuid::parse_str(USER_SCOPED_CONTEXT_ORGANIZATION)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let placeholder = OrganizationId::from_uuid(placeholder_uuid)
        .map_err(|error| AuthError::internal(error.to_string()))?;
    let mut tx = begin_user_scoped_tenant_tx(pools, signer, placeholder, user_id).await?;
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT organization_id, role FROM list_user_organizations() ORDER BY organization_id",
    )
    .fetch_all(tx.connection())
    .await?;
    tx.rollback().await?;
    let mut entries = Vec::with_capacity(rows.len());
    for (organization_uuid, role) in rows {
        let organization_id = OrganizationId::from_uuid(organization_uuid)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let role = OrganizationRole::parse(&role)
            .ok_or_else(|| AuthError::internal(format!("unexpected organization role '{role}'")))?;
        entries.push(UserOrganizationEntry {
            organization_id,
            role,
        });
    }
    Ok(entries)
}

pub(crate) fn parse_organization_id(uuid: Uuid) -> Result<OrganizationId, AuthError> {
    OrganizationId::from_uuid(uuid)
        .map_err(|error| AuthError::validation(format!("invalid organization_id: {error}")))
}

fn select_single_organization(
    organizations: &[UserOrganizationEntry],
) -> Result<OrganizationId, AuthError> {
    match organizations {
        [only] => Ok(only.organization_id),
        [] => Err(AuthError::forbidden(
            "NOT_ORGANIZATION_MEMBER",
            "the authenticated user has no organization memberships",
        )),
        _ => Err(AuthError::validation(
            "organization_id is required when the user belongs to multiple organizations",
        )),
    }
}

fn select_scoped_organization_ids(organizations: &[UserOrganizationEntry]) -> Vec<OrganizationId> {
    organizations
        .iter()
        .map(|entry| entry.organization_id)
        .collect()
}

/// Resolves the single organization scope for a request: validates an explicit
/// `organization_id` or falls back to the authenticated user's sole membership.
/// Zero or multiple memberships without an explicit organization fail closed.
pub async fn resolve_single_organization(
    pools: &PgPools,
    signer: &TenantSigner,
    user_id: UserId,
    requested: Option<Uuid>,
) -> Result<OrganizationId, AuthError> {
    if let Some(uuid) = requested {
        return parse_organization_id(uuid);
    }
    let organizations = list_user_organizations(pools, signer, user_id).await?;
    select_single_organization(&organizations)
}

/// Resolves the organization scopes for a list request: an explicit
/// `organization_id` yields exactly that scope, otherwise every organization
/// the authenticated user belongs to in `list_user_organizations` order.
pub async fn scoped_organization_ids(
    pools: &PgPools,
    signer: &TenantSigner,
    user_id: UserId,
    requested: Option<Uuid>,
) -> Result<Vec<OrganizationId>, AuthError> {
    if let Some(uuid) = requested {
        return Ok(vec![parse_organization_id(uuid)?]);
    }
    let organizations = list_user_organizations(pools, signer, user_id).await?;
    Ok(select_scoped_organization_ids(&organizations))
}

/// Resolves the organization and active role for a project path
/// (`/v1/projects/{project_id}/...`) without a global tenant lookup: iterate
/// the user's organizations under signed tenant contexts and rely on RLS.
pub async fn resolve_project_organization(
    pools: &PgPools,
    signer: &TenantSigner,
    user_id: UserId,
    project_id: Uuid,
) -> Result<Option<(OrganizationId, OrganizationRole)>, AuthError> {
    for entry in list_user_organizations(pools, signer, user_id).await? {
        let mut tx =
            begin_user_scoped_tenant_tx(pools, signer, entry.organization_id, user_id).await?;
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM projection_projects WHERE id = $1::UUID) \
             OR EXISTS (SELECT 1 FROM organization_membership_projects WHERE project_id = $1::UUID)",
        )
        .bind(project_id)
        .fetch_one(tx.connection())
        .await?;
        if !known {
            tx.rollback().await?;
            continue;
        }
        if entry.role == OrganizationRole::OrganizationMember {
            let has_role: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM organization_membership_projects \
                 WHERE organization_id = $1::UUID AND user_id = $2::UUID AND project_id = $3::UUID)",
            )
            .bind(entry.organization_id.as_uuid())
            .bind(user_id.as_uuid())
            .bind(project_id)
            .fetch_one(tx.connection())
            .await?;
            tx.rollback().await?;
            if has_role {
                return Ok(Some((entry.organization_id, entry.role)));
            }
            continue;
        }
        tx.rollback().await?;
        return Ok(Some((entry.organization_id, entry.role)));
    }
    Ok(None)
}

/// Resolves the organization and project of a run path
/// (`/v1/runs/{run_id}/...`) from the `projection_runs` read model.
pub async fn resolve_run_organization(
    pools: &PgPools,
    signer: &TenantSigner,
    user_id: UserId,
    run_id: Uuid,
) -> Result<Option<(OrganizationId, Uuid)>, AuthError> {
    for entry in list_user_organizations(pools, signer, user_id).await? {
        let mut tx =
            begin_user_scoped_tenant_tx(pools, signer, entry.organization_id, user_id).await?;
        let project_id: Option<Uuid> =
            sqlx::query_scalar("SELECT project_id FROM projection_runs WHERE id = $1::UUID")
                .bind(run_id)
                .fetch_optional(tx.connection())
                .await?;
        tx.rollback().await?;
        if let Some(project_id) = project_id {
            return Ok(Some((entry.organization_id, project_id)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(
        role: OrganizationRole,
        project_roles: &[(Uuid, ProjectRole)],
    ) -> Result<AuthContext, AuthError> {
        let user = Uuid::parse_str("01900000-0000-7000-8000-000000000001")
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let organization = Uuid::parse_str("01900000-0000-7000-8000-000000000002")
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let member = Uuid::parse_str("01900000-0000-7000-8000-000000000003")
            .map_err(|error| AuthError::internal(error.to_string()))?;
        Ok(AuthContext {
            user_id: UserId::from_uuid(user)
                .map_err(|error| AuthError::internal(error.to_string()))?,
            organization_id: OrganizationId::from_uuid(organization)
                .map_err(|error| AuthError::internal(error.to_string()))?,
            organization_member_id: OrganizationMemberId::from_uuid(member)
                .map_err(|error| AuthError::internal(error.to_string()))?,
            organization_role: role,
            project_roles: project_roles.iter().copied().collect(),
            allow_self_approval: false,
        })
    }

    fn assert_forbidden(
        result: Result<(), AuthError>,
        expected_code: &str,
        expected_message: &str,
    ) {
        let Err(error) = result else {
            panic!("expected forbidden authorization error");
        };
        assert_eq!(error.status(), 403);
        assert_eq!(error.code(), expected_code);
        assert_eq!(error.message(), expected_message);
    }

    #[test]
    fn auditor_is_strictly_read_only_including_replay() -> Result<(), AuthError> {
        let auditor = context(OrganizationRole::OrganizationAuditor, &[])?;
        let read_only_message = "organization_auditor role is strictly read-only";
        assert_forbidden(
            auditor.require_not_auditor(),
            "AUDITOR_READ_ONLY",
            read_only_message,
        );
        assert_forbidden(
            auditor.require_organization_admin(),
            "AUDITOR_READ_ONLY",
            read_only_message,
        );
        assert_forbidden(
            auditor.require_can_manage_membership_role(None, OrganizationRole::OrganizationMember),
            "AUDITOR_READ_ONLY",
            read_only_message,
        );
        assert_forbidden(
            auditor.require_can_invite(OrganizationRole::OrganizationMember),
            "AUDITOR_READ_ONLY",
            read_only_message,
        );
        assert_forbidden(
            auditor.require_organization_owner(),
            "ORGANIZATION_OWNER_REQUIRED",
            "organization_owner role is required",
        );
        assert!(!auditor.can_replay_run(Uuid::nil()));
        assert_forbidden(
            auditor.require_can_replay_run(Uuid::nil()),
            "RUN_REPLAY_FORBIDDEN",
            "the authenticated role is not allowed to replay runs",
        );
        Ok(())
    }

    #[test]
    fn organization_role_gate_codes_and_owner_only_denials() -> Result<(), AuthError> {
        let member = context(OrganizationRole::OrganizationMember, &[])?;
        assert_forbidden(
            member.require_organization_admin(),
            "ORGANIZATION_ADMIN_REQUIRED",
            "organization_admin or organization_owner role is required",
        );
        assert_forbidden(
            member.require_can_manage_membership_role(None, OrganizationRole::OrganizationMember),
            "ORGANIZATION_ADMIN_REQUIRED",
            "organization_admin or organization_owner role is required",
        );
        assert_forbidden(
            member.require_can_invite(OrganizationRole::OrganizationMember),
            "ORGANIZATION_ADMIN_REQUIRED",
            "organization_admin or organization_owner role is required to invite",
        );
        assert_forbidden(
            member.require_organization_owner(),
            "ORGANIZATION_OWNER_REQUIRED",
            "organization_owner role is required",
        );

        let admin = context(OrganizationRole::OrganizationAdmin, &[])?;
        assert!(admin.require_organization_admin().is_ok());
        assert!(
            admin
                .require_can_manage_membership_role(None, OrganizationRole::OrganizationMember)
                .is_ok()
        );
        assert!(
            admin
                .require_can_invite(OrganizationRole::OrganizationMember)
                .is_ok()
        );
        assert_forbidden(
            admin.require_can_manage_membership_role(None, OrganizationRole::OrganizationOwner),
            "ORGANIZATION_OWNER_REQUIRED",
            "only organization_owner may assign or remove the organization_owner role",
        );
        assert_forbidden(
            admin.require_can_manage_membership_role(
                Some(OrganizationRole::OrganizationOwner),
                OrganizationRole::OrganizationMember,
            ),
            "ORGANIZATION_OWNER_REQUIRED",
            "only organization_owner may assign or remove the organization_owner role",
        );
        assert_forbidden(
            admin.require_can_invite(OrganizationRole::OrganizationOwner),
            "ORGANIZATION_OWNER_REQUIRED",
            "only organization_owner may invite with the organization_owner role",
        );
        assert_forbidden(
            admin.require_organization_owner(),
            "ORGANIZATION_OWNER_REQUIRED",
            "organization_owner role is required",
        );

        let owner = context(OrganizationRole::OrganizationOwner, &[])?;
        assert!(owner.require_not_auditor().is_ok());
        assert!(owner.require_organization_admin().is_ok());
        assert!(owner.require_organization_owner().is_ok());
        assert!(
            owner
                .require_can_manage_membership_role(
                    Some(OrganizationRole::OrganizationOwner),
                    OrganizationRole::OrganizationOwner,
                )
                .is_ok()
        );
        assert!(
            owner
                .require_can_invite(OrganizationRole::OrganizationOwner)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn project_lattice_default_denies_members() -> Result<(), AuthError> {
        let project = Uuid::nil();
        let member = context(
            OrganizationRole::OrganizationMember,
            &[(project, ProjectRole::ProjectMember)],
        )?;
        assert!(member.can_read_project(project));
        assert!(!member.can_manage_project(project));
        assert!(member.can_replay_run(project));
        assert_forbidden(
            member.require_can_manage_project(project),
            "PROJECT_ADMIN_REQUIRED",
            "project_admin role on the target project is required",
        );

        let viewer = context(
            OrganizationRole::OrganizationMember,
            &[(project, ProjectRole::ProjectViewer)],
        )?;
        assert!(viewer.can_read_project(project));
        assert!(!viewer.can_manage_project(project));
        assert!(!viewer.can_replay_run(project));

        let no_roles = context(OrganizationRole::OrganizationMember, &[])?;
        assert!(!no_roles.can_read_project(project));
        assert!(!no_roles.can_manage_project(project));
        assert_forbidden(
            no_roles.require_can_read_project(project),
            "PROJECT_ACCESS_DENIED",
            "the authenticated user has no access to this project",
        );

        let admin = context(OrganizationRole::OrganizationAdmin, &[])?;
        assert!(admin.can_manage_project(project));
        assert!(admin.require_can_manage_project(project).is_ok());
        assert!(
            admin
                .require_can_manage_membership_role(None, OrganizationRole::OrganizationMember)
                .is_ok()
        );
        assert_forbidden(
            admin.require_can_manage_membership_role(None, OrganizationRole::OrganizationOwner),
            "ORGANIZATION_OWNER_REQUIRED",
            "only organization_owner may assign or remove the organization_owner role",
        );
        assert_forbidden(
            admin.require_can_invite(OrganizationRole::OrganizationOwner),
            "ORGANIZATION_OWNER_REQUIRED",
            "only organization_owner may invite with the organization_owner role",
        );
        Ok(())
    }

    #[test]
    fn project_write_predicate_allows_admins_and_writers() -> Result<(), AuthError> {
        let project = Uuid::nil();

        let owner = context(OrganizationRole::OrganizationOwner, &[])?;
        assert!(owner.require_can_write_project(project).is_ok());

        let admin = context(OrganizationRole::OrganizationAdmin, &[])?;
        assert!(admin.require_can_write_project(project).is_ok());

        let project_admin = context(
            OrganizationRole::OrganizationMember,
            &[(project, ProjectRole::ProjectAdmin)],
        )?;
        assert!(project_admin.require_can_write_project(project).is_ok());

        let project_member = context(
            OrganizationRole::OrganizationMember,
            &[(project, ProjectRole::ProjectMember)],
        )?;
        assert!(project_member.require_can_write_project(project).is_ok());

        Ok(())
    }

    #[test]
    fn project_write_predicate_rejects_auditor_and_non_writers() -> Result<(), AuthError> {
        let project = Uuid::nil();

        let auditor = context(
            OrganizationRole::OrganizationAuditor,
            &[(project, ProjectRole::ProjectAdmin)],
        )?;
        assert_forbidden(
            auditor.require_can_write_project(project),
            "AUDITOR_READ_ONLY",
            "organization_auditor role is strictly read-only",
        );

        let viewer = context(
            OrganizationRole::OrganizationMember,
            &[(project, ProjectRole::ProjectViewer)],
        )?;
        assert_forbidden(
            viewer.require_can_write_project(project),
            "PROJECT_READ_ONLY",
            "project_viewer role is read-only on this project",
        );

        let no_roles = context(OrganizationRole::OrganizationMember, &[])?;
        assert_forbidden(
            no_roles.require_can_write_project(project),
            "PROJECT_ACCESS_DENIED",
            "the authenticated user has no access to this project",
        );

        let other_project = Uuid::from_u128(1);
        let wrong_project = context(
            OrganizationRole::OrganizationMember,
            &[(other_project, ProjectRole::ProjectMember)],
        )?;
        assert_forbidden(
            wrong_project.require_can_write_project(project),
            "PROJECT_ACCESS_DENIED",
            "the authenticated user has no access to this project",
        );

        Ok(())
    }

    fn organization_uuid(value: &str) -> Result<Uuid, AuthError> {
        Uuid::parse_str(value).map_err(|error| AuthError::internal(error.to_string()))
    }

    fn entry(
        organization_uuid_text: &str,
        role: OrganizationRole,
    ) -> Result<UserOrganizationEntry, AuthError> {
        Ok(UserOrganizationEntry {
            organization_id: OrganizationId::from_uuid(organization_uuid(organization_uuid_text)?)
                .map_err(|error| AuthError::internal(error.to_string()))?,
            role,
        })
    }

    #[test]
    fn parse_organization_id_rejects_non_v7_uuid() {
        let Err(core_error) = OrganizationId::from_uuid(Uuid::nil()) else {
            panic!("UUID nil must not be a valid organization id");
        };
        let Err(error) = parse_organization_id(Uuid::nil()) else {
            panic!("parse_organization_id must reject a non-UUIDv7 value");
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert_eq!(
            error.message(),
            format!("invalid organization_id: {core_error}")
        );
    }

    #[test]
    fn parse_organization_id_accepts_uuid_v7() -> Result<(), AuthError> {
        let uuid = organization_uuid("01900000-0000-7000-8000-000000000002")?;
        let expected = OrganizationId::from_uuid(uuid)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        assert_eq!(parse_organization_id(uuid)?, expected);
        Ok(())
    }

    #[test]
    fn select_single_organization_fails_closed_without_memberships() {
        let result = select_single_organization(&[]);
        let Err(error) = result else {
            panic!("zero memberships must be rejected");
        };
        assert_eq!(error.status(), 403);
        assert_eq!(error.code(), "NOT_ORGANIZATION_MEMBER");
        assert_eq!(
            error.message(),
            "the authenticated user has no organization memberships"
        );
    }

    #[test]
    fn select_single_organization_uses_sole_membership() -> Result<(), AuthError> {
        let only = entry(
            "01900000-0000-7000-8000-000000000010",
            OrganizationRole::OrganizationMember,
        )?;
        assert_eq!(
            select_single_organization(std::slice::from_ref(&only))?,
            only.organization_id
        );
        Ok(())
    }

    #[test]
    fn select_single_organization_requires_explicit_id_with_multiple_memberships()
    -> Result<(), AuthError> {
        let organizations = [
            entry(
                "01900000-0000-7000-8000-000000000010",
                OrganizationRole::OrganizationMember,
            )?,
            entry(
                "01900000-0000-7000-8000-000000000011",
                OrganizationRole::OrganizationAdmin,
            )?,
        ];
        let Err(error) = select_single_organization(&organizations) else {
            panic!("multiple memberships without an explicit organization must be rejected");
        };
        assert_eq!(error.status(), 422);
        assert_eq!(error.code(), "VALIDATION_FAILED");
        assert_eq!(
            error.message(),
            "organization_id is required when the user belongs to multiple organizations"
        );
        Ok(())
    }

    #[test]
    fn select_scoped_organization_ids_preserves_order() -> Result<(), AuthError> {
        let organizations = [
            entry(
                "01900000-0000-7000-8000-000000000011",
                OrganizationRole::OrganizationAdmin,
            )?,
            entry(
                "01900000-0000-7000-8000-000000000010",
                OrganizationRole::OrganizationMember,
            )?,
        ];
        let scoped = select_scoped_organization_ids(&organizations);
        assert_eq!(
            scoped,
            vec![
                organizations[0].organization_id,
                organizations[1].organization_id
            ]
        );
        assert!(select_scoped_organization_ids(&[]).is_empty());
        Ok(())
    }

    #[test]
    fn can_replay_run_requires_role_for_target_project() -> Result<(), AuthError> {
        let project = Uuid::nil();
        let other_project = Uuid::from_u128(1);

        let owner = context(OrganizationRole::OrganizationOwner, &[])?;
        assert!(owner.can_replay_run(project));

        let admin = context(OrganizationRole::OrganizationAdmin, &[])?;
        assert!(admin.can_replay_run(project));

        let no_roles = context(OrganizationRole::OrganizationMember, &[])?;
        assert!(!no_roles.can_replay_run(project));

        let other_project_only = context(
            OrganizationRole::OrganizationMember,
            &[(other_project, ProjectRole::ProjectMember)],
        )?;
        assert!(!other_project_only.can_replay_run(project));

        Ok(())
    }
}
