use std::net::IpAddr;
use std::process::{Command, Output};

use sqlx::postgres::PgPool;
use xfeat_test_support::postgres::{PostgresConfig, PostgresFixture, PostgresRole};
use xfeat_test_support::{TestResult, test_error};

const ROLES: [PostgresRole; 5] = [
    PostgresRole::Superuser,
    PostgresRole::Owner,
    PostgresRole::Application,
    PostgresRole::Projector,
    PostgresRole::Administrator,
];

const ROLE_FLAGS_SQL: &str = "\
SELECT rolname \
    || '|' || CASE WHEN rolsuper THEN 't' ELSE 'f' END \
    || '|' || CASE WHEN rolcanlogin THEN 't' ELSE 'f' END \
    || '|' || CASE WHEN rolbypassrls THEN 't' ELSE 'f' END \
    || '|' || CASE WHEN rolcreatedb THEN 't' ELSE 'f' END \
    || '|' || CASE WHEN rolcreaterole THEN 't' ELSE 'f' END \
FROM pg_roles \
WHERE rolname IN ('xfeat', 'xfeat_owner', 'xfeat_app', 'xfeat_projector', 'xfeat_admin', 'xfeat_app_login', 'xfeat_projector_login', 'xfeat_admin_login') \
ORDER BY rolname";

const MEMBERSHIP_SQL: &str = "\
SELECT member_role.rolname || '->' || group_role.rolname \
FROM pg_auth_members membership \
JOIN pg_roles member_role ON member_role.oid = membership.member \
JOIN pg_roles group_role ON group_role.oid = membership.roleid \
WHERE member_role.rolname IN ('xfeat_app_login', 'xfeat_projector_login', 'xfeat_admin_login') \
ORDER BY member_role.rolname, group_role.rolname";

const EXTENSIONS_SQL: &str = "\
SELECT extension.extname || ':' || namespace.nspname \
FROM pg_extension extension \
JOIN pg_namespace namespace ON namespace.oid = extension.extnamespace \
WHERE extension.extname IN ('vector', 'pgcrypto') \
ORDER BY extension.extname";

const SCHEMA_OWNERS_SQL: &str = "\
SELECT namespace.nspname || ':' || pg_get_userbyid(namespace.nspowner) \
FROM pg_namespace namespace \
WHERE namespace.nspname IN ('app', 'extensions', 'public') \
ORDER BY namespace.nspname";

#[tokio::test]
async fn postgres_fixture_bootstraps_isolates_and_cleans_up() -> TestResult<()> {
    let fixture = PostgresFixture::start().await?;
    let container_id = fixture.container_id().to_owned();
    assert!(!container_id.is_empty(), "container id must be available");

    let base_configuration = fixture.config().clone();
    let mut base_parsed = Vec::with_capacity(ROLES.len());
    let mut passwords = Vec::with_capacity(ROLES.len());
    for role in ROLES {
        let url = base_configuration.url(role);
        assert!(
            url == field_url(&base_configuration, role),
            "role url lookup mismatch"
        );
        assert!(!url.is_empty(), "role url must not be empty");
        let parsed = parse_url(url)?;
        assert_eq!(parsed.username, role.username());
        assert_eq!(parsed.database, "xfeat");
        assert_eq!(parsed.query, "sslmode=disable");
        assert!(
            parsed.password.len() >= 32 && is_lowercase_hex(&parsed.password),
            "generated password must be lowercase hexadecimal"
        );
        assert!(!parsed.host.is_empty(), "url host must not be empty");
        passwords.push(parsed.password.clone());
        base_parsed.push(parsed);
    }
    for index in 0..base_parsed.len() {
        for other in (index + 1)..base_parsed.len() {
            assert!(
                passwords[index] != passwords[other],
                "generated role passwords must be distinct"
            );
            assert_eq!(
                base_parsed[index].host, base_parsed[other].host,
                "all role urls must share the container host"
            );
            assert_eq!(
                base_parsed[index].port, base_parsed[other].port,
                "all role urls must share the mapped port"
            );
        }
    }

    let debug_output = format!("{base_configuration:?}");
    assert!(debug_output.contains("<redacted>"));
    for password in &passwords {
        assert!(
            !debug_output.contains(password),
            "configuration debug output must not contain credentials"
        );
    }
    let fixture_debug = format!("{fixture:?}");
    for password in &passwords {
        assert!(
            !fixture_debug.contains(password),
            "fixture debug output must not contain credentials"
        );
    }

    let container_inspect_format = "{{.Name}}|{{index .Config.Labels \"xfeat.test.service\"}}|{{index .Config.Labels \"xfeat.test.instance\"}}";
    let container_info = docker_stdout(&[
        "inspect",
        "--format",
        container_inspect_format,
        &container_id,
    ])?;
    let container_info = container_info.trim();
    let (container_path, labels) = container_info
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container metadata"))?;
    let (service_label, instance_token) = labels
        .split_once('|')
        .ok_or_else(|| test_error("docker inspect did not return container labels"))?;
    assert_eq!(service_label, "postgres");
    assert_eq!(instance_token.len(), 32);
    assert!(is_lowercase_hex(instance_token));
    let container_name = container_path
        .strip_prefix('/')
        .ok_or_else(|| test_error("docker inspect returned an unexpected container name"))?;
    assert_eq!(container_name, format!("xfeat-pg-{instance_token}"));

    let port_bindings_format =
        "{{range (index .NetworkSettings.Ports \"5432/tcp\")}}{{.HostIp}}={{.HostPort}};{{end}}";
    let port_bindings_text =
        docker_stdout(&["inspect", "--format", port_bindings_format, &container_id])?;
    let port_bindings: Vec<(&str, &str)> = port_bindings_text
        .split(';')
        .map(str::trim)
        .filter(|binding| !binding.is_empty())
        .map(|binding| {
            binding
                .split_once('=')
                .ok_or_else(|| test_error("docker inspect returned an invalid port binding"))
        })
        .collect::<TestResult<Vec<_>>>()?;
    assert_eq!(
        port_bindings.len(),
        1,
        "postgres port must have exactly one published binding"
    );
    let Some((host_ip_text, host_port_text)) = port_bindings.first().copied() else {
        return Err(test_error("postgres port binding must be present"));
    };
    let host_ip = host_ip_text.parse::<IpAddr>().map_err(|error| {
        test_error(format!(
            "docker inspect returned an invalid host ip: {error}"
        ))
    })?;
    assert!(
        host_ip.is_loopback(),
        "published postgres port must bind to loopback"
    );
    let mapped_port = host_port_text.parse::<u16>().map_err(|error| {
        test_error(format!(
            "docker inspect returned an invalid host port: {error}"
        ))
    })?;
    assert_eq!(base_parsed[0].port, mapped_port);

    let volume_format = "{{range .Mounts}}{{.Type}}={{.Name}};{{end}}";
    let volume_output = docker_stdout(&["inspect", "--format", volume_format, &container_id])?;
    let volumes: Vec<String> = volume_output
        .split(';')
        .filter_map(|entry| entry.strip_prefix("volume="))
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(
        !volumes.is_empty(),
        "postgres container must have an anonymous data volume"
    );

    let network_format = "{{range $name, $_ := .NetworkSettings.Networks}}{{$name}};{{end}}";
    let network_output = docker_stdout(&["inspect", "--format", network_format, &container_id])?;
    let networks: Vec<&str> = network_output
        .split(';')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    assert_eq!(
        networks,
        vec!["bridge"],
        "postgres container must use only the default bridge network"
    );

    assert_eq!(
        fixture
            .psql(PostgresRole::Superuser, "xfeat", "SELECT 1")
            .await?,
        "1"
    );
    let superuser_password = base_parsed[0].password.clone();
    let query_error = fixture
        .psql(PostgresRole::Superuser, "xfeat", "SELECT 1/0")
        .await
        .err()
        .ok_or_else(|| test_error("invalid psql query must return an error"))?;
    let query_error_message = query_error.to_string();
    assert!(!query_error_message.is_empty());
    assert!(
        !query_error_message.contains(&superuser_password),
        "psql error must not contain credentials"
    );
    assert!(
        fixture
            .psql(PostgresRole::Administrator, "xfeat", "SELECT current_user")
            .await?
            == PostgresRole::Administrator.username()
    );

    let role_flags = fixture
        .psql(PostgresRole::Superuser, "xfeat", ROLE_FLAGS_SQL)
        .await?;
    assert_eq!(
        collect_lines(&role_flags),
        vec![
            "xfeat|t|t|t|t|t",
            "xfeat_admin|f|f|f|f|f",
            "xfeat_admin_login|f|t|f|f|f",
            "xfeat_app|f|f|f|f|f",
            "xfeat_app_login|f|t|f|f|f",
            "xfeat_owner|f|t|f|f|f",
            "xfeat_projector|f|f|f|f|f",
            "xfeat_projector_login|f|t|f|f|f",
        ]
    );

    let memberships = fixture
        .psql(PostgresRole::Superuser, "xfeat", MEMBERSHIP_SQL)
        .await?;
    assert_eq!(
        collect_lines(&memberships),
        vec![
            "xfeat_admin_login->xfeat_admin",
            "xfeat_app_login->xfeat_app",
            "xfeat_projector_login->xfeat_projector",
        ]
    );

    assert_base_database_objects(&fixture, "xfeat").await?;

    {
        let database = fixture.create_isolated_database().await?;
        let isolated_name = database.name().to_owned();
        assert!(isolated_name.starts_with("xfeat_test_"));
        assert_eq!(isolated_name.len(), "xfeat_test_".len() + 32);
        assert!(is_lowercase_hex(&isolated_name["xfeat_test_".len()..]));
        assert_ne!(isolated_name, "xfeat");
        assert_eq!(database.name(), isolated_name);

        let isolated_configuration = database.config().clone();
        assert!(
            !format!("{isolated_configuration:?}").contains(&passwords[0]),
            "isolated configuration debug output must not contain credentials"
        );
        for (role, base_url) in ROLES.iter().copied().zip(base_parsed.iter()) {
            let parsed = parse_url(isolated_configuration.url(role))?;
            assert!(
                parsed.username == base_url.username,
                "isolated url must reuse role username"
            );
            assert!(
                parsed.password == base_url.password,
                "isolated url must reuse role password"
            );
            assert!(
                parsed.host == base_url.host,
                "isolated url must reuse container host"
            );
            assert!(
                parsed.port == base_url.port,
                "isolated url must reuse mapped port"
            );
            assert!(
                parsed.database == isolated_name,
                "isolated url must target isolated database"
            );
            assert!(
                parsed.query == "sslmode=disable",
                "isolated url must disable ssl"
            );
        }

        let current_database = fixture
            .psql(
                PostgresRole::Superuser,
                &isolated_name,
                "SELECT current_database()",
            )
            .await?;
        assert_eq!(current_database, isolated_name);
        assert_base_database_objects(&fixture, &isolated_name).await?;

        let second = fixture.create_isolated_database().await?;
        assert!(second.name().starts_with("xfeat_test_"));
        assert_ne!(second.name(), isolated_name);
        assert!(is_lowercase_hex(&second.name()["xfeat_test_".len()..]));
        second.cleanup().await?;
        let second_count = fixture
            .psql(
                PostgresRole::Superuser,
                "xfeat",
                &format!(
                    "SELECT count(*) FROM pg_database WHERE datname = '{}'",
                    second.name()
                ),
            )
            .await?;
        assert_eq!(second_count, "0");

        let pool = PgPool::connect(&isolated_configuration.application_url).await?;
        let current_user: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&pool)
            .await?;
        let sqlx_database: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(&pool)
            .await?;
        let scalar: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&pool).await?;
        pool.close().await;
        assert_eq!(current_user, "xfeat_app_login");
        assert_eq!(sqlx_database, isolated_name);
        assert_eq!(scalar, 1);

        database.cleanup().await?;
        database.cleanup().await?;

        let remaining = fixture
            .psql(
                PostgresRole::Superuser,
                "xfeat",
                &format!(
                    "SELECT count(*) FROM pg_database WHERE datname = '{}'",
                    isolated_name
                ),
            )
            .await?;
        assert_eq!(remaining, "0");
        let isolated_databases = fixture
            .psql(
                PostgresRole::Superuser,
                "xfeat",
                "SELECT count(*) FROM pg_database WHERE datname LIKE 'xfeat_test_%'",
            )
            .await?;
        assert_eq!(isolated_databases, "0");
        let base_databases = fixture
            .psql(
                PostgresRole::Superuser,
                "xfeat",
                "SELECT count(*) FROM pg_database WHERE datname = 'xfeat'",
            )
            .await?;
        assert_eq!(base_databases, "1");

        assert!(
            fixture
                .psql(PostgresRole::Superuser, &isolated_name, "SELECT 1")
                .await
                .is_err(),
            "removed isolated database must not accept connections"
        );
        if let Ok(pool) = PgPool::connect(&isolated_configuration.application_url).await {
            pool.close().await;
            return Err(test_error(
                "sqlx connection to removed isolated database must fail",
            ));
        }
    }

    drop(fixture);

    let remaining_by_id = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("id={container_id}"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_id.trim().is_empty(),
        "container id must be absent after fixture drop"
    );
    let inspect_after_drop = docker_output(&["inspect", &container_id])?;
    assert!(
        !inspect_after_drop.status.success(),
        "docker inspect must fail after fixture drop"
    );
    let remaining_by_instance = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        &format!("label=xfeat.test.instance={instance_token}"),
        "--format",
        "{{.ID}}",
    ])?;
    assert!(
        remaining_by_instance.trim().is_empty(),
        "no container may remain for the fixture instance label"
    );
    let service_containers = docker_stdout(&[
        "ps",
        "-a",
        "--filter",
        "label=xfeat.test.service=postgres",
        "--format",
        "{{.ID}}|{{.Names}}",
    ])?;
    for line in collect_lines(&service_containers) {
        assert!(
            !line.contains(&container_id) && !line.contains(container_name),
            "fixture container must not remain in service label results"
        );
    }
    let labeled_volumes = docker_stdout(&[
        "volume",
        "ls",
        "-q",
        "--filter",
        &format!("label=xfeat.test.instance={instance_token}"),
    ])?;
    assert!(
        labeled_volumes.trim().is_empty(),
        "no volume may remain for the fixture instance label"
    );
    for volume in &volumes {
        let volume_inspect = docker_output(&["volume", "inspect", volume])?;
        assert!(
            !volume_inspect.status.success(),
            "anonymous postgres volume must be removed after fixture drop"
        );
    }

    Ok(())
}

async fn assert_base_database_objects(fixture: &PostgresFixture, database: &str) -> TestResult<()> {
    let extensions = fixture
        .psql(PostgresRole::Superuser, database, EXTENSIONS_SQL)
        .await?;
    assert_eq!(
        collect_lines(&extensions),
        vec!["pgcrypto:extensions", "vector:extensions"]
    );

    let schema_owners = fixture
        .psql(PostgresRole::Superuser, database, SCHEMA_OWNERS_SQL)
        .await?;
    assert_eq!(
        collect_lines(&schema_owners),
        vec![
            "app:xfeat_owner",
            "extensions:xfeat_owner",
            "public:xfeat_owner",
        ]
    );

    let database_owner = fixture
        .psql(
            PostgresRole::Superuser,
            database,
            &format!(
                "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '{database}'"
            ),
        )
        .await?;
    assert_eq!(database_owner, "xfeat_owner");

    let search_path = fixture
        .psql(
            PostgresRole::Superuser,
            database,
            "SELECT current_setting('search_path')",
        )
        .await?;
    let search_path_parts: Vec<&str> = search_path.split(',').map(str::trim).collect();
    assert_eq!(search_path_parts, vec!["public", "extensions"]);

    Ok(())
}

struct ParsedUrl {
    username: String,
    password: String,
    host: String,
    port: u16,
    database: String,
    query: String,
}

fn parse_url(url: &str) -> TestResult<ParsedUrl> {
    let remainder = url
        .strip_prefix("postgres://")
        .ok_or_else(|| test_error("postgres url must use the postgres scheme"))?;
    let (userinfo, location) = remainder
        .split_once('@')
        .ok_or_else(|| test_error("postgres url must contain credentials"))?;
    let (username, password) = userinfo
        .split_once(':')
        .ok_or_else(|| test_error("postgres url must contain a role password"))?;
    let (host_port, database_query) = location
        .split_once('/')
        .ok_or_else(|| test_error("postgres url must contain a database path"))?;
    let (database, query) = database_query
        .split_once('?')
        .ok_or_else(|| test_error("postgres url must contain query parameters"))?;

    let (host, port_text) = if let Some(without_open) = host_port.strip_prefix('[') {
        let (host, tail) = without_open
            .split_once(']')
            .ok_or_else(|| test_error("ipv6 postgres url host must be bracketed"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| test_error("postgres url must contain a port"))?;
        (format!("[{host}]"), port)
    } else {
        let (host, port) = host_port
            .rsplit_once(':')
            .ok_or_else(|| test_error("postgres url must contain a host and port"))?;
        (host.to_owned(), port)
    };
    let port = port_text
        .parse::<u16>()
        .map_err(|error| test_error(format!("postgres url port is invalid: {error}")))?;

    Ok(ParsedUrl {
        username: username.to_owned(),
        password: password.to_owned(),
        host: host.to_owned(),
        port,
        database: database.to_owned(),
        query: query.to_owned(),
    })
}

fn field_url(configuration: &PostgresConfig, role: PostgresRole) -> &str {
    match role {
        PostgresRole::Superuser => &configuration.superuser_url,
        PostgresRole::Owner => &configuration.owner_url,
        PostgresRole::Application => &configuration.application_url,
        PostgresRole::Projector => &configuration.projector_url,
        PostgresRole::Administrator => &configuration.administrator_url,
    }
}

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn collect_lines(output: &str) -> Vec<&str> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

fn docker_output(arguments: &[&str]) -> TestResult<Output> {
    Command::new("docker")
        .args(arguments)
        .output()
        .map_err(|error| test_error(format!("failed to run docker command: {error}")))
}

fn docker_stdout(arguments: &[&str]) -> TestResult<String> {
    let output = docker_output(arguments)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(test_error(format!(
            "docker command failed: {}",
            stderr.trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|error| test_error(format!("docker output was not valid utf-8: {error}")))
}
