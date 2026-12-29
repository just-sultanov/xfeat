use std::error::Error;
use std::fmt;

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use tokio_postgres::types::ToSql;
use tokio_postgres::{NoTls, Row};

#[derive(Debug)]
pub enum XtdbError {
    SqlValidation { database: String, reason: String },
    Config(String),
    Pool(String),
    Postgres(tokio_postgres::Error),
    Provisioning(String),
    AssertConflict(String),
    Validation(String),
    NotFound(String),
    DagCycle,
}

impl fmt::Display for XtdbError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SqlValidation { database, reason } => {
                write!(
                    formatter,
                    "SQL rejected for database '{database}': {reason}"
                )
            }
            Self::Config(reason) => write!(formatter, "XTDB configuration error: {reason}"),
            Self::Pool(reason) => write!(formatter, "XTDB connection pool error: {reason}"),
            Self::Postgres(error) => write!(
                formatter,
                "XTDB pgwire error: {}",
                xtdb_error_message(error)
            ),
            Self::Provisioning(reason) => write!(formatter, "XTDB provisioning error: {reason}"),
            Self::AssertConflict(reason) => write!(formatter, "XTDB assertion conflict: {reason}"),
            Self::Validation(reason) => {
                write!(formatter, "XTDB mutation validation error: {reason}")
            }
            Self::NotFound(reason) => write!(formatter, "XTDB record not found: {reason}"),
            Self::DagCycle => write!(formatter, "task dependency would create a DAG cycle"),
        }
    }
}

impl Error for XtdbError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Postgres(error) => Some(error),
            _ => None,
        }
    }
}

/// Returns the XTDB error code from the pgwire error detail JSON, if present.
pub fn xtdb_error_code(error: &tokio_postgres::Error) -> Option<String> {
    let db_error = error.as_db_error()?;
    if let Some(detail) = db_error.detail()
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(detail)
        && let Some(code) = value.get("code").and_then(|value| value.as_str())
    {
        return Some(code.to_string());
    }
    Some(format!(
        "sqlstate:{}:{}",
        db_error.code().code(),
        db_error.message()
    ))
}

pub fn is_assert_failed(error: &tokio_postgres::Error) -> bool {
    xtdb_error_code(error).as_deref() == Some("xtdb/assert-failed")
}

pub fn xtdb_error_message(error: &tokio_postgres::Error) -> String {
    if let Some(db_error) = error.as_db_error() {
        return format!("{}: {}", db_error.code().code(), db_error.message());
    }
    error.to_string()
}

impl From<tokio_postgres::Error> for XtdbError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Postgres(error)
    }
}

#[derive(Debug, Clone)]
pub struct SqlValidator {
    database: String,
}

impl SqlValidator {
    pub fn new(database: impl Into<String>) -> Self {
        Self {
            database: database.into(),
        }
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    /// Rejects SQL that attempts to manage database attachments or that names
    /// another organization's database (or the primary `xtdb` database) in a
    /// qualified table reference.
    ///
    /// This is an application-level guard for `shared_cluster`, not a substitute
    /// for the database allowlist router or `dedicated_cluster` isolation.
    pub fn validate(&self, sql: &str) -> Result<(), XtdbError> {
        let tokens = tokenize(sql).map_err(|reason| XtdbError::SqlValidation {
            database: self.database.clone(),
            reason,
        })?;

        let mut at_statement_start = true;
        let mut index = 0;
        while index < tokens.len() {
            match &tokens[index] {
                Token::Semicolon => {
                    at_statement_start = true;
                    index += 1;
                }
                Token::Other => {
                    index += 1;
                }
                Token::Dot => {
                    at_statement_start = false;
                    index += 1;
                }
                Token::Word(word) => {
                    if at_statement_start {
                        if is_database_lifecycle_statement(&tokens, index, word) {
                            return Err(XtdbError::SqlValidation {
                                database: self.database.clone(),
                                reason: format!(
                                    "database lifecycle statement '{word} database' is not allowed"
                                ),
                            });
                        }
                        at_statement_start = false;
                    }

                    if matches!(tokens.get(index + 1), Some(Token::Dot))
                        && word != &self.database
                        && is_database_name(word)
                    {
                        return Err(XtdbError::SqlValidation {
                            database: self.database.clone(),
                            reason: format!(
                                "cross-database reference '{word}.*' is not allowed from '{}'",
                                self.database
                            ),
                        });
                    }
                    index += 1;
                }
            }
        }

        Ok(())
    }
}

fn is_database_lifecycle_statement(tokens: &[Token], index: usize, word: &str) -> bool {
    if word != "attach" && word != "detach" {
        return false;
    }
    matches!(
        tokens.get(index + 1),
        Some(Token::Word(next)) if next == "database"
    )
}

fn is_database_name(identifier: &str) -> bool {
    identifier == "xtdb" || identifier.starts_with("organization_")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Dot,
    Semicolon,
    Other,
}

fn tokenize(sql: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = sql.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;

    while index < chars.len() {
        let current = chars[index];

        if current.is_whitespace() {
            index += 1;
            continue;
        }

        if current == '-' && chars.get(index + 1) == Some(&'-') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }

        if current == '/' && chars.get(index + 1) == Some(&'*') {
            index = skip_block_comment(&chars, index)?;
            continue;
        }

        if current == '\'' {
            index = skip_single_quoted(&chars, index)?;
            tokens.push(Token::Other);
            continue;
        }

        if current == '"' {
            let (identifier, next_index) = read_quoted_identifier(&chars, index)?;
            tokens.push(Token::Word(identifier.to_lowercase()));
            index = next_index;
            continue;
        }

        if current == '$' {
            if let Some((tag_end, tag)) = read_dollar_tag(&chars, index) {
                index = skip_dollar_quoted(&chars, tag_end, &tag)?;
                tokens.push(Token::Other);
                continue;
            }
            tokens.push(Token::Other);
            index += 1;
            continue;
        }

        if current.is_ascii_alphabetic() || current == '_' {
            let start = index;
            index += 1;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric()
                    || chars[index] == '_'
                    || chars[index] == '$')
            {
                index += 1;
            }
            let word: String = chars[start..index].iter().collect();
            tokens.push(Token::Word(word.to_lowercase()));
            continue;
        }

        if current.is_ascii_digit() {
            index += 1;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric()
                    || chars[index] == '.'
                    || chars[index] == '_')
            {
                index += 1;
            }
            tokens.push(Token::Other);
            continue;
        }

        match current {
            '.' => tokens.push(Token::Dot),
            ';' => tokens.push(Token::Semicolon),
            _ => tokens.push(Token::Other),
        }
        index += 1;
    }

    Ok(tokens)
}

fn skip_block_comment(chars: &[char], start: usize) -> Result<usize, String> {
    let mut index = start + 2;
    let mut depth = 1_u32;
    while index < chars.len() {
        if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
            depth += 1;
            index += 2;
        } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return Ok(index);
            }
        } else {
            index += 1;
        }
    }
    Err("unterminated block comment".to_string())
}

fn skip_single_quoted(chars: &[char], start: usize) -> Result<usize, String> {
    let mut index = start + 1;
    while index < chars.len() {
        if chars[index] == '\'' {
            if chars.get(index + 1) == Some(&'\'') {
                index += 2;
            } else {
                return Ok(index + 1);
            }
        } else {
            index += 1;
        }
    }
    Err("unterminated string literal".to_string())
}

fn read_quoted_identifier(chars: &[char], start: usize) -> Result<(String, usize), String> {
    let mut identifier = String::new();
    let mut index = start + 1;
    while index < chars.len() {
        if chars[index] == '"' {
            if chars.get(index + 1) == Some(&'"') {
                identifier.push('"');
                index += 2;
            } else {
                return Ok((identifier, index + 1));
            }
        } else {
            identifier.push(chars[index]);
            index += 1;
        }
    }
    Err("unterminated quoted identifier".to_string())
}

fn read_dollar_tag(chars: &[char], start: usize) -> Option<(usize, String)> {
    let mut index = start + 1;
    let mut tag = String::new();
    while index < chars.len() {
        let current = chars[index];
        if current == '$' {
            return Some((index + 1, tag));
        }
        if current.is_ascii_alphanumeric() || current == '_' {
            tag.push(current);
            index += 1;
        } else {
            return None;
        }
    }
    None
}

fn skip_dollar_quoted(chars: &[char], body_start: usize, tag: &str) -> Result<usize, String> {
    let delimiter: Vec<char> = format!("${tag}$").chars().collect();
    let mut index = body_start;
    while index + delimiter.len() <= chars.len() {
        if chars[index..index + delimiter.len()] == delimiter[..] {
            return Ok(index + delimiter.len());
        }
        index += 1;
    }
    Err("unterminated dollar-quoted string".to_string())
}

#[derive(Clone)]
pub struct XtdbClient {
    pool: Pool,
    validator: SqlValidator,
}

impl XtdbClient {
    pub fn new(
        mut pg_config: tokio_postgres::Config,
        database: impl Into<String>,
        max_size: usize,
    ) -> Result<Self, XtdbError> {
        let database = database.into();
        pg_config.dbname(&database);
        let manager_config = ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        };
        let manager = Manager::from_config(pg_config, NoTls, manager_config);
        let pool = Pool::builder(manager)
            .max_size(max_size)
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|error| XtdbError::Pool(error.to_string()))?;
        Ok(Self {
            pool,
            validator: SqlValidator::new(database),
        })
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn validator(&self) -> &SqlValidator {
        &self.validator
    }

    pub async fn query(
        &self,
        sql: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, XtdbError> {
        self.validator.validate(sql)?;
        let client = self
            .pool
            .get()
            .await
            .map_err(|error| XtdbError::Pool(error.to_string()))?;
        client.query(sql, parameters).await.map_err(Into::into)
    }

    pub async fn execute(
        &self,
        sql: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, XtdbError> {
        self.validator.validate(sql)?;
        let client = self
            .pool
            .get()
            .await
            .map_err(|error| XtdbError::Pool(error.to_string()))?;
        client.execute(sql, parameters).await.map_err(Into::into)
    }

    pub async fn batch_execute(&self, sql: &str) -> Result<(), XtdbError> {
        self.validator.validate(sql)?;
        let client = self
            .pool
            .get()
            .await
            .map_err(|error| XtdbError::Pool(error.to_string()))?;
        client.batch_execute(sql).await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validator() -> SqlValidator {
        SqlValidator::new("organization_a")
    }

    #[test]
    fn allows_same_database_and_schema_qualified_names() {
        let validator = validator();
        assert!(validator.validate("SELECT * FROM projects").is_ok());
        assert!(
            validator
                .validate("SELECT * FROM public.projects WHERE _id = $1")
                .is_ok()
        );
        assert!(
            validator
                .validate("SELECT * FROM organization_a.projects")
                .is_ok()
        );
        assert!(
            validator
                .validate("SELECT 'organization_b.projects' AS text")
                .is_ok()
        );
        assert!(
            validator
                .validate("SELECT 1 -- organization_b.projects\n")
                .is_ok()
        );
    }

    #[test]
    fn rejects_cross_database_qualified_references() {
        let validator = validator();
        for sql in [
            "SELECT * FROM organization_b.projects",
            "SELECT * FROM \"organization_b\".projects",
            "SELECT * FROM organization_b.public.projects",
            "SELECT * FROM xtdb.tasks",
        ] {
            let error = validator.validate(sql);
            assert!(error.is_err(), "expected rejection for: {sql}");
        }
    }

    #[test]
    fn rejects_attach_and_detach_statements() {
        let validator = validator();
        for sql in [
            "ATTACH DATABASE organization_b",
            "DETACH DATABASE organization_a",
            "SELECT 1; DETACH DATABASE organization_a",
            "/* comment */ attach database organization_b with $$ log: !Local $$",
        ] {
            let error = validator.validate(sql);
            assert!(error.is_err(), "expected rejection for: {sql}");
        }
    }

    #[test]
    fn ignores_keywords_inside_dollar_quoted_strings() {
        let validator = validator();
        assert!(
            validator
                .validate("SELECT $$ATTACH DATABASE organization_b; organization_b.t$$")
                .is_ok()
        );
    }

    #[test]
    fn rejects_unterminated_literals() {
        let validator = validator();
        assert!(validator.validate("SELECT 'unterminated").is_err());
        assert!(validator.validate("SELECT /* unterminated").is_err());
    }
}
