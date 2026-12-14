use std::fmt;

/// Typed error kinds. `code()` is the wire value; `status()` the HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    BadRequest,
    TooLarge,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShelfError {
    pub kind: Kind,
    pub message: String,
}

impl ShelfError {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
    pub fn unauthorized(m: impl Into<String>) -> Self {
        Self::new(Kind::Unauthorized, m)
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(Kind::Forbidden, m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(Kind::NotFound, m)
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(Kind::Conflict, m)
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(Kind::BadRequest, m)
    }
    pub fn too_large(m: impl Into<String>) -> Self {
        Self::new(Kind::TooLarge, m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(Kind::Internal, m)
    }

    pub fn code(&self) -> &'static str {
        match self.kind {
            Kind::Unauthorized => "unauthorized",
            Kind::Forbidden => "forbidden",
            Kind::NotFound => "not_found",
            Kind::Conflict => "conflict",
            Kind::BadRequest => "bad_request",
            Kind::TooLarge => "too_large",
            Kind::Internal => "internal",
        }
    }

    pub fn status(&self) -> u16 {
        match self.kind {
            Kind::Unauthorized => 401,
            Kind::Forbidden => 403,
            Kind::NotFound => 404,
            Kind::Conflict => 409,
            Kind::BadRequest => 400,
            Kind::TooLarge => 413,
            Kind::Internal => 500,
        }
    }
}

impl fmt::Display for ShelfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for ShelfError {}

impl From<std::io::Error> for ShelfError {
    fn from(e: std::io::Error) -> Self {
        // The detail (which may name absolute paths) stays in the server log; clients get a
        // generic message (security review finding 9).
        eprintln!("shelf: io error: {e}");
        Self::internal("storage error")
    }
}

pub type Result<T> = std::result::Result<T, ShelfError>;
