//! Caveat DSL — parser and evaluator (v0).
//!
//! The DSL is deliberately tiny: a single predicate per caveat, of the form
//! `ident op value`. Each caveat string carried inside a [`Capability`] is one
//! such predicate. The verifier evaluates every caveat against a [`Context`]
//! built from facts the verifier (not the agent) controls.
//!
//! See `docs/WEEK2_SPEC.md` §2.2 for the locked grammar; see `docs/DESIGN.md`
//! §3 for the role this plays in the security argument. This module owns the
//! parser, the evaluator, and the public surface in §2.2 — nothing else.
//!
//! # Security stance
//!
//! This module is part of a security boundary. The parser is aggressively
//! strict: any malformed predicate is rejected, never silently coerced. When
//! the spec is ambiguous, we error out. The evaluator is similarly strict on
//! types — a unit mismatch or a missing context fact yields an error rather
//! than a silent `false`/`true`, so the caller can distinguish "denied" from
//! "could not decide".
//!
//! # Grammar (informally)
//!
//! ```text
//! predicate  ::= or_expr
//! or_expr    ::= and_expr ("OR" and_expr)*
//! and_expr   ::= unary ("AND" unary)*
//! unary      ::= comparison | "(" or_expr ")"
//! comparison ::= ident op value
//! ident      ::= bare_ident ("." bare_ident)*
//! op         ::= "==" | "!=" | "<=" | ">=" | "<" | ">" | "matches" | "starts_with"
//! value      ::= string | number | timestamp
//! string     ::= '"' ( char | '\\' ('n'|'t'|'\\'|'"') )* '"'
//! number     ::= integer fractional? ("_" unit)?
//! integer    ::= "-"? digit+
//! fractional ::= "." digit+
//! unit       ::= usd | eur | gbp | cents | ms | s
//! timestamp  ::= "@" rfc3339
//! ```
//!
//! v0.1 widened `number` to accept decimals (`12.99`, `0.01`, `-1.5_usd`).
//! A leading dot (`.99`), a trailing dot (`12.`), or multiple dots
//! (`12.99.5`) are still rejected: an LLM emitting `12.99` for a price is
//! a real production case (the live shopping-agent demo surfaced it),
//! but those three malformed shapes are unambiguous typos that should
//! fail closed rather than be silently coerced.
//!
//! v0.1 also added boolean composition. `OR` and `AND` are reserved words
//! (uppercase only — keeps them visually unambiguous against idents and
//! values; lowercase `or` / `and` parse as identifiers, which is the
//! safer default for a security boundary). `AND` binds tighter than `OR`.
//! Parentheses force grouping. Both operators short-circuit on the
//! boolean value but propagate errors from any branch that does evaluate.
//!
//! The §2.2 BNF lists `bare_ident "." bare_ident` (two segments). The reserved
//! idents table in the same section requires `arg.<key>.<key>...`, which is
//! more than two segments. We resolve the conflict by accepting one or more
//! `.` continuations syntactically and letting `resolve_ident` decide which
//! roots may dot-chain how deeply. The single-segment form (`now`, `caller`,
//! `tool`) and the multi-segment forms are both valid; everything else is an
//! `UnknownIdent` at evaluation time.

use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::capability::Caveat;
use crate::context::Context;

/// All failure modes surfaced by the DSL.
#[derive(Debug, thiserror::Error)]
pub enum DslError {
    /// The predicate text is not a syntactically valid `ident op value`.
    #[error("parse error: {0}")]
    Parse(String),
    /// The identifier did not match a reserved root or a known dotted path.
    #[error("unknown identifier: {0}")]
    UnknownIdent(String),
    /// The two sides of a comparison have incompatible types or units, or the
    /// operator is not defined for the operand types.
    #[error("type mismatch: expected {expected}, got {got}")]
    TypeMismatch {
        /// Type/unit the evaluator wanted on this side.
        expected: String,
        /// Type/unit it actually saw.
        got: String,
    },
    /// Reserved for a future real-regex implementation. Today, `matches` is a
    /// literal substring check (see `// TODO(v0.1): real regex`), so this
    /// variant is unused — but it stays in the public API per the §2.2
    /// contract so that a future regex backend can surface invalid patterns
    /// without a breaking change. The `allow(dead_code)` is needed because
    /// in the integration-test scaffold this module is included via `#[path]`
    /// (rather than re-exported by the lib), and the dead-code lint there
    /// can't see public consumers.
    #[allow(dead_code)]
    #[error("invalid regex: {0}")]
    Regex(String),
}

/// Parsed predicate. The internal representation is intentionally opaque so
/// we can change it without breaking callers. v0 was a single comparison;
/// v0.1 wraps an `Expr` tree so `OR` / `AND` / parens compose.
#[derive(Debug, Clone)]
pub struct Predicate {
    expr: Expr,
}

/// Internal AST node. Comparisons are leaves; `And` and `Or` are internal
/// nodes with two children. Right-associative for parity with how the
/// parser recurses, but evaluation is associative + short-circuit so
/// associativity is not observable.
#[derive(Debug, Clone)]
enum Expr {
    Compare(Comparison),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
struct Comparison {
    ident: Ident,
    op: Op,
    value: Value,
}

#[derive(Debug, Clone)]
struct Ident {
    /// One or more segments, e.g. `["caller"]` or `["arg", "url"]`.
    segments: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Matches,
    /// True iff lhs (a string) starts with rhs (a string). Defends against
    /// the round-07 lateral-substring foot-gun: `arg.path matches "/sandbox"`
    /// admits `/sandbox` AND `/etc/sandbox-bypass` because `matches` is
    /// substring containment, not anchored. `arg.path starts_with "/sandbox"`
    /// is anchored.
    StartsWith,
}

impl Op {
    fn as_str(self) -> &'static str {
        match self {
            Op::Eq => "==",
            Op::Neq => "!=",
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Gt => ">",
            Op::Ge => ">=",
            Op::Matches => "matches",
            Op::StartsWith => "starts_with",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    Usd,
    Eur,
    Gbp,
    Cents,
    Ms,
    S,
}

impl Unit {
    fn as_str(self) -> &'static str {
        match self {
            Unit::Usd => "usd",
            Unit::Eur => "eur",
            Unit::Gbp => "gbp",
            Unit::Cents => "cents",
            Unit::Ms => "ms",
            Unit::S => "s",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "usd" => Unit::Usd,
            "eur" => Unit::Eur,
            "gbp" => Unit::Gbp,
            "cents" => Unit::Cents,
            "ms" => Unit::Ms,
            "s" => Unit::S,
            _ => return None,
        })
    }
}

/// Syntactic "shape" of a numeric value's source text. v0.6 added this
/// to close angle finding A.1 (sub-ulp f64 collapse).
///
/// Concrete example A.1 was about:
///   - operator writes caveat `arg.amount <= 50` (the DSL literal `50`
///     has NO fractional part → integer-syntactic).
///   - holder emits JSON `{"amount": 50.000000000000001}` (16 digits
///     past the decimal — float-syntactic in source, but after f64
///     parsing collapses to bit-identical 50.0).
///   - v0.5 and earlier: caveat admits the call because 50.0 <= 50.0.
///   - v0.6: `apply_op` sees Integer caveat vs Float arg, rejects.
///
/// JSON args use the `arbitrary_precision` serde_json feature so the
/// source text of numbers is preserved past parse time. DSL literals
/// track the kind based on whether `.` was parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumKind {
    /// Source text had no fractional part and no scientific notation:
    /// DSL literals `50`, `5000_cents`, `-1_ms`; JSON `50`, `-7`.
    /// Semantic claim: "this is an exact integer."
    Integer,
    /// Source text had a fractional part or scientific notation: DSL
    /// literals `12.99`, `0.01`, `-1.5_usd`; JSON `12.99`,
    /// `50.000000000000001`, `5e1`. Semantic claim: "this is an
    /// approximation that may carry sub-ulp slop."
    Float,
}

#[derive(Debug, Clone)]
enum Value {
    String(String),
    /// (value, unit, syntactic-kind).
    ///
    /// v0 carried `i64` here; v0.1 widened to `f64` so the DSL can
    /// accept decimal literals (`12.99`, `0.01`, `-1.5_usd`) and
    /// compare them against decimal JSON args without a type-mismatch
    /// denial. Integer literals (`50`) and integer JSON args still
    /// parse — they're stored as the corresponding `f64` (e.g. `50.0`).
    /// See `apply_op` for the equality-and-ordering policy.
    ///
    /// v0.6 added the third field [`NumKind`]: tracks whether the
    /// source text was integer-syntactic (no `.`/`e`/`E`) or float-
    /// syntactic. Load-bearing for the A.1 closure rule in `apply_op`.
    Number(f64, Option<Unit>, NumKind),
    /// (seconds since unix epoch, sub-second nanos).
    Timestamp(i64, u32),
}

impl Value {
    fn type_name(&self) -> String {
        match self {
            Value::String(_) => "string".to_string(),
            Value::Number(_, None, _) => "number".to_string(),
            Value::Number(_, Some(u), _) => format!("number({})", u.as_str()),
            Value::Timestamp(..) => "timestamp".to_string(),
        }
    }
}

/// Parse a predicate (one comparison, or any boolean composition of
/// comparisons via `OR` / `AND` / parens). Whitespace between tokens is
/// allowed; whitespace inside a token (mid-identifier, mid-number,
/// mid-quoted string body, mid-timestamp) is not.
pub fn parse(predicate_text: &str) -> Result<Predicate, DslError> {
    let mut p = Parser::new(predicate_text);
    p.skip_ws();
    if p.peek().is_none() {
        return Err(DslError::Parse("empty predicate".into()));
    }
    let expr = p.parse_or_expr()?;
    p.skip_ws();
    if let Some(c) = p.peek() {
        return Err(DslError::Parse(format!(
            "trailing garbage starting with {c:?} at byte {}",
            p.pos
        )));
    }
    Ok(Predicate { expr })
}

/// Evaluate a parsed predicate against a verification context. `OR` /
/// `AND` short-circuit on their boolean value (so a denial can guard an
/// otherwise-erroring branch from running, exactly like in any other
/// language) but errors from a branch that *does* evaluate propagate
/// up — never silently coerced to false.
pub fn evaluate(p: &Predicate, ctx: &Context) -> Result<bool, DslError> {
    eval_expr(&p.expr, ctx)
}

fn eval_expr(e: &Expr, ctx: &Context) -> Result<bool, DslError> {
    match e {
        Expr::Compare(c) => {
            let lhs = resolve_ident(&c.ident, ctx)?;
            apply_op(c.op, &lhs, &c.value)
        }
        Expr::And(a, b) => {
            if !eval_expr(a, ctx)? {
                Ok(false)
            } else {
                eval_expr(b, ctx)
            }
        }
        Expr::Or(a, b) => {
            if eval_expr(a, ctx)? {
                Ok(true)
            } else {
                eval_expr(b, ctx)
            }
        }
    }
}

/// Convenience: parse + evaluate in one shot. The default path used by the
/// verifier in week 3.
pub fn matches(caveat: &Caveat, ctx: &Context) -> Result<bool, DslError> {
    let pred = parse(&caveat.predicate)?;
    evaluate(&pred, ctx)
}

// ───────────────────────── parser internals ─────────────────────────

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' {
                self.bump();
            } else {
                break;
            }
        }
    }

    /// `or_expr ::= and_expr ("OR" and_expr)*`. Left-associative.
    fn parse_or_expr(&mut self) -> Result<Expr, DslError> {
        let mut left = self.parse_and_expr()?;
        loop {
            self.skip_ws();
            if !self.consume_keyword("OR") {
                break;
            }
            self.skip_ws();
            let right = self.parse_and_expr()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    /// `and_expr ::= unary ("AND" unary)*`. Left-associative; binds
    /// tighter than `OR`.
    fn parse_and_expr(&mut self) -> Result<Expr, DslError> {
        let mut left = self.parse_unary()?;
        loop {
            self.skip_ws();
            if !self.consume_keyword("AND") {
                break;
            }
            self.skip_ws();
            let right = self.parse_unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    /// `unary ::= "(" or_expr ")" | comparison`.
    fn parse_unary(&mut self) -> Result<Expr, DslError> {
        self.skip_ws();
        if self.peek() == Some('(') {
            self.bump();
            self.skip_ws();
            let inner = self.parse_or_expr()?;
            self.skip_ws();
            match self.peek() {
                Some(')') => {
                    self.bump();
                    Ok(inner)
                }
                Some(c) => Err(DslError::Parse(format!(
                    "expected ')' to close group, found {c:?} at byte {}",
                    self.pos
                ))),
                None => Err(DslError::Parse(
                    "expected ')' to close group, found EOF".into(),
                )),
            }
        } else {
            self.parse_comparison().map(Expr::Compare)
        }
    }

    /// Try to consume an exact-match uppercase keyword (`OR` / `AND`).
    /// Returns `true` if consumed. Requires the next character after the
    /// keyword to be a non-ident-continuation so `ORange` isn't treated
    /// as `OR ange`. Whitespace handling is the caller's responsibility.
    fn consume_keyword(&mut self, kw: &str) -> bool {
        let rest = self.rest();
        if !rest.starts_with(kw) {
            return false;
        }
        let after = &rest[kw.len()..];
        let next = after.chars().next();
        let is_word_continuation = next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if is_word_continuation {
            return false;
        }
        self.pos += kw.len();
        true
    }

    /// `comparison ::= ident op value`. Was `parse()`'s body in v0.
    fn parse_comparison(&mut self) -> Result<Comparison, DslError> {
        let ident = self.parse_ident()?;
        self.skip_ws();
        let op = self.parse_op()?;
        self.skip_ws();
        let value = self.parse_value()?;
        Ok(Comparison { ident, op, value })
    }

    fn parse_ident(&mut self) -> Result<Ident, DslError> {
        let mut segments = Vec::new();
        segments.push(self.parse_bare_ident()?);
        // Dotted continuation: no whitespace allowed around the '.'.
        while self.peek() == Some('.') {
            self.bump();
            segments.push(self.parse_bare_ident()?);
        }
        Ok(Ident { segments })
    }

    fn parse_bare_ident(&mut self) -> Result<String, DslError> {
        let mut s = String::new();
        match self.peek() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                self.bump();
                s.push(c);
            }
            Some(c) => {
                return Err(DslError::Parse(format!(
                    "expected identifier, found {c:?} at byte {}",
                    self.pos
                )))
            }
            None => return Err(DslError::Parse("expected identifier, found EOF".into())),
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                self.bump();
                s.push(c);
            } else {
                break;
            }
        }
        Ok(s)
    }

    fn parse_op(&mut self) -> Result<Op, DslError> {
        // Try keyword operators first. Each must be followed by a non-ident
        // character so we don't munch an identifier prefix. `starts_with`
        // is checked before `matches` only because the prefix "starts" is
        // a clean disambiguation; ordering doesn't matter cryptographically.
        let rest = self.rest();
        for (kw, op) in [("starts_with", Op::StartsWith), ("matches", Op::Matches)] {
            if let Some(after) = rest.strip_prefix(kw) {
                let next = after.chars().next();
                let is_word_continuation =
                    next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                if !is_word_continuation {
                    self.pos += kw.len();
                    return Ok(op);
                }
            }
        }

        let bytes = rest.as_bytes();
        if bytes.len() >= 2 {
            let two = &bytes[..2];
            let op = match two {
                b"==" => Some(Op::Eq),
                b"!=" => Some(Op::Neq),
                b"<=" => Some(Op::Le),
                b">=" => Some(Op::Ge),
                _ => None,
            };
            if let Some(op) = op {
                self.pos += 2;
                return Ok(op);
            }
        }
        if let Some(&first) = bytes.first() {
            let op = match first {
                b'<' => Some(Op::Lt),
                b'>' => Some(Op::Gt),
                _ => None,
            };
            if let Some(op) = op {
                self.pos += 1;
                return Ok(op);
            }
        }
        Err(DslError::Parse(format!(
            "expected operator (==, !=, <=, >=, <, >, matches, starts_with) at byte {}",
            self.pos
        )))
    }

    fn parse_value(&mut self) -> Result<Value, DslError> {
        match self.peek() {
            Some('"') => self.parse_string().map(Value::String),
            Some('@') => self.parse_timestamp(),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_number(),
            Some(c) => Err(DslError::Parse(format!(
                "expected value (string, number, or timestamp), found {c:?} at byte {}",
                self.pos
            ))),
            None => Err(DslError::Parse(
                "expected value (string, number, or timestamp), found EOF".into(),
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, DslError> {
        let open_pos = self.pos;
        match self.bump() {
            Some('"') => {}
            _ => return Err(DslError::Parse(format!("expected '\"' at byte {open_pos}"))),
        }
        let mut s = String::new();
        loop {
            match self.bump() {
                Some('"') => return Ok(s),
                Some('\\') => match self.bump() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some('\\') => s.push('\\'),
                    Some('"') => s.push('"'),
                    Some(c) => {
                        return Err(DslError::Parse(format!(
                            "invalid escape '\\{c}' in string literal"
                        )))
                    }
                    None => {
                        return Err(DslError::Parse(
                            "unterminated string: trailing backslash".into(),
                        ))
                    }
                },
                Some(c) => s.push(c),
                None => return Err(DslError::Parse("unterminated string literal".into())),
            }
        }
    }

    fn parse_timestamp(&mut self) -> Result<Value, DslError> {
        let at_pos = self.pos;
        match self.bump() {
            Some('@') => {}
            _ => return Err(DslError::Parse(format!("expected '@' at byte {at_pos}"))),
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            // A timestamp ends at whitespace or EOF. Anything else is part of
            // it, so a malformed RFC3339 will be rejected by the converter
            // rather than silently truncated.
            if c.is_ascii_whitespace() {
                break;
            }
            self.bump();
        }
        if self.pos == start {
            return Err(DslError::Parse(
                "expected RFC3339 timestamp after '@'".into(),
            ));
        }
        let body = &self.src[start..self.pos];
        let (secs, nanos) = parse_rfc3339(body)
            .map_err(|e| DslError::Parse(format!("invalid timestamp {body:?}: {e}")))?;
        Ok(Value::Timestamp(secs, nanos))
    }

    fn parse_number(&mut self) -> Result<Value, DslError> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.bump();
        }
        let int_digits_start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.bump();
            } else {
                break;
            }
        }
        // The integer part must contain at least one digit. This rejects
        // the leading-dot case (`-.5`) — the bare `.99` shape is rejected
        // earlier by `parse_value`, which only enters `parse_number` on
        // `-` or a digit.
        if self.pos == int_digits_start {
            return Err(DslError::Parse(format!(
                "expected digits in number at byte {start}"
            )));
        }

        // Optional fractional part. v0.1 addition: `12.99`, `0.01`. The
        // BNF requires at least one digit AFTER the dot — a trailing dot
        // (`12.`) is a parse error; treating `12.` as `12.0` would mask
        // a typo on a security boundary. A second `.` (e.g. `12.99.5`)
        // is left in the stream and surfaces as "trailing garbage" from
        // the top-level parser, anchored at the second dot's position.
        //
        // v0.6: track whether a `.` was parsed to mark the literal as
        // `NumKind::Float`. Integer-syntactic literals (no `.`) get
        // `NumKind::Integer`, which gates the v0.6 A.1 closure rule
        // in `apply_op`.
        let mut kind = NumKind::Integer;
        if self.peek() == Some('.') {
            self.bump();
            kind = NumKind::Float;
            let frac_digits_start = self.pos;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.pos == frac_digits_start {
                return Err(DslError::Parse(format!(
                    "expected digits after '.' in number at byte {start}"
                )));
            }
        }

        let num_text = &self.src[start..self.pos];
        let value: f64 = num_text
            .parse()
            .map_err(|e| DslError::Parse(format!("invalid number {num_text:?}: {e}")))?;
        // The grammar cannot produce a non-finite f64 (no `NaN`/`Inf`
        // tokens, and any decimal literal in `\d+(\.\d+)?` form is
        // finite). The `apply_op` NaN trap defends against any
        // JSON-derived non-finite value, but here we just assert.
        debug_assert!(value.is_finite(), "BNF cannot produce a non-finite f64");

        let unit = if self.peek() == Some('_') {
            self.bump();
            let unit_text = self.parse_bare_ident()?;
            match Unit::from_str(&unit_text) {
                Some(u) => Some(u),
                None => {
                    return Err(DslError::Parse(format!(
                        "unknown unit {unit_text:?} (allowed: usd, eur, gbp, cents, ms, s)"
                    )))
                }
            }
        } else {
            None
        };

        Ok(Value::Number(value, unit, kind))
    }
}

// ───────────────────────── evaluation ─────────────────────────

fn resolve_ident(ident: &Ident, ctx: &Context) -> Result<Value, DslError> {
    let segs = &ident.segments;
    let dotted = || segs.join(".");
    match segs[0].as_str() {
        "now" => {
            if segs.len() != 1 {
                return Err(DslError::UnknownIdent(dotted()));
            }
            let (s, n) = system_time_to_unix(ctx.now);
            Ok(Value::Timestamp(s, n))
        }
        "caller" => {
            if segs.len() != 1 {
                return Err(DslError::UnknownIdent(dotted()));
            }
            Ok(Value::String(ctx.caller.clone()))
        }
        "tool" => {
            if segs.len() != 1 {
                return Err(DslError::UnknownIdent(dotted()));
            }
            Ok(Value::String(ctx.tool.clone()))
        }
        "arg" => {
            if segs.len() < 2 {
                return Err(DslError::UnknownIdent(dotted()));
            }
            let mut cur: &serde_json::Value = &ctx.args;
            for seg in &segs[1..] {
                cur = match cur {
                    serde_json::Value::Object(map) => match map.get(seg) {
                        Some(v) => v,
                        None => return Err(DslError::UnknownIdent(dotted())),
                    },
                    _ => return Err(DslError::UnknownIdent(dotted())),
                };
            }
            json_to_value(cur).ok_or_else(|| DslError::TypeMismatch {
                expected: "string or integer at arg path".into(),
                got: format!("{} at {}", json_kind(cur), dotted()),
            })
        }
        "env" => {
            if segs.len() != 2 {
                return Err(DslError::UnknownIdent(dotted()));
            }
            ctx.env
                .get(&segs[1])
                .map(|v| Value::String(v.clone()))
                .ok_or_else(|| DslError::UnknownIdent(dotted()))
        }
        "verifier" => {
            // v0.6 (round 14): verifier-only facts. Mirrors the `arg`
            // walk-and-convert pattern, but reads from
            // `ctx.verifier_facts` — a slot the operator's harness
            // populates BEFORE calling `verify_with_context`. The agent
            // never touches it (that's the security claim — the only
            // honest defense against cost-amplification / depth-bomb /
            // budget-burn attacks is for the verifier to consult facts
            // the agent cannot mint).
            //
            // A bare `verifier` (no field) is rejected as
            // `UnknownIdent` so a typo can't accidentally resolve to
            // the whole facts object.
            if segs.len() < 2 {
                return Err(DslError::UnknownIdent(dotted()));
            }
            let mut cur: &serde_json::Value = &ctx.verifier_facts;
            for seg in &segs[1..] {
                cur = match cur {
                    serde_json::Value::Object(map) => match map.get(seg) {
                        Some(v) => v,
                        None => return Err(DslError::UnknownIdent(dotted())),
                    },
                    _ => return Err(DslError::UnknownIdent(dotted())),
                };
            }
            json_to_value(cur).ok_or_else(|| DslError::TypeMismatch {
                expected: "string or number at verifier path".into(),
                got: format!("{} at {}", json_kind(cur), dotted()),
            })
        }
        _ => Err(DslError::UnknownIdent(dotted())),
    }
}

fn json_to_value(j: &serde_json::Value) -> Option<Value> {
    match j {
        serde_json::Value::String(s) => Some(Value::String(s.clone())),
        // v0.1: accept any finite f64 from JSON. `as_f64()` is total over
        // serde_json's default backend (i64 / u64 / f64) and lossless for
        // values below 2^53; above that, both args side and caveat side
        // route through the same `<f64 as From<i64>>`-style rounding, so
        // they agree. Non-finite (NaN, ±∞) — which standard JSON cannot
        // encode anyway — is rejected so it cannot sneak past `apply_op`'s
        // NaN trap and produce silently-false comparisons.
        //
        // v0.6: with the `arbitrary_precision` serde_json feature enabled,
        // we can also inspect the SOURCE TEXT of the number (`n.to_string()`
        // returns the original JSON literal, not the f64 round-trip). This
        // is load-bearing for the A.1 closure: a holder that emits
        // `50.000000000000001` collapses to bit-identical f64 50.0, but
        // the source text still contains a `.`, so we mark it as
        // `NumKind::Float`. `apply_op` then refuses to compare it against
        // an integer-syntactic caveat literal.
        serde_json::Value::Number(n) => {
            let f = n.as_f64().filter(|f| f.is_finite())?;
            let source = n.to_string();
            let kind = if source.contains('.') || source.contains('e') || source.contains('E') {
                NumKind::Float
            } else {
                NumKind::Integer
            };
            Some(Value::Number(f, None, kind))
        }
        _ => None,
    }
}

fn json_kind(j: &serde_json::Value) -> &'static str {
    match j {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        // Reachable only for non-finite JSON numbers; finite numbers are
        // converted by `json_to_value` above.
        serde_json::Value::Number(_) => "non-finite number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Apply a comparison operator to two resolved values. Strings, numbers,
/// and timestamps each have their own per-type rules (see §2.2 type
/// table); cross-type comparisons fail closed with `TypeMismatch`.
///
/// # Numeric equality is exact-binary IEEE-754
///
/// v0.1 widened numeric values to `f64`, so `==` and `!=` follow IEEE-754
/// bit-equality (sign, exponent, mantissa). They are **not** epsilon
/// comparisons. Concretely:
///
/// - `0.1 + 0.2 == 0.3` is `false`. We do not paper over decimal-to-
///   binary rounding, because epsilon thresholds are application-specific
///   and inventing one inside a security boundary would let a $50.0001
///   purchase slip past an `arg.amount == 50` cap. Callers who want
///   tolerant equality should use `<=` / `>=` (or both) instead.
/// - `0.0 == -0.0` is `true` (IEEE-754 says so; `partial_cmp` agrees).
/// - `NaN == NaN` is `false`, but the parser cannot produce NaN and
///   `json_to_value` filters out non-finite JSON numbers, so this branch
///   is unreachable in practice. We still explicitly trap NaN below as
///   defence in depth on a security boundary.
///
/// **Recommendation for callers.** Use `<=` / `>=` for fuzzy-equal
/// quantities (prices, durations, allowances). Reserve `==` for
/// integer-typed identifiers (counts, flags, version numbers) where
/// the bit-equality semantics are what you want.
fn apply_op(op: Op, lhs: &Value, rhs: &Value) -> Result<bool, DslError> {
    match (lhs, rhs) {
        (Value::String(a), Value::String(b)) => match op {
            Op::Eq => Ok(a == b),
            Op::Neq => Ok(a != b),
            Op::Matches => {
                // TODO(v0.1): real regex. v0 does literal substring containment
                // because the `regex` crate is not in the dependency set; the
                // spec explicitly tells us to fall back rather than silently
                // pull in a new dep.
                Ok(a.contains(b.as_str()))
            }
            Op::StartsWith => {
                // Anchored prefix. v0.5 added this because `matches` is
                // substring-contains and cannot express prefix-only intent
                // (round 07 foot-gun: a path-prefix caveat written with
                // `matches` admits any path that contains the prefix
                // anywhere — `/sandbox/x` AND `/etc/sandbox-bypass`).
                // `starts_with` is anchored at byte 0, so prefix caveats
                // mean exactly what they look like.
                Ok(a.starts_with(b.as_str()))
            }
            Op::Lt | Op::Le | Op::Gt | Op::Ge => Err(DslError::TypeMismatch {
                expected: "number or timestamp on left for ordering operator".into(),
                got: format!("string vs string with `{}`", op.as_str()),
            }),
        },
        (Value::Number(a, ua, ka), Value::Number(b, ub, kb)) => {
            if ua != ub {
                return Err(DslError::TypeMismatch {
                    expected: format!("number with unit {}", fmt_unit(ub)),
                    got: format!("number with unit {}", fmt_unit(ua)),
                });
            }
            // NaN guard. The parser cannot emit NaN and `json_to_value`
            // filters non-finite JSON numbers, so this is belt-and-braces.
            // If a NaN ever did slip through, `partial_cmp` would return
            // None and we'd panic on the unwrap — so instead we surface
            // it as a TypeMismatch and let the caller's audit log record
            // a clean deny rather than the verifier crashing.
            if a.is_nan() || b.is_nan() {
                return Err(DslError::TypeMismatch {
                    expected: "finite number".into(),
                    got: "NaN".into(),
                });
            }
            // v0.6 — A.1 closure: integer-domain comparison rule.
            //
            // If the CAVEAT literal (rhs side, `b`/`kb`) is integer-
            // syntactic but the ARG-derived value (lhs side, `a`/`ka`)
            // is float-syntactic, REJECT. This catches the
            // sub-ulp-collapse exploit where a holder emits
            // `{"amount": 50.000000000000001}` to defeat a caveat
            // written as `arg.amount <= 50`: both round to f64 50.0,
            // but the source text on the arg side has a `.`, marking
            // it `NumKind::Float`, while the caveat literal has no `.`
            // and is `NumKind::Integer`.
            //
            // The reverse direction (operator wrote a fractional
            // literal, holder sends an integer) is FINE — an LLM-driven
            // agent often emits integers in JSON when an operator's
            // caveat is fractional (e.g. `arg.price <= 12.99` against
            // `{"price": 12}`), so allowing that is the right default.
            //
            // Mitigation guidance for operators who hit this error:
            //   1. Use integer-domain args throughout: rewrite
            //      `arg.amount <= 50` to `arg.amount_cents <= 5000`
            //      and have the agent's tool expose `amount_cents`
            //      instead of `amount`.
            //   2. Reject non-integer JSON at the tool boundary before
            //      capnagent sees it (also defends against other
            //      shenanigans like negative zero, denormals, etc.).
            if matches!(op, Op::Lt | Op::Le | Op::Gt | Op::Ge | Op::Eq | Op::Neq)
                && *kb == NumKind::Integer
                && *ka == NumKind::Float
            {
                return Err(DslError::TypeMismatch {
                    expected: "integer-syntactic numeric arg (caveat literal is integer-domain; \
                               use _cents form for sub-unit precision, or reject non-integer \
                               args at the tool boundary — closes angle finding A.1)"
                        .into(),
                    got: "float-syntactic numeric arg".into(),
                });
            }
            let ord = a
                .partial_cmp(b)
                .expect("non-NaN finite f64s have a total ordering via partial_cmp");
            ordered_to_bool(op, ord)
        }
        (Value::Timestamp(s1, n1), Value::Timestamp(s2, n2)) => {
            ordered_to_bool(op, (*s1, *n1).cmp(&(*s2, *n2)))
        }
        _ => Err(DslError::TypeMismatch {
            expected: rhs.type_name(),
            got: lhs.type_name(),
        }),
    }
}

fn ordered_to_bool(op: Op, ord: Ordering) -> Result<bool, DslError> {
    Ok(match op {
        Op::Eq => ord == Ordering::Equal,
        Op::Neq => ord != Ordering::Equal,
        Op::Lt => ord == Ordering::Less,
        Op::Le => ord != Ordering::Greater,
        Op::Gt => ord == Ordering::Greater,
        Op::Ge => ord != Ordering::Less,
        Op::Matches | Op::StartsWith => {
            return Err(DslError::TypeMismatch {
                expected: format!("string for `{}`", op.as_str()),
                got: "non-string operand".into(),
            })
        }
    })
}

fn fmt_unit(u: &Option<Unit>) -> String {
    match u {
        Some(u) => u.as_str().to_string(),
        None => "(none)".to_string(),
    }
}

// ───────────────────────── timestamp plumbing ─────────────────────────

fn system_time_to_unix(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            // `t` is before the unix epoch. Convert to a (signed seconds,
            // nanos-in-[0, 1e9)) representation that's monotone with the
            // underlying instant, so comparison still works.
            let d = e.duration();
            let secs = d.as_secs() as i64;
            let nanos = d.subsec_nanos();
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000_000_000 - nanos)
            }
        }
    }
}

/// Hand-rolled RFC 3339 parser, accepting:
///
/// `YYYY-MM-DD T HH:MM:SS [.frac] (Z | [+-]HH:MM)`
///
/// (no spaces, just the form). We intentionally do not depend on `chrono`,
/// `time`, or `jiff` for v0; the parser is small enough to audit by eye and
/// the comparison only needs total ordering, not calendar arithmetic.
fn parse_rfc3339(s: &str) -> Result<(i64, u32), String> {
    let b = s.as_bytes();
    // `YYYY-MM-DDTHH:MM:SS` is 19 bytes; everything beyond is optional.
    if b.len() < 19 {
        return Err(format!("too short ({} bytes, need >= 19)", b.len()));
    }
    let year: i32 = parse_int_exact(&b[0..4])?;
    expect_byte(b, 4, b'-')?;
    let month: u32 = parse_uint_exact(&b[5..7])?;
    expect_byte(b, 7, b'-')?;
    let day: u32 = parse_uint_exact(&b[8..10])?;
    if !matches!(b[10], b'T' | b't') {
        return Err(format!(
            "expected 'T' at position 10, got {:?}",
            b[10] as char
        ));
    }
    let hour: u32 = parse_uint_exact(&b[11..13])?;
    expect_byte(b, 13, b':')?;
    let minute: u32 = parse_uint_exact(&b[14..16])?;
    expect_byte(b, 16, b':')?;
    let second: u32 = parse_uint_exact(&b[17..19])?;

    let mut idx = 19;

    let mut nanos: u32 = 0;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return Err("expected digits after '.'".into());
        }
        let frac = &b[frac_start..idx];
        let mut buf = [b'0'; 9];
        let take = frac.len().min(9);
        buf[..take].copy_from_slice(&frac[..take]);
        nanos = parse_uint_exact(&buf)?;
    }

    if idx >= b.len() {
        return Err("missing timezone designator (need 'Z' or '+HH:MM')".into());
    }
    let (offset_secs, end) = match b[idx] {
        b'Z' | b'z' => (0i64, idx + 1),
        sign @ (b'+' | b'-') => {
            if b.len() < idx + 6 {
                return Err("offset truncated".into());
            }
            if b[idx + 3] != b':' {
                return Err("expected ':' at offset's HH:MM separator".into());
            }
            let sign: i64 = if sign == b'+' { 1 } else { -1 };
            let oh = i64::from(parse_uint_exact::<u32>(&b[idx + 1..idx + 3])?);
            let om = i64::from(parse_uint_exact::<u32>(&b[idx + 4..idx + 6])?);
            if oh > 23 {
                return Err(format!("bad offset hour: {oh}"));
            }
            if om > 59 {
                return Err(format!("bad offset minute: {om}"));
            }
            (sign * (oh * 3600 + om * 60), idx + 6)
        }
        other => {
            return Err(format!(
                "expected 'Z' or '+/-HH:MM', got {:?}",
                other as char
            ))
        }
    };

    if end != b.len() {
        return Err(format!(
            "trailing garbage in timestamp starting at byte {end}"
        ));
    }

    if !(1..=12).contains(&month) {
        return Err(format!("bad month: {month}"));
    }
    let mdays = days_in_month(year, month);
    if !(1..=mdays).contains(&day) {
        return Err(format!("bad day {day} for {year:04}-{month:02}"));
    }
    if hour >= 24 {
        return Err(format!("bad hour: {hour}"));
    }
    if minute >= 60 {
        return Err(format!("bad minute: {minute}"));
    }
    if second > 60 {
        // RFC3339 permits 60 for leap seconds.
        return Err(format!("bad second: {second}"));
    }

    let days = days_from_civil(year, month as i32, day as i32);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let secs = secs - offset_secs;
    Ok((secs, nanos))
}

fn expect_byte(b: &[u8], idx: usize, want: u8) -> Result<(), String> {
    if idx >= b.len() {
        return Err(format!(
            "expected {:?} at position {idx}, found EOF",
            want as char
        ));
    }
    if b[idx] != want {
        return Err(format!(
            "expected {:?} at position {idx}, got {:?}",
            want as char, b[idx] as char
        ));
    }
    Ok(())
}

fn parse_int_exact(b: &[u8]) -> Result<i32, String> {
    let s = std::str::from_utf8(b).map_err(|e| format!("non-utf8: {e}"))?;
    s.parse::<i32>()
        .map_err(|e| format!("bad integer {s:?}: {e}"))
}

fn parse_uint_exact<T: std::str::FromStr>(b: &[u8]) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    if b.iter().any(|c| !c.is_ascii_digit()) {
        return Err(format!(
            "expected ASCII digits, got {:?}",
            String::from_utf8_lossy(b)
        ));
    }
    let s = std::str::from_utf8(b).map_err(|e| format!("non-utf8: {e}"))?;
    s.parse::<T>().map_err(|e| format!("bad number {s:?}: {e}"))
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

/// Days from the unix epoch to the given proleptic Gregorian date.
/// Howard Hinnant's algorithm — chosen because it is short, branch-light,
/// and numerically exact for any year in i32.
fn days_from_civil(y: i32, m: i32, d: i32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = (y - era * 400) as i64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era as i64 * 146097 + doe - 719468
}
