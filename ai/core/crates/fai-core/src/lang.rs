//! FORTE AI composition layer (Milestone 2).
//!
//! On top of the Milestone-1 declarative subset (`model { key: value }`),
//! a spec may now define named layers and describe the model structure
//! with pipelines and `repeat`:
//!
//! ```text
//! layer transformer_block(d, ff, heads) {
//!     x -> ln -> attention(d, heads) -> residual -> ln -> mlp(d, ff, gelu) -> residual
//! }
//!
//! model fortyx_core {
//!     vocab_size: 1024
//!     d_model: 320
//!     n_head: 8
//!     n_layer: 8
//!     d_ff: 1280
//!     max_seq_len: 128
//!
//!     structure {
//!         embed: embedding(vocab_size, d_model) + positional(max_seq_len, d_model)
//!         blocks: repeat(n_layer) { transformer_block(d_model, d_ff, n_head) }
//!         head: tied(embed)
//!     }
//! }
//! ```
//!
//! The structure is *compiled*: layer definitions are expanded by
//! substitution, `repeat` is unrolled conceptually, and the resulting
//! segment sequence is validated against the architecture the runtime
//! can build. Structure entries may also *derive* config values (the
//! repeat count defines `n_layer`, the mlp width defines `d_ff`, ...)
//! when the corresponding scalar is absent; when both are present they
//! must agree. Anything the runtime cannot build is a hard error, not
//! a silent ignore — a spec is a program, and a wrong program fails.

use std::collections::HashMap;

// ---------- AST ----------

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Int(i64),
    Ident(String),
    Add(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Segment {
    pub name: String,
    pub args: Vec<Expr>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Rhs {
    /// One or more pipelines joined by `+` (e.g. token + position).
    Sum(Vec<Vec<Segment>>),
    /// repeat(count) { pipeline-or-layer-call }
    Repeat(Expr, Vec<Segment>),
}

#[derive(Clone, Debug)]
pub struct LayerDef {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Segment>,
}

#[derive(Clone, Debug)]
pub struct Structure {
    pub layers: Vec<LayerDef>,
    pub steps: Vec<(String, Rhs)>,
}

// ---------- lexer ----------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Int(i64),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Arrow,
    Plus,
    Star,
    Semi,
}

fn lex(text: &str) -> Result<Vec<Tok>, String> {
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            c if c.is_whitespace() => i += 1,
            '/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            '(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            '{' => {
                toks.push(Tok::LBrace);
                i += 1;
            }
            '}' => {
                toks.push(Tok::RBrace);
                i += 1;
            }
            ',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            ':' => {
                toks.push(Tok::Colon);
                i += 1;
            }
            '+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            '*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            ';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            '-' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                toks.push(Tok::Arrow);
                i += 2;
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len()
                    && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                toks.push(Tok::Ident(text[start..i].to_string()));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    i += 1;
                }
                let v: i64 = text[start..i]
                    .parse()
                    .map_err(|_| format!("bad integer at byte {start}"))?;
                toks.push(Tok::Int(v));
            }
            other => return Err(format!("unexpected character {other:?} in structure")),
        }
    }
    Ok(toks)
}

// ---------- parser ----------

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, t: &Tok) -> Result<(), String> {
        match self.next() {
            Some(ref got) if got == t => Ok(()),
            other => Err(format!("expected {t:?}, got {other:?}")),
        }
    }

    fn ident(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Ident(s)) => Ok(s),
            other => Err(format!("expected identifier, got {other:?}")),
        }
    }

    fn expr(&mut self) -> Result<Expr, String> {
        // Additive level.
        let mut lhs = self.term()?;
        while matches!(self.peek(), Some(Tok::Plus)) {
            self.next();
            let rhs = self.term()?;
            lhs = Expr::Add(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn term(&mut self) -> Result<Expr, String> {
        let mut lhs = self.atom()?;
        while matches!(self.peek(), Some(Tok::Star)) {
            self.next();
            let rhs = self.atom()?;
            lhs = Expr::Mul(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn atom(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Int(v)) => Ok(Expr::Int(v)),
            Some(Tok::Ident(s)) => Ok(Expr::Ident(s)),
            Some(Tok::LParen) => {
                let e = self.expr()?;
                self.expect(&Tok::RParen)?;
                Ok(e)
            }
            other => Err(format!("expected expression, got {other:?}")),
        }
    }

    /// segment := IDENT [ "(" [ expr { "," expr } ] ")" ]
    fn segment(&mut self) -> Result<Segment, String> {
        let name = self.ident()?;
        let mut args = Vec::new();
        if matches!(self.peek(), Some(Tok::LParen)) {
            self.next();
            if !matches!(self.peek(), Some(Tok::RParen)) {
                loop {
                    args.push(self.expr()?);
                    if matches!(self.peek(), Some(Tok::Comma)) {
                        self.next();
                    } else {
                        break;
                    }
                }
            }
            self.expect(&Tok::RParen)?;
        }
        Ok(Segment { name, args })
    }

    /// pipeline := segment { "->" segment }
    fn pipeline(&mut self) -> Result<Vec<Segment>, String> {
        let mut segs = vec![self.segment()?];
        while matches!(self.peek(), Some(Tok::Arrow)) {
            self.next();
            segs.push(self.segment()?);
        }
        Ok(segs)
    }

    /// rhs := pipeline { "+" pipeline } | "repeat" "(" expr ")" "{" pipeline "}"
    fn rhs(&mut self) -> Result<Rhs, String> {
        if matches!(self.peek(), Some(Tok::Ident(s)) if s == "repeat") {
            self.next();
            self.expect(&Tok::LParen)?;
            let count = self.expr()?;
            self.expect(&Tok::RParen)?;
            self.expect(&Tok::LBrace)?;
            let body = self.pipeline()?;
            self.expect(&Tok::RBrace)?;
            return Ok(Rhs::Repeat(count, body));
        }
        let mut terms = vec![self.pipeline()?];
        while matches!(self.peek(), Some(Tok::Plus)) {
            self.next();
            terms.push(self.pipeline()?);
        }
        Ok(Rhs::Sum(terms))
    }
}

fn parse_layer(text: &str) -> Result<LayerDef, String> {
    let toks = lex(text)?;
    let mut p = Parser { toks, pos: 0 };
    let kw = p.ident()?;
    if kw != "layer" {
        return Err(format!("expected `layer`, got `{kw}`"));
    }
    let name = p.ident()?;
    p.expect(&Tok::LParen)?;
    let mut params = Vec::new();
    if !matches!(p.peek(), Some(Tok::RParen)) {
        loop {
            params.push(p.ident()?);
            if matches!(p.peek(), Some(Tok::Comma)) {
                p.next();
            } else {
                break;
            }
        }
    }
    p.expect(&Tok::RParen)?;
    p.expect(&Tok::LBrace)?;
    let body = p.pipeline()?;
    p.expect(&Tok::RBrace)?;
    Ok(LayerDef { name, params, body })
}

fn parse_structure(text: &str) -> Result<Vec<(String, Rhs)>, String> {
    let toks = lex(text)?;
    let mut p = Parser { toks, pos: 0 };
    p.expect(&Tok::LBrace)?;
    let mut steps = Vec::new();
    loop {
        match p.peek() {
            Some(Tok::RBrace) => {
                p.next();
                break;
            }
            Some(Tok::Semi) => {
                p.next();
            }
            Some(_) => {
                let name = p.ident()?;
                p.expect(&Tok::Colon)?;
                let rhs = p.rhs()?;
                steps.push((name, rhs));
            }
            None => return Err("unterminated structure block".into()),
        }
    }
    Ok(steps)
}

/// Extract the balanced-brace region starting at the `{` found at or
/// after byte offset `from`. Returns the region including braces.
fn brace_region(text: &str, from: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let start = i;
    let mut depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((text[start..=i].to_string(), i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Find `layer` definitions and the `structure { ... }` block in a spec
/// file's raw text. Returns (structure, error): at most one of the two
/// is `Some` — a file without composition constructs yields (None, None).
pub fn extract_structure(text: &str) -> (Option<Structure>, Option<String>) {
    let mut layers = Vec::new();
    let mut structure_region: Option<String> = None;

    // Line-oriented scan for construct starts, then brace matching.
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("layer ") || trimmed.starts_with("layer\t") {
            match brace_region(text, offset) {
                Some((region, _)) => {
                    let header_end = offset + text[offset..].find('{').unwrap();
                    let header = text[offset..header_end].trim();
                    match parse_layer(&format!("{header} {region}")) {
                        Ok(def) => layers.push(def),
                        Err(e) => return (None, Some(format!("layer definition: {e}"))),
                    }
                }
                None => return (None, Some("unterminated layer definition".into())),
            }
        } else if trimmed.starts_with("structure {") || trimmed.starts_with("structure{") {
            match brace_region(text, offset) {
                Some((region, _)) => structure_region = Some(region),
                None => return (None, Some("unterminated structure block".into())),
            }
        }
        offset += line.len();
    }

    let region = match structure_region {
        None => {
            if layers.is_empty() {
                return (None, None);
            }
            return (
                None,
                Some("layer definitions present but no structure block uses them".into()),
            );
        }
        Some(r) => r,
    };
    match parse_structure(&region) {
        Ok(steps) => (
            Some(Structure { layers, steps }),
            None,
        ),
        Err(e) => (None, Some(format!("structure block: {e}"))),
    }
}

// ---------- resolution & lowering ----------

#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Num(i64),
    Sym(String),
}

/// Resolve an expression to a number in `env`. Bare identifiers that
/// are not numeric bindings resolve to symbols (e.g. `gelu`).
fn resolve(expr: &Expr, env: &HashMap<String, Arg>) -> Result<Arg, String> {
    match expr {
        Expr::Int(v) => Ok(Arg::Num(*v)),
        Expr::Ident(name) => Ok(env
            .get(name)
            .cloned()
            .unwrap_or_else(|| Arg::Sym(name.clone()))),
        Expr::Add(a, b) => Ok(Arg::Num(
            as_num(resolve(a, env)?, "addition")? + as_num(resolve(b, env)?, "addition")?,
        )),
        Expr::Mul(a, b) => Ok(Arg::Num(
            as_num(resolve(a, env)?, "multiplication")? * as_num(resolve(b, env)?, "multiplication")?,
        )),
    }
}

fn as_num(arg: Arg, ctx: &str) -> Result<i64, String> {
    match arg {
        Arg::Num(v) => Ok(v),
        Arg::Sym(s) => Err(format!("`{s}` is not a number (in {ctx})")),
    }
}

fn num_arg(args: &[Arg], i: usize, what: &str) -> Result<i64, String> {
    args.get(i)
        .cloned()
        .ok_or_else(|| format!("{what}: missing argument {}", i + 1))
        .and_then(|a| as_num(a, what))
}

/// Expand layer instantiations in a pipeline by substitution.
/// `depth` bounds recursion so a self-referential layer errors out.
fn expand(
    segs: &[Segment],
    layers: &[LayerDef],
    env: &HashMap<String, Arg>,
    depth: usize,
) -> Result<Vec<(String, Vec<Arg>)>, String> {
    if depth > 16 {
        return Err("layer expansion too deep (recursive layer?)".into());
    }
    let mut out = Vec::new();
    for seg in segs {
        if let Some(def) = layers.iter().find(|l| l.name == seg.name) {
            if seg.args.len() != def.params.len() {
                return Err(format!(
                    "layer `{}` takes {} arguments, got {}",
                    def.name,
                    def.params.len(),
                    seg.args.len()
                ));
            }
            let mut inner_env = env.clone();
            for (param, arg_expr) in def.params.iter().zip(seg.args.iter()) {
                inner_env.insert(param.clone(), resolve(arg_expr, env)?);
            }
            let expanded = expand(&def.body, layers, &inner_env, depth + 1)?;
            out.extend(expanded);
        } else {
            let mut args = Vec::new();
            for a in &seg.args {
                args.push(resolve(a, env)?);
            }
            out.push((seg.name.clone(), args));
        }
    }
    Ok(out)
}

/// Values a structure can fix or derive for the model configuration.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StructureFacts {
    pub vocab_size: Option<i64>,
    pub d_model: Option<i64>,
    pub n_head: Option<i64>,
    pub n_layer: Option<i64>,
    pub d_ff: Option<i64>,
    pub max_seq_len: Option<i64>,
}

impl Structure {
    /// Validate the structure against the runtime's supported
    /// architecture and extract the config values it pins down.
    /// `env` maps scalar spec keys (and numbers) for expression
    /// resolution.
    pub fn lower(&self, env: &HashMap<String, Arg>) -> Result<StructureFacts, String> {
        let mut facts = StructureFacts::default();
        let mut seen: HashMap<&str, &Rhs> = HashMap::new();
        for (name, rhs) in &self.steps {
            if seen.insert(name.as_str(), rhs).is_some() {
                return Err(format!("duplicate structure step `{name}`"));
            }
        }
        for name in seen.keys() {
            if !matches!(*name, "embed" | "blocks" | "head") {
                return Err(format!(
                    "unsupported structure step `{name}` (runtime supports embed/blocks/head)"
                ));
            }
        }

        // --- embed: embedding(vocab, d) [+ positional(seq, d)] ---
        let embed = seen
            .get("embed")
            .ok_or("structure is missing the `embed` step")?;
        match embed {
            Rhs::Sum(terms) => {
                if terms.len() > 2 {
                    return Err("embed: at most two summed terms (token + position)".into());
                }
                let first = expand(&terms[0], &self.layers, env, 0)?;
                if first.len() != 1 || first[0].0 != "embedding" {
                    return Err("embed: first term must be `embedding(vocab, d)`".into());
                }
                facts.vocab_size = Some(num_arg(&first[0].1, 0, "embedding")?);
                facts.d_model = Some(num_arg(&first[0].1, 1, "embedding")?);
                if terms.len() == 2 {
                    let second = expand(&terms[1], &self.layers, env, 0)?;
                    if second.len() != 1 || second[0].0 != "positional" {
                        return Err("embed: second term must be `positional(seq, d)`".into());
                    }
                    facts.max_seq_len = Some(num_arg(&second[0].1, 0, "positional")?);
                    let pd = num_arg(&second[0].1, 1, "positional")?;
                    if Some(pd) != facts.d_model {
                        return Err("embed: positional width must match embedding width".into());
                    }
                }
            }
            _ => return Err("embed: must be a sum of embedding/positional terms".into()),
        }

        // --- blocks: repeat(n) { ... } expanding to the block pattern ---
        let blocks = seen
            .get("blocks")
            .ok_or("structure is missing the `blocks` step")?;
        match blocks {
            Rhs::Repeat(count_expr, body) => {
                let count = as_num(resolve(count_expr, env)?, "repeat count")?;
                if count <= 0 {
                    return Err("blocks: repeat count must be positive".into());
                }
                facts.n_layer = Some(count);
                let segs = expand(body, &self.layers, env, 0)?;
                // An optional leading `x` segment names the block input.
                let segs: &[(String, Vec<Arg>)] = if !segs.is_empty() && segs[0].0 == "x" {
                    &segs[1..]
                } else {
                    &segs[..]
                };
                let names: Vec<&str> = segs.iter().map(|(n, _)| n.as_str()).collect();
                let expected = ["ln", "attention", "residual", "ln", "mlp", "residual"];
                if names != expected {
                    return Err(format!(
                        "blocks: expanded pattern {names:?} does not match the runtime's transformer block {expected:?}"
                    ));
                }
                let attn = &segs[1].1;
                let d_attn = num_arg(attn, 0, "attention")?;
                if let Some(d) = facts.d_model {
                    if d_attn != d {
                        return Err("blocks: attention width must match embedding width".into());
                    }
                } else {
                    facts.d_model = Some(d_attn);
                }
                facts.n_head = Some(num_arg(attn, 1, "attention")?);
                let mlp = &segs[4].1;
                let d_mlp = num_arg(mlp, 0, "mlp")?;
                if d_mlp != facts.d_model.unwrap_or(d_mlp) {
                    return Err("blocks: mlp input width must match model width".into());
                }
                facts.d_ff = Some(num_arg(mlp, 1, "mlp")?);
                match mlp.get(2) {
                    Some(Arg::Sym(s)) if s == "gelu" => {}
                    other => {
                        return Err(format!(
                            "blocks: mlp activation must be `gelu`, got {other:?}"
                        ))
                    }
                }
            }
            _ => return Err("blocks: must be `repeat(n) { ... }`".into()),
        }

        // --- head: tied(embed) ---
        let head = seen.get("head").ok_or("structure is missing the `head` step")?;
        match head {
            Rhs::Sum(terms) if terms.len() == 1 => {
                let segs = expand(&terms[0], &self.layers, env, 0)?;
                if segs.len() != 1 || segs[0].0 != "tied" {
                    return Err("head: must be `tied(embed)` (weight-tied LM head)".into());
                }
                match segs[0].1.first() {
                    Some(Arg::Sym(s)) if s == "embed" => {}
                    other => {
                        return Err(format!("head: tied target must be `embed`, got {other:?}"))
                    }
                }
            }
            _ => return Err("head: must be `tied(embed)`".into()),
        }

        Ok(facts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &[(&str, i64)]) -> HashMap<String, Arg> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Arg::Num(*v)))
            .collect()
    }

    const V2: &str = r#"
layer transformer_block(d, ff, heads) {
    x -> ln -> attention(d, heads) -> residual -> ln -> mlp(d, ff, gelu) -> residual
}

model fortyx_core {
    vocab_size: 1024
    d_model: 320
    n_head: 8
    n_layer: 8
    d_ff: 1280
    max_seq_len: 128

    structure {
        embed: embedding(vocab_size, d_model) + positional(max_seq_len, d_model)
        blocks: repeat(n_layer) { transformer_block(d_model, d_ff, n_head) }
        head: tied(embed)
    }
}
"#;

    #[test]
    fn extracts_and_lowers_v2_structure() {
        let (structure, err) = extract_structure(V2);
        assert!(err.is_none(), "unexpected error: {err:?}");
        let structure = structure.expect("structure must be found");
        assert_eq!(structure.layers.len(), 1);
        assert_eq!(structure.steps.len(), 3);
        let env = env_of(&[
            ("vocab_size", 1024),
            ("d_model", 320),
            ("n_head", 8),
            ("n_layer", 8),
            ("d_ff", 1280),
            ("max_seq_len", 128),
        ]);
        let facts = structure.lower(&env).unwrap();
        assert_eq!(facts.vocab_size, Some(1024));
        assert_eq!(facts.d_model, Some(320));
        assert_eq!(facts.n_head, Some(8));
        assert_eq!(facts.n_layer, Some(8));
        assert_eq!(facts.d_ff, Some(1280));
        assert_eq!(facts.max_seq_len, Some(128));
    }

    #[test]
    fn plain_m1_spec_has_no_structure() {
        let m1 = "model m {\n vocab_size: 1024\n}\ntrain {\n lr: 0.003\n}\n";
        let (structure, err) = extract_structure(m1);
        assert!(structure.is_none());
        assert!(err.is_none());
    }

    #[test]
    fn unknown_block_step_is_an_error() {
        let bad = V2.replace("mlp(d, ff, gelu)", "dropout(0.1)");
        // Note: `0.1` is not lexable in this subset (integers only), so
        // use an identifier form to reach the pattern check instead.
        let bad = bad.replace("dropout(0.1)", "mlp(d, ff, relu)");
        let (structure, err) = extract_structure(&bad);
        assert!(err.is_none(), "{err:?}");
        let structure = structure.unwrap();
        let env = env_of(&[
            ("vocab_size", 1024),
            ("d_model", 320),
            ("n_head", 8),
            ("n_layer", 8),
            ("d_ff", 1280),
            ("max_seq_len", 128),
        ]);
        let e = structure.lower(&env).unwrap_err();
        assert!(e.contains("gelu"), "error should name the activation: {e}");
    }

    #[test]
    fn wrong_pattern_is_an_error() {
        let bad = V2.replace("-> residual -> ln -> mlp", "-> ln -> mlp");
        let (structure, err) = extract_structure(&bad);
        assert!(err.is_none(), "{err:?}");
        let structure = structure.unwrap();
        let env = env_of(&[
            ("vocab_size", 1024),
            ("d_model", 320),
            ("n_head", 8),
            ("n_layer", 8),
            ("d_ff", 1280),
            ("max_seq_len", 128),
        ]);
        assert!(structure.lower(&env).is_err());
    }

    #[test]
    fn nested_layers_expand() {
        let text = r#"
layer attn(d, h) { ln -> attention(d, h) -> residual }
layer block(d, ff, h) { x -> attn(d, h) -> ln -> mlp(d, ff, gelu) -> residual }
model m {
    structure {
        embed: embedding(64, 32)
        blocks: repeat(2) { block(32, 64, 4) }
        head: tied(embed)
    }
}
"#;
        let (structure, err) = extract_structure(text);
        assert!(err.is_none(), "{err:?}");
        let facts = structure.unwrap().lower(&env_of(&[])).unwrap();
        assert_eq!(facts.n_layer, Some(2));
        assert_eq!(facts.d_model, Some(32));
        assert_eq!(facts.d_ff, Some(64));
        assert_eq!(facts.n_head, Some(4));
    }
}
