//! FORTE AI declarative model specification.
//!
//! A `.fai` file describes a model architecture declaratively:
//!
//! ```text
//! model fortyx_core {
//!     vocab_size: 1024
//!     d_model: 320
//!     n_head: 8
//!     n_layer: 8
//!     d_ff: 1280
//!     max_seq_len: 128
//! }
//! train {
//!     lr: 0.003
//!     batch: 4
//! }
//! ```
//!
//! Milestone 1 implements the declarative subset parser. The grammar is
//! deliberately shaped so it can grow into a procedural language (see
//! FORTE_AI_LANGUAGE_DESIGN.md): named blocks today, statements tomorrow.

use std::collections::HashMap;
use std::io;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct Spec {
    pub name: String,
    values: HashMap<String, String>,
    /// Composition structure (`layer` definitions + `structure` block),
    /// Milestone 2. `None` for plain Milestone-1 declarative specs.
    pub structure: Option<crate::lang::Structure>,
    /// Parse error of the composition layer, if any. Kept separate so
    /// the lenient Milestone-1 scalar parse never fails on old files;
    /// `checked_model_config` surfaces it as an error.
    pub structure_error: Option<String>,
}

impl Spec {
    pub fn parse(text: &str) -> Spec {
        let mut spec = Spec::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            if line == "}" {
                continue;
            }
            if let Some(rest) = line.strip_suffix('{') {
                // Block header, e.g. `model fortyx_core {`
                let mut parts = rest.trim().split_whitespace();
                if let Some(kind) = parts.next() {
                    if kind == "model" {
                        if let Some(name) = parts.next() {
                            spec.name = name.to_string();
                        }
                    }
                }
                continue;
            }
            // key: value  |  key = value   (optional trailing ';')
            let (key, value) = if let Some(pos) = line.find(':') {
                (&line[..pos], &line[pos + 1..])
            } else if let Some(pos) = line.find('=') {
                (&line[..pos], &line[pos + 1..])
            } else {
                continue;
            };
            let key = key.trim().to_string();
            let value = value.trim().trim_end_matches(';').trim().trim_matches('"').to_string();
            if !key.is_empty() {
                spec.values.insert(key, value);
            }
        }
        let (structure, structure_error) = crate::lang::extract_structure(text);
        spec.structure = structure;
        spec.structure_error = structure_error;
        spec
    }

    /// Build the model configuration, taking the composition structure
    /// into account. Without a structure this is exactly
    /// `ModelConfig::from_spec`; with one, the structure is validated
    /// and may derive values the scalars omit (repeat count ->
    /// n_layer, mlp width -> d_ff, ...). Scalars and structure must
    /// agree where both speak.
    pub fn checked_model_config(&self) -> Result<ModelConfig, String> {
        if let Some(e) = &self.structure_error {
            return Err(format!("FORTE AI structure: {e}"));
        }
        let mut cfg = ModelConfig {
            vocab_size: self.get_usize("vocab_size", 1024),
            d_model: self.get_usize("d_model", 256),
            n_head: self.get_usize("n_head", 8),
            n_layer: self.get_usize("n_layer", 6),
            d_ff: self.get_usize("d_ff", 1024),
            max_seq_len: self.get_usize("max_seq_len", 128),
            init_std: self.get_f32("init_std", 0.02),
        };
        if let Some(structure) = &self.structure {
            // Resolution environment: every integer-valued scalar.
            let mut env: std::collections::HashMap<String, crate::lang::Arg> =
                std::collections::HashMap::new();
            for (k, v) in &self.values {
                if let Ok(n) = v.parse::<i64>() {
                    env.insert(k.clone(), crate::lang::Arg::Num(n));
                }
            }
            let facts = structure.lower(&env)?;
            let merge = |field: &mut usize,
                         key: &str,
                         fact: Option<i64>|
             -> Result<(), String> {
                if let Some(f) = fact {
                    if self.values.contains_key(key) && *field as i64 != f {
                        return Err(format!(
                            "{key}: scalar value {field} disagrees with structure value {f}"
                        ));
                    }
                    *field = f as usize;
                }
                Ok(())
            };
            merge(&mut cfg.vocab_size, "vocab_size", facts.vocab_size)?;
            merge(&mut cfg.d_model, "d_model", facts.d_model)?;
            merge(&mut cfg.n_head, "n_head", facts.n_head)?;
            merge(&mut cfg.n_layer, "n_layer", facts.n_layer)?;
            merge(&mut cfg.d_ff, "d_ff", facts.d_ff)?;
            merge(&mut cfg.max_seq_len, "max_seq_len", facts.max_seq_len)?;
        }
        cfg.validate_checked()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> io::Result<Spec> {
        let text = std::fs::read_to_string(path)?;
        Ok(Spec::parse(&text))
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(|s| s.as_str())
    }

    pub fn get_usize(&self, key: &str, default: usize) -> usize {
        self.values
            .get(key)
            .and_then(|s| s.parse().ok())
            .unwrap_or(default)
    }

    pub fn get_f32(&self, key: &str, default: f32) -> f32 {
        self.values
            .get(key)
            .and_then(|s| s.parse().ok())
            .unwrap_or(default)
    }
}

#[derive(Clone, Debug)]
pub struct ModelConfig {
    pub vocab_size: usize,
    pub d_model: usize,
    pub n_head: usize,
    pub n_layer: usize,
    pub d_ff: usize,
    pub max_seq_len: usize,
    pub init_std: f32,
}

impl ModelConfig {
    pub fn from_spec(spec: &Spec) -> ModelConfig {
        let cfg = ModelConfig {
            vocab_size: spec.get_usize("vocab_size", 1024),
            d_model: spec.get_usize("d_model", 256),
            n_head: spec.get_usize("n_head", 8),
            n_layer: spec.get_usize("n_layer", 6),
            d_ff: spec.get_usize("d_ff", 1024),
            max_seq_len: spec.get_usize("max_seq_len", 128),
            init_std: spec.get_f32("init_std", 0.02),
        };
        cfg.validate();
        cfg
    }

    pub fn validate(&self) {
        assert!(self.d_model % self.n_head == 0, "d_model must divide n_head");
        assert!(self.vocab_size > 0 && self.n_layer > 0 && self.d_ff > 0);
    }

    /// Non-panicking twin of `validate`, for the checked spec path.
    pub fn validate_checked(&self) -> Result<(), String> {
        if self.n_head == 0 || self.d_model % self.n_head != 0 {
            return Err(format!(
                "d_model ({}) must divide n_head ({})",
                self.d_model, self.n_head
            ));
        }
        if self.vocab_size == 0 || self.n_layer == 0 || self.d_ff == 0 {
            return Err("vocab_size, n_layer and d_ff must be positive".into());
        }
        Ok(())
    }

    /// Closed-form parameter count (LM head is weight-tied to the embedding).
    pub fn param_count(&self) -> u64 {
        let (v, d, l, ff, seq) = (
            self.vocab_size as u64,
            self.d_model as u64,
            self.n_layer as u64,
            self.d_ff as u64,
            self.max_seq_len as u64,
        );
        let embedding = v * d + seq * d;
        let per_layer = 4 * d * d      // wq, wk, wv, wo
            + 4 * d                    // attention biases
            + 2 * d * ff               // w1, w2
            + (ff + d)                 // mlp biases
            + 4 * d; // ln1 + ln2 (gamma, beta)
        let final_ln = 2 * d;
        embedding + l * per_layer + final_ln
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
// FORTE AI model definition
model fortyx_core {
    vocab_size: 1024
    d_model: 320
    n_head: 8
    n_layer: 8
    d_ff: 1280
    max_seq_len: 128
    init_std: 0.02
}
train {
    lr: 0.003
    batch: 4
}
"#;

    #[test]
    fn parses_model_block() {
        let spec = Spec::parse(SAMPLE);
        assert_eq!(spec.name, "fortyx_core");
        let cfg = ModelConfig::from_spec(&spec);
        assert_eq!(cfg.vocab_size, 1024);
        assert_eq!(cfg.d_model, 320);
        assert_eq!(cfg.n_layer, 8);
        assert_eq!(spec.get_f32("lr", 0.0), 0.003);
        assert_eq!(spec.get_usize("batch", 0), 4);
    }

    #[test]
    fn m1_spec_file_builds_10232960_params() {
        // Backward compatibility: the actual Milestone-1 spec file must
        // still parse (both paths) to the exact reference config.
        let text = include_str!("../../../specs/fortyx_core_10m.fai");
        let spec = Spec::parse(text);
        assert!(spec.structure.is_none());
        assert!(spec.structure_error.is_none());
        let plain = ModelConfig::from_spec(&spec);
        let checked = spec.checked_model_config().unwrap();
        assert_eq!(plain.param_count(), 10_232_960);
        assert_eq!(checked.param_count(), 10_232_960);
        assert_eq!(plain.vocab_size, checked.vocab_size);
        assert_eq!(plain.d_model, checked.d_model);
        assert_eq!(plain.n_head, checked.n_head);
        assert_eq!(plain.n_layer, checked.n_layer);
        assert_eq!(plain.d_ff, checked.d_ff);
        assert_eq!(plain.max_seq_len, checked.max_seq_len);
    }

    #[test]
    fn v2_composition_spec_matches_m1_config_and_model() {
        use crate::model::Transformer;
        use crate::rng::Rng;
        let m1 = Spec::parse(include_str!("../../../specs/fortyx_core_10m.fai"));
        let v2 = Spec::parse(include_str!("../../../specs/fortyx_core_10m_v2.fai"));
        assert!(v2.structure.is_some(), "v2 structure must be extracted");
        assert!(v2.structure_error.is_none(), "{:?}", v2.structure_error);
        let cfg1 = ModelConfig::from_spec(&m1);
        let cfg2 = v2.checked_model_config().unwrap();
        assert_eq!(cfg2.param_count(), 10_232_960);
        assert_eq!(cfg1.vocab_size, cfg2.vocab_size);
        assert_eq!(cfg1.d_model, cfg2.d_model);
        assert_eq!(cfg1.n_head, cfg2.n_head);
        assert_eq!(cfg1.n_layer, cfg2.n_layer);
        assert_eq!(cfg1.d_ff, cfg2.d_ff);
        assert_eq!(cfg1.max_seq_len, cfg2.max_seq_len);
        assert_eq!(cfg1.init_std, cfg2.init_std);
        // Same seed -> bit-identical parameters from both specs.
        let mut r1 = Rng::new(99);
        let mut r2 = Rng::new(99);
        let m_a = Transformer::new(cfg1, &mut r1);
        let m_b = Transformer::new(cfg2, &mut r2);
        assert_eq!(m_a.params.len(), m_b.params.len());
        for (pa, pb) in m_a.params.iter().zip(m_b.params.iter()) {
            assert_eq!(pa.name, pb.name);
            assert_eq!(pa.shape, pb.shape);
            assert_eq!(pa.data, pb.data, "param {} differs", pa.name);
        }
    }

    #[test]
    fn structure_derives_missing_scalars() {
        // n_layer and d_ff omitted as scalars and given as literals in
        // the structure instead: the repeat count and the mlp width
        // must supply them.
        let text = include_str!("../../../specs/fortyx_core_10m_v2.fai")
            .replace("    n_layer: 8\n", "")
            .replace("    d_ff: 1280\n", "")
            .replace("repeat(n_layer)", "repeat(8)")
            .replace(
                "transformer_block(d_model, d_ff, n_head)",
                "transformer_block(d_model, 1280, n_head)",
            );
        let spec = Spec::parse(&text);
        let cfg = spec.checked_model_config().unwrap();
        assert_eq!(cfg.n_layer, 8);
        assert_eq!(cfg.d_ff, 1280);
        assert_eq!(cfg.param_count(), 10_232_960);
    }

    #[test]
    fn structure_scalar_mismatch_is_an_error() {
        let text = include_str!("../../../specs/fortyx_core_10m_v2.fai")
            .replace("repeat(n_layer)", "repeat(6)");
        let spec = Spec::parse(&text);
        let err = spec.checked_model_config().unwrap_err();
        assert!(err.contains("n_layer"), "error should name n_layer: {err}");
    }

    #[test]
    fn scaling_via_spec_changes_param_count() {
        let small = ModelConfig::from_spec(&Spec::parse(SAMPLE));
        let big_spec = SAMPLE.replace("n_layer: 8", "n_layer: 16").replace("d_model: 320", "d_model: 512").replace("d_ff: 1280", "d_ff: 2048");
        let big = ModelConfig::from_spec(&Spec::parse(&big_spec));
        assert!(big.param_count() > small.param_count() * 3);
        // The 10M-class reference config lands in the expected band.
        let n = small.param_count();
        assert!(n > 9_000_000 && n < 12_000_000, "param count {n}");
    }
}
