//! Checkpoint save / load: model parameters + AdamW state + step counters
//! in a small self-describing binary format ("FAICKPT1").
//!
//! Layout (all integers little-endian):
//!   magic 8 bytes | step u64 | adam_t u64 | last_loss f32
//!   n_params u32
//!   per param: rows u32, cols u32, len u32, data f32[len]
//!   per param: m f32[len], v f32[len]   (same order as params)

use crate::model::Transformer;
use crate::optim::AdamW;
use std::io::{self, Read, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"FAICKPT1";

#[derive(Clone, Debug)]
pub struct CheckpointMeta {
    pub step: u64,
    pub adam_t: u64,
    pub last_loss: f32,
}

fn write_f32s(w: &mut impl Write, data: &[f32]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(data.len() * 4);
    for x in data {
        buf.extend_from_slice(&x.to_le_bytes());
    }
    w.write_all(&buf)
}

fn read_f32s(r: &mut impl Read, n: usize) -> io::Result<Vec<f32>> {
    let mut buf = vec![0u8; n * 4];
    r.read_exact(&mut buf)?;
    Ok(buf
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}

pub fn save(
    path: &Path,
    model: &Transformer,
    opt: &AdamW,
    step: u64,
    last_loss: f32,
) -> io::Result<()> {
    let mut w = io::BufWriter::new(std::fs::File::create(path)?);
    w.write_all(MAGIC)?;
    w.write_all(&step.to_le_bytes())?;
    w.write_all(&opt.t.to_le_bytes())?;
    w.write_all(&last_loss.to_le_bytes())?;
    w.write_all(&(model.params.len() as u32).to_le_bytes())?;
    for p in &model.params {
        w.write_all(&(p.shape.0 as u32).to_le_bytes())?;
        w.write_all(&(p.shape.1 as u32).to_le_bytes())?;
        w.write_all(&(p.data.len() as u32).to_le_bytes())?;
        write_f32s(&mut w, &p.data)?;
    }
    for i in 0..model.params.len() {
        write_f32s(&mut w, &opt.m[i])?;
        write_f32s(&mut w, &opt.v[i])?;
    }
    w.flush()
}

pub fn load(path: &Path, model: &mut Transformer, opt: &mut AdamW) -> io::Result<CheckpointMeta> {
    let mut r = io::BufReader::new(std::fs::File::open(path)?);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad checkpoint magic"));
    }
    let mut buf8 = [0u8; 8];
    r.read_exact(&mut buf8)?;
    let step = u64::from_le_bytes(buf8);
    r.read_exact(&mut buf8)?;
    let adam_t = u64::from_le_bytes(buf8);
    let mut buf4 = [0u8; 4];
    r.read_exact(&mut buf4)?;
    let last_loss = f32::from_le_bytes(buf4);
    r.read_exact(&mut buf4)?;
    let n_params = u32::from_le_bytes(buf4) as usize;
    if n_params != model.params.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("param count mismatch: file {n_params}, model {}", model.params.len()),
        ));
    }
    for p in model.params.iter_mut() {
        r.read_exact(&mut buf4)?;
        let rows = u32::from_le_bytes(buf4) as usize;
        r.read_exact(&mut buf4)?;
        let cols = u32::from_le_bytes(buf4) as usize;
        r.read_exact(&mut buf4)?;
        let len = u32::from_le_bytes(buf4) as usize;
        if (rows, cols) != p.shape || len != p.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("shape mismatch for param {}", p.name),
            ));
        }
        p.data = read_f32s(&mut r, len)?;
    }
    for i in 0..model.params.len() {
        let n = model.params[i].data.len();
        opt.m[i] = read_f32s(&mut r, n)?;
        opt.v[i] = read_f32s(&mut r, n)?;
    }
    opt.t = adam_t;
    Ok(CheckpointMeta { step, adam_t, last_loss })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Transformer;
    use crate::optim::AdamW;
    use crate::rng::Rng;
    use crate::spec::ModelConfig;

    #[test]
    fn save_load_restores_params_and_optimizer_state() {
        let cfg = ModelConfig {
            vocab_size: 32,
            d_model: 16,
            n_head: 2,
            n_layer: 1,
            d_ff: 32,
            max_seq_len: 8,
            init_std: 0.02,
        };
        let mut rng = Rng::new(5);
        let mut model = Transformer::new(cfg.clone(), &mut rng);
        let mut opt = AdamW::new(&model.params, 0.001);
        // One real optimizer step so m/v are non-trivial.
        let grads: Vec<Vec<f32>> = model
            .params
            .iter()
            .map(|p| vec![0.01; p.data.len()])
            .collect();
        opt.step(&mut model.params, &grads);
        let snapshot: Vec<Vec<f32>> = model.params.iter().map(|p| p.data.clone()).collect();

        let path = std::env::temp_dir().join(format!("fai_ckpt_test_{}.bin", std::process::id()));
        save(&path, &model, &opt, 7, 3.25).unwrap();

        let mut rng2 = Rng::new(999);
        let mut model2 = Transformer::new(cfg, &mut rng2);
        let mut opt2 = AdamW::new(&model2.params, 0.001);
        let meta = load(&path, &mut model2, &mut opt2).unwrap();
        assert_eq!(meta.step, 7);
        assert_eq!(meta.adam_t, 1);
        assert_eq!(meta.last_loss, 3.25);
        for (i, p) in model2.params.iter().enumerate() {
            assert_eq!(p.data, snapshot[i], "param {} not restored", p.name);
        }
        assert_eq!(opt2.m, opt.m);
        assert_eq!(opt2.v, opt.v);
        // And training can continue from the restored state.
        opt2.step(&mut model2.params, &grads);
        assert_eq!(opt2.t, 2);
        let _ = std::fs::remove_file(&path);
    }
}
