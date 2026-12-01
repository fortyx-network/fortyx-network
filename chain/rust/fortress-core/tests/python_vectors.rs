//! Cross-verification against vectors produced by the Python reference
//! implementation (tests/fixtures/python_vectors.json, generated from
//! fortress/crypto.py, fortress/rescue.py, fortress/commitments.py and
//! fortress/sharding.py).

use fortress_core::crypto::address;
use fortress_core::json::{digest, Json};
use fortress_core::merkle::{merkle_root, partition_roots};
use fortress_core::rescue;

fn fixtures() -> Json {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/python_vectors.json"
    ))
    .expect("fixture file present");
    Json::parse(&text).expect("fixture parses")
}

#[test]
fn canonical_and_digest_match_python() {
    let fx = fixtures();
    for case in fx.get("canonical").unwrap().as_list().unwrap() {
        let obj = case.get("obj").unwrap();
        let expected = case.get("canonical").unwrap().as_str().unwrap();
        assert_eq!(
            String::from_utf8(obj.canonical()).unwrap(),
            expected,
            "canonical mismatch for {obj:?}"
        );
        assert_eq!(digest(obj), case.get("digest").unwrap().as_str().unwrap());
    }
}

#[test]
fn addresses_match_python() {
    let fx = fixtures();
    for wallet in fx.get("wallets").unwrap().as_list().unwrap() {
        let alg = wallet.get("algorithm").unwrap().as_str().unwrap();
        let pk = wallet.get("public_key").unwrap().as_str().unwrap();
        assert_eq!(
            address(alg, pk).unwrap(),
            wallet.get("address").unwrap().as_str().unwrap(),
            "address mismatch for {alg}"
        );
    }
}

#[test]
fn rescue_matches_python() {
    let fx = fixtures();
    let r = fx.get("rescue").unwrap();
    let to_digest = |v: &Json| -> rescue::Digest {
        let items = v.as_list().unwrap();
        [
            items[0].as_int().unwrap() as u64,
            items[1].as_int().unwrap() as u64,
            items[2].as_int().unwrap() as u64,
            items[3].as_int().unwrap() as u64,
        ]
    };
    assert_eq!(rescue::hash_elements(&[]), to_digest(r.get("hash_empty").unwrap()));
    assert_eq!(rescue::hash_elements(&[0]), to_digest(r.get("hash_zero").unwrap()));
    assert_eq!(
        rescue::hash_elements(&[1, 2, 3]),
        to_digest(r.get("hash_123").unwrap())
    );
    assert_eq!(
        rescue::hash_elements(&(0..20).collect::<Vec<u64>>()),
        to_digest(r.get("hash_20").unwrap())
    );
    assert_eq!(
        rescue::merge(&[1, 2, 3, 4], &[5, 6, 7, 8]),
        to_digest(r.get("merge").unwrap())
    );
    let zeros = rescue::zero_roots(3);
    for (i, expected) in r.get("zero_roots_3").unwrap().as_list().unwrap().iter().enumerate() {
        assert_eq!(zeros[i], to_digest(expected));
    }
    assert_eq!(
        rescue::commitment(111, 222, 333),
        to_digest(r.get("commitment").unwrap())
    );
    assert_eq!(
        rescue::nullifier(111, 7),
        to_digest(r.get("nullifier").unwrap())
    );
    assert_eq!(rescue::empty_leaf(), to_digest(r.get("empty_leaf").unwrap()));
}

#[test]
fn merkle_and_partition_roots_match_python() {
    let fx = fixtures();
    let m = fx.get("merkle").unwrap();
    assert_eq!(merkle_root(&[]).unwrap(), m.get("empty").unwrap().as_str().unwrap());
    assert_eq!(
        merkle_root(&[Json::Int(1)]).unwrap(),
        m.get("one_int").unwrap().as_str().unwrap()
    );
    assert_eq!(
        merkle_root(&[
            Json::Str("a".into()),
            Json::Str("b".into()),
            Json::Str("c".into())
        ])
        .unwrap(),
        m.get("strings").unwrap().as_str().unwrap()
    );
    let p = fx.get("partition").unwrap();
    let roots = partition_roots(p.get("state").unwrap(), 4).unwrap();
    let expected: Vec<&str> = p
        .get("roots")
        .unwrap()
        .as_list()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert_eq!(roots.iter().map(|s| s.as_str()).collect::<Vec<_>>(), expected);
}
