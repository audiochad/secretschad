use std::path::Path;

#[test]
fn committed_vectors_match_generator() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors");
    for (name, build) in secrets_test_vectors::FILES {
        let committed = std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(
            committed,
            secrets_test_vectors::render(&build()),
            "{name} is stale: run cargo run -p secrets-test-vectors"
        );
    }
}
