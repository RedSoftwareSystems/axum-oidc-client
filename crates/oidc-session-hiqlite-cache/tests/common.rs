#![allow(dead_code)] // each test binary uses a different subset of these helpers

use hiqlite::{Client, Node, NodeConfig};

/// Start a single-node Hiqlite in `dir` on `port` (API) and `port + 1` (Raft).
pub async fn start_node(dir: &std::path::Path, port: u16) -> Client {
    let config = NodeConfig {
        node_id: 1,
        nodes: vec![Node {
            id: 1,
            addr_raft: format!("127.0.0.1:{}", port + 1),
            addr_api: format!("127.0.0.1:{port}"),
        }],
        data_dir: dir.to_string_lossy().into_owned().into(),
        secret_raft: "SuperSecureSecret1337".to_string(),
        secret_api: "SuperSecureSecret1337".to_string(),
        ..Default::default()
    };
    let client = hiqlite::start_node(config).await.expect("node starts");
    client.wait_until_healthy_db().await;
    client
}

/// Start a two-node cluster in `dir_a` / `dir_b`; node `n` listens on `port + 10 * n` (API) and
/// `port + 10 * n + 1` (Raft). Both nodes must start together to elect a leader.
pub async fn start_two_nodes(
    dir_a: &std::path::Path,
    dir_b: &std::path::Path,
    port: u16,
) -> (Client, Client) {
    let nodes: Vec<Node> = (1..=2u16)
        .map(|n| Node {
            id: n.into(),
            addr_raft: format!("127.0.0.1:{}", port + 10 * n + 1),
            addr_api: format!("127.0.0.1:{}", port + 10 * n),
        })
        .collect();
    let config = |id: u64, dir: &std::path::Path| NodeConfig {
        node_id: id,
        nodes: nodes.clone(),
        data_dir: dir.to_string_lossy().into_owned().into(),
        secret_raft: "SuperSecureSecret1337".to_string(),
        secret_api: "SuperSecureSecret1337".to_string(),
        ..Default::default()
    };
    let (a, b) = tokio::join!(
        hiqlite::start_node(config(1, dir_a)),
        hiqlite::start_node(config(2, dir_b))
    );
    let (a, b) = (a.expect("node 1 starts"), b.expect("node 2 starts"));
    a.wait_until_healthy_db().await;
    b.wait_until_healthy_db().await;
    (a, b)
}
