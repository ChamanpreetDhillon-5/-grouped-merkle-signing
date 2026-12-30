//! Binary Merkle tree over SHA3-256.
//!
//! Leaves and inner nodes use different prefixes, and every hash includes the
//! batch identifier, so a node of one batch cannot be reused in another.

use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];

pub fn leaf_hash(id: &[u8; 16], index: u16, commitments: &[u8], proof: &[u8]) -> Hash {
    let mut h = Sha3_256::new();
    h.update([0x00]);
    h.update(id);
    h.update(index.to_le_bytes());
    h.update(commitments);
    h.update(proof);
    h.finalize().into()
}

fn node_hash(id: &[u8; 16], left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha3_256::new();
    h.update([0x01]);
    h.update(id);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub struct Tree {
    /// levels[0] holds the leaves and the last level holds the root.
    levels: Vec<Vec<Hash>>,
}

impl Tree {
    pub fn build(id: &[u8; 16], leaves: Vec<Hash>) -> Tree {
        assert!(leaves.len().is_power_of_two());
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .chunks_exact(2)
                .map(|c| node_hash(id, &c[0], &c[1]))
                .collect();
            levels.push(next);
        }
        Tree { levels }
    }

    pub fn root(&self) -> Hash {
        self.levels.last().unwrap()[0]
    }

    pub fn path(&self, mut index: usize) -> Vec<Hash> {
        let mut path = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[index ^ 1]);
            index >>= 1;
        }
        path
    }
}

pub fn root_from_path(id: &[u8; 16], leaf: Hash, mut index: usize, path: &[Hash]) -> Hash {
    let mut node = leaf;
    for sibling in path {
        node = if index & 1 == 0 {
            node_hash(id, &node, sibling)
        } else {
            node_hash(id, sibling, &node)
        };
        index >>= 1;
    }
    node
}
