use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::consensus::Encodable;
use bitcoin::hex::DisplayHex;
use bitcoin::{
    absolute,
    block::{Header, Version as HeaderVersion},
    transaction::Version,
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Target, Transaction, TxIn,
    TxMerkleNode, TxOut, Witness,
};
use bitcoin_hashes::{sha256d, Hash};
use serde::Deserialize;

const MAX_BLOCK_WEIGHT: u64 = 4_000_000;
const COINBASE_WEIGHT_RESERVE: u64 = 1_000;
const WITNESS_RESERVED_VALUE: [u8; 32] = [0; 32];
const DIFFICULTY_TARGET_HEX: &str =
    "0x0000ffff00000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Deserialize)]
struct MempoolTransaction {
    txid: String,
    hex: String,
    weight: u64,
    fee: u64,
}

#[derive(Debug)]
struct SelectedTransaction {
    txid: String,
    transaction: Transaction,
    weight: u64,
    fee: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let selected_transactions = select_transactions(Path::new("mempool"))?;

    let mut witness_txids = Vec::with_capacity(selected_transactions.len() + 1);
    witness_txids
        .push("0000000000000000000000000000000000000000000000000000000000000000".to_string());
    for selected in &selected_transactions {
        witness_txids.push(witness_txid(&selected.transaction));
    }
    let witness_commitment = calculate_witness_commitment(&witness_txids)?;
    let coinbase = define_coinbase_tx(&witness_commitment)?;

    let mut transactions = Vec::with_capacity(selected_transactions.len() + 1);
    transactions.push(coinbase);
    transactions.extend(
        selected_transactions
            .iter()
            .map(|selected| selected.transaction.clone()),
    );

    let prev_blockhash = BlockHash::from_byte_array([0; 32]);
    let header = Header {
        version: HeaderVersion::from_consensus(5),
        prev_blockhash,
        merkle_root: TxMerkleNode::from_byte_array([0; 32]),
        time: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32,
        bits: Target::from_hex(DIFFICULTY_TARGET_HEX)?.to_compact_lossy(),
        nonce: 0,
    };

    let mut block = Block {
        header,
        txdata: transactions,
    };
    block.header.merkle_root = block.compute_merkle_root().expect("block is not empty");

    println!(
        "Selected {} mempool transactions",
        selected_transactions.len()
    );
    println!(
        "Total block weight: {}",
        total_weight(&block, &selected_transactions)
    );
    println!(
        "Total mempool fees: {}",
        selected_transactions
            .iter()
            .map(|selected| selected.fee)
            .sum::<u64>()
    );
    println!("Mining the block");
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    println!("Mined block hash: {}", block.block_hash());

    write_output(&block, &selected_transactions)?;
    Ok(())
}

fn select_transactions(
    mempool_dir: &Path,
) -> Result<Vec<SelectedTransaction>, Box<dyn std::error::Error>> {
    let mempool_order_path = mempool_dir.join("mempool.json");
    let txids: Vec<String> = serde_json::from_str(&fs::read_to_string(mempool_order_path)?)?;

    let mut selected = Vec::new();
    let mut total_weight = 0_u64;

    for txid in txids {
        let path = mempool_dir.join(format!("{txid}.json"));
        let raw: MempoolTransaction = serde_json::from_str(&fs::read_to_string(path)?)?;
        if raw.txid != txid {
            return Err(format!("mempool txid mismatch: expected {txid}, got {}", raw.txid).into());
        }

        if total_weight + raw.weight > MAX_BLOCK_WEIGHT - COINBASE_WEIGHT_RESERVE {
            continue;
        }

        let transaction_bytes = hex::decode(&raw.hex)?;
        let transaction: Transaction = deserialize(&transaction_bytes)?;
        if transaction.compute_txid().to_string() != txid {
            return Err(format!("serialized transaction txid mismatch for {txid}").into());
        }

        total_weight += raw.weight;
        selected.push(SelectedTransaction {
            txid,
            transaction,
            weight: raw.weight,
            fee: raw.fee,
        });
    }

    Ok(selected)
}

fn define_coinbase_tx(
    witness_commitment: &[u8; 32],
) -> Result<Transaction, Box<dyn std::error::Error>> {
    let witness_items = vec![WITNESS_RESERVED_VALUE];
    let witness_commitment_script = witness_commitment_script(witness_commitment);

    Ok(Transaction {
        version: Version(1),
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::default(),
            script_sig: ScriptBuf::from_bytes(vec![0x03, 0x04, 0x00, 0x00]),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&witness_items),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(50 * 100_000_000),
                script_pubkey: ScriptBuf::new(),
            },
            TxOut {
                value: Amount::from_sat(0),
                script_pubkey: ScriptBuf::from_bytes(witness_commitment_script),
            },
        ],
    })
}

fn witness_commitment_script(commitment: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(38);
    script.extend_from_slice(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]);
    script.extend_from_slice(commitment);
    script
}

fn witness_txid(transaction: &Transaction) -> String {
    let serialized = serialize(transaction);
    sha256d::Hash::hash(&serialized).to_string()
}

fn calculate_witness_commitment(wtxids: &[String]) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let witness_root = merkle_root_internal_hex(wtxids)?;
    let mut commitment_preimage = hex::decode(witness_root)?;
    commitment_preimage.extend_from_slice(&WITNESS_RESERVED_VALUE);
    Ok(sha256d::Hash::hash(&commitment_preimage).to_byte_array())
}

fn merkle_root_internal_hex(txids: &[String]) -> Result<String, Box<dyn std::error::Error>> {
    if txids.is_empty() {
        return Err("cannot compute merkle root for an empty list".into());
    }

    let mut level: Vec<Vec<u8>> = txids
        .iter()
        .map(|txid| -> Result<Vec<u8>, hex::FromHexError> {
            let mut bytes = hex::decode(txid)?;
            bytes.reverse();
            Ok(bytes)
        })
        .collect::<Result<Vec<_>, _>>()?;

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            let mut preimage = Vec::with_capacity(64);
            preimage.extend_from_slice(left);
            preimage.extend_from_slice(right);
            next_level.push(sha256d::Hash::hash(&preimage).to_byte_array().to_vec());
        }
        level = next_level;
    }

    Ok(hex::encode(&level[0]))
}

fn total_weight(block: &Block, selected_transactions: &[SelectedTransaction]) -> u64 {
    let coinbase_weight = serialize(block.coinbase().expect("block has coinbase")).len() as u64 * 4;
    coinbase_weight
        + selected_transactions
            .iter()
            .map(|selected| selected.weight)
            .sum::<u64>()
}

fn write_output(
    block: &Block,
    selected_transactions: &[SelectedTransaction],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = File::create("out.txt")?;

    let mut encoded_header = Vec::new();
    block.header.consensus_encode(&mut encoded_header)?;
    writeln!(file, "{}", encoded_header.as_hex())?;

    let coinbase = block.coinbase().expect("block has coinbase");
    let mut encoded_coinbase = Vec::new();
    coinbase.consensus_encode(&mut encoded_coinbase)?;
    writeln!(file, "{}", encoded_coinbase.as_hex())?;

    writeln!(file, "{}", coinbase.compute_txid())?;
    for selected in selected_transactions {
        writeln!(file, "{}", selected.txid)?;
    }

    Ok(())
}
