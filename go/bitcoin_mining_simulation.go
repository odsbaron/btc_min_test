package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxBlockWeight        uint64 = 4_000_000
	coinbaseWeightReserve uint64 = 1_000
	targetHex                    = "0000ffff00000000000000000000000000000000000000000000000000000000"
)

var witnessReservedValue = make([]byte, 32)

type mempoolTx struct {
	TxID   string `json:"txid"`
	Hex    string `json:"hex"`
	Weight uint64 `json:"weight"`
	Fee    uint64 `json:"fee"`
}

type selectedTx struct {
	TxID   string
	Hex    string
	Weight uint64
	Fee    uint64
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	selected, err := selectTransactions("mempool")
	if err != nil {
		return err
	}

	wtxids := make([]string, 0, len(selected)+1)
	wtxids = append(wtxids, strings.Repeat("0", 64))
	for _, tx := range selected {
		raw, err := hex.DecodeString(tx.Hex)
		if err != nil {
			return fmt.Errorf("decode transaction %s hex: %w", tx.TxID, err)
		}
		wtxids = append(wtxids, displayHash(doubleSHA256(raw)))
	}

	witnessCommitment, err := calculateWitnessCommitment(wtxids)
	if err != nil {
		return err
	}
	coinbaseWithWitness := serializeCoinbase(witnessCommitment, true)
	coinbaseWithoutWitness := serializeCoinbase(witnessCommitment, false)
	coinbaseTxID := displayHash(doubleSHA256(coinbaseWithoutWitness))

	txids := make([]string, 0, len(selected)+1)
	txids = append(txids, coinbaseTxID)
	for _, tx := range selected {
		txids = append(txids, tx.TxID)
	}

	merkleRoot, err := merkleRootInternal(txids)
	if err != nil {
		return err
	}
	header, err := mineHeader(merkleRoot)
	if err != nil {
		return err
	}

	lines := make([]string, 0, len(txids)+2)
	lines = append(lines, hex.EncodeToString(header))
	lines = append(lines, hex.EncodeToString(coinbaseWithWitness))
	lines = append(lines, txids...)
	if err := os.WriteFile("out.txt", []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return fmt.Errorf("write out.txt: %w", err)
	}

	var totalWeight uint64 = uint64(len(coinbaseWithWitness)) * 4
	var totalFees uint64
	for _, tx := range selected {
		totalWeight += tx.Weight
		totalFees += tx.Fee
	}
	fmt.Printf("Selected %d mempool transactions\n", len(selected))
	fmt.Printf("Total block weight: %d\n", totalWeight)
	fmt.Printf("Total mempool fees: %d\n", totalFees)
	return nil
}

func selectTransactions(mempoolDir string) ([]selectedTx, error) {
	orderBytes, err := os.ReadFile(filepath.Join(mempoolDir, "mempool.json"))
	if err != nil {
		return nil, fmt.Errorf("read mempool order: %w", err)
	}
	var orderedTxIDs []string
	if err := json.Unmarshal(orderBytes, &orderedTxIDs); err != nil {
		return nil, fmt.Errorf("parse mempool order: %w", err)
	}

	selected := make([]selectedTx, 0, len(orderedTxIDs))
	var totalWeight uint64
	for _, expectedTxID := range orderedTxIDs {
		path := filepath.Join(mempoolDir, expectedTxID+".json")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read mempool tx %s: %w", expectedTxID, err)
		}
		var raw mempoolTx
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("parse mempool tx %s: %w", expectedTxID, err)
		}
		raw.TxID = strings.ToLower(raw.TxID)
		raw.Hex = strings.ToLower(raw.Hex)
		if raw.TxID != expectedTxID {
			return nil, fmt.Errorf("mempool txid mismatch: expected %s got %s", expectedTxID, raw.TxID)
		}
		if totalWeight+raw.Weight > maxBlockWeight-coinbaseWeightReserve {
			continue
		}
		stripped, err := stripWitness(raw.Hex)
		if err != nil {
			return nil, fmt.Errorf("strip witness for %s: %w", raw.TxID, err)
		}
		strippedBytes, err := hex.DecodeString(stripped)
		if err != nil {
			return nil, fmt.Errorf("decode stripped tx %s: %w", raw.TxID, err)
		}
		actualTxID := displayHash(doubleSHA256(strippedBytes))
		if actualTxID != expectedTxID {
			return nil, fmt.Errorf("serialized transaction txid mismatch for %s", expectedTxID)
		}
		totalWeight += raw.Weight
		selected = append(selected, selectedTx{TxID: raw.TxID, Hex: raw.Hex, Weight: raw.Weight, Fee: raw.Fee})
	}
	return selected, nil
}

func serializeCoinbase(witnessCommitment []byte, includeWitness bool) []byte {
	var w byteWriter
	w.u32(1)
	if includeWitness {
		w.u8(0x00)
		w.u8(0x01)
	}
	w.varInt(1)
	w.bytes(make([]byte, 32))
	w.u32(0xffffffff)
	w.varBytes([]byte{0x03, 0x04, 0x00, 0x00})
	w.u32(0xffffffff)

	w.varInt(2)
	w.u64(50 * 100_000_000)
	w.varBytes(nil)
	w.u64(0)
	commitmentScript := make([]byte, 0, 38)
	commitmentScript = append(commitmentScript, 0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed)
	commitmentScript = append(commitmentScript, witnessCommitment...)
	w.varBytes(commitmentScript)

	if includeWitness {
		w.varInt(1)
		w.varBytes(witnessReservedValue)
	}
	w.u32(0)
	return w.buf.Bytes()
}

func calculateWitnessCommitment(wtxids []string) ([]byte, error) {
	witnessRoot, err := merkleRootInternal(wtxids)
	if err != nil {
		return nil, err
	}
	preimage := make([]byte, 0, 64)
	preimage = append(preimage, witnessRoot...)
	preimage = append(preimage, witnessReservedValue...)
	commitment := doubleSHA256(preimage)
	return commitment[:], nil
}

func merkleRootInternal(txids []string) ([]byte, error) {
	if len(txids) == 0 {
		return nil, fmt.Errorf("cannot compute merkle root for empty list")
	}
	level := make([][]byte, 0, len(txids))
	for _, txid := range txids {
		decoded, err := hex.DecodeString(txid)
		if err != nil {
			return nil, fmt.Errorf("decode txid %s: %w", txid, err)
		}
		level = append(level, reverseCopy(decoded))
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			preimage := make([]byte, 0, 64)
			preimage = append(preimage, left...)
			preimage = append(preimage, right...)
			hash := doubleSHA256(preimage)
			next = append(next, hash[:])
		}
		level = next
	}
	return level[0], nil
}

func mineHeader(merkleRoot []byte) ([]byte, error) {
	target := new(big.Int)
	target.SetString(targetHex, 16)
	blockTime := uint32(time.Now().Unix())
	for nonce := uint32(0); ; nonce++ {
		var w byteWriter
		w.u32(5)
		w.bytes(make([]byte, 32))
		w.bytes(merkleRoot)
		w.u32(uint64(blockTime))
		w.u32(0x1f00ffff)
		w.u32(uint64(nonce))
		header := w.buf.Bytes()
		internalHash := doubleSHA256(header)
		hash := reverseCopy(internalHash[:])
		if new(big.Int).SetBytes(hash).Cmp(target) <= 0 {
			return header, nil
		}
		if nonce == ^uint32(0) {
			break
		}
	}
	return nil, fmt.Errorf("unable to mine valid nonce")
}

func stripWitness(txHex string) (string, error) {
	tx, err := hex.DecodeString(txHex)
	if err != nil {
		return "", err
	}
	if len(tx) < 6 || tx[4] != 0x00 || tx[5] != 0x01 {
		return txHex, nil
	}
	cursor := txCursor{data: tx}
	version, err := cursor.readBytes(4)
	if err != nil {
		return "", err
	}
	if _, err := cursor.readBytes(2); err != nil { // marker + flag
		return "", err
	}
	inputCount, err := cursor.readVarInt()
	if err != nil {
		return "", err
	}
	inputs := make([][]byte, 0, inputCount)
	for i := uint64(0); i < inputCount; i++ {
		var input byteWriter
		prefix, err := cursor.readBytes(36)
		if err != nil {
			return "", err
		}
		input.bytes(prefix)
		script, err := cursor.readVarBytes()
		if err != nil {
			return "", err
		}
		input.varBytes(script)
		sequence, err := cursor.readBytes(4)
		if err != nil {
			return "", err
		}
		input.bytes(sequence)
		inputs = append(inputs, input.buf.Bytes())
	}
	outputCount, err := cursor.readVarInt()
	if err != nil {
		return "", err
	}
	outputs := make([][]byte, 0, outputCount)
	for i := uint64(0); i < outputCount; i++ {
		var output byteWriter
		value, err := cursor.readBytes(8)
		if err != nil {
			return "", err
		}
		output.bytes(value)
		script, err := cursor.readVarBytes()
		if err != nil {
			return "", err
		}
		output.varBytes(script)
		outputs = append(outputs, output.buf.Bytes())
	}
	for i := uint64(0); i < inputCount; i++ {
		itemCount, err := cursor.readVarInt()
		if err != nil {
			return "", err
		}
		for j := uint64(0); j < itemCount; j++ {
			if _, err := cursor.readVarBytes(); err != nil {
				return "", err
			}
		}
	}
	locktime, err := cursor.readBytes(4)
	if err != nil {
		return "", err
	}
	var stripped byteWriter
	stripped.bytes(version)
	stripped.varInt(inputCount)
	for _, input := range inputs {
		stripped.bytes(input)
	}
	stripped.varInt(outputCount)
	for _, output := range outputs {
		stripped.bytes(output)
	}
	stripped.bytes(locktime)
	return hex.EncodeToString(stripped.buf.Bytes()), nil
}

func doubleSHA256(input []byte) [32]byte {
	first := sha256.Sum256(input)
	return sha256.Sum256(first[:])
}

func displayHash(internal [32]byte) string {
	return hex.EncodeToString(reverseCopy(internal[:]))
}

func reverseCopy(input []byte) []byte {
	out := make([]byte, len(input))
	copy(out, input)
	for left, right := 0, len(out)-1; left < right; left, right = left+1, right-1 {
		out[left], out[right] = out[right], out[left]
	}
	return out
}

type byteWriter struct{ buf bytes.Buffer }

func (w *byteWriter) u8(value byte) { w.buf.WriteByte(value) }

func (w *byteWriter) u32(value uint64) {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], uint32(value))
	w.bytes(tmp[:])
}

func (w *byteWriter) u64(value uint64) {
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], value)
	w.bytes(tmp[:])
}

func (w *byteWriter) varInt(value uint64) {
	switch {
	case value < 0xfd:
		w.u8(byte(value))
	case value <= 0xffff:
		w.u8(0xfd)
		var tmp [2]byte
		binary.LittleEndian.PutUint16(tmp[:], uint16(value))
		w.bytes(tmp[:])
	case value <= 0xffffffff:
		w.u8(0xfe)
		w.u32(value)
	default:
		w.u8(0xff)
		w.u64(value)
	}
}

func (w *byteWriter) varBytes(value []byte) {
	w.varInt(uint64(len(value)))
	w.bytes(value)
}

func (w *byteWriter) bytes(value []byte) {
	_, _ = w.buf.Write(value)
}

type txCursor struct {
	data   []byte
	offset int
}

func (c *txCursor) readBytes(length int) ([]byte, error) {
	if c.offset+length > len(c.data) {
		return nil, fmt.Errorf("transaction is truncated")
	}
	out := c.data[c.offset : c.offset+length]
	c.offset += length
	return out, nil
}

func (c *txCursor) readVarInt() (uint64, error) {
	firstBytes, err := c.readBytes(1)
	if err != nil {
		return 0, err
	}
	first := firstBytes[0]
	switch {
	case first < 0xfd:
		return uint64(first), nil
	case first == 0xfd:
		b, err := c.readBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.LittleEndian.Uint16(b)), nil
	case first == 0xfe:
		b, err := c.readBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.LittleEndian.Uint32(b)), nil
	default:
		b, err := c.readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint64(b), nil
	}
}

func (c *txCursor) readVarBytes() ([]byte, error) {
	length, err := c.readVarInt()
	if err != nil {
		return nil, err
	}
	if length > uint64(len(c.data)-c.offset) {
		return nil, fmt.Errorf("varbytes length exceeds remaining transaction")
	}
	return c.readBytes(int(length))
}
