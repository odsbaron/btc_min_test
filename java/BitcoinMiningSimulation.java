import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class BitcoinMiningSimulation {
  private static final long MAX_BLOCK_WEIGHT = 4_000_000L;
  private static final long COINBASE_WEIGHT_RESERVE = 1_000L;
  private static final byte[] WITNESS_RESERVED_VALUE = new byte[32];
  private static final BigInteger TARGET = new BigInteger(
      "0000ffff00000000000000000000000000000000000000000000000000000000", 16);
  private static final HexFormat HEX = HexFormat.of();

  private record MempoolTx(String txid, String hex, long weight, long fee) {}
  private record SelectedTx(String txid, String hex, long weight, long fee) {}

  public static void main(String[] args) throws Exception {
    Path mempoolDir = Path.of("mempool");
    List<SelectedTx> selected = selectTransactions(mempoolDir);

    List<String> wtxids = new ArrayList<>();
    wtxids.add("0000000000000000000000000000000000000000000000000000000000000000");
    for (SelectedTx tx : selected) {
      wtxids.add(displayHash(doubleSha256(HEX.parseHex(tx.hex()))));
    }

    byte[] witnessCommitment = calculateWitnessCommitment(wtxids);
    byte[] coinbaseWithWitness = serializeCoinbase(witnessCommitment, true);
    byte[] coinbaseWithoutWitness = serializeCoinbase(witnessCommitment, false);
    String coinbaseTxid = displayHash(doubleSha256(coinbaseWithoutWitness));

    List<String> txids = new ArrayList<>();
    txids.add(coinbaseTxid);
    for (SelectedTx tx : selected) {
      txids.add(tx.txid());
    }

    byte[] merkleRootInternal = merkleRootInternal(txids);
    byte[] header = mineHeader(merkleRootInternal);

    List<String> output = new ArrayList<>();
    output.add(HEX.formatHex(header));
    output.add(HEX.formatHex(coinbaseWithWitness));
    output.addAll(txids);
    Files.writeString(Path.of("out.txt"), String.join(System.lineSeparator(), output) + System.lineSeparator());

    long totalWeight = coinbaseWithWitness.length * 4L + selected.stream().mapToLong(SelectedTx::weight).sum();
    long totalFee = selected.stream().mapToLong(SelectedTx::fee).sum();
    System.out.printf("Selected %d mempool transactions%n", selected.size());
    System.out.printf("Total block weight: %d%n", totalWeight);
    System.out.printf("Total mempool fees: %d%n", totalFee);
  }

  private static List<SelectedTx> selectTransactions(Path mempoolDir) throws IOException, NoSuchAlgorithmException {
    List<String> orderedTxids = parseStringArray(Files.readString(mempoolDir.resolve("mempool.json")));
    List<SelectedTx> selected = new ArrayList<>();
    long totalWeight = 0L;

    for (String expectedTxid : orderedTxids) {
      MempoolTx raw = parseMempoolTx(Files.readString(mempoolDir.resolve(expectedTxid + ".json")));
      if (!expectedTxid.equals(raw.txid())) {
        throw new IllegalStateException("mempool txid mismatch: expected " + expectedTxid + " got " + raw.txid());
      }
      if (totalWeight + raw.weight() > MAX_BLOCK_WEIGHT - COINBASE_WEIGHT_RESERVE) {
        continue;
      }
      String actualTxid = displayHash(doubleSha256(HEX.parseHex(stripWitness(raw.hex()))));
      if (!expectedTxid.equals(actualTxid)) {
        throw new IllegalStateException("serialized transaction txid mismatch for " + expectedTxid);
      }
      totalWeight += raw.weight();
      selected.add(new SelectedTx(raw.txid(), raw.hex(), raw.weight(), raw.fee()));
    }
    return selected;
  }

  private static MempoolTx parseMempoolTx(String json) {
    return new MempoolTx(
        matchString(json, "txid"),
        matchString(json, "hex"),
        matchLong(json, "weight"),
        matchLong(json, "fee"));
  }

  private static List<String> parseStringArray(String json) {
    Matcher matcher = Pattern.compile("\"([0-9a-fA-F]{64})\"").matcher(json);
    List<String> values = new ArrayList<>();
    while (matcher.find()) {
      values.add(matcher.group(1).toLowerCase());
    }
    return values;
  }

  private static String matchString(String json, String key) {
    Matcher matcher = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]+)\"").matcher(json);
    if (!matcher.find()) {
      throw new IllegalArgumentException("missing string field: " + key);
    }
    return matcher.group(1).toLowerCase();
  }

  private static long matchLong(String json, String key) {
    Matcher matcher = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\d+)").matcher(json);
    if (!matcher.find()) {
      throw new IllegalArgumentException("missing numeric field: " + key);
    }
    return Long.parseLong(matcher.group(1));
  }

  private static byte[] serializeCoinbase(byte[] witnessCommitment, boolean includeWitness) {
    ByteWriter writer = new ByteWriter();
    writer.u32(1); // version
    if (includeWitness) {
      writer.u8(0x00); // segwit marker
      writer.u8(0x01); // segwit flag
    }
    writer.varInt(1); // inputs
    writer.bytes(new byte[32]); // previous txid
    writer.u32(0xffffffffL); // previous vout
    writer.varBytes(new byte[] {0x03, 0x04, 0x00, 0x00}); // scriptSig length 4, valid 2..100
    writer.u32(0xffffffffL); // sequence

    writer.varInt(2); // outputs
    writer.u64(50L * 100_000_000L);
    writer.varBytes(new byte[0]);
    writer.u64(0L);
    byte[] commitmentScript = new byte[38];
    byte[] prefix = new byte[] {(byte) 0x6a, 0x24, (byte) 0xaa, 0x21, (byte) 0xa9, (byte) 0xed};
    System.arraycopy(prefix, 0, commitmentScript, 0, prefix.length);
    System.arraycopy(witnessCommitment, 0, commitmentScript, prefix.length, witnessCommitment.length);
    writer.varBytes(commitmentScript);

    if (includeWitness) {
      writer.varInt(1); // one witness item for one input
      writer.varBytes(WITNESS_RESERVED_VALUE);
    }
    writer.u32(0); // locktime
    return writer.toByteArray();
  }

  private static byte[] calculateWitnessCommitment(List<String> wtxids) throws NoSuchAlgorithmException {
    byte[] witnessRoot = merkleRootInternal(wtxids);
    ByteWriter preimage = new ByteWriter();
    preimage.bytes(witnessRoot);
    preimage.bytes(WITNESS_RESERVED_VALUE);
    return doubleSha256(preimage.toByteArray());
  }

  private static byte[] merkleRootInternal(List<String> txids) throws NoSuchAlgorithmException {
    if (txids.isEmpty()) {
      throw new IllegalArgumentException("cannot compute merkle root for an empty list");
    }
    List<byte[]> level = new ArrayList<>();
    for (String txid : txids) {
      level.add(reverse(HEX.parseHex(txid)));
    }
    while (level.size() > 1) {
      List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
      for (int i = 0; i < level.size(); i += 2) {
        byte[] left = level.get(i);
        byte[] right = i + 1 < level.size() ? level.get(i + 1) : left;
        ByteWriter pair = new ByteWriter();
        pair.bytes(left);
        pair.bytes(right);
        next.add(doubleSha256(pair.toByteArray()));
      }
      level = next;
    }
    return level.get(0);
  }

  private static byte[] mineHeader(byte[] merkleRootInternal) throws NoSuchAlgorithmException {
    long time = Instant.now().getEpochSecond();
    for (long nonce = 0; nonce <= 0xffffffffL; nonce++) {
      ByteWriter header = new ByteWriter();
      header.u32(5); // version
      header.bytes(new byte[32]); // previous block hash
      header.bytes(merkleRootInternal);
      header.u32(time);
      header.u32(0x1f00ffffL); // bits
      header.u32(nonce);
      byte[] headerBytes = header.toByteArray();
      BigInteger displayHash = new BigInteger(1, reverse(doubleSha256(headerBytes)));
      if (displayHash.compareTo(TARGET) <= 0) {
        return headerBytes;
      }
    }
    throw new IllegalStateException("unable to mine a valid nonce");
  }

  private static byte[] doubleSha256(byte[] input) throws NoSuchAlgorithmException {
    MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
    return sha256.digest(sha256.digest(input));
  }

  private static String displayHash(byte[] internalHash) {
    return HEX.formatHex(reverse(internalHash));
  }

  private static byte[] reverse(byte[] input) {
    byte[] out = input.clone();
    for (int left = 0, right = out.length - 1; left < right; left++, right--) {
      byte tmp = out[left];
      out[left] = out[right];
      out[right] = tmp;
    }
    return out;
  }

  private static String stripWitness(String txHex) {
    byte[] tx = HEX.parseHex(txHex);
    if (tx.length < 6 || tx[4] != 0x00 || tx[5] != 0x01) {
      return txHex;
    }

    TxCursor cursor = new TxCursor(tx);
    byte[] version = cursor.readBytes(4);
    cursor.readBytes(2); // marker + flag
    long inputCount = cursor.readVarInt();
    List<byte[]> inputs = new ArrayList<>();
    for (long i = 0; i < inputCount; i++) {
      ByteWriter input = new ByteWriter();
      input.bytes(cursor.readBytes(36));
      byte[] script = cursor.readVarBytes();
      input.varBytes(script);
      input.bytes(cursor.readBytes(4));
      inputs.add(input.toByteArray());
    }

    long outputCount = cursor.readVarInt();
    List<byte[]> outputs = new ArrayList<>();
    for (long i = 0; i < outputCount; i++) {
      ByteWriter output = new ByteWriter();
      output.bytes(cursor.readBytes(8));
      output.varBytes(cursor.readVarBytes());
      outputs.add(output.toByteArray());
    }

    for (long i = 0; i < inputCount; i++) {
      long itemCount = cursor.readVarInt();
      for (long j = 0; j < itemCount; j++) {
        cursor.readVarBytes();
      }
    }
    byte[] locktime = cursor.readBytes(4);

    ByteWriter stripped = new ByteWriter();
    stripped.bytes(version);
    stripped.varInt(inputCount);
    inputs.forEach(stripped::bytes);
    stripped.varInt(outputCount);
    outputs.forEach(stripped::bytes);
    stripped.bytes(locktime);
    return HEX.formatHex(stripped.toByteArray());
  }

  private static final class ByteWriter {
    private byte[] data = new byte[128];
    private int size = 0;

    void u8(int value) {
      ensure(1);
      data[size++] = (byte) value;
    }

    void u32(long value) {
      bytes(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) value).array());
    }

    void u64(long value) {
      bytes(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array());
    }

    void varInt(long value) {
      if (value < 0xfd) {
        u8((int) value);
      } else if (value <= 0xffff) {
        u8(0xfd);
        bytes(ByteBuffer.allocate(2).order(ByteOrder.LITTLE_ENDIAN).putShort((short) value).array());
      } else if (value <= 0xffffffffL) {
        u8(0xfe);
        u32(value);
      } else {
        u8(0xff);
        u64(value);
      }
    }

    void varBytes(byte[] value) {
      varInt(value.length);
      bytes(value);
    }

    void bytes(byte[] value) {
      ensure(value.length);
      System.arraycopy(value, 0, data, size, value.length);
      size += value.length;
    }

    byte[] toByteArray() {
      byte[] out = new byte[size];
      System.arraycopy(data, 0, out, 0, size);
      return out;
    }

    private void ensure(int extra) {
      int required = size + extra;
      if (required <= data.length) {
        return;
      }
      int next = data.length;
      while (next < required) {
        next *= 2;
      }
      byte[] grown = new byte[next];
      System.arraycopy(data, 0, grown, 0, size);
      data = grown;
    }
  }

  private static final class TxCursor {
    private final byte[] data;
    private int offset = 0;

    TxCursor(byte[] data) {
      this.data = data;
    }

    byte[] readBytes(int length) {
      if (offset + length > data.length) {
        throw new IllegalArgumentException("transaction is truncated");
      }
      byte[] out = new byte[length];
      System.arraycopy(data, offset, out, 0, length);
      offset += length;
      return out;
    }

    long readVarInt() {
      int first = readBytes(1)[0] & 0xff;
      if (first < 0xfd) {
        return first;
      }
      if (first == 0xfd) {
        byte[] bytes = readBytes(2);
        return ((long) bytes[0] & 0xff) | (((long) bytes[1] & 0xff) << 8);
      }
      if (first == 0xfe) {
        byte[] bytes = readBytes(4);
        return ((long) bytes[0] & 0xff)
            | (((long) bytes[1] & 0xff) << 8)
            | (((long) bytes[2] & 0xff) << 16)
            | (((long) bytes[3] & 0xff) << 24);
      }
      byte[] bytes = readBytes(8);
      long value = 0L;
      for (int i = 0; i < 8; i++) {
        value |= ((long) bytes[i] & 0xff) << (8 * i);
      }
      return value;
    }

    byte[] readVarBytes() {
      long length = readVarInt();
      if (length > Integer.MAX_VALUE) {
        throw new IllegalArgumentException("varbytes too large");
      }
      return readBytes((int) length);
    }
  }
}
