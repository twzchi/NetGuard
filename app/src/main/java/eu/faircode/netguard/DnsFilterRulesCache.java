package eu.faircode.netguard;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Binary cache of parsed DNS rules, keyed by the source file signature. */
final class DnsFilterRulesCache {
    private static final int MAGIC = 0x4E474452; // NGDR
    private static final int MAX_ENTRIES = 5_000_000;
    private static final int MAX_SIGNATURE_BYTES = 1024 * 1024;

    private DnsFilterRulesCache() {
    }

    static DnsFilterParser.Result read(File file, String signature) {
        if (!file.isFile())
            return null;

        try {
            DataInputStream in = new DataInputStream(new BufferedInputStream(
                    new FileInputStream(file), 65536));
            try {
                if (in.readInt() != MAGIC)
                    return null;
                if (!signature.equals(readString(in)))
                    return null;

                int blockedCount = in.readInt();
                int allowedCount = in.readInt();
                if (!validCount(file, blockedCount) || !validCount(file, allowedCount))
                    return null;

                DnsFilterParser.Stats stats = new DnsFilterParser.Stats();
                stats.lines = in.readInt();
                stats.blockRules = in.readInt();
                stats.allowRules = in.readInt();
                stats.ignoredRules = in.readInt();
                stats.files = in.readInt();
                stats.truncated = in.readBoolean();
                if (stats.lines < 0 || stats.blockRules < 0 || stats.allowRules < 0 ||
                        stats.ignoredRules < 0 || stats.files < 0)
                    return null;

                DnsFilterParser.Result result =
                        new DnsFilterParser.Result(blockedCount, allowedCount);
                for (int i = 0; i < blockedCount; i++)
                    result.getBlocked().put(in.readUTF(), true);
                for (int i = 0; i < allowedCount; i++)
                    result.getAllowed().put(in.readUTF(), true);

                result.getStats().lines = stats.lines;
                result.getStats().blockRules = stats.blockRules;
                result.getStats().allowRules = stats.allowRules;
                result.getStats().ignoredRules = stats.ignoredRules;
                result.getStats().files = stats.files;
                result.getStats().truncated = stats.truncated;
                return result;
            } finally {
                in.close();
            }
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }

    static void write(File file, String signature, DnsFilterParser.Result result) throws IOException {
        File temporary = File.createTempFile(file.getName() + ".", ".tmp", file.getParentFile());
        try {
            FileOutputStream fos = new FileOutputStream(temporary);
            try {
                DataOutputStream out = new DataOutputStream(new BufferedOutputStream(fos, 65536));
                try {
                    out.writeInt(MAGIC);
                    writeString(out, signature);
                    out.writeInt(result.getBlocked().size());
                    out.writeInt(result.getAllowed().size());

                    DnsFilterParser.Stats stats = result.getStats();
                    out.writeInt(stats.lines);
                    out.writeInt(stats.blockRules);
                    out.writeInt(stats.allowRules);
                    out.writeInt(stats.ignoredRules);
                    out.writeInt(stats.files);
                    out.writeBoolean(stats.truncated);

                    for (String domain : result.getBlocked().keySet())
                        out.writeUTF(domain);
                    for (String domain : result.getAllowed().keySet())
                        out.writeUTF(domain);
                    out.flush();
                    fos.getFD().sync();
                } finally {
                    out.close();
                }
            } finally {
                fos.close();
            }
            DnsFilterStore.replaceFile(temporary, file);
        } finally {
            if (temporary.exists())
                temporary.delete();
        }
    }

    private static boolean validCount(File file, int count) {
        return count >= 0 && count <= MAX_ENTRIES &&
                (long) count <= file.length() / 3 + 1;
    }

    private static void writeString(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String readString(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > MAX_SIGNATURE_BYTES)
            throw new IOException("Invalid DNS filter cache signature");
        byte[] bytes = new byte[length];
        in.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
