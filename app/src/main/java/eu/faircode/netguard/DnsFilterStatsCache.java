package eu.faircode.netguard;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Properties;

/** Cache of DNS filter list statistics for the management screen. */
final class DnsFilterStatsCache {
    static final class Summary {
        final String signature;
        final int files;
        final int blocked;
        final int allowed;
        final int ignoredRules;
        final boolean truncated;

        Summary(String signature, int files, int blocked, int allowed, int ignoredRules, boolean truncated) {
            this.signature = signature;
            this.files = files;
            this.blocked = blocked;
            this.allowed = allowed;
            this.ignoredRules = ignoredRules;
            this.truncated = truncated;
        }
    }

    private DnsFilterStatsCache() {
    }

    static Summary fromResult(String signature, DnsFilterParser.Result result) {
        DnsFilterParser.Stats stats = result.getStats();
        return new Summary(signature, stats.files, result.getBlocked().size(),
                result.getAllowed().size(), stats.ignoredRules, stats.truncated);
    }

    static Summary read(File file, String signature) {
        if (!file.isFile())
            return null;
        try {
            Properties properties = new Properties();
            FileInputStream in = new FileInputStream(file);
            try {
                properties.load(in);
            } finally {
                in.close();
            }
            if (!signature.equals(properties.getProperty("signature")))
                return null;
            return new Summary(signature,
                    nonNegative(properties, "files"),
                    nonNegative(properties, "blocked"),
                    nonNegative(properties, "allowed"),
                    nonNegative(properties, "ignoredRules"),
                    Boolean.parseBoolean(properties.getProperty("truncated", "false")));
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }

    static void write(File file, Summary summary) throws IOException {
        Properties properties = new Properties();
        properties.setProperty("signature", summary.signature);
        properties.setProperty("files", Integer.toString(summary.files));
        properties.setProperty("blocked", Integer.toString(summary.blocked));
        properties.setProperty("allowed", Integer.toString(summary.allowed));
        properties.setProperty("ignoredRules", Integer.toString(summary.ignoredRules));
        properties.setProperty("truncated", Boolean.toString(summary.truncated));

        File temporary = File.createTempFile(file.getName() + ".", ".tmp", file.getParentFile());
        try {
            FileOutputStream out = new FileOutputStream(temporary);
            try {
                properties.store(out, "NetGuard DNS filter statistics");
                out.flush();
                out.getFD().sync();
            } finally {
                out.close();
            }
            DnsFilterStore.replaceFile(temporary, file);
        } finally {
            if (temporary.exists())
                temporary.delete();
        }
    }

    private static int nonNegative(Properties properties, String key) {
        int value = Integer.parseInt(properties.getProperty(key));
        if (value < 0)
            throw new IllegalArgumentException("Negative " + key);
        return value;
    }
}
