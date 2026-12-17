package eu.faircode.netguard;

/* Community modification, 2026-12-07. GPL v3 or later. */

import android.content.Context;
import android.net.Uri;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Private, local-only storage for custom DNS filter lists. */
public final class DnsFilterStore {
    public static final int MAX_DOWNLOAD_BYTES = 12 * 1024 * 1024;
    private static final int MAX_IMPORT_BYTES = 12 * 1024 * 1024;
    private static final int MAX_MANUAL_BYTES = 1024 * 1024;
    // Bump when the parser or cache format changes; the app version is also part of the signature.
    private static final int CACHE_VERSION = 1;
    // ponytail: one global lock for the small filter store; split it if large-list parsing starts blocking the UI.
    private static final Object LOCK = new Object();

    private DnsFilterStore() {
    }

    public static File getManualFile(Context context) {
        return new File(context.getFilesDir(), "dns_custom_rules.txt");
    }

    public static File getImportedFile(Context context) {
        return new File(context.getFilesDir(), "dns_imported_rules.txt");
    }

    private static File getSourcesFile(Context context) {
        return new File(context.getFilesDir(), "dns_filter_sources.txt");
    }

    private static File getSourceDirectory(Context context) {
        return new File(context.getFilesDir(), "dns_filters");
    }

    private static File getRulesCacheFile(Context context) {
        return new File(context.getFilesDir(), "dns_filter_rules.cache");
    }

    private static File getStatsCacheFile(Context context) {
        return new File(context.getFilesDir(), "dns_filter_stats.properties");
    }

    public static List<String> getUrls(Context context) throws IOException {
        synchronized (LOCK) {
            Set<String> urls = new LinkedHashSet<>();
            File file = getSourcesFile(context);
            if (!file.exists())
                return new ArrayList<>();

            BufferedReader reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(file), StandardCharsets.UTF_8));
            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    String url = line.trim();
                    if (url.length() > 0 && !url.startsWith("#"))
                        urls.add(url);
                }
            } finally {
                reader.close();
            }
            return new ArrayList<>(urls);
        }
    }

    public static String validateUrl(String source) throws IOException {
        if (source == null)
            throw new IOException("Empty URL");
        try {
            URL url = new URL(source.trim());
            String protocol = url.getProtocol();
            if (!"https".equalsIgnoreCase(protocol) && !"http".equalsIgnoreCase(protocol))
                throw new IOException("Only HTTP(S) filter lists are supported");
            if (url.getHost() == null || url.getHost().length() == 0)
                throw new IOException("Missing host");
            return url.toExternalForm();
        } catch (java.net.MalformedURLException ex) {
            throw new IOException(ex.getMessage(), ex);
        }
    }

    public static boolean addUrl(Context context, String source) throws IOException {
        String url = validateUrl(source);
        synchronized (LOCK) {
            List<String> urls = getUrls(context);
            if (urls.contains(url))
                return false;
            urls.add(url);
            saveUrls(context, urls);
            return true;
        }
    }

    public static void removeUrl(Context context, String source) throws IOException {
        synchronized (LOCK) {
            List<String> urls = getUrls(context);
            if (!urls.contains(source))
                return;
            File file = getSourceFile(context, source);
            if (file.exists() && !file.delete())
                throw new IOException("Cannot delete downloaded list");
            urls.remove(source);
            saveUrls(context, urls);
        }
    }

    private static void saveUrls(Context context, List<String> urls) throws IOException {
        StringBuilder text = new StringBuilder();
        for (String url : urls)
            text.append(url).append('\n');
        writeAtomically(getSourcesFile(context), text.toString().getBytes(StandardCharsets.UTF_8));
    }

    public static File getSourceFile(Context context, String url) throws IOException {
        File directory = getSourceDirectory(context);
        if (!directory.exists() && !directory.mkdirs() && !directory.isDirectory())
            throw new IOException("Cannot create filter directory");
        return new File(directory, sha256(url) + ".txt");
    }

    public static void download(Context context, String source) throws IOException {
        String url = validateUrl(source);
        synchronized (LOCK) {
            if (!getUrls(context).contains(url))
                return;
        }

        HttpURLConnection connection = null;
        File destination = getSourceFile(context, url);
        File temporary = null;
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setConnectTimeout(20000);
            connection.setReadTimeout(30000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent", "NetGuard-Community/2.337");
            connection.setRequestProperty("Accept", "text/plain,text/html;q=0.9,*/*;q=0.8");
            int status = connection.getResponseCode();
            if (status != HttpURLConnection.HTTP_OK)
                throw new IOException("HTTP " + status + " " + connection.getResponseMessage());
            InputStream in = connection.getInputStream();
            try {
                temporary = File.createTempFile(destination.getName() + ".", ".tmp", destination.getParentFile());
                long size = copyLimited(in, new FileOutputStream(temporary), MAX_DOWNLOAD_BYTES);
                if (size == 0)
                    throw new IOException("Downloaded filter list is empty");
            } finally {
                in.close();
            }
            if (!hasSupportedRules(temporary))
                throw new IOException("Downloaded filter list has no supported DNS rules");

            synchronized (LOCK) {
                if (!getUrls(context).contains(url))
                    return;
                replaceFile(temporary, destination);
                temporary = null;
            }
        } finally {
            if (connection != null)
                connection.disconnect();
            if (temporary != null && temporary.exists())
                temporary.delete();
        }
    }

    public static void importUri(Context context, Uri uri) throws IOException {
        InputStream in = context.getContentResolver().openInputStream(uri);
        if (in == null)
            throw new IOException("Cannot open selected file");
        File destination = getImportedFile(context);
        File temporary = null;
        try {
            long size;
            try {
                temporary = File.createTempFile(destination.getName() + ".", ".tmp", destination.getParentFile());
                size = copyLimited(in, new FileOutputStream(temporary), MAX_IMPORT_BYTES);
            } finally {
                in.close();
            }
            if (size == 0)
                throw new IOException("Selected filter list is empty");
            if (!hasSupportedRules(temporary))
                throw new IOException("Selected filter list has no supported DNS rules");
            synchronized (LOCK) {
                replaceFile(temporary, destination);
                temporary = null;
            }
        } finally {
            if (temporary != null && temporary.exists())
                temporary.delete();
        }
    }

    // ponytail: one supported rule is the minimum sanity check; tighten this if bad sources still slip through.
    static boolean hasSupportedRules(File file) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = reader.readLine()) != null)
                if (!DnsFilterParser.parseLine(line).isEmpty())
                    return true;
            return false;
        } finally {
            reader.close();
        }
    }

    public static String readManualRules(Context context) throws IOException {
        synchronized (LOCK) {
            File file = getManualFile(context);
            if (!file.exists())
                return "";
            if (file.length() > MAX_MANUAL_BYTES)
                throw new IOException("Custom rules exceed 1 MiB");
            byte[] data = new byte[(int) file.length()];
            FileInputStream in = new FileInputStream(file);
            try {
                int offset = 0;
                while (offset < data.length) {
                    int count = in.read(data, offset, data.length - offset);
                    if (count < 0)
                        break;
                    offset += count;
                }
                return new String(data, 0, offset, StandardCharsets.UTF_8);
            } finally {
                in.close();
            }
        }
    }

    public static void saveManualRules(Context context, String rules) throws IOException {
        byte[] data = (rules == null ? "" : rules).getBytes(StandardCharsets.UTF_8);
        if (data.length > MAX_MANUAL_BYTES)
            throw new IOException("Custom rules exceed 1 MiB");
        synchronized (LOCK) {
            writeAtomically(getManualFile(context), data);
        }
    }

    private static long copyLimited(InputStream in, OutputStream out, int limit) throws IOException {
        long total = 0;
        byte[] buffer = new byte[8192];
        int count;
        try {
            while ((count = in.read(buffer)) >= 0) {
                total += count;
                if (total > limit)
                    throw new IOException("Filter list exceeds " + (limit / 1024 / 1024) + " MiB");
                out.write(buffer, 0, count);
            }
            out.flush();
        } finally {
            out.close();
        }
        return total;
    }

    private static void writeAtomically(File destination, byte[] data) throws IOException {
        File temporary = File.createTempFile(destination.getName() + ".", ".tmp", destination.getParentFile());
        try {
            FileOutputStream out = new FileOutputStream(temporary);
            try {
                out.write(data);
                out.getFD().sync();
            } finally {
                out.close();
            }
            replaceFile(temporary, destination);
        } finally {
            if (temporary.exists())
                temporary.delete();
        }
    }

    static void replaceFile(File temporary, File destination) throws IOException {
        // On Android/Linux rename atomically replaces the old file. Only use the
        // delete fallback on filesystems that do not support replacement.
        if (temporary.renameTo(destination))
            return;
        if (destination.exists() && !destination.delete())
            throw new IOException("Cannot replace " + destination.getName());
        if (!temporary.renameTo(destination))
            throw new IOException("Cannot save " + destination.getName());
    }

    public static List<File> getRuleFiles(Context context) {
        synchronized (LOCK) {
            List<File> files = new ArrayList<>();
            addIfReadable(files, new File(context.getFilesDir(), "hosts.txt"));
            addIfReadable(files, getManualFile(context));
            addIfReadable(files, getImportedFile(context));

            Set<String> active = new HashSet<>();
            try {
                for (String url : getUrls(context))
                    active.add(sha256(url) + ".txt");
            } catch (IOException ignored) {
                // Keep local rules, but do not load downloaded files if the subscription list is unreadable.
            }

            File[] downloaded = getSourceDirectory(context).listFiles();
            if (downloaded != null) {
                Arrays.sort(downloaded, new Comparator<File>() {
                    @Override
                    public int compare(File left, File right) {
                        return left.getName().compareTo(right.getName());
                    }
                });
                for (File file : downloaded)
                    if (file.getName().endsWith(".txt") && active.contains(file.getName()))
                        addIfReadable(files, file);
            }
            return files;
        }
    }

    private static void addIfReadable(List<File> files, File file) {
        if (file.isFile() && file.canRead() && file.length() > 0)
            files.add(file);
    }

    public static String getSignature(Context context) {
        synchronized (LOCK) {
            StringBuilder signature = new StringBuilder();
            for (File file : getRuleFiles(context))
                signature.append(file.getAbsolutePath()).append(':')
                        .append(file.lastModified()).append(':')
                        .append(file.length()).append(';');
            return BuildConfig.VERSION_CODE + ":" + CACHE_VERSION + ";" + signature;
        }
    }

    public static DnsFilterParser.Result compile(Context context) throws IOException {
        synchronized (LOCK) {
            String signature = getSignature(context);

            DnsFilterParser.Result cached =
                    DnsFilterRulesCache.read(getRulesCacheFile(context), signature);
            if (cached != null) {
                ensureStatsCache(context, signature, cached);
                return cached;
            }

            DnsFilterParser.Result combined = compileFiles(context);
            if (signature.equals(getSignature(context))) {
                try {
                    DnsFilterRulesCache.write(getRulesCacheFile(context), signature, combined);
                } catch (IOException ignored) {
                    // The parsed rules are still valid; the cache is only an optimization.
                }
                writeStatsCache(context, signature, combined);
            }
            return combined;
        }
    }

    public static DnsFilterStatsCache.Summary getSummary(Context context) throws IOException {
        synchronized (LOCK) {
            String signature = getSignature(context);
            DnsFilterStatsCache.Summary cached =
                    DnsFilterStatsCache.read(getStatsCacheFile(context), signature);
            if (cached != null)
                return cached;

            DnsFilterParser.Result result = compile(context);
            return DnsFilterStatsCache.fromResult(signature, result);
        }
    }

    private static DnsFilterParser.Result compileFiles(Context context) throws IOException {
        DnsFilterParser.Result combined = new DnsFilterParser.Result();
        for (File file : getRuleFiles(context)) {
            BufferedReader reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(file), StandardCharsets.UTF_8));
            try {
                DnsFilterParser.Result result = DnsFilterParser.compile(reader);
                DnsFilterParser.merge(combined, result);
            } finally {
                reader.close();
            }
        }
        return combined;
    }

    private static void ensureStatsCache(Context context, String signature,
                                         DnsFilterParser.Result result) {
        if (DnsFilterStatsCache.read(getStatsCacheFile(context), signature) == null)
            writeStatsCache(context, signature, result);
    }

    private static void writeStatsCache(Context context, String signature,
                                        DnsFilterParser.Result result) {
        try {
            DnsFilterStatsCache.write(getStatsCacheFile(context),
                    DnsFilterStatsCache.fromResult(signature, result));
        } catch (IOException ignored) {
            // The parsed rules are still valid; the cache is only an optimization.
        }
    }

    private static String sha256(String value) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte item : hash)
                hex.append(String.format(java.util.Locale.US, "%02x", item & 0xff));
            return hex.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IOException(ex);
        }
    }
}
