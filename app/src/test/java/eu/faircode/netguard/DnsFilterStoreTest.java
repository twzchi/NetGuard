package eu.faircode.netguard;

import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class DnsFilterStoreTest {
    private File file(String content) throws IOException {
        File file = File.createTempFile("dns-filter-test-", ".txt");
        file.deleteOnExit();
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        } finally {
            out.close();
        }
        return file;
    }

    @Test
    public void acceptsFilesWithSupportedRules() throws Exception {
        assertTrue(DnsFilterStore.hasSupportedRules(
                file("! comment\n0.0.0.0 ads.example.com\n||tracker.example.net^\n")));
        assertTrue(DnsFilterStore.hasSupportedRules(file("@@||safe.example.com^\n")));
    }

    @Test
    public void rejectsEmptyCommentOnlyAndHtmlFiles() throws Exception {
        assertFalse(DnsFilterStore.hasSupportedRules(file("")));
        assertFalse(DnsFilterStore.hasSupportedRules(file("# comment\n! comment\n[Adblock Plus 2.0]\n")));
        assertFalse(DnsFilterStore.hasSupportedRules(file(
                "<!doctype html>\n<html><head><title>Not found</title></head><body>Error</body></html>\n")));
    }
}
