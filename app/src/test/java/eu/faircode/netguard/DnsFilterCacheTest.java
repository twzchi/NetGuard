package eu.faircode.netguard;

import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class DnsFilterCacheTest {
    private DnsFilterParser.Result sample() {
        DnsFilterParser.Result result = new DnsFilterParser.Result(1, 1);
        result.getBlocked().put("ads.example.com", true);
        result.getAllowed().put("safe.example.com", true);
        result.getStats().lines = 12;
        result.getStats().blockRules = 1;
        result.getStats().allowRules = 1;
        result.getStats().ignoredRules = 3;
        result.getStats().files = 2;
        result.getStats().truncated = true;
        return result;
    }

    @Test
    public void rulesCacheRoundTripsOnlyWithMatchingSignature() throws Exception {
        File cache = File.createTempFile("ng-rules-", ".cache");
        cache.deleteOnExit();

        DnsFilterRulesCache.write(cache, "sig-1", sample());
        DnsFilterParser.Result loaded = DnsFilterRulesCache.read(cache, "sig-1");
        assertNotNull(loaded);
        assertEquals(1, loaded.getBlocked().size());
        assertEquals(1, loaded.getAllowed().size());
        assertTrue(loaded.isBlocked("ads.example.com"));
        assertFalse(loaded.isBlocked("safe.example.com"));
        assertEquals(12, loaded.getStats().lines);
        assertEquals(2, loaded.getStats().files);
        assertEquals(3, loaded.getStats().ignoredRules);
        assertTrue(loaded.getStats().truncated);

        assertNull(DnsFilterRulesCache.read(cache, "sig-2"));
    }

    @Test
    public void statsCacheRoundTripsAndRejectsGarbage() throws Exception {
        File cache = File.createTempFile("ng-stats-", ".properties");
        cache.deleteOnExit();

        DnsFilterStatsCache.Summary summary =
                DnsFilterStatsCache.fromResult("sig-1", sample());
        DnsFilterStatsCache.write(cache, summary);
        DnsFilterStatsCache.Summary loaded = DnsFilterStatsCache.read(cache, "sig-1");
        assertNotNull(loaded);
        assertEquals(2, loaded.files);
        assertEquals(1, loaded.blocked);
        assertEquals(1, loaded.allowed);
        assertEquals(3, loaded.ignoredRules);
        assertTrue(loaded.truncated);
        assertNull(DnsFilterStatsCache.read(cache, "sig-2"));

        File garbage = File.createTempFile("ng-stats-garbage-", ".properties");
        garbage.deleteOnExit();
        FileOutputStream out = new FileOutputStream(garbage);
        try {
            out.write("not properties".getBytes(StandardCharsets.UTF_8));
        } finally {
            out.close();
        }
        assertNull(DnsFilterStatsCache.read(garbage, "sig-1"));
    }

    @Test
    public void rulesCacheRejectsTruncatedOrGarbageFiles() throws Exception {
        File cache = File.createTempFile("ng-rules-garbage-", ".cache");
        cache.deleteOnExit();
        FileOutputStream out = new FileOutputStream(cache);
        try {
            out.write(new byte[]{1, 2, 3, 4, 5});
        } finally {
            out.close();
        }
        assertNull(DnsFilterRulesCache.read(cache, "sig-1"));
    }
}
