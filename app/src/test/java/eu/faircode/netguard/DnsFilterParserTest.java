package eu.faircode.netguard;

import org.junit.Test;

import java.io.StringReader;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class DnsFilterParserTest {
    private DnsFilterParser.Rule firstRule(String line) {
        List<DnsFilterParser.Rule> rules = DnsFilterParser.parseLine(line);
        assertEquals("Expected one rule for: " + line, 1, rules.size());
        return rules.get(0);
    }

    @Test
    public void parsesHostsAndMultipleAliases() {
        List<DnsFilterParser.Rule> rules = DnsFilterParser.parseLine(
                "0.0.0.0 Ads.Example.com tracker.example.net # comment");
        assertEquals(2, rules.size());
        assertEquals("ads.example.com", rules.get(0).domain);
        assertEquals(DnsFilterParser.Action.BLOCK, rules.get(0).action);
        assertEquals("tracker.example.net", rules.get(1).domain);
        assertEquals("ipv6.example.com", firstRule("::1 ipv6.example.com").domain);
    }

    @Test
    public void parsesAdblockAndAdGuardDomainRules() {
        assertEquals("doubleclick.net", firstRule("||doubleclick.net^").domain);
        assertEquals("ads.example.com", firstRule("||*.ads.example.com^").domain);
        assertEquals("plain.example", firstRule("plain.example").domain);
        assertEquals("wildcard.example", firstRule("*.wildcard.example").domain);
        assertEquals("xn--fsqu00a.xn--4rr70v", firstRule("||例子.广告^").domain);
    }

    @Test
    public void matchesSubdomainsWithoutMatchingLookalikes() {
        DnsFilterParser.Result result = compile("||example.com^\n");
        assertTrue(result.isBlocked("example.com"));
        assertTrue(result.isBlocked("ADS.Example.Com."));
        assertTrue(result.isBlocked("a.b.example.com"));
        assertFalse(result.isBlocked("notexample.com"));
        assertFalse(result.isBlocked("example.com.invalid"));
    }

    @Test
    public void whitelistAlwaysTakesPriority() {
        DnsFilterParser.Result result = compile(
                "||example.com^\n@@||safe.example.com^\n||blocked.safe.example.com^\n");
        assertTrue(result.isBlocked("ads.example.com"));
        assertFalse(result.isBlocked("safe.example.com"));
        assertFalse(result.isBlocked("deep.safe.example.com"));
        assertFalse(result.isBlocked("blocked.safe.example.com"));
    }

    @Test
    public void ignoresRulesThatDnsCannotEnforceSafely() {
        String[] ignored = {
                "example.com##.advert",
                "example.com#@#.advert",
                "||example.com^$third-party",
                "||example.com^$script",
                "||example.com/advert.js^",
                "|https://example.com/advert.js|",
                "/regex-rule/",
                "||exa*mple.com^",
                "127.0.0.1 localhost",
                "not a domain"
        };
        for (String line : ignored)
            assertTrue("Must ignore: " + line, DnsFilterParser.parseLine(line).isEmpty());
    }

    @Test
    public void neutralModifiersRemainSupported() {
        DnsFilterParser.Rule block = firstRule("||example.com^$important");
        assertEquals(DnsFilterParser.Action.BLOCK, block.action);
        DnsFilterParser.Rule allow = firstRule("@@||safe.example.com^$network");
        assertEquals(DnsFilterParser.Action.ALLOW, allow.action);
    }

    @Test
    public void rejectsInvalidAndLocalNames() {
        String[] invalid = {"1.2.3.4", "2001:db8::1", "-bad.example", "bad-.example",
                "bad..example", "", "localhost", "ip6-localhost"};
        for (String value : invalid)
            assertTrue("Must reject: " + value, DnsFilterParser.parseLine(value).isEmpty());
    }

    @Test
    public void compilesMixedListsAndCountsUnsupportedLines() throws Exception {
        DnsFilterParser.Result result = compile(
                "[Adblock Plus 2.0]\n" +
                        "! comment\n" +
                        "0.0.0.0 one.example\n" +
                        "||two.example^\n" +
                        "@@||safe.two.example^\n" +
                        "two.example##.banner\n");
        assertEquals(2, result.getBlocked().size());
        assertEquals(1, result.getAllowed().size());
        assertEquals(1, result.getStats().ignoredRules);
        assertTrue(result.isBlocked("sub.one.example"));
        assertFalse(result.isBlocked("x.safe.two.example"));
    }

    private DnsFilterParser.Result compile(String text) {
        try {
            return DnsFilterParser.compile(new StringReader(text));
        } catch (java.io.IOException ex) {
            throw new AssertionError(ex);
        }
    }
}
