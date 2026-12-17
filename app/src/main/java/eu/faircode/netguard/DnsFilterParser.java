package eu.faircode.netguard;

/*
    Community modification, 2026-12-07.
    DNS-level parser for hosts, AdGuard and Adblock Plus domain rules.
    This file is distributed under the GNU General Public License v3 or later.
*/

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.net.IDN;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Parses and matches rules that can be enforced without inspecting HTTP content. */
public final class DnsFilterParser {
    private static final int MAX_RULES = 500000;
    private static final Pattern IPV4 = Pattern.compile("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$");
    private static final Pattern LABEL = Pattern.compile("^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$");

    private DnsFilterParser() {
    }

    public enum Action {BLOCK, ALLOW}

    public static final class Rule {
        public final Action action;
        public final String domain;

        private Rule(Action action, String domain) {
            this.action = action;
            this.domain = domain;
        }

        @Override
        public String toString() {
            return action + " " + domain;
        }
    }

    public static final class Stats {
        public int lines;
        public int blockRules;
        public int allowRules;
        public int ignoredRules;
        public int files;
        public boolean truncated;

        public int getTotalRules() {
            return blockRules + allowRules;
        }

        @Override
        public String toString() {
            return "files=" + files + " block=" + blockRules + " allow=" + allowRules +
                    " ignored=" + ignoredRules + " truncated=" + truncated;
        }
    }

    public static final class Result {
        private final Map<String, Boolean> blocked;
        private final Map<String, Boolean> allowed;
        private final Stats stats = new Stats();

        public Result() {
            this(0, 0);
        }

        public Result(int blockedCount, int allowedCount) {
            blocked = new HashMap<>(capacity(blockedCount));
            allowed = new HashMap<>(capacity(allowedCount));
        }

        private static int capacity(int count) {
            return Math.max(16, (int) (Math.max(0, count) / 0.75f) + 1);
        }

        public Map<String, Boolean> getBlocked() {
            return blocked;
        }

        public Map<String, Boolean> getAllowed() {
            return allowed;
        }

        public Stats getStats() {
            return stats;
        }

        public boolean isBlocked(String name) {
            return matches(name, blocked, allowed);
        }
    }

    /**
     * Returns zero or more DNS rules. Cosmetic, URL-path, regular-expression and
     * request-modifier rules are deliberately ignored because a VPN DNS filter
     * cannot enforce their original semantics safely.
     */
    public static List<Rule> parseLine(String source) {
        if (source == null)
            return Collections.emptyList();

        String line = source.trim();
        if (line.length() == 0)
            return Collections.emptyList();
        if (line.charAt(0) == '\uFEFF')
            line = line.substring(1).trim();
        if (line.length() == 0 || line.startsWith("!") || line.startsWith("#"))
            return Collections.emptyList();
        if ((line.startsWith("[") && line.endsWith("]")) ||
                line.contains("##") || line.contains("#@#") ||
                line.contains("#%#") || line.contains("#?#") || line.contains("#$#"))
            return Collections.emptyList();

        // Standard hosts file, including multiple aliases on one line.
        String hostsLine = stripComment(line, '#');
        String[] columns = hostsLine.split("\\s+");
        if (columns.length >= 2 && isHostsAddress(columns[0])) {
            List<Rule> rules = new ArrayList<>();
            for (int i = 1; i < columns.length; i++) {
                String domain = normalizeDomain(columns[i]);
                if (isValidDomain(domain) && !isLocalHostname(domain))
                    rules.add(new Rule(Action.BLOCK, domain));
            }
            return rules;
        }

        Action action = Action.BLOCK;
        if (line.startsWith("@@")) {
            action = Action.ALLOW;
            line = line.substring(2).trim();
        }

        // A modifier can change a network rule into a request-specific rule.
        // Only semantics-neutral modifiers are safe at DNS level.
        int dollar = line.indexOf('$');
        if (dollar >= 0) {
            String modifiers = line.substring(dollar + 1);
            line = line.substring(0, dollar);
            if (!hasOnlyNeutralModifiers(modifiers))
                return Collections.emptyList();
        }

        String domain = null;
        if (line.startsWith("||")) {
            String value = line.substring(2);
            // Paths and ports belong to HTTP request filtering, not DNS filtering.
            if (value.indexOf('/') >= 0 || value.indexOf(':') >= 0)
                return Collections.emptyList();
            int end = indexOfAny(value, '^', '|');
            if (end >= 0)
                value = value.substring(0, end);
            if (value.startsWith("*."))
                value = value.substring(2);
            // Wildcards inside a hostname cannot be represented by suffix matching.
            if (value.indexOf('*') >= 0)
                return Collections.emptyList();
            domain = normalizeDomain(value);
        } else {
            // AdGuard DNS filters also accept a plain domain per line.
            if (line.startsWith("*.") && line.length() > 2)
                line = line.substring(2);
            if (line.indexOf('/') >= 0 || line.indexOf('|') >= 0 ||
                    line.indexOf('*') >= 0 || line.indexOf('^') >= 0 ||
                    line.indexOf(' ') >= 0 || line.indexOf('\t') >= 0)
                return Collections.emptyList();
            domain = normalizeDomain(line);
        }

        if (!isValidDomain(domain) || isLocalHostname(domain))
            return Collections.emptyList();
        return Collections.singletonList(new Rule(action, domain));
    }

    private static boolean hasOnlyNeutralModifiers(String modifiers) {
        if (modifiers == null || modifiers.trim().length() == 0)
            return true;
        String[] values = modifiers.split(",");
        for (String value : values) {
            String modifier = value.trim().toLowerCase(Locale.US);
            // "important" affects precedence between engine rules. Allowlist
            // precedence is already deterministic in this DNS-only engine.
            if (!"important".equals(modifier) && !"network".equals(modifier))
                return false;
        }
        return true;
    }

    private static String stripComment(String value, char marker) {
        int index = value.indexOf(marker);
        return (index < 0 ? value : value.substring(0, index)).trim();
    }

    private static int indexOfAny(String value, char... markers) {
        int result = -1;
        for (char marker : markers) {
            int index = value.indexOf(marker);
            if (index >= 0 && (result < 0 || index < result))
                result = index;
        }
        return result;
    }

    private static boolean isHostsAddress(String value) {
        if (value == null)
            return false;
        if (value.indexOf(':') >= 0)
            return true;
        if (!IPV4.matcher(value).matches())
            return false;
        String[] parts = value.split("\\.");
        for (String part : parts)
            try {
                if (Integer.parseInt(part) > 255)
                    return false;
            } catch (NumberFormatException ex) {
                return false;
            }
        return true;
    }

    private static boolean isLocalHostname(String domain) {
        return "localhost".equals(domain) || "localhost.localdomain".equals(domain) ||
                "broadcasthost".equals(domain) || "local".equals(domain) ||
                domain.startsWith("ip6-");
    }

    public static String normalizeDomain(String source) {
        if (source == null)
            return null;
        String domain = source.trim().toLowerCase(Locale.US);
        while (domain.endsWith("."))
            domain = domain.substring(0, domain.length() - 1);
        if (domain.length() == 0)
            return null;
        try {
            domain = IDN.toASCII(domain, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.US);
        } catch (IllegalArgumentException ex) {
            return null;
        }
        return domain;
    }

    public static boolean isValidDomain(String domain) {
        if (domain == null || domain.length() == 0 || domain.length() > 253 ||
                IPV4.matcher(domain).matches() || domain.indexOf(':') >= 0)
            return false;
        String[] labels = domain.split("\\.", -1);
        for (String label : labels)
            if (label.length() == 0 || label.length() > 63 || !LABEL.matcher(label).matches())
                return false;
        return true;
    }

    /** Allow rules win over block rules; both apply to the domain and subdomains. */
    public static boolean matches(String source, Map<String, Boolean> blocked,
                                  Map<String, Boolean> allowed) {
        String domain = normalizeDomain(source);
        if (!isValidDomain(domain))
            return false;

        for (String current = domain; current != null; current = parentDomain(current))
            if (allowed != null && allowed.containsKey(current))
                return false;
        for (String current = domain; current != null; current = parentDomain(current))
            if (blocked != null && blocked.containsKey(current))
                return true;
        return false;
    }

    private static String parentDomain(String domain) {
        int dot = domain.indexOf('.');
        return (dot < 0 || dot == domain.length() - 1 ? null : domain.substring(dot + 1));
    }

    public static Result compile(Reader reader) throws IOException {
        Result result = new Result();
        BufferedReader br = (reader instanceof BufferedReader ?
                (BufferedReader) reader : new BufferedReader(reader));
        String line;
        while ((line = br.readLine()) != null) {
            result.stats.lines++;
            if (result.stats.getTotalRules() >= MAX_RULES) {
                result.stats.truncated = true;
                break;
            }
            List<Rule> rules = parseLine(line);
            if (rules.size() == 0) {
                String trimmed = line.trim();
                if (trimmed.length() > 0 && !trimmed.startsWith("!") &&
                        !trimmed.startsWith("#") && !trimmed.startsWith("["))
                    result.stats.ignoredRules++;
            } else {
                for (Rule rule : rules) {
                    if (result.stats.getTotalRules() >= MAX_RULES) {
                        result.stats.truncated = true;
                        break;
                    }
                    if (rule.action == Action.BLOCK) {
                        result.blocked.put(rule.domain, true);
                        result.stats.blockRules++;
                    } else {
                        result.allowed.put(rule.domain, true);
                        result.stats.allowRules++;
                    }
                }
            }
        }
        return result;
    }

    public static void merge(Result target, Result source) {
        target.blocked.putAll(source.blocked);
        target.allowed.putAll(source.allowed);
        target.stats.lines += source.stats.lines;
        target.stats.blockRules += source.stats.blockRules;
        target.stats.allowRules += source.stats.allowRules;
        target.stats.ignoredRules += source.stats.ignoredRules;
        target.stats.files++;
        target.stats.truncated |= source.stats.truncated;
    }
}
