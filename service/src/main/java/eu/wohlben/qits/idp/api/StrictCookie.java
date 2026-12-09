package eu.wohlben.qits.idp.api;

import java.util.List;
import java.util.Locale;

/**
 * The one strict reader of the idp's own cookies (tenth and eleventh review). It parses the raw
 * {@code Cookie} lines itself; a framework reader ({@code @CookieParam}) also splits on {@code ,}
 * and keeps the last value, so a second cookie planted by a sibling host would win.
 */
final class StrictCookie {

  private StrictCookie() {}

  /**
   * The value of {@code name} in these lines, or null. When the name appears more than once, in any
   * spelling a lenient reader would also take for it (after a {@code ,}, after whitespace, in
   * another case, in a second {@code Cookie} line), there is none. A single clean pair {@code
   * name=value} (value optionally quoted, cookie-octets only) is the value.
   */
  static String value(List<String> lines, String name) {
    if (lines == null || count(lines, name) != 1) {
      return null;
    }
    String value = null;
    for (String line : lines) {
      if (line == null) {
        continue;
      }
      for (String pair : line.split(";", -1)) {
        String p = pair.startsWith(" ") ? pair.substring(1) : pair;
        if (p.startsWith(name + "=")) {
          value = p.substring(name.length() + 1);
        }
      }
    }
    if (value == null) {
      return null;
    }
    if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
      value = value.substring(1, value.length() - 1);
    }
    if (value.isEmpty()) {
      return null;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c <= 0x20 || c >= 0x7f || c == '"' || c == ',' || c == ';' || c == '\\') {
        return null;
      }
    }
    return value;
  }

  /** How many times {@code name} starts a {@code name=} in these lines, case and spacing ignored. */
  static int count(List<String> lines, String name) {
    int seen = 0;
    if (lines != null) {
      for (String line : lines) {
        if (line != null) {
          seen += count(line, name);
        }
      }
    }
    return seen;
  }

  private static int count(String line, String name) {
    String l = line.toLowerCase(Locale.ROOT);
    String n = name.toLowerCase(Locale.ROOT);
    int seen = 0;
    for (int at = l.indexOf(n); at >= 0; at = l.indexOf(n, at + n.length())) {
      if (at > 0 && " \t;,\"".indexOf(l.charAt(at - 1)) < 0) {
        continue;
      }
      int k = at + n.length();
      while (k < l.length() && (l.charAt(k) == ' ' || l.charAt(k) == '\t')) {
        k++;
      }
      if (k < l.length() && l.charAt(k) == '=') {
        seen++;
      }
    }
    return seen;
  }
}
