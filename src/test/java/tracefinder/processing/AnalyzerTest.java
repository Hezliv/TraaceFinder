package tracefinder.processing;

import static org.junit.jupiter.api.Assertions.*;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import tracefinder.model.*;

/**
 * Юніт-тести для класу Analyzer.
 * Перевіряють підрахунок статистики, фільтрацію підозрілих записів,
 * групування за IP, пошук невідомих рівнів та роботу з порожніми даними.
 */
class AnalyzerTest {

    private Rulebook rulebook;

    // Виконується перед кожним тестом: створюємо стандартний набір правил
    @BeforeEach
    void setUp() {
        Map<String, Integer> rules = new LinkedHashMap<>();
        rules.put("INFO", 1);
        rules.put("WARN", 3); // межа підозрілості (score == 3)
        rules.put("ERROR", 7);
        rules.put("ALERT", 9);
        rulebook = new Rulebook(rules);
    }

    // Допоміжний метод для швидкого створення LogEntry у тестах
    private LogEntry createEntry(int line, String time, String level, String ip) {
        String raw = time + " | " + level + " | " + ip + " | /api | action";
        return new LogEntry(line, LocalDateTime.parse(time.replace(" ", "T")), level, ip, "/api", "action", raw);
    }

    /**
     * Перевіряє Activity Summary:
     * 1) рівні сортуються за спаданням кількості;
     * 2) рівні з правил, яких не було в логах, залишаються зі значенням 0;
     * 3) невідомі рівні (наприклад, CRIT) сюди не потрапляють.
     */
    @Test
    void shouldCountAndSortActivitySummaryIncludingZeroCounts() {
        List<LogEntry> entries = List.of(
                createEntry(1, "2024-03-15 10:00:00", "INFO", "10.0.0.1"),
                createEntry(2, "2024-03-15 10:01:00", "WARN", "10.0.0.1"),
                createEntry(3, "2024-03-15 10:02:00", "WARN", "10.0.0.2"),
                createEntry(4, "2024-03-15 10:03:00", "WARN", "10.0.0.3"),
                createEntry(5, "2024-03-15 10:04:00", "CRIT", "10.0.0.4") // невідомий рівень
        );
        Analyzer analyzer = new Analyzer(new ParseResult(entries, List.of()), rulebook);

        Findings findings = analyzer.analyze();
        Map<String, Integer> summary = findings.levelCounts();

        assertEquals(4, summary.size());
        assertEquals(3, summary.get("WARN"));
        assertEquals(1, summary.get("INFO"));
        assertEquals(0, summary.get("ERROR"));
        assertEquals(0, summary.get("ALERT"));
        assertFalse(summary.containsKey("CRIT"));

        // Перевіряємо порядок ключів: WARN (3) має йти перед INFO (1)
        List<String> keysOrder = List.copyOf(summary.keySet());
        assertEquals(List.of("WARN", "INFO", "ERROR", "ALERT"), keysOrder);
    }

    /**
     * Перевіряє Flagged Entries:
     * 1) потрапляють лише записи з оцінкою >= 3 (WARN, ERROR, ALERT);
     * 2) записи сортуються за оцінкою (від більшої до меншої), далі за IP, далі за
     * часом.
     */
    @Test
    void shouldFilterAndSortFlaggedEntriesBySeverityIpAndTime() {
        LogEntry info = createEntry(1, "2024-03-15 10:00:00", "INFO", "10.0.0.1"); // score 1 — не має потрапити
        LogEntry warnB = createEntry(2, "2024-03-15 10:05:00", "WARN", "10.0.0.2"); // score 3
        LogEntry warnA2 = createEntry(3, "2024-03-15 10:02:00", "WARN", "10.0.0.1"); // score 3, пізніший час
        LogEntry warnA1 = createEntry(4, "2024-03-15 10:01:00", "WARN", "10.0.0.1"); // score 3, раніший час
        LogEntry alert = createEntry(5, "2024-03-15 10:10:00", "ALERT", "10.0.0.9"); // score 9 — найвищий пріоритет

        Analyzer analyzer = new Analyzer(
                new ParseResult(List.of(info, warnB, warnA2, warnA1, alert), List.of()),
                rulebook);

        List<LogEntry> flagged = analyzer.analyze().flagged();

        // очікуємо порядок ALERT -> WARN (10.0.0.1, 10:01) -> WARN (10.0.0.1, 10:02) ->
        // WARN (10.0.0.2)
        assertEquals(List.of(alert, warnA1, warnA2, warnB), flagged);
    }

    /**
     * Перевіряє Suspicious Activity by IP:
     * 1) у список потрапляють тільки IP, у яких був хоча б один запис з оцінкою >=
     * 3;
     * 2) у лічильник потрапляють УСІ записи цього IP (включно з INFO);
     * 3) список відсортований за загальною кількістю записів за спаданням.
     */
    @Test
    void shouldGroupSuspiciousIpsAndCountAllTheirEntries() {
        List<LogEntry> entries = List.of(
                // IP 10.0.0.1: має 1 WARN і 2 INFO -> підозрілий, всього 3 записи
                createEntry(1, "2024-03-15 10:00:00", "INFO", "10.0.0.1"),
                createEntry(2, "2024-03-15 10:01:00", "INFO", "10.0.0.1"),
                createEntry(3, "2024-03-15 10:02:00", "WARN", "10.0.0.1"),

                // IP 10.0.0.2: має 2 ERROR -> підозрілий, всього 2 записи
                createEntry(4, "2024-03-15 10:03:00", "ERROR", "10.0.0.2"),
                createEntry(5, "2024-03-15 10:04:00", "ERROR", "10.0.0.2"),

                // IP 10.0.0.3: має лише 5 INFO -> НЕ підозрілий, не має потрапити у звіт
                createEntry(6, "2024-03-15 10:05:00", "INFO", "10.0.0.3"),
                createEntry(7, "2024-03-15 10:06:00", "INFO", "10.0.0.3"));
        Analyzer analyzer = new Analyzer(new ParseResult(entries, List.of()), rulebook);

        List<IpCount> suspiciousIps = analyzer.analyze().suspiciousIps();

        assertEquals(2, suspiciousIps.size());
        assertEquals(new IpCount("10.0.0.1", 3), suspiciousIps.get(0));
        assertEquals(new IpCount("10.0.0.2", 2), suspiciousIps.get(1));
    }

    /**
     * Перевіряє пошук Unknown Patterns та передачу Malformed Lines:
     * невідомі рівні мають зберігати свій оригінальний номер рядка з файлу.
     */
    @Test
    void shouldDetectUnknownPatternsWithOriginalLineNumbersAndPassMalformedLines() {
        LogEntry valid = createEntry(1, "2024-03-15 10:00:00", "INFO", "10.0.0.1");
        LogEntry unknownCrit = createEntry(89, "2024-03-15 10:05:00", "CRIT", "10.0.0.2");
        LogEntry unknownLowercase = createEntry(102, "2024-03-15 10:06:00", "info", "10.0.0.3");

        List<MalformedLine> malformedInput = List.of(
                new MalformedLine(15, "corrupted line without pipes"));

        Analyzer analyzer = new Analyzer(
                new ParseResult(List.of(valid, unknownCrit, unknownLowercase), malformedInput),
                rulebook);

        Findings findings = analyzer.analyze();

        List<UnknownPattern> unknown = findings.unknownPatterns();
        assertEquals(2, unknown.size());
        assertEquals(89, unknown.get(0).lineNumber());
        assertEquals(unknownCrit.rawLine(), unknown.get(0).content());
        assertEquals(102, unknown.get(1).lineNumber());

        assertEquals(malformedInput, findings.malformed());
    }

    /**
     * Перевіряє поведінку на повністю порожньому логу:
     * програма не має падати, а в Activity Summary всі рівні з правил мають
     * дорівнювати 0.
     */
    @Test
    void shouldHandleEmptyLogEntriesGracefully() {
        Analyzer analyzer = new Analyzer(new ParseResult(List.of(), List.of()), rulebook);

        Findings findings = analyzer.analyze();

        assertEquals(0, findings.levelCounts().get("INFO"));
        assertEquals(0, findings.levelCounts().get("WARN"));
        assertTrue(findings.flagged().isEmpty());
        assertTrue(findings.suspiciousIps().isEmpty());
        assertTrue(findings.unknownPatterns().isEmpty());
        assertTrue(findings.malformed().isEmpty());
    }
}