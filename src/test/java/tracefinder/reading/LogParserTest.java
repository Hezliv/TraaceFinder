package tracefinder.reading;

import org.junit.jupiter.api.Test;
import tracefinder.model.LogEntry;
import tracefinder.model.ParseResult;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Тести розбору рядків логу: коректний рядок стає записом, а пошкоджені
 * (мало полів, інший роздільник, поганий час, порожній) записуються як malformed.
 * Дані для тестів створюємо прямо в тестах, файли не читаємо.
 */
class LogParserTest {

    @Test
    void cleanFiveFieldLineBecomesStructuredEntry() {
        String line = "2024-03-15 02:14:33 | WARN  | 203.0.113.42  | /login        | failed";

        Optional<LogEntry> result = LogParser.parseLine(7, line);

        assertTrue(result.isPresent());
        LogEntry entry = result.get();
        assertEquals(7, entry.lineNumber());
        assertEquals(LocalDateTime.of(2024, 3, 15, 2, 14, 33), entry.timestamp());
        assertEquals("WARN", entry.level());
        assertEquals("203.0.113.42", entry.ip());
        assertEquals("/login", entry.target());
        assertEquals("failed", entry.action());
    }

    @Test
    void entryKeepsTheOriginalLineUnchanged() {
        String line = "2024-03-15 02:14:33 | WARN  | 203.0.113.42  | /login        | failed";

        LogEntry entry = LogParser.parseLine(1, line).orElseThrow();

        assertEquals(line, entry.rawLine());
    }

    @Test
    void lineWithMissingFieldIsMalformed() {
        assertTrue(LogParser.parseLine(1, "2024-03-15 02:17:00 | WARN | 203.0.113.42 | /login").isEmpty());
    }

    @Test
    void lineWithTooManyFieldsIsMalformed() {
        assertTrue(LogParser.parseLine(1, "2024-03-15 02:17:00 | WARN | 1.2.3.4 | /login | failed | extra").isEmpty());
    }

    @Test
    void lineWithWrongDelimiterIsMalformed() {
        assertTrue(LogParser.parseLine(1, "2024-03-15 02:17:14 / INFO / 192.168.1.45 / /home / accessed").isEmpty());
    }

    @Test
    void lineWithUnreadableTimestampIsMalformed() {
        assertTrue(LogParser.parseLine(1, "not-a-timestamp | INFO | 192.168.1.45 | /home | accessed").isEmpty());
    }

    @Test
    void lineWithImpossibleDateIsMalformed() {
        assertTrue(LogParser.parseLine(1, "2024-02-30 10:00:00 | INFO | 192.168.1.45 | /home | accessed").isEmpty());
    }

    @Test
    void emptyLineIsMalformed() {
        assertTrue(LogParser.parseLine(1, "").isEmpty());
    }

    @Test
    void whitespaceOnlyLineIsMalformed() {
        assertTrue(LogParser.parseLine(1, "    ").isEmpty());
    }

    @Test
    void malformedLinesAreRecordedWithNumberAndRawContentAndParsingContinues() {
        List<String> lines = List.of(
                "2024-03-15 02:14:08 | INFO | 192.168.1.45 | /login | success",
                "not-a-timestamp | INFO | 192.168.1.45 | /home | accessed",
                "2024-03-15 02:14:33 | WARN | 203.0.113.42 | /login | failed");

        ParseResult result = LogParser.parseLines(lines);

        assertEquals(2, result.entries().size());
        assertEquals(1, result.malformed().size());
        assertEquals(2, result.malformed().get(0).lineNumber());
        assertEquals("not-a-timestamp | INFO | 192.168.1.45 | /home | accessed",
                result.malformed().get(0).rawLine());
    }

    @Test
    void lineNumbersCountBlankAndMalformedLines() {
        List<String> lines = List.of(
                "garbage",
                "",
                "2024-03-15 02:14:08 | INFO | 192.168.1.45 | /login | success");

        ParseResult result = LogParser.parseLines(lines);

        assertEquals(3, result.entries().get(0).lineNumber());
        assertEquals(List.of(1, 2), List.of(result.malformed().get(0).lineNumber(),
                result.malformed().get(1).lineNumber()));
    }

    @Test
    void logWithOnlyMalformedLinesGivesNoEntries() {
        ParseResult result = LogParser.parseLines(List.of("a", "b | c", ""));

        assertTrue(result.entries().isEmpty());
        assertEquals(3, result.malformed().size());
    }
}
